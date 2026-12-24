use rama_core::{
    bytes::BytesMut,
    telemetry::tracing::{debug, warn},
};
use rama_http_types::{
    HeaderMap, HeaderName, HeaderValue, Method, StatusCode, Version,
    header::{
        CONNECTION, CONTENT_LENGTH, Entry, OccupiedEntry, TE, TRANSFER_ENCODING, ValueIter,
        hop_by_hop::te_names_trailers,
    },
    proto::SentHeaderValueWhitespace,
};
use rama_utils::{bytes::trim_ows, collections::smallvec::SmallVec};

pub(super) type ConnectionHeaderNames = SmallVec<[HeaderName; 4]>;

/// What a response's `Content-Length` may carry, from its request method and status
/// (RFC 9110 §8.6, §9.3.2, §9.3.6, §15.4.5): one rule for every HTTP version.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ResponseLength {
    /// 1xx, 204 and a 2xx to CONNECT: never sent, so a field the response sets is dropped.
    Forbidden,
    /// 205: frame an empty message, regardless of the supplied body (§15.3.6).
    Zero,
    /// 304: only a field the response sets, as it describes the selected representation.
    ExplicitOnly,
    /// HEAD: a field the response sets or a known non-zero length, never an invented `0`.
    NonZero,
    /// Any other response: a field the response sets, or the body's known length.
    Known,
}

impl ResponseLength {
    pub(crate) fn of(method: Option<&Method>, status: StatusCode) -> Self {
        if status.is_informational()
            || status == StatusCode::NO_CONTENT
            || is_tunnel_response(method, status)
        {
            Self::Forbidden
        } else if status == StatusCode::RESET_CONTENT {
            Self::Zero
        } else if status == StatusCode::NOT_MODIFIED {
            Self::ExplicitOnly
        } else if method == Some(&Method::HEAD) {
            Self::NonZero
        } else {
            Self::Known
        }
    }

    /// Only ordinary responses carry HTTP content. CONNECT tunnels are handled separately.
    pub(crate) fn carries_content(self) -> bool {
        self == Self::Known
    }

    /// The length to add when the response sets none, from the body's exact length.
    pub(crate) fn implied(self, body_len: Option<u64>) -> Option<u64> {
        match self {
            Self::Forbidden | Self::Zero | Self::ExplicitOnly => None,
            Self::NonZero => body_len.filter(|len| *len != 0),
            Self::Known => body_len,
        }
    }
}

/// Discard transfer framing and correct an explicit length in place. HTTP/1
/// writes its own delimiter if absent, multiplexed streams can end on HEADERS.
pub(crate) fn frame_reset_content(headers: &mut HeaderMap, body_len: Option<u64>) {
    if body_len.is_some_and(|len| len != 0) {
        warn!("body of a 205 response dropped");
    }
    rama_http::layer::remove_header::remove_transfer_framing_headers(headers);
    correct_content_length(headers, 0);
}

/// Expected HTTP content for a final, non-tunnel response (RFC 9110 §6.4.1).
/// A 205 uses ordinary receive framing even though §15.3.6 forbids generating content.
pub(crate) fn response_has_content(is_head: bool, status: StatusCode) -> bool {
    !is_head && !matches!(status, StatusCode::NO_CONTENT | StatusCode::NOT_MODIFIED)
}

/// Whether a response is a 2xx to CONNECT, after which the connection is a tunnel.
pub(crate) fn is_tunnel_response(method: Option<&Method>, status: StatusCode) -> bool {
    method == Some(&Method::CONNECT) && status.is_success()
}

/// Drop the outer SP and HTAB that HTTP/1 allows around a value but HTTP/2 and HTTP/3
/// refuse (RFC 9113 §8.2.1, RFC 9114 §4.2) from the values `policy` trims, in place.
pub(super) fn trim_outer_whitespace(
    headers: &mut HeaderMap,
    version: Version,
    policy: SentHeaderValueWhitespace,
) {
    for (name, value) in headers.iter_mut() {
        policy.apply_to(version, name, value);
    }
}

/// [`trim_outer_whitespace`] without tracing, for a record of fields traced when sent.
#[cfg(feature = "quic")]
pub(super) fn record_trimmed_outer_whitespace(
    headers: &mut HeaderMap,
    policy: SentHeaderValueWhitespace,
) {
    for (name, value) in headers.iter_mut() {
        policy.record_to(name, value);
    }
}

pub(super) fn connection_keep_alive(value: &HeaderValue) -> bool {
    connection_has(value, "keep-alive")
}

pub(super) fn connection_close(value: &HeaderValue) -> bool {
    connection_has(value, "close")
}

// Returns true if any `Connection` header field carries a `close` token.
// A message may have more than one `Connection` header line, so all of them
// must be inspected (`get`/`connection_close` alone only sees the first).
pub(super) fn connection_any_close(headers: &HeaderMap) -> bool {
    headers.get_all(CONNECTION).iter().any(connection_close)
}

pub(super) fn connection_any_keep_alive(headers: &HeaderMap) -> bool {
    headers
        .get_all(CONNECTION)
        .iter()
        .any(connection_keep_alive)
}

/// Makes `Connection` carry `close` instead of any `keep-alive`, keeping the
/// other options as they nominate the message's hop-by-hop fields.
pub(super) fn connection_set_close(headers: &mut HeaderMap) {
    const CLOSE: &str = "close";
    const KEEP_ALIVE: &str = "keep-alive";

    if !connection_any_keep_alive(headers) {
        if !connection_any_close(headers) {
            headers.append(CONNECTION, HeaderValue::from_static(CLOSE));
        }
        return;
    }

    let kept = || {
        headers
            .get_all(CONNECTION)
            .iter()
            .flat_map(|value| value.as_bytes().split(|byte| *byte == b','))
            .map(trim_ows)
            .filter(|option| {
                !option.is_empty()
                    && !option.eq_ignore_ascii_case(CLOSE.as_bytes())
                    && !option.eq_ignore_ascii_case(KEEP_ALIVE.as_bytes())
            })
    };
    // Exactly sized, so the line moves into the value without a copy or slack.
    let len = kept().map(|option| option.len() + 2).sum::<usize>() + CLOSE.len();
    let mut line = BytesMut::with_capacity(len);
    for option in kept() {
        line.extend_from_slice(option);
        line.extend_from_slice(b", ");
    }
    line.extend_from_slice(CLOSE.as_bytes());
    let value = HeaderValue::from_maybe_shared(line.freeze())
        .unwrap_or_else(|_| HeaderValue::from_static(CLOSE));
    // Written through the present entry, which keeps the first line's spelling and place.
    if let Ok(Entry::Occupied(mut entry)) = headers.try_entry(CONNECTION) {
        _ = entry.insert(value);
    }
}

pub(super) fn connection_header_names(headers: &HeaderMap) -> ConnectionHeaderNames {
    comma_header_names(headers.get_all(CONNECTION).iter()).collect()
}

fn comma_header_names(values: ValueIter<'_, HeaderValue>) -> impl Iterator<Item = HeaderName> + '_ {
    values
        .flat_map(|value| value.as_bytes().split(|byte| *byte == b','))
        .map(trim_ows)
        .filter_map(|name| HeaderName::from_bytes(name).ok())
}

fn connection_has(value: &HeaderValue, needle: &str) -> bool {
    if let Ok(s) = value.to_str() {
        for val in s.split(',') {
            if val.trim().eq_ignore_ascii_case(needle) {
                return true;
            }
        }
    }
    false
}

/// Leave a request's `TE` as the exact `trailers` HTTP/2 and HTTP/3 allow when it names it,
/// in its first line's place and spelling and never indexed if any line was sensitive, else
/// remove it. Whether `TE` was removed.
pub(super) fn retain_te_trailers(headers: &mut HeaderMap) -> bool {
    let mut lines = headers.get_all(TE).iter();
    let (Some(first), several) = (lines.next(), lines.next().is_some()) else {
        return false;
    };
    if !several && first == "trailers" {
        return false;
    }
    if !te_names_trailers(headers.get_all(TE)) {
        headers.remove(TE);
        return true;
    }
    let mut value = HeaderValue::from_static("trailers");
    value.set_sensitive(headers.get_all(TE).iter().any(HeaderValue::is_sensitive));
    if !several {
        // One line is rewritten where it is, which needs no room in the map.
        if let Some(line) = headers.get_mut(TE) {
            *line = value;
        }
        return false;
    }
    // A present name is looked up without room, so a full map collapses too.
    if let Ok(Entry::Occupied(mut entry)) = headers.try_entry(TE) {
        _ = entry.insert(value);
    }
    false
}

pub(super) fn te_is_trailers(headers: &HeaderMap) -> bool {
    header_value_list_has(headers.get_all(TE).into_iter(), "trailers")
}

fn header_value_list_has(values: ValueIter<'_, HeaderValue>, needle: &str) -> bool {
    for value in values {
        if let Ok(line) = value.to_str() {
            for token in line.split(',') {
                if token.trim().eq_ignore_ascii_case(needle) {
                    return true;
                }
            }
        }
    }

    false
}

pub(super) fn content_length_parse(value: &HeaderValue) -> Option<u64> {
    from_digits(value.as_bytes())
}

pub(super) fn content_length_parse_all(headers: &HeaderMap) -> Option<u64> {
    content_length_parse_all_values(headers.get_all(CONTENT_LENGTH).into_iter())
}

pub(super) fn content_length_parse_all_values(values: ValueIter<'_, HeaderValue>) -> Option<u64> {
    // If multiple Content-Length headers were sent, everything can still
    // be alright if they all contain the same value, and all parse
    // correctly. If not, then it's an error.

    let mut content_length: Option<u64> = None;
    for h in values {
        if let Ok(line) = h.to_str() {
            for v in line.split(',') {
                let n = from_digits(v.trim().as_bytes())?;
                if content_length.is_none() {
                    content_length = Some(n)
                } else if content_length != Some(n) {
                    return None;
                }
            }
        } else {
            return None;
        }
    }

    content_length
}

fn from_digits(bytes: &[u8]) -> Option<u64> {
    // cannot use FromStr for u64, since it allows a signed prefix
    let mut result = 0u64;
    const RADIX: u64 = 10;

    if bytes.is_empty() {
        return None;
    }

    for &b in bytes {
        // can't use char::to_digit, since we haven't verified these bytes
        // are utf-8.
        match b {
            b'0'..=b'9' => {
                result = result.checked_mul(RADIX)?;
                result = result.checked_add(u64::from(b - b'0'))?;
            }
            _ => {
                // not a DIGIT, get outta here!
                return None;
            }
        }
    }

    Some(result)
}

// RFC 9110 defines no use for OPTIONS content and forbids TRACE content, so no length is anticipated.
pub(super) fn method_has_defined_payload_semantics(method: &Method) -> bool {
    !matches!(
        *method,
        Method::GET
            | Method::HEAD
            | Method::DELETE
            | Method::CONNECT
            | Method::OPTIONS
            | Method::TRACE
    )
}

/// A body known to be empty cannot deliver a positive (or unreadable) length, which would
/// stall or fail the peer reading it.
pub(super) fn drop_undeliverable_content_length(headers: &mut HeaderMap) {
    if content_length_parse_all(headers).is_none_or(|len| len != 0) {
        headers.remove(CONTENT_LENGTH);
    }
}

/// Rewrite a present `Content-Length` to `len`, the exact length of the body that is sent:
/// a length the body does not have would desync the framing.
pub(super) fn correct_content_length(headers: &mut HeaderMap, len: u64) {
    if headers.contains_key(CONTENT_LENGTH) && content_length_parse_all(headers) != Some(len) {
        warn!(
            declared = ?headers.get(CONTENT_LENGTH),
            len,
            "content-length disagrees with the body, sending the body's length"
        );
        // Written through the present entry, which keeps the first line's spelling and place.
        if let Ok(Entry::Occupied(mut entry)) = headers.try_entry(CONTENT_LENGTH) {
            _ = entry.insert(HeaderValue::from(len));
        }
    }
}

pub(super) fn set_content_length_if_missing(headers: &mut HeaderMap, len: u64) {
    headers
        .entry(CONTENT_LENGTH)
        .or_insert_with(|| HeaderValue::from(len));
}

pub(super) fn transfer_encoding_is_chunked(headers: &HeaderMap) -> bool {
    is_chunked(headers.get_all(TRANSFER_ENCODING).into_iter())
}

pub(super) fn is_chunked(mut encodings: ValueIter<'_, HeaderValue>) -> bool {
    // chunked must always be the last encoding, according to spec
    if let Some(line) = encodings.next_back() {
        return is_chunked_(line);
    }

    false
}

pub(super) fn is_chunked_(value: &HeaderValue) -> bool {
    // chunked must always be the last encoding, according to spec
    if let Ok(s) = value.to_str()
        && let Some(encoding) = s.rsplit(',').next()
    {
        return encoding.trim().eq_ignore_ascii_case("chunked");
    }

    false
}

/// Track `chunked` across a message's Transfer-Encoding field lines.
///
/// RFC 9112 §6.1 forbids applying it more than once. `seen` carries whether an
/// earlier coding named it; the current comma-separated list updates that fact
/// and returns true on a repeat, ignoring case and surrounding whitespace.
pub(super) fn has_duplicate_chunked(value: &HeaderValue, seen: &mut bool) -> bool {
    let Ok(s) = value.to_str() else {
        return false;
    };
    for coding in s.split(',') {
        if coding.trim().eq_ignore_ascii_case("chunked") {
            if *seen {
                return true;
            }
            *seen = true;
        }
    }
    false
}

pub(super) fn add_chunked(mut entry: OccupiedEntry<'_, HeaderValue>) {
    const CHUNKED: &str = "chunked";

    if let Some(line) = entry.iter_mut().next_back() {
        // + 2 for ", "
        let new_cap = line.as_bytes().len() + CHUNKED.len() + 2;
        let mut buf = BytesMut::with_capacity(new_cap);
        buf.extend_from_slice(line.as_bytes());
        buf.extend_from_slice(b", ");
        buf.extend_from_slice(CHUNKED.as_bytes());

        match HeaderValue::from_maybe_shared(buf.freeze()) {
            Ok(v) => *line = v,
            Err(err) => {
                debug!(
                    "failed to create header with chunked added from original header value: {err}; append entry instead"
                );
                entry.append(HeaderValue::from_static(CHUNKED));
            }
        }
        return;
    }

    entry.insert(HeaderValue::from_static(CHUNKED));
}

#[cfg(test)]
mod tests {
    use ResponseLength::{ExplicitOnly, Forbidden, Known, NonZero};

    use super::*;

    fn ordered(headers: &HeaderMap) -> Vec<(Box<str>, Box<str>)> {
        headers
            .ordered_iter()
            .map(|(name, value)| {
                (
                    name.as_original_str().into(),
                    value.to_str().unwrap().into(),
                )
            })
            .collect()
    }

    fn lines(lines: &[(&str, &str)]) -> Vec<(Box<str>, Box<str>)> {
        lines
            .iter()
            .map(|(name, value)| ((*name).into(), (*value).into()))
            .collect()
    }

    /// Distinct names until the map holds no more, as a peer at the field limit can send.
    fn fill(headers: &mut HeaderMap) {
        for index in 0.. {
            let name = HeaderName::try_from(format!("x-fill-{index}")).unwrap();
            if headers
                .try_append(name, HeaderValue::from_static("f"))
                .is_err()
            {
                break;
            }
        }
    }

    #[test]
    fn retain_te_trailers_rewrites_te_in_its_first_lines_place_and_spelling() {
        for (te, kept) in [
            (&["gzip, trailers"][..], true),
            (&["gzip", "trailers"][..], true),
            (&["trailers"][..], true),
            (&["gzip"][..], false),
        ] {
            let mut headers = HeaderMap::new();
            headers.append("X-A", HeaderValue::from_static("a"));
            for (index, value) in te.iter().enumerate() {
                let name = if index == 0 { "Te" } else { "te" };
                headers.append(name, HeaderValue::from_static(value));
                headers.append(
                    HeaderName::try_from(format!("x-after-{index}")).unwrap(),
                    HeaderValue::from_static("b"),
                );
            }
            headers.reserve_position("X-Later");
            headers.append("x-last", HeaderValue::from_static("l"));
            assert_eq!(retain_te_trailers(&mut headers), !kept, "{te:?}");
            headers.insert("X-Later", HeaderValue::from_static("r"));
            let mut expected = vec![("X-A", "a")];
            if kept {
                expected.push(("Te", "trailers"));
            }
            for index in 0..te.len() {
                expected.push((["x-after-0", "x-after-1"][index], "b"));
            }
            expected.extend([("X-Later", "r"), ("x-last", "l")]);
            assert_eq!(ordered(&headers), lines(&expected), "{te:?}");
        }
    }

    #[test]
    fn retain_te_trailers_keeps_sensitivity_and_needs_no_room() {
        let mut sensitive = HeaderValue::from_static("gzip, trailers");
        sensitive.set_sensitive(true);
        let mut headers = HeaderMap::new();
        headers.append("X-A", HeaderValue::from_static("a"));
        headers.append("Te", sensitive);
        fill(&mut headers);
        assert!(!retain_te_trailers(&mut headers));
        assert_eq!(
            ordered(&headers)[..2],
            lines(&[("X-A", "a"), ("Te", "trailers")])[..]
        );
        assert!(headers[TE].is_sensitive());

        // Several lines on a full map still leave one `trailers`.
        let mut headers = HeaderMap::new();
        headers.append("Te", HeaderValue::from_static("gzip"));
        headers.append("te", HeaderValue::from_static("trailers"));
        fill(&mut headers);
        assert!(!retain_te_trailers(&mut headers));
        let te: Vec<_> = headers.get_all(TE).iter().collect();
        assert_eq!(te, ["trailers"]);
    }

    #[test]
    fn response_length_follows_method_and_status() {
        let (get, head, connect) = (
            Some(&Method::GET),
            Some(&Method::HEAD),
            Some(&Method::CONNECT),
        );
        let cases = [
            (get, 100, Forbidden),
            (get, 103, Forbidden),
            (get, 200, Known),
            (get, 204, Forbidden),
            (get, 205, ResponseLength::Zero),
            (head, 205, ResponseLength::Zero),
            (connect, 205, Forbidden),
            (get, 206, Known),
            (get, 304, ExplicitOnly),
            (get, 404, Known),
            (head, 200, NonZero),
            (head, 204, Forbidden),
            (head, 304, ExplicitOnly),
            (head, 404, NonZero),
            (connect, 200, Forbidden),
            (connect, 299, Forbidden),
            (connect, 407, Known),
            (None, 200, Known),
        ];
        for (method, status, expected) in cases {
            let status = StatusCode::from_u16(status).unwrap();
            assert_eq!(
                ResponseLength::of(method, status),
                expected,
                "{method:?} {status}"
            );
        }
    }

    /// The safety properties every response relies on, over any method, status and body.
    #[test]
    fn response_length_never_invents_contradicts_or_frames_the_unframeable() {
        fn property(method: u8, status: u16, body_len: Option<u64>) -> bool {
            let method = [
                None,
                Some(Method::GET),
                Some(Method::HEAD),
                Some(Method::CONNECT),
                Some(Method::POST),
            ][usize::from(method % 5)]
            .clone();
            let Ok(status) = StatusCode::from_u16(100 + status % 500) else {
                return true;
            };
            let implied = ResponseLength::of(method.as_ref(), status).implied(body_len);
            // Never a length other than the body's own.
            let faithful = implied.is_none() || implied == body_len;
            // Never a zero on HEAD: an empty HEAD body says nothing about the GET's.
            let no_invented_zero = method != Some(Method::HEAD) || implied != Some(0);
            // Never a length where the status or a tunnel forbids one, nor on 304.
            let unframeable = status.is_informational()
                || status == StatusCode::NO_CONTENT
                || status == StatusCode::NOT_MODIFIED
                || (method == Some(Method::CONNECT) && status.is_success());
            let reset_empty = status != StatusCode::RESET_CONTENT || implied.is_none();
            reset_empty && faithful && no_invented_zero && (!unframeable || implied.is_none())
        }
        quickcheck::QuickCheck::new()
            .tests(10_000)
            .quickcheck(property as fn(u8, u16, Option<u64>) -> bool);
    }

    #[test]
    fn has_duplicate_chunked_detects_dupes() {
        let cases_dup: &[&[u8]] = &[
            b"chunked, chunked",
            b"chunked,chunked",
            b"Chunked, CHUNKED",
            b"gzip, chunked, chunked",
            b"chunked, gzip, chunked",
        ];
        for v in cases_dup {
            let hv = HeaderValue::from_bytes(v).unwrap();
            let mut seen = false;
            assert!(
                has_duplicate_chunked(&hv, &mut seen),
                "expected duplicate chunked detected in {:?}",
                std::str::from_utf8(v).unwrap()
            );
        }

        let cases_ok: &[&[u8]] = &[
            b"chunked",
            b"gzip, chunked",
            b"identity",
            b"deflate, gzip",
            b"",
        ];
        for v in cases_ok {
            let hv = HeaderValue::from_bytes(v).unwrap();
            let mut seen = false;
            assert!(
                !has_duplicate_chunked(&hv, &mut seen),
                "expected no duplicate chunked in {:?}",
                std::str::from_utf8(v).unwrap()
            );
        }
    }

    #[test]
    fn connection_set_close_keeps_nominated_fields() {
        let cases: &[(&[&str], &[&str])] = &[
            (&[], &["close"]),
            (&["close"], &["close"]),
            (&["close, x-hop"], &["close, x-hop"]),
            (&["x-hop"], &["x-hop", "close"]),
            (&["x-a", "Close"], &["x-a", "Close"]),
            (&["keep-alive"], &["close"]),
            (&["keep-alive, x-hop"], &["x-hop, close"]),
            (&["Keep-Alive", " x-a ,x-b"], &["x-a, x-b, close"]),
            (&["close", "keep-alive"], &["close"]),
            (&["x-hop,, keep-alive"], &["x-hop, close"]),
        ];
        for &(lines, expected) in cases {
            let mut headers = HeaderMap::new();
            for &line in lines {
                headers.append(CONNECTION, HeaderValue::from_static(line));
            }
            connection_set_close(&mut headers);
            let actual: Vec<_> = headers
                .get_all(CONNECTION)
                .iter()
                .map(|value| value.to_str().unwrap())
                .collect();
            assert_eq!(actual, expected, "{lines:?}");
        }
    }

    #[test]
    fn connection_set_close_merges_into_the_first_lines_place_and_spelling() {
        let mut headers = HeaderMap::new();
        headers.append("X-A", HeaderValue::from_static("a"));
        headers.append("CONNECTION", HeaderValue::from_static("keep-alive, x-hop"));
        headers.append("X-Mid", HeaderValue::from_static("m"));
        headers.reserve_position("X-Later");
        headers.append("connection", HeaderValue::from_static("x-b"));
        headers.append("x-last", HeaderValue::from_static("l"));
        fill(&mut headers);
        connection_set_close(&mut headers);
        _ = headers.remove("x-fill-0");
        headers.insert("X-Later", HeaderValue::from_static("r"));
        assert_eq!(
            ordered(&headers)[..5],
            lines(&[
                ("X-A", "a"),
                ("CONNECTION", "x-hop, x-b, close"),
                ("X-Mid", "m"),
                ("X-Later", "r"),
                ("x-last", "l"),
            ])[..]
        );
    }

    #[test]
    fn correct_content_length_rewrites_in_the_first_lines_place_and_spelling() {
        let mut headers = HeaderMap::new();
        headers.append("X-A", HeaderValue::from_static("a"));
        headers.append("Content-LENGTH", HeaderValue::from_static("5"));
        headers.reserve_position("X-Later");
        headers.append("x-last", HeaderValue::from_static("l"));
        fill(&mut headers);
        correct_content_length(&mut headers, 3);
        _ = headers.remove("x-fill-0");
        headers.insert("X-Later", HeaderValue::from_static("r"));
        assert_eq!(
            ordered(&headers)[..4],
            lines(&[
                ("X-A", "a"),
                ("Content-LENGTH", "3"),
                ("X-Later", "r"),
                ("x-last", "l"),
            ])[..]
        );
    }

    #[test]
    fn te_is_trailers_accepts_comma_separated_values() {
        let mut headers = HeaderMap::new();
        headers.insert(TE, HeaderValue::from_static("gzip, Trailers"));

        assert!(te_is_trailers(&headers));
    }

    #[test]
    fn te_is_trailers_accepts_multiple_header_lines() {
        let mut headers = HeaderMap::new();
        headers.append(TE, HeaderValue::from_static("gzip"));
        headers.append(TE, HeaderValue::from_static("trailers"));

        assert!(te_is_trailers(&headers));
    }

    #[test]
    fn te_is_trailers_rejects_missing_trailers_token() {
        let mut headers = HeaderMap::new();
        headers.insert(TE, HeaderValue::from_static("gzip"));

        assert!(!te_is_trailers(&headers));
    }
}
