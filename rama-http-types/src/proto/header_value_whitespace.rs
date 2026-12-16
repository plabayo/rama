//! What HTTP/2 and HTTP/3 do with SP and HTAB around a regular field value.
//!
//! RFC 9113 §8.2.1 and RFC 9114 §4.2 make a message carrying such a value
//! malformed, and require the sender to leave it out. Origins still send them,
//! and browsers accept them, so the default trims received values instead, and
//! [`HeaderValueWhitespacePolicy::PRESERVE`] keeps them for transparent relays: both are
//! deliberate deviations for interoperability.
//!
//! They only concern outer SP and HTAB of regular fields. NUL, CR and LF, field
//! names, pseudo-header values, connection-specific fields, framing and routing
//! checks, and header count and size limits stay as strict as ever; those limits
//! count the bytes as received. The fields an endpoint checks itself,
//! [`H2_H3_VALIDATED_HEADERS`](crate::header::H2_H3_VALIDATED_HEADERS), are never kept
//! with outer whitespace: when accepted or sent they are trimmed, so each hop and each
//! HTTP version reads the same value.

use std::fmt;

use rama_core::{bytes::Bytes, extensions::Extension, telemetry::tracing};
use rama_utils::bytes::{ends_with_ows, starts_with_ows, trim_ows};

use crate::{
    HeaderName, HeaderValue, Version,
    header::{has_outer_whitespace, is_h2_h3_validated_header},
};

/// What an HTTP/2 or HTTP/3 endpoint does with a received regular field value
/// that starts or ends with SP or HTAB.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub enum ReceivedHeaderValueWhitespace {
    /// The message is malformed (RFC 9113 §8.1.1, RFC 9114 §4.1.2), its stream reset.
    Reject,
    /// Accept the field without its outer SP and HTAB, as HTTP/1 parsers do.
    #[default]
    Trim,
    /// Accept the field as received, except for the
    /// [`H2_H3_VALIDATED_HEADERS`](crate::header::H2_H3_VALIDATED_HEADERS), which are trimmed.
    Preserve,
}

/// What an HTTP/2 or HTTP/3 endpoint does with a regular field value it sends
/// that starts or ends with SP or HTAB, which HTTP/1 allows around a value.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub enum SentHeaderValueWhitespace {
    /// Encode the value without its outer SP and HTAB.
    #[default]
    Trim,
    /// Encode the value as given, except for the
    /// [`H2_H3_VALIDATED_HEADERS`](crate::header::H2_H3_VALIDATED_HEADERS), which are trimmed.
    Preserve,
}

/// How an HTTP/2 or HTTP/3 connection handles outer SP and HTAB of regular field
/// values, for what it receives and what it sends.
///
/// The default, [`Self::DEFAULT`], trims outer whitespace in both directions, and
/// [`Self::STRICT`] follows the RFCs. As an extension it configures
/// clients only: set on the input or transport of a client connection, it takes
/// precedence over the connector configuration, and client connections are only
/// reused for requests with an equal policy. A connection to a proxy takes it from the
/// proxy's connection extensions, as its other settings. A server request carries its
/// connection's extensions, so a server reads its own override from
/// [`H2ServerContextParams`](crate::conn::H2ServerContextParams) instead.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Extension)]
#[extension(tags(http), scope(connection))]
pub struct HeaderValueWhitespacePolicy {
    /// Policy for received field values.
    pub receive: ReceivedHeaderValueWhitespace,
    /// Policy for sent field values.
    pub send: SentHeaderValueWhitespace,
}

impl Default for HeaderValueWhitespacePolicy {
    fn default() -> Self {
        Self::DEFAULT
    }
}

impl HeaderValueWhitespacePolicy {
    /// Trim outer whitespace from what is received and what is sent, so every HTTP
    /// version reads a value the same way.
    pub const DEFAULT: Self = Self::new(
        ReceivedHeaderValueWhitespace::Trim,
        SentHeaderValueWhitespace::Trim,
    );

    /// Reject received outer whitespace and trim it from what is sent, as the RFCs require.
    pub const STRICT: Self = Self::new(
        ReceivedHeaderValueWhitespace::Reject,
        SentHeaderValueWhitespace::Trim,
    );

    /// Keep outer whitespace in both directions, as transparent relays need, except in
    /// [`H2_H3_VALIDATED_HEADERS`](crate::header::H2_H3_VALIDATED_HEADERS), always trimmed.
    pub const PRESERVE: Self = Self::new(
        ReceivedHeaderValueWhitespace::Preserve,
        SentHeaderValueWhitespace::Preserve,
    );

    /// Create a policy from its receive and send halves.
    #[must_use]
    pub const fn new(
        receive: ReceivedHeaderValueWhitespace,
        send: SentHeaderValueWhitespace,
    ) -> Self {
        Self { receive, send }
    }
}

/// Where a field value carries SP or HTAB.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum HeaderValueWhitespaceSide {
    /// Only before the value.
    Leading,
    /// Only after the value.
    Trailing,
    /// Before and after the value, or a value of nothing but SP and HTAB.
    Both,
}

impl HeaderValueWhitespaceSide {
    /// Where `value` carries outer SP or HTAB, if it does.
    #[inline]
    #[must_use]
    pub fn of(value: &[u8]) -> Option<Self> {
        match (starts_with_ows(value), ends_with_ows(value)) {
            (false, false) => None,
            (true, false) => Some(Self::Leading),
            (false, true) => Some(Self::Trailing),
            (true, true) => Some(Self::Both),
        }
    }

    /// The name used in traces.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Leading => "leading",
            Self::Trailing => "trailing",
            Self::Both => "both",
        }
    }
}

impl fmt::Display for HeaderValueWhitespaceSide {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl ReceivedHeaderValueWhitespace {
    /// The name used in traces.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Reject => "reject",
            Self::Trim => "trim",
            Self::Preserve => "preserve",
        }
    }
}

impl fmt::Display for ReceivedHeaderValueWhitespace {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl SentHeaderValueWhitespace {
    /// The name used in traces.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Trim => "trim",
            Self::Preserve => "preserve",
        }
    }
}

impl fmt::Display for SentHeaderValueWhitespace {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl ReceivedHeaderValueWhitespace {
    /// Keep in `value` what an endpoint speaking `version` keeps of a received regular
    /// field, or return where its outer whitespace lies when that makes the message
    /// malformed. Every field with outer whitespace is traced, never its value.
    #[inline]
    pub fn apply_to(
        self,
        version: Version,
        name: &HeaderName,
        value: &mut HeaderValue,
    ) -> Result<(), HeaderValueWhitespaceSide> {
        if !has_outer_whitespace(value.as_bytes()) {
            return Ok(());
        }
        self.apply_outer(version, name, value)
    }

    #[cold]
    #[inline(never)]
    fn apply_outer(
        self,
        version: Version,
        name: &HeaderName,
        value: &mut HeaderValue,
    ) -> Result<(), HeaderValueWhitespaceSide> {
        let Some(position) = HeaderValueWhitespaceSide::of(value.as_bytes()) else {
            return Ok(());
        };
        let keep = match self {
            Self::Reject => None,
            Self::Trim => Some(false),
            Self::Preserve => Some(!is_h2_h3_validated_header(name)),
        };
        trace_received(version, name, position, self, keep);
        match keep {
            None => Err(position),
            Some(true) => Ok(()),
            Some(false) => {
                trim_in_place(value);
                Ok(())
            }
        }
    }
}

impl SentHeaderValueWhitespace {
    /// The octets an endpoint speaking `version` encodes for a regular field value.
    /// Every field sent without its outer whitespace is traced, never its value.
    #[inline]
    #[must_use]
    pub fn apply<'a>(self, version: Version, name: &HeaderName, value: &'a [u8]) -> &'a [u8] {
        if !has_outer_whitespace(value) {
            return value;
        }
        self.apply_outer(version, name, value)
    }

    #[cold]
    #[inline(never)]
    fn apply_outer<'a>(self, version: Version, name: &HeaderName, value: &'a [u8]) -> &'a [u8] {
        let Some(position) = HeaderValueWhitespaceSide::of(value) else {
            return value;
        };
        let trims = self.trims(name);
        trace_sent(version, name, position, self, trims);
        if trims { trim_ows(value) } else { value }
    }

    /// [`Self::apply`] to a field value in place, keeping its sensitivity. A value
    /// built unchecked with octets it cannot hold is left for the send check to refuse.
    #[inline]
    pub fn apply_to(self, version: Version, name: &HeaderName, value: &mut HeaderValue) {
        if !has_outer_whitespace(value.as_bytes()) {
            return;
        }
        if self.apply(version, name, value.as_bytes()).len() != value.len() {
            trim_in_place(value);
        }
    }

    /// [`Self::apply_to`] without tracing, for a record of fields traced when sent.
    #[inline]
    pub fn record_to(self, name: &HeaderName, value: &mut HeaderValue) {
        if has_outer_whitespace(value.as_bytes()) && self.trims(name) {
            trim_in_place(value);
        }
    }

    /// Whether a value of field `name` goes out without its outer whitespace.
    #[inline]
    #[must_use]
    pub fn trims(self, name: &HeaderName) -> bool {
        matches!(self, Self::Trim) || is_h2_h3_validated_header(name)
    }
}

/// Replace `value` by itself without its outer SP and HTAB, keeping its sensitivity.
#[cold]
fn trim_in_place(value: &mut HeaderValue) {
    if let Some(trimmed) = sub_value(value, trim_ows(value.as_bytes())) {
        *value = trimmed;
    }
}

/// Trace a received field with outer whitespace: `keep` is `None` when rejected,
/// else whether it is kept as received.
#[cold]
fn trace_received(
    version: Version,
    name: &HeaderName,
    position: HeaderValueWhitespaceSide,
    policy: ReceivedHeaderValueWhitespace,
    keep: Option<bool>,
) {
    match keep {
        None => tracing::debug!(
            network.protocol.version = ?version,
            http.field.name = %name,
            header_value_whitespace = %position,
            %policy,
            "received field value with outer whitespace rejected: message malformed"
        ),
        Some(keep) => trace_kept("received", version, name, position, policy, keep),
    }
}

/// Trace a sent field with outer whitespace, and whether it was trimmed.
#[cold]
fn trace_sent(
    version: Version,
    name: &HeaderName,
    position: HeaderValueWhitespaceSide,
    policy: SentHeaderValueWhitespace,
    trimmed: bool,
) {
    trace_kept("sent", version, name, position, policy, !trimmed);
}

/// Trace a field with outer whitespace that was accepted or sent, `keep` when as is.
#[cold]
fn trace_kept(
    direction: &'static str,
    version: Version,
    name: &HeaderName,
    position: HeaderValueWhitespaceSide,
    policy: impl fmt::Display,
    keep: bool,
) {
    tracing::trace!(
        network.protocol.version = ?version,
        http.field.name = %name,
        http.field.direction = direction,
        header_value_whitespace = %position,
        %policy,
        action = if keep { "preserved" } else { "trimmed" },
        "field value with outer whitespace"
    );
}

/// The part `kept` of `value`, keeping its sensitivity; `None` for a value built
/// unchecked with octets it cannot hold. It shares the bytes of `value` unless the
/// discarded part outweighs it, so a small value cannot pin a large buffer, for
/// instance in a compression table that only accounts for its own size.
#[cold]
fn sub_value(value: &HeaderValue, kept: &[u8]) -> Option<HeaderValue> {
    let bytes = if value.len() - kept.len() > kept.len() {
        Bytes::copy_from_slice(kept)
    } else {
        let start = kept.as_ptr() as usize - value.as_bytes().as_ptr() as usize;
        Bytes::from(value.clone()).slice(start..start + kept.len())
    };
    let mut sub = HeaderValue::from_maybe_shared(bytes).ok()?;
    sub.set_sensitive(value.is_sensitive());
    Some(sub)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::header;

    fn value(bytes: &'static [u8]) -> HeaderValue {
        HeaderValue::from_bytes(bytes).unwrap()
    }

    fn received(
        policy: ReceivedHeaderValueWhitespace,
        version: Version,
        name: &HeaderName,
        mut value: HeaderValue,
    ) -> Result<HeaderValue, HeaderValueWhitespaceSide> {
        policy.apply_to(version, name, &mut value).map(|()| value)
    }

    #[test]
    fn whitespace_position_is_classified() {
        assert_eq!(HeaderValueWhitespaceSide::of(b""), None);
        assert_eq!(HeaderValueWhitespaceSide::of(b"a b\tc"), None);
        assert_eq!(
            HeaderValueWhitespaceSide::of(b" a"),
            Some(HeaderValueWhitespaceSide::Leading)
        );
        assert_eq!(
            HeaderValueWhitespaceSide::of(b"\ta"),
            Some(HeaderValueWhitespaceSide::Leading)
        );
        assert_eq!(
            HeaderValueWhitespaceSide::of(b"a "),
            Some(HeaderValueWhitespaceSide::Trailing)
        );
        assert_eq!(
            HeaderValueWhitespaceSide::of(b"a\t"),
            Some(HeaderValueWhitespaceSide::Trailing)
        );
        assert_eq!(
            HeaderValueWhitespaceSide::of(b" \ta\t "),
            Some(HeaderValueWhitespaceSide::Both)
        );
        assert_eq!(
            HeaderValueWhitespaceSide::of(b" "),
            Some(HeaderValueWhitespaceSide::Both)
        );
        assert_eq!(
            HeaderValueWhitespaceSide::of(b"\t \t"),
            Some(HeaderValueWhitespaceSide::Both)
        );
    }

    #[test]
    fn received_values_follow_the_policy() {
        let name = HeaderName::from_static("content-security-policy");
        for (raw, trimmed) in [
            (&b"default-src 'self'; "[..], &b"default-src 'self';"[..]),
            (b" a", b"a"),
            (b"\ta", b"a"),
            (b"a\t", b"a"),
            (b" \t a \t ", b"a"),
            (b" ", b""),
            (b"\t\t", b""),
        ] {
            let raw = HeaderValue::from_bytes(raw).unwrap();
            let rejected = received(
                ReceivedHeaderValueWhitespace::Reject,
                Version::HTTP_2,
                &name,
                raw.clone(),
            );
            assert_eq!(
                rejected,
                Err(HeaderValueWhitespaceSide::of(raw.as_bytes()).unwrap())
            );
            let kept = received(
                ReceivedHeaderValueWhitespace::Trim,
                Version::HTTP_2,
                &name,
                raw.clone(),
            )
            .unwrap();
            assert_eq!(kept.as_bytes(), trimmed);
            let kept = received(
                ReceivedHeaderValueWhitespace::Preserve,
                Version::HTTP_3,
                &name,
                raw.clone(),
            )
            .unwrap();
            assert_eq!(kept.as_bytes(), raw.as_bytes());
        }
        for raw in [&b""[..], b"a", b"a \t b"] {
            for policy in [
                ReceivedHeaderValueWhitespace::Reject,
                ReceivedHeaderValueWhitespace::Trim,
                ReceivedHeaderValueWhitespace::Preserve,
            ] {
                let raw = HeaderValue::from_bytes(raw).unwrap();
                let kept = received(policy, Version::HTTP_2, &name, raw.clone()).unwrap();
                assert_eq!(kept.as_bytes(), raw.as_bytes());
            }
        }
    }

    #[test]
    fn validated_headers_are_trimmed_when_preserving() {
        for name in header::H2_H3_VALIDATED_HEADERS {
            let kept = received(
                ReceivedHeaderValueWhitespace::Preserve,
                Version::HTTP_2,
                name,
                value(b" 5\t"),
            )
            .unwrap();
            assert_eq!(kept.as_bytes(), b"5");
            assert_eq!(
                SentHeaderValueWhitespace::Preserve.apply(Version::HTTP_3, name, b" 5\t"),
                b"5"
            );
        }
    }

    #[test]
    fn sent_values_follow_the_policy() {
        let name = HeaderName::from_static("x-test");
        assert_eq!(
            SentHeaderValueWhitespace::Trim.apply(Version::HTTP_2, &name, b" \ta b \t"),
            b"a b"
        );
        assert_eq!(
            SentHeaderValueWhitespace::Preserve.apply(Version::HTTP_2, &name, b" \ta b \t"),
            b" \ta b \t"
        );
        assert_eq!(
            SentHeaderValueWhitespace::Trim.apply(Version::HTTP_2, &name, b" "),
            b""
        );
    }

    #[test]
    fn trimming_keeps_sensitivity_and_shares_bytes() {
        let mut raw = value(b"  secret ");
        raw.set_sensitive(true);
        let trimmed = received(
            ReceivedHeaderValueWhitespace::Trim,
            Version::HTTP_2,
            &header::COOKIE,
            raw.clone(),
        )
        .unwrap();
        assert!(trimmed.is_sensitive());
        assert_eq!(trimmed.as_bytes(), b"secret");
        assert_eq!(trimmed.as_bytes().as_ptr(), raw.as_bytes()[2..].as_ptr());

        let mut sent = raw.clone();
        SentHeaderValueWhitespace::Trim.apply_to(Version::HTTP_2, &header::COOKIE, &mut sent);
        assert!(sent.is_sensitive());
        assert_eq!(sent.as_bytes(), b"secret");
        assert_eq!(sent.as_bytes().as_ptr(), raw.as_bytes()[2..].as_ptr());
    }

    #[test]
    fn trimming_copies_values_dwarfed_by_their_whitespace() {
        let mut padded = b"a".to_vec();
        padded.resize(4096, b' ');
        let raw = HeaderValue::from_bytes(&padded).unwrap();
        let name = HeaderName::from_static("x-test");
        let trimmed = received(
            ReceivedHeaderValueWhitespace::Trim,
            Version::HTTP_2,
            &name,
            raw.clone(),
        )
        .unwrap();
        assert_eq!(trimmed.as_bytes(), b"a");
        assert_ne!(trimmed.as_bytes().as_ptr(), raw.as_bytes().as_ptr());

        let mut sent = raw.clone();
        SentHeaderValueWhitespace::Trim.apply_to(Version::HTTP_3, &name, &mut sent);
        assert_eq!(sent.as_bytes(), b"a");
        assert_ne!(sent.as_bytes().as_ptr(), raw.as_bytes().as_ptr());
    }
}
