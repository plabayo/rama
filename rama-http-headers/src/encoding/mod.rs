//! Utility types and functions that can be used in context of encoding headers.

use rama_utils::{bytes::trim_ows, macros::match_ignore_ascii_case_str};
use std::fmt;

mod accept_encoding;
pub use accept_encoding::AcceptEncoding;

use super::specifier::{Quality, QualityValue};

pub trait SupportedEncodings: Copy {
    fn gzip(&self) -> bool;
    fn deflate(&self) -> bool;
    fn br(&self) -> bool;
    fn zstd(&self) -> bool;
}

impl SupportedEncodings for bool {
    fn gzip(&self) -> bool {
        *self
    }

    fn deflate(&self) -> bool {
        *self
    }

    fn br(&self) -> bool {
        *self
    }

    fn zstd(&self) -> bool {
        *self
    }
}

#[derive(Copy, Clone, Debug, Ord, PartialOrd, PartialEq, Eq, Hash)]
/// This enum's variants are ordered from least to most preferred.
pub enum Encoding {
    Identity,
    Deflate,
    Gzip,
    Brotli,
    Zstd,
}

impl fmt::Display for Encoding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.as_str())
    }
}

impl From<Encoding> for rama_http_types::HeaderValue {
    #[inline]
    fn from(encoding: Encoding) -> Self {
        Self::from_static(encoding.as_str())
    }
}

impl Encoding {
    fn as_str(self) -> &'static str {
        match self {
            Self::Identity => "identity",
            Self::Gzip => "gzip",
            Self::Deflate => "deflate",
            Self::Brotli => "br",
            Self::Zstd => "zstd",
        }
    }

    #[must_use]
    pub fn to_file_extension(self) -> Option<&'static std::ffi::OsStr> {
        match self {
            Self::Gzip => Some(std::ffi::OsStr::new(".gz")),
            Self::Deflate => Some(std::ffi::OsStr::new(".zz")),
            Self::Brotli => Some(std::ffi::OsStr::new(".br")),
            Self::Zstd => Some(std::ffi::OsStr::new(".zst")),
            Self::Identity => None,
        }
    }

    fn parse(s: &str, supported_encoding: impl SupportedEncodings) -> Option<Self> {
        match_ignore_ascii_case_str! {
            match (s) {
                "gzip" | "x-gzip" if supported_encoding.gzip() => Some(Self::Gzip),
                "deflate" if supported_encoding.deflate() => Some(Self::Deflate),
                "br" if supported_encoding.br() => Some(Self::Brotli),
                "zstd" if supported_encoding.zstd() => Some(Self::Zstd),
                "identity" => Some(Self::Identity),
                _ => None,
            }
        }
    }

    pub fn maybe_from_content_encoding_directive(
        encoding: &crate::ContentEncodingDirective,
        supported_encoding: impl SupportedEncodings,
    ) -> Option<Self> {
        match encoding {
            crate::ContentEncodingDirective::Gzip if supported_encoding.gzip() => Some(Self::Gzip),
            crate::ContentEncodingDirective::Deflate if supported_encoding.deflate() => {
                Some(Self::Deflate)
            }
            crate::ContentEncodingDirective::Brotli if supported_encoding.br() => {
                Some(Self::Brotli)
            }
            crate::ContentEncodingDirective::ZStandard if supported_encoding.zstd() => {
                Some(Self::Zstd)
            }
            _ => None,
        }
    }

    /// Returns the encoding if all Content-Encoding field lines describe exactly one
    /// supported coding. Empty list members are ignored as required by RFC 9110 §5.6.1.2.
    pub fn maybe_from_content_encoding_header(
        headers: &rama_http_types::HeaderMap,
        supported_encoding: impl SupportedEncodings,
    ) -> Option<Self> {
        let values = headers.get_all(rama_http_types::header::CONTENT_ENCODING);
        let mut fields = values.iter();
        let first = fields.next()?;
        if fields.next().is_none()
            && let Some(encoding) = first
                .to_str()
                .ok()
                .and_then(|value| Self::parse(value, supported_encoding))
        {
            return Some(encoding);
        }

        let mut codings = values
            .iter()
            .flat_map(|value| value.as_bytes().split(|byte| *byte == b','))
            .map(trim_ows)
            .filter(|coding| !coding.is_empty());

        let coding = std::str::from_utf8(codings.next()?).ok()?;
        if codings.next().is_some() {
            return None;
        }
        Self::parse(coding, supported_encoding)
    }

    #[inline]
    pub fn from_content_encoding_header(
        headers: &rama_http_types::HeaderMap,
        supported_encoding: impl SupportedEncodings,
    ) -> Self {
        Self::maybe_from_content_encoding_header(headers, supported_encoding)
            .unwrap_or(Self::Identity)
    }

    pub fn maybe_from_accept_encoding_headers(
        headers: &rama_http_types::HeaderMap,
        supported_encoding: impl SupportedEncodings,
    ) -> Option<Self> {
        Self::maybe_preferred_encoding(parse_accept_encoding_headers(headers, supported_encoding))
    }

    #[inline]
    pub fn from_accept_encoding_headers(
        headers: &rama_http_types::HeaderMap,
        supported_encoding: impl SupportedEncodings,
    ) -> Self {
        Self::maybe_from_accept_encoding_headers(headers, supported_encoding)
            .unwrap_or(Self::Identity)
    }

    pub fn maybe_preferred_encoding(
        accepted_encodings: impl Iterator<Item = QualityValue<Self>>,
    ) -> Option<Self> {
        accepted_encodings
            .filter(|qval| qval.quality.as_u16() > 0)
            .max_by_key(|qval| (qval.quality, qval.value))
            .map(|qval| qval.value)
    }
}

// Encoding is ordered by preference, with Zstd last.
const ENCODING_COUNT: usize = Encoding::Zstd as usize + 1;

/// Client preferences used to negotiate a response coding. Repeated codings keep
/// their highest quality and the first valid wildcard supplies the fallback.
#[derive(Debug)]
pub struct AcceptEncodingPreferences<S> {
    supported: S,
    listed: [Option<Quality>; ENCODING_COUNT],
    wildcard: Option<Quality>,
    present: bool,
}

impl<S: SupportedEncodings> AcceptEncodingPreferences<S> {
    /// Read all field lines, including empty ones, in wire order.
    pub fn from_headers(headers: &rama_http_types::HeaderMap, supported: S) -> Self {
        let mut prefs = Self {
            supported,
            listed: [None; ENCODING_COUNT],
            wildcard: None,
            present: false,
        };
        for line in headers.get_all(rama_http_types::header::ACCEPT_ENCODING) {
            prefs.present = true;
            let Ok(line) = line.to_str() else { continue };
            for item in line.split(',') {
                let (name, quality) = coding_parts(item);
                if name == "*" {
                    if prefs.wildcard.is_none() {
                        prefs.wildcard = coding_quality(quality);
                    }
                } else if let Some(coding) = Encoding::parse(name, supported)
                    && let Some(quality) = coding_quality(quality)
                    && let Some(slot) = prefs.listed.get_mut(coding as usize)
                {
                    *slot = (*slot).max(Some(quality));
                }
            }
        }
        prefs
    }

    /// Whether the request carried an `Accept-Encoding` field, even an empty one.
    pub fn is_present(&self) -> bool {
        self.present
    }

    fn listed_quality(&self, coding: Encoding) -> Option<Quality> {
        self.listed.get(coding as usize).copied().flatten()
    }

    /// Whether this coding was explicitly listed with a positive quality.
    pub fn explicitly_accepts(&self, coding: Encoding) -> bool {
        self.listed_quality(coding).is_some_and(|q| q.as_u16() > 0)
    }

    /// The effective quality for a supported coding, including wildcard and identity fallback.
    pub fn quality(&self, coding: Encoding) -> Option<Quality> {
        effective_quality(coding, self.listed_quality(coding), self.wildcard)
    }

    /// Available response codings and their effective qualities.
    pub fn qualities(&self) -> impl Iterator<Item = QualityValue<Encoding>> + '_ {
        all_supported_encodings(self.supported)
            .into_iter()
            .flatten()
            .filter_map(|coding| {
                self.quality(coding)
                    .map(|quality| QualityValue::new(coding, quality))
            })
    }

    /// The best available response coding, including identity.
    pub fn preferred(&self) -> Option<Encoding> {
        if !self.present {
            return Some(Encoding::Identity);
        }
        Encoding::maybe_preferred_encoding(self.qualities())
    }
}

fn coding_parts(item: &str) -> (&str, Option<&str>) {
    match item.split_once(';') {
        Some((name, quality)) => (name.trim(), Some(quality)),
        None => (item.trim(), None),
    }
}

fn coding_quality(param: Option<&str>) -> Option<Quality> {
    match param {
        Some(value) => value.trim().parse().ok(),
        None => Some(Quality::one()),
    }
}

/// based on <https://github.com/http-rs/accept-encoding>
pub fn parse_accept_encoding_headers<'a>(
    headers: &'a rama_http_types::HeaderMap,
    supported_encoding: impl SupportedEncodings + 'a,
) -> impl Iterator<Item = QualityValue<Encoding>> + 'a {
    headers
        .get_all(rama_http_types::header::ACCEPT_ENCODING)
        .iter()
        .filter_map(|hval| hval.to_str().ok())
        .flat_map(|s| s.split(','))
        .filter_map(move |v| {
            let (name, quality) = coding_parts(v);
            Some(QualityValue::new(
                Encoding::parse(name, supported_encoding)?,
                coding_quality(quality)?,
            ))
        })
}

/// Extracts the quality value of the `*` wildcard from `Accept-Encoding` headers.
///
/// Returns `None` if no wildcard is present. A bare `*` (without a `q=` part) defaults
/// to a quality of `1`.
pub fn parse_accept_encoding_wildcard_quality(
    headers: &rama_http_types::HeaderMap,
) -> Option<Quality> {
    headers
        .get_all(rama_http_types::header::ACCEPT_ENCODING)
        .iter()
        .filter_map(|hval| hval.to_str().ok())
        .flat_map(|s| s.split(','))
        .find_map(|v| {
            let (name, quality) = coding_parts(v);
            (name == "*").then(|| coding_quality(quality)).flatten()
        })
}

/// Selects the preferred encoding while honoring the `*` wildcard per RFC 9110 §12.5.3.
///
/// `accepted` is the list of explicitly listed (and supported) encodings with their quality,
/// as produced by [`parse_accept_encoding_headers`]. `wildcard_quality` is the quality of the
/// `*` wildcard if present (see [`parse_accept_encoding_wildcard_quality`]). The wildcard
/// quality applies to every supported encoding not explicitly listed.
///
/// Returns `Some(encoding)` (possibly [`Encoding::Identity`]) for the best acceptable encoding,
/// or `None` when the client rejects every available representation (e.g. `*;q=0` or a lone
/// `identity;q=0`). A `None` result signals that the server may respond with
/// `406 Not Acceptable`.
pub fn maybe_preferred_encoding_with_wildcard(
    accepted: &[QualityValue<Encoding>],
    wildcard_quality: Option<Quality>,
    supported: impl SupportedEncodings,
) -> Option<Encoding> {
    Encoding::maybe_preferred_encoding(accept_encoding_qualities(
        accepted,
        wildcard_quality,
        supported,
    ))
}

/// Yields every encoding the server supports with the quality the client gives it.
///
/// This is the candidate set behind [`maybe_preferred_encoding_with_wildcard`], for servers
/// that have to fall back to a less preferred encoding when a variant turns out to be missing.
/// An explicitly listed encoding takes its highest listed quality, an unlisted one takes the
/// `*` wildcard quality. Without a wildcard an unlisted encoding is not acceptable, except
/// [`Encoding::Identity`] (RFC 9110 §12.5.3, rule 2), which then takes the lowest non-zero
/// quality so that any acceptable listed encoding is preferred over it.
pub fn accept_encoding_qualities(
    accepted: &[QualityValue<Encoding>],
    wildcard_quality: Option<Quality>,
    supported: impl SupportedEncodings,
) -> impl Iterator<Item = QualityValue<Encoding>> + '_ {
    all_supported_encodings(supported)
        .into_iter()
        .flatten()
        .filter_map(move |enc| {
            let listed = accepted
                .iter()
                .filter(|qval| qval.value == enc)
                .map(|qval| qval.quality)
                .max();
            effective_quality(enc, listed, wildcard_quality)
                .map(|quality| QualityValue::new(enc, quality))
        })
}

fn effective_quality(
    enc: Encoding,
    listed: Option<Quality>,
    wildcard: Option<Quality>,
) -> Option<Quality> {
    listed
        .or(wildcard)
        .or_else(|| (enc == Encoding::Identity).then(|| Quality::new_clamped(1)))
}

/// Returns every encoding the server supports (always including [`Encoding::Identity`]).
fn all_supported_encodings(supported: impl SupportedEncodings) -> [Option<Encoding>; 5] {
    [
        Some(Encoding::Identity),
        supported.gzip().then_some(Encoding::Gzip),
        supported.deflate().then_some(Encoding::Deflate),
        supported.br().then_some(Encoding::Brotli),
        supported.zstd().then_some(Encoding::Zstd),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Copy, Clone, Default)]
    struct SupportedEncodingsAll;

    impl SupportedEncodings for SupportedEncodingsAll {
        fn gzip(&self) -> bool {
            true
        }

        fn deflate(&self) -> bool {
            true
        }

        fn br(&self) -> bool {
            true
        }

        fn zstd(&self) -> bool {
            true
        }
    }

    #[test]
    fn response_preferences_match_list_negotiation() {
        use rama_http_types::{HeaderMap, HeaderValue, header::ACCEPT_ENCODING};
        for lines in [
            &[][..],
            &[""][..],
            &["unknown", "gzip;q=oops"][..],
            &[
                "*;q=invalid, br;q=0, gzip;q=0.2",
                "*;q=0.4, *;q=1, x-gzip;q=0.8",
            ][..],
            &["zstd, gzip, br, deflate, identity"][..],
            &["*;q=0"][..],
        ] {
            let mut headers = HeaderMap::new();
            for line in lines {
                headers.append(ACCEPT_ENCODING, HeaderValue::from_static(line));
            }
            for supported in [true, false] {
                let prefs = AcceptEncodingPreferences::from_headers(&headers, supported);
                let listed: Vec<_> = parse_accept_encoding_headers(&headers, supported).collect();
                let wildcard = parse_accept_encoding_wildcard_quality(&headers);
                assert_eq!(prefs.is_present(), !lines.is_empty());
                assert!(
                    prefs
                        .qualities()
                        .eq(accept_encoding_qualities(&listed, wildcard, supported))
                );
                assert_eq!(
                    prefs.preferred(),
                    maybe_preferred_encoding_with_wildcard(&listed, wildcard, supported)
                );
            }
        }
    }

    #[test]
    fn content_encoding_lookup_requires_one_supported_coding() {
        use rama_http_types::{HeaderMap, HeaderValue, header::CONTENT_ENCODING};

        for (values, supported, expected) in [
            (&[][..], true, None),
            (&["GZIP"][..], true, Some(Encoding::Gzip)),
            (&["x-GZip"][..], true, Some(Encoding::Gzip)),
            (&["GZIP"][..], false, None),
            (&["IdEnTiTy"][..], false, Some(Encoding::Identity)),
            (&["", " , \tBr , ", " "][..], true, Some(Encoding::Brotli)),
            (&["", " , "][..], true, None),
            (&["gzip", "gzip"][..], true, None),
            (&["gzip", "identity"][..], true, None),
            (&["gzip, br"][..], true, None),
            (&["gzip", "unknown"][..], true, None),
            (&["unknown", "gzip"][..], true, None),
            (&["gzip;q=1"][..], true, None),
        ] {
            let mut headers = HeaderMap::new();
            for value in values {
                headers.append(CONTENT_ENCODING, HeaderValue::from_static(value));
            }
            assert_eq!(
                Encoding::maybe_from_content_encoding_header(&headers, supported),
                expected,
                "{values:?} with compression support {supported}"
            );
        }
    }

    #[test]
    fn no_accept_encoding_header() {
        let encoding = Encoding::from_accept_encoding_headers(
            &rama_http_types::HeaderMap::new(),
            SupportedEncodingsAll,
        );
        assert_eq!(Encoding::Identity, encoding);
    }

    #[test]
    fn accept_encoding_header_single_encoding() {
        let mut headers = rama_http_types::HeaderMap::new();
        headers.append(
            rama_http_types::header::ACCEPT_ENCODING,
            rama_http_types::HeaderValue::from_static("gzip"),
        );
        let encoding = Encoding::from_accept_encoding_headers(&headers, SupportedEncodingsAll);
        assert_eq!(Encoding::Gzip, encoding);
    }

    #[test]
    fn accept_encoding_header_two_encodings() {
        let mut headers = rama_http_types::HeaderMap::new();
        headers.append(
            rama_http_types::header::ACCEPT_ENCODING,
            rama_http_types::HeaderValue::from_static("gzip,br"),
        );
        let encoding = Encoding::from_accept_encoding_headers(&headers, SupportedEncodingsAll);
        assert_eq!(Encoding::Brotli, encoding);
    }

    #[test]
    fn accept_encoding_header_gzip_x_gzip() {
        let mut headers = rama_http_types::HeaderMap::new();
        headers.append(
            rama_http_types::header::ACCEPT_ENCODING,
            rama_http_types::HeaderValue::from_static("gzip,x-gzip"),
        );
        let encoding = Encoding::from_accept_encoding_headers(&headers, SupportedEncodingsAll);
        assert_eq!(Encoding::Gzip, encoding);
    }

    #[test]
    fn accept_encoding_header_x_gzip_deflate() {
        let mut headers = rama_http_types::HeaderMap::new();
        headers.append(
            rama_http_types::header::ACCEPT_ENCODING,
            rama_http_types::HeaderValue::from_static("deflate,x-gzip"),
        );
        let encoding = Encoding::from_accept_encoding_headers(&headers, SupportedEncodingsAll);
        assert_eq!(Encoding::Gzip, encoding);
    }

    #[test]
    fn accept_encoding_header_three_encodings() {
        let mut headers = rama_http_types::HeaderMap::new();
        headers.append(
            rama_http_types::header::ACCEPT_ENCODING,
            rama_http_types::HeaderValue::from_static("gzip,deflate,br"),
        );
        let encoding = Encoding::from_accept_encoding_headers(&headers, SupportedEncodingsAll);
        assert_eq!(Encoding::Brotli, encoding);
    }

    #[test]
    fn accept_encoding_header_two_encodings_with_one_qvalue() {
        let mut headers = rama_http_types::HeaderMap::new();
        headers.append(
            rama_http_types::header::ACCEPT_ENCODING,
            rama_http_types::HeaderValue::from_static("gzip;q=0.5,br"),
        );
        let encoding = Encoding::from_accept_encoding_headers(&headers, SupportedEncodingsAll);
        assert_eq!(Encoding::Brotli, encoding);
    }

    #[test]
    fn accept_encoding_header_three_encodings_with_one_qvalue() {
        let mut headers = rama_http_types::HeaderMap::new();
        headers.append(
            rama_http_types::header::ACCEPT_ENCODING,
            rama_http_types::HeaderValue::from_static("gzip;q=0.5,deflate,br"),
        );
        let encoding = Encoding::from_accept_encoding_headers(&headers, SupportedEncodingsAll);
        assert_eq!(Encoding::Brotli, encoding);
    }

    #[test]
    fn two_accept_encoding_headers_with_one_qvalue() {
        let mut headers = rama_http_types::HeaderMap::new();
        headers.append(
            rama_http_types::header::ACCEPT_ENCODING,
            rama_http_types::HeaderValue::from_static("gzip;q=0.5"),
        );
        headers.append(
            rama_http_types::header::ACCEPT_ENCODING,
            rama_http_types::HeaderValue::from_static("br"),
        );
        let encoding = Encoding::from_accept_encoding_headers(&headers, SupportedEncodingsAll);
        assert_eq!(Encoding::Brotli, encoding);
    }

    #[test]
    fn two_accept_encoding_headers_three_encodings_with_one_qvalue() {
        let mut headers = rama_http_types::HeaderMap::new();
        headers.append(
            rama_http_types::header::ACCEPT_ENCODING,
            rama_http_types::HeaderValue::from_static("gzip;q=0.5,deflate"),
        );
        headers.append(
            rama_http_types::header::ACCEPT_ENCODING,
            rama_http_types::HeaderValue::from_static("br"),
        );
        let encoding = Encoding::from_accept_encoding_headers(&headers, SupportedEncodingsAll);
        assert_eq!(Encoding::Brotli, encoding);
    }

    #[test]
    fn three_accept_encoding_headers_with_one_qvalue() {
        let mut headers = rama_http_types::HeaderMap::new();
        headers.append(
            rama_http_types::header::ACCEPT_ENCODING,
            rama_http_types::HeaderValue::from_static("gzip;q=0.5"),
        );
        headers.append(
            rama_http_types::header::ACCEPT_ENCODING,
            rama_http_types::HeaderValue::from_static("deflate"),
        );
        headers.append(
            rama_http_types::header::ACCEPT_ENCODING,
            rama_http_types::HeaderValue::from_static("br"),
        );
        let encoding = Encoding::from_accept_encoding_headers(&headers, SupportedEncodingsAll);
        assert_eq!(Encoding::Brotli, encoding);
    }

    #[test]
    fn accept_encoding_header_two_encodings_with_two_qvalues() {
        let mut headers = rama_http_types::HeaderMap::new();
        headers.append(
            rama_http_types::header::ACCEPT_ENCODING,
            rama_http_types::HeaderValue::from_static("gzip;q=0.5,br;q=0.8"),
        );
        let encoding = Encoding::from_accept_encoding_headers(&headers, SupportedEncodingsAll);
        assert_eq!(Encoding::Brotli, encoding);

        let mut headers = rama_http_types::HeaderMap::new();
        headers.append(
            rama_http_types::header::ACCEPT_ENCODING,
            rama_http_types::HeaderValue::from_static("gzip;q=0.8,br;q=0.5"),
        );
        let encoding = Encoding::from_accept_encoding_headers(&headers, SupportedEncodingsAll);
        assert_eq!(Encoding::Gzip, encoding);

        let mut headers = rama_http_types::HeaderMap::new();
        headers.append(
            rama_http_types::header::ACCEPT_ENCODING,
            rama_http_types::HeaderValue::from_static("gzip;q=0.995,br;q=0.999"),
        );
        let encoding = Encoding::from_accept_encoding_headers(&headers, SupportedEncodingsAll);
        assert_eq!(Encoding::Brotli, encoding);
    }

    #[test]
    fn accept_encoding_header_three_encodings_with_three_qvalues() {
        let mut headers = rama_http_types::HeaderMap::new();
        headers.append(
            rama_http_types::header::ACCEPT_ENCODING,
            rama_http_types::HeaderValue::from_static("gzip;q=0.5,deflate;q=0.6,br;q=0.8"),
        );
        let encoding = Encoding::from_accept_encoding_headers(&headers, SupportedEncodingsAll);
        assert_eq!(Encoding::Brotli, encoding);

        let mut headers = rama_http_types::HeaderMap::new();
        headers.append(
            rama_http_types::header::ACCEPT_ENCODING,
            rama_http_types::HeaderValue::from_static("gzip;q=0.8,deflate;q=0.6,br;q=0.5"),
        );
        let encoding = Encoding::from_accept_encoding_headers(&headers, SupportedEncodingsAll);
        assert_eq!(Encoding::Gzip, encoding);

        let mut headers = rama_http_types::HeaderMap::new();
        headers.append(
            rama_http_types::header::ACCEPT_ENCODING,
            rama_http_types::HeaderValue::from_static("gzip;q=0.6,deflate;q=0.8,br;q=0.5"),
        );
        let encoding = Encoding::from_accept_encoding_headers(&headers, SupportedEncodingsAll);
        assert_eq!(Encoding::Deflate, encoding);

        let mut headers = rama_http_types::HeaderMap::new();
        headers.append(
            rama_http_types::header::ACCEPT_ENCODING,
            rama_http_types::HeaderValue::from_static("gzip;q=0.995,deflate;q=0.997,br;q=0.999"),
        );
        let encoding = Encoding::from_accept_encoding_headers(&headers, SupportedEncodingsAll);
        assert_eq!(Encoding::Brotli, encoding);
    }

    #[test]
    fn accept_encoding_header_invalid_encdoing() {
        let mut headers = rama_http_types::HeaderMap::new();
        headers.append(
            rama_http_types::header::ACCEPT_ENCODING,
            rama_http_types::HeaderValue::from_static("invalid,gzip"),
        );
        let encoding = Encoding::from_accept_encoding_headers(&headers, SupportedEncodingsAll);
        assert_eq!(Encoding::Gzip, encoding);
    }

    #[test]
    fn accept_encoding_header_with_qvalue_zero() {
        let mut headers = rama_http_types::HeaderMap::new();
        headers.append(
            rama_http_types::header::ACCEPT_ENCODING,
            rama_http_types::HeaderValue::from_static("gzip;q=0"),
        );
        let encoding = Encoding::from_accept_encoding_headers(&headers, SupportedEncodingsAll);
        assert_eq!(Encoding::Identity, encoding);

        let mut headers = rama_http_types::HeaderMap::new();
        headers.append(
            rama_http_types::header::ACCEPT_ENCODING,
            rama_http_types::HeaderValue::from_static("gzip;q=0."),
        );
        let encoding = Encoding::from_accept_encoding_headers(&headers, SupportedEncodingsAll);
        assert_eq!(Encoding::Identity, encoding);

        let mut headers = rama_http_types::HeaderMap::new();
        headers.append(
            rama_http_types::header::ACCEPT_ENCODING,
            rama_http_types::HeaderValue::from_static("gzip;q=0,br;q=0.5"),
        );
        let encoding = Encoding::from_accept_encoding_headers(&headers, SupportedEncodingsAll);
        assert_eq!(Encoding::Brotli, encoding);
    }

    #[test]
    fn accept_encoding_header_with_uppercase_letters() {
        let mut headers = rama_http_types::HeaderMap::new();
        headers.append(
            rama_http_types::header::ACCEPT_ENCODING,
            rama_http_types::HeaderValue::from_static("gZiP"),
        );
        let encoding = Encoding::from_accept_encoding_headers(&headers, SupportedEncodingsAll);
        assert_eq!(Encoding::Gzip, encoding);

        let mut headers = rama_http_types::HeaderMap::new();
        headers.append(
            rama_http_types::header::ACCEPT_ENCODING,
            rama_http_types::HeaderValue::from_static("gzip;q=0.5,br;Q=0.8"),
        );
        let encoding = Encoding::from_accept_encoding_headers(&headers, SupportedEncodingsAll);
        assert_eq!(Encoding::Brotli, encoding);
    }

    #[test]
    fn accept_encoding_header_with_allowed_spaces() {
        let mut headers = rama_http_types::HeaderMap::new();
        headers.append(
            rama_http_types::header::ACCEPT_ENCODING,
            rama_http_types::HeaderValue::from_static(" gzip\t; q=0.5 ,\tbr ;\tq=0.8\t"),
        );
        let encoding = Encoding::from_accept_encoding_headers(&headers, SupportedEncodingsAll);
        assert_eq!(Encoding::Brotli, encoding);
    }

    #[test]
    fn accept_encoding_header_with_invalid_spaces() {
        let mut headers = rama_http_types::HeaderMap::new();
        headers.append(
            rama_http_types::header::ACCEPT_ENCODING,
            rama_http_types::HeaderValue::from_static("gzip;q =0.5"),
        );
        let encoding = Encoding::from_accept_encoding_headers(&headers, SupportedEncodingsAll);
        assert_eq!(Encoding::Identity, encoding);

        let mut headers = rama_http_types::HeaderMap::new();
        headers.append(
            rama_http_types::header::ACCEPT_ENCODING,
            rama_http_types::HeaderValue::from_static("gzip;q= 0.5"),
        );
        let encoding = Encoding::from_accept_encoding_headers(&headers, SupportedEncodingsAll);
        assert_eq!(Encoding::Identity, encoding);
    }

    #[test]
    fn accept_encoding_header_with_invalid_quvalues() {
        let mut headers = rama_http_types::HeaderMap::new();
        headers.append(
            rama_http_types::header::ACCEPT_ENCODING,
            rama_http_types::HeaderValue::from_static("gzip;q=-0.1"),
        );
        let encoding = Encoding::from_accept_encoding_headers(&headers, SupportedEncodingsAll);
        assert_eq!(Encoding::Identity, encoding);

        let mut headers = rama_http_types::HeaderMap::new();
        headers.append(
            rama_http_types::header::ACCEPT_ENCODING,
            rama_http_types::HeaderValue::from_static("gzip;q=00.5"),
        );
        let encoding = Encoding::from_accept_encoding_headers(&headers, SupportedEncodingsAll);
        assert_eq!(Encoding::Identity, encoding);

        let mut headers = rama_http_types::HeaderMap::new();
        headers.append(
            rama_http_types::header::ACCEPT_ENCODING,
            rama_http_types::HeaderValue::from_static("gzip;q=0.5000"),
        );
        let encoding = Encoding::from_accept_encoding_headers(&headers, SupportedEncodingsAll);
        assert_eq!(Encoding::Identity, encoding);

        let mut headers = rama_http_types::HeaderMap::new();
        headers.append(
            rama_http_types::header::ACCEPT_ENCODING,
            rama_http_types::HeaderValue::from_static("gzip;q=.5"),
        );
        let encoding = Encoding::from_accept_encoding_headers(&headers, SupportedEncodingsAll);
        assert_eq!(Encoding::Identity, encoding);

        let mut headers = rama_http_types::HeaderMap::new();
        headers.append(
            rama_http_types::header::ACCEPT_ENCODING,
            rama_http_types::HeaderValue::from_static("gzip;q=1.01"),
        );
        let encoding = Encoding::from_accept_encoding_headers(&headers, SupportedEncodingsAll);
        assert_eq!(Encoding::Identity, encoding);

        let mut headers = rama_http_types::HeaderMap::new();
        headers.append(
            rama_http_types::header::ACCEPT_ENCODING,
            rama_http_types::HeaderValue::from_static("gzip;q=1.001"),
        );
        let encoding = Encoding::from_accept_encoding_headers(&headers, SupportedEncodingsAll);
        assert_eq!(Encoding::Identity, encoding);
    }

    #[derive(Copy, Clone)]
    struct SupportedGzipOnly;

    impl SupportedEncodings for SupportedGzipOnly {
        fn gzip(&self) -> bool {
            true
        }
        fn deflate(&self) -> bool {
            false
        }
        fn br(&self) -> bool {
            false
        }
        fn zstd(&self) -> bool {
            false
        }
    }

    fn negotiate(
        headers: &rama_http_types::HeaderMap,
        supported: impl SupportedEncodings,
    ) -> Option<Encoding> {
        let accepted: Vec<_> = parse_accept_encoding_headers(headers, supported).collect();
        let wildcard = parse_accept_encoding_wildcard_quality(headers);
        maybe_preferred_encoding_with_wildcard(&accepted, wildcard, supported)
    }

    fn accept_encoding(value: &'static str) -> rama_http_types::HeaderMap {
        let mut headers = rama_http_types::HeaderMap::new();
        headers.append(
            rama_http_types::header::ACCEPT_ENCODING,
            rama_http_types::HeaderValue::from_static(value),
        );
        headers
    }

    #[test]
    fn wildcard_alone_picks_best_supported() {
        let headers = accept_encoding("*");
        // `*` with q=1 means all encodings are acceptable; pick the highest-priority supported.
        assert_eq!(
            Some(Encoding::Zstd),
            negotiate(&headers, SupportedEncodingsAll)
        );
    }

    #[test]
    fn wildcard_q_zero_with_nothing_else_returns_not_satisfiable() {
        // `*;q=0` rejects everything, including identity.
        let headers = accept_encoding("*;q=0");
        assert_eq!(None, negotiate(&headers, SupportedEncodingsAll));
    }

    #[test]
    fn wildcard_q_zero_with_gzip_picks_gzip() {
        let headers = accept_encoding("*;q=0,gzip");
        assert_eq!(
            Some(Encoding::Gzip),
            negotiate(&headers, SupportedEncodingsAll)
        );
    }

    #[test]
    fn identity_q_zero_alone_returns_not_satisfiable() {
        // `identity;q=0` with no other encoding explicitly listed: the server cannot
        // determine what the client accepts, so 406 per RFC 9110 §12.5.3.
        let headers = accept_encoding("identity;q=0");
        assert_eq!(None, negotiate(&headers, SupportedEncodingsAll));
    }

    #[test]
    fn identity_q_zero_with_gzip_picks_gzip() {
        let headers = accept_encoding("identity;q=0,gzip");
        assert_eq!(
            Some(Encoding::Gzip),
            negotiate(&headers, SupportedEncodingsAll)
        );
    }

    #[test]
    fn wildcard_q_zero_identity_q_zero_no_compression_returns_not_satisfiable() {
        // Both wildcard and identity are q=0, and no explicit encoding is listed with q>0.
        let headers = accept_encoding("*;q=0,identity;q=0");
        assert_eq!(None, negotiate(&headers, SupportedEncodingsAll));
    }

    #[test]
    fn wildcard_with_low_qvalue() {
        // gzip is explicitly q=1, everything else gets q=0.5 from the wildcard.
        let headers = accept_encoding("*;q=0.5,gzip;q=1");
        assert_eq!(
            Some(Encoding::Gzip),
            negotiate(&headers, SupportedEncodingsAll)
        );
    }

    #[test]
    fn wildcard_q_zero_with_identity_picks_identity() {
        // `*;q=0` rejects all, but identity is explicitly listed with q=1.
        let headers = accept_encoding("*;q=0,identity");
        assert_eq!(
            Some(Encoding::Identity),
            negotiate(&headers, SupportedEncodingsAll)
        );
    }

    #[test]
    fn wildcard_with_partial_server_support_picks_best_available() {
        // Server only supports gzip, so `*` should pick gzip (not zstd/br).
        let headers = accept_encoding("*");
        assert_eq!(Some(Encoding::Gzip), negotiate(&headers, SupportedGzipOnly));
    }

    #[test]
    fn wildcard_q_zero_with_unsupported_encoding_returns_not_satisfiable() {
        // Client wants br, but server only supports gzip. br is not in the supported set so
        // it's ignored; the wildcard rejects everything else. Result: 406.
        let headers = accept_encoding("*;q=0,br");
        assert_eq!(None, negotiate(&headers, SupportedGzipOnly));
    }
}
