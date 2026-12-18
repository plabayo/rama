use core::fmt;

use rama_net::{Protocol, address::AuthorityRef, uri::AbsoluteUriRef};
#[cfg(feature = "http")]
use rama_net::{address::OptPort, uri::Uri};
use rama_utils::{
    byte_set::{is_http_tchar, is_http_token},
    bytes::{is_ows, trim_ows},
    octets::kib,
};

use crate::{
    byte_sets::{comma_separated_items, is_field_value_byte},
    proto::{
        InvalidMethod, InvalidStatusCode, InvalidVersion, Method, MethodKind, Preview, StatusCode,
        Version, header,
    },
};

use super::encapsulated::{Encapsulated, EncapsulatedContext, parse_encapsulated};
use super::{Framed, ScanStatus};

/// Default maximum number of ICAP header fields decoded into a head.
pub const DEFAULT_MAX_HEADERS: usize = 64;

/// Default maximum encoded size of an ICAP start line and header block.
pub const DEFAULT_MAX_HEAD_BYTES: usize = kib(64);

/// Policy for the obsolete line folding admitted by RFC 3507.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HeaderFolding {
    /// Reject folded field values.
    Reject,
    /// Accept folded values and normalize folds when encoding.
    Allow,
}

/// Semantic validation performed after an ICAP head is decoded.
///
/// [`HeadParserConfig::default`] uses [`Self::Strict`]. Live connections use
/// the more forgiving [`Self::Compatible`] policy by default; callers can
/// opt into the strict connection policy with
/// [`crate::io::ConnectionOptions::strict`].
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum CompositionValidation {
    /// Enforce every method-, status-, direction-, and metadata rule.
    #[default]
    Strict,
    /// Enforce message framing while tolerating advisory response metadata.
    ///
    /// This differs from [`Self::Strict`] only for response metadata that can
    /// be handled conservatively. Missing or malformed capability fields stay
    /// visible to higher layers, which disable the affected optimization.
    Compatible,
    /// Decode syntax without validating the resulting message composition.
    ///
    /// The caller must invoke the decoded head's `validate` method before
    /// acting on method-, status-, or direction-specific semantics.
    SyntaxOnly,
}

/// Accepted syntax for the ICAP service tag header.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ServiceTagSyntax {
    /// Require the quoted-string syntax specified by RFC 3507.
    Quoted,
    /// Also accept an unquoted token for compatibility with c-icap.
    AllowUnquotedToken,
}

/// Compatibility policy for service tags on interim 100 responses.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum InterimServiceTag {
    /// Require the RFC 3507 service tag on interim responses.
    Required,
    /// Permit a missing tag on 100 responses from nonconforming peers.
    AllowMissing,
}

/// Bounds and compatibility policy for ICAP head decoding.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct HeadParserConfig {
    max_bytes: usize,
    header_folding: HeaderFolding,
    composition_validation: CompositionValidation,
    service_tag_syntax: ServiceTagSyntax,
    interim_service_tag: InterimServiceTag,
}

impl HeadParserConfig {
    /// Construct the default bounded, strict parser configuration.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            max_bytes: DEFAULT_MAX_HEAD_BYTES,
            header_folding: HeaderFolding::Reject,
            composition_validation: CompositionValidation::Strict,
            service_tag_syntax: ServiceTagSyntax::Quoted,
            interim_service_tag: InterimServiceTag::Required,
        }
    }

    /// Construct the bounded, interoperable connection parser policy.
    ///
    /// This accepts obsolete folding, unquoted service tags, missing tags on
    /// interim responses, and incomplete advisory capability metadata. Wire
    /// framing, line endings, bounds, and encapsulated offsets remain strict.
    #[must_use]
    pub const fn compatible() -> Self {
        Self {
            max_bytes: DEFAULT_MAX_HEAD_BYTES,
            header_folding: HeaderFolding::Allow,
            composition_validation: CompositionValidation::Compatible,
            service_tag_syntax: ServiceTagSyntax::AllowUnquotedToken,
            interim_service_tag: InterimServiceTag::AllowMissing,
        }
    }

    rama_utils::macros::generate_set_and_with! {
        /// Set the maximum start-line and header-block size.
        pub const fn max_bytes(mut self, max_bytes: usize) -> Self {
            self.max_bytes = max_bytes;
            self
        }
    }

    rama_utils::macros::generate_set_and_with! {
        /// Set compatibility for a missing tag on interim 100 responses.
        pub const fn interim_service_tag(
            mut self,
            policy: InterimServiceTag,
        ) -> Self {
            self.interim_service_tag = policy;
            self
        }
    }

    rama_utils::macros::generate_set_and_with! {
        /// Set the obsolete line-folding policy.
        pub const fn header_folding(mut self, header_folding: HeaderFolding) -> Self {
            self.header_folding = header_folding;
            self
        }
    }

    rama_utils::macros::generate_set_and_with! {
        /// Set whether parsing also validates message composition.
        pub const fn composition_validation(
            mut self,
            composition_validation: CompositionValidation,
        ) -> Self {
            self.composition_validation = composition_validation;
            self
        }
    }

    rama_utils::macros::generate_set_and_with! {
        /// Set the accepted service tag syntax.
        pub const fn service_tag_syntax(
            mut self,
            service_tag_syntax: ServiceTagSyntax,
        ) -> Self {
            self.service_tag_syntax = service_tag_syntax;
            self
        }
    }

    /// Return the maximum start-line and header-block size.
    #[must_use]
    pub const fn max_bytes(self) -> usize {
        self.max_bytes
    }

    /// Return the obsolete line-folding policy.
    #[must_use]
    pub const fn header_folding(self) -> HeaderFolding {
        self.header_folding
    }

    /// Return whether parsing also validates message composition.
    #[must_use]
    pub const fn composition_validation(self) -> CompositionValidation {
        self.composition_validation
    }

    /// Return the accepted service tag syntax.
    #[must_use]
    pub const fn service_tag_syntax(self) -> ServiceTagSyntax {
        self.service_tag_syntax
    }

    /// Return the interim-response service-tag policy.
    #[must_use]
    pub const fn interim_service_tag(self) -> InterimServiceTag {
        self.interim_service_tag
    }
}

impl Default for HeadParserConfig {
    fn default() -> Self {
        Self::new()
    }
}

/// The result of parsing a possibly incomplete input buffer.
///
/// The stateless parsers rescan their input. A network decoder receiving
/// small increments should use [`HeadScanner`] and invoke the head parser
/// only after the scanner finds the terminating empty line.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ParseStatus<T> {
    /// More bytes are required.
    Partial,
    /// A complete value and its consumed byte count.
    Complete(T, usize),
}

/// Incremental, allocation-free ICAP head terminator scanner.
///
/// Each call consumes only bytes received since the previous call. A
/// completed scanner becomes a [`Framed`] value and cannot be polled again.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct HeadScanner {
    scanned: usize,
    // A CR can be the last byte of a read. Remember whether that line was empty.
    pending_cr: bool,
    line_start: bool,
}

impl HeadScanner {
    /// Construct an empty scanner.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            scanned: 0,
            pending_cr: false,
            line_start: false,
        }
    }

    /// Scan the next stream bytes for the end of an ICAP head.
    ///
    /// Pass only bytes not supplied to an earlier call. When more input is
    /// required, continue with the scanner returned by [`ScanStatus::Partial`].
    pub fn scan(
        mut self,
        src: &[u8],
        config: HeadParserConfig,
    ) -> Result<ScanStatus<Self>, ParseError> {
        let remaining = config
            .max_bytes
            .checked_sub(self.scanned)
            .ok_or(ParseError::HeadTooLarge)?;
        let bytes = &src[..remaining.min(src.len())];
        let mut at = 0;
        while at < bytes.len() {
            if self.pending_cr {
                if bytes[at] != b'\n' {
                    return Err(ParseError::InvalidLineEnding);
                }
                at += 1;
                if self.line_start {
                    return Ok(ScanStatus::Complete(Framed::new(self.scanned + at)));
                }
                self.line_start = true;
                self.pending_cr = false;
            } else {
                let Some(offset) = memchr::memchr2(b'\r', b'\n', &bytes[at..]) else {
                    self.line_start = false;
                    break;
                };
                at += offset;
                if bytes[at] == b'\n' {
                    return Err(ParseError::InvalidLineEnding);
                }
                self.line_start &= offset == 0;
                self.pending_cr = true;
                at += 1;
            }
        }
        if bytes.len() < src.len() {
            return Err(ParseError::HeadTooLarge);
        }
        self.scanned += bytes.len();
        Ok(ScanStatus::Partial(self))
    }
}

/// Incremental scanner for one trailer field block.
///
/// Unlike an ICAP head, an empty trailer block is framed by one CRLF. Each
/// call consumes only bytes received since the previous call.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TrailerScanner(HeadScanner);

impl TrailerScanner {
    /// Construct an empty trailer scanner.
    #[must_use]
    pub const fn new() -> Self {
        Self(HeadScanner {
            scanned: 0,
            pending_cr: false,
            line_start: true,
        })
    }

    /// Scan the next stream bytes for the end of the trailer block.
    pub fn scan(
        self,
        src: &[u8],
        config: HeadParserConfig,
    ) -> Result<ScanStatus<Self>, ParseError> {
        match self.0.scan(src, config)? {
            ScanStatus::Partial(scanner) => Ok(ScanStatus::Partial(Self(scanner))),
            ScanStatus::Complete(framed) => Ok(ScanStatus::Complete(framed)),
        }
    }
}

impl Default for TrailerScanner {
    fn default() -> Self {
        Self::new()
    }
}

/// A borrowed header field value.
///
/// Strictly parsed and constructed values are contiguous. Compatibility-mode
/// values retain obsolete wire folds internally and expose only unfolded
/// segments, preventing embedded CRLF from escaping as an ordinary value.
#[derive(Clone, Copy)]
pub struct HeaderValue<'a>(HeaderValueKind<'a>);

#[derive(Clone, Copy, Eq, PartialEq)]
enum HeaderValueKind<'a> {
    Contiguous(&'a [u8]),
    Folded(&'a [u8]),
}

impl fmt::Debug for HeaderValue<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (kind, len) = match self.0 {
            HeaderValueKind::Contiguous(value) => ("contiguous", value.len()),
            HeaderValueKind::Folded(value) => ("folded", value.len()),
        };
        f.debug_struct("HeaderValue")
            .field("kind", &kind)
            .field("len", &len)
            .finish()
    }
}

impl<'a> HeaderValue<'a> {
    const fn contiguous(value: &'a [u8]) -> Self {
        Self(HeaderValueKind::Contiguous(value))
    }

    const fn folded(raw: &'a [u8]) -> Self {
        Self(HeaderValueKind::Folded(raw))
    }

    /// Return the contiguous bytes, or `None` for a folded wire value.
    #[must_use]
    pub const fn as_bytes(self) -> Option<&'a [u8]> {
        match self.0 {
            HeaderValueKind::Contiguous(value) => Some(value),
            HeaderValueKind::Folded(_) => None,
        }
    }

    /// Iterate over non-empty unfolded value segments.
    pub const fn segments(self) -> HeaderValueSegments<'a> {
        let raw = match self.0 {
            HeaderValueKind::Contiguous(value) | HeaderValueKind::Folded(value) => value,
        };
        HeaderValueSegments {
            remaining: raw,
            contiguous: matches!(self.0, HeaderValueKind::Contiguous(_)),
        }
    }

    /// Return the encoded length after obsolete folds are normalized.
    #[must_use]
    pub fn encoded_len(self) -> usize {
        let mut len = 0_usize;
        let mut count = 0_usize;
        for segment in self.segments() {
            len = len.saturating_add(segment.len());
            count += 1;
        }
        len.saturating_add(count.saturating_sub(1))
    }
}

impl PartialEq for HeaderValue<'_> {
    fn eq(&self, other: &Self) -> bool {
        NormalizedHeaderValueBytes::new(*self).eq(NormalizedHeaderValueBytes::new(*other))
    }
}

impl Eq for HeaderValue<'_> {}

/// Iterator over the normalized segments of a header value.
#[derive(Clone)]
pub struct HeaderValueSegments<'a> {
    remaining: &'a [u8],
    contiguous: bool,
}

impl fmt::Debug for HeaderValueSegments<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HeaderValueSegments")
            .field("remaining_len", &self.remaining.len())
            .field("contiguous", &self.contiguous)
            .finish()
    }
}

impl<'a> Iterator for HeaderValueSegments<'a> {
    type Item = &'a [u8];

    fn next(&mut self) -> Option<Self::Item> {
        loop {
            if self.remaining.is_empty() {
                return None;
            }
            if self.contiguous {
                self.contiguous = false;
                return Some(core::mem::take(&mut self.remaining));
            }

            let (segment, rest) = match self
                .remaining
                .windows(2)
                .position(|window| window == b"\r\n")
            {
                Some(index) => (&self.remaining[..index], &self.remaining[index + 2..]),
                None => (self.remaining, &[] as &[u8]),
            };
            self.remaining = rest;
            let segment = trim_ows(segment);
            if !segment.is_empty() {
                return Some(segment);
            }
        }
    }
}

struct NormalizedHeaderValueBytes<'a> {
    segments: HeaderValueSegments<'a>,
    current: &'a [u8],
    index: usize,
    emitted_segment: bool,
}

impl<'a> NormalizedHeaderValueBytes<'a> {
    fn new(value: HeaderValue<'a>) -> Self {
        Self {
            segments: value.segments(),
            current: &[],
            index: 0,
            emitted_segment: false,
        }
    }
}

impl Iterator for NormalizedHeaderValueBytes<'_> {
    type Item = u8;

    fn next(&mut self) -> Option<Self::Item> {
        loop {
            if let Some(byte) = self.current.get(self.index).copied() {
                self.index += 1;
                return Some(byte);
            }
            self.current = self.segments.next()?;
            self.index = 0;
            if core::mem::replace(&mut self.emitted_segment, true) {
                return Some(b' ');
            }
        }
    }
}

/// A borrowed ICAP header field.
#[derive(Clone, Copy)]
pub struct Header<'a> {
    name: &'a str,
    value: HeaderValue<'a>,
}

impl fmt::Debug for Header<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Header")
            .field("name", &self.name)
            .field("value", &self.value)
            .finish()
    }
}

/// One caller-owned slot used while parsing an ICAP head.
///
/// Initialize a buffer with [`HeaderSlot::EMPTY`]. Parsed heads borrow the
/// initialized prefix, keeping capacity and stack use under caller control.
/// Slots contain byte ranges rather than source references, so the same
/// storage can be reused while an input buffer grows or after it is recycled.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct HeaderSlot(Option<HeaderRange>);

impl HeaderSlot {
    /// An empty parser output slot.
    pub const EMPTY: Self = Self(None);
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct HeaderRange {
    name_start: u32,
    name_end: u32,
    value_start: u32,
    value_end: u32,
    folded: bool,
}

impl HeaderRange {
    fn new(
        name_start: usize,
        name_end: usize,
        value_start: usize,
        value_end: usize,
    ) -> Result<Self, ParseError> {
        Ok(Self {
            name_start: u32::try_from(name_start).map_err(|_error| ParseError::HeadTooLarge)?,
            name_end: u32::try_from(name_end).map_err(|_error| ParseError::HeadTooLarge)?,
            value_start: u32::try_from(value_start).map_err(|_error| ParseError::HeadTooLarge)?,
            value_end: u32::try_from(value_end).map_err(|_error| ParseError::HeadTooLarge)?,
            folded: false,
        })
    }

    fn name(self) -> Option<core::ops::Range<usize>> {
        Some(usize::try_from(self.name_start).ok()?..usize::try_from(self.name_end).ok()?)
    }

    fn value(self) -> Option<core::ops::Range<usize>> {
        Some(usize::try_from(self.value_start).ok()?..usize::try_from(self.value_end).ok()?)
    }
}

/// Iterator over parsed header fields.
#[derive(Clone)]
pub struct ParsedHeaders<'headers, 'src> {
    src: &'src [u8],
    slots: &'headers [HeaderSlot],
    index: usize,
}

impl fmt::Debug for ParsedHeaders<'_, '_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ParsedHeaders")
            .field("header_count", &self.slots.len())
            .field("index", &self.index)
            .finish()
    }
}

impl<'src> Iterator for ParsedHeaders<'_, 'src> {
    type Item = Header<'src>;

    fn next(&mut self) -> Option<Self::Item> {
        let range = self.slots.get(self.index)?.0?;
        self.index += 1;
        header_from_range(self.src, range)
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        let remaining = self.slots.len().saturating_sub(self.index);
        (0, Some(remaining))
    }
}

/// One decoded trailer field block.
///
/// The transaction layer determines whether a block contains encapsulated
/// HTTP trailers or separately negotiated outer ICAP trailers.
#[derive(Clone)]
pub struct Trailers<'headers, 'src> {
    src: &'src [u8],
    headers: &'headers [HeaderSlot],
}

impl fmt::Debug for Trailers<'_, '_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Trailers")
            .field("header_count", &self.headers.len())
            .finish()
    }
}

impl<'headers, 'src> Trailers<'headers, 'src> {
    /// Return the parsed trailer fields.
    #[must_use]
    pub const fn headers(&self) -> ParsedHeaders<'headers, 'src> {
        ParsedHeaders {
            src: self.src,
            slots: self.headers,
            index: 0,
        }
    }

    /// Return the number of parsed trailer fields.
    #[must_use]
    pub const fn header_count(&self) -> usize {
        self.headers.len()
    }

    /// Find the first trailer field with the given case-insensitive name.
    #[must_use]
    pub fn header(&self, name: &str) -> Option<HeaderValue<'src>> {
        self.headers().find_map(|header| {
            header
                .name
                .eq_ignore_ascii_case(name)
                .then_some(header.value)
        })
    }
}

impl PartialEq for Trailers<'_, '_> {
    fn eq(&self, other: &Self) -> bool {
        self.headers().eq(other.headers())
    }
}

impl Eq for Trailers<'_, '_> {}

impl<'a> Header<'a> {
    /// Construct and validate a borrowed ICAP header field.
    pub fn new(name: &'a str, value: &'a [u8]) -> Result<Self, InvalidHeader> {
        if !valid_header_value(value) || has_surrounding_whitespace(value) {
            return Err(InvalidHeader);
        }
        let value = HeaderValue::contiguous(value);
        if !is_http_token(name.as_bytes())
            || validate_known_header(name, value, ServiceTagSyntax::Quoted).is_err()
        {
            return Err(InvalidHeader);
        }
        Ok(Self { name, value })
    }

    /// Return the case-preserving field name.
    #[must_use]
    pub const fn name(self) -> &'a str {
        self.name
    }

    /// Return the borrowed field value.
    ///
    /// Folded compatibility input does not expose its raw CRLF bytes. Iterate
    /// [`HeaderValue::segments`] to consume its zero-copy normalized view.
    #[must_use]
    pub const fn value(self) -> HeaderValue<'a> {
        self.value
    }
}

impl PartialEq for Header<'_> {
    fn eq(&self, other: &Self) -> bool {
        self.name.eq_ignore_ascii_case(other.name) && self.value == other.value
    }
}

impl Eq for Header<'_> {}

/// A borrowed ICAP request line.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RequestLine<'a> {
    method: Method<'a>,
    uri: AbsoluteUriRef<'a>,
    version: Version,
}

#[derive(Clone, Copy)]
pub(crate) enum RequestLineSource<'a> {
    Borrowed(RequestLine<'a>),
    #[cfg(feature = "http")]
    Prepared {
        method: Method<'a>,
        uri: &'a Uri,
    },
}

impl<'a> RequestLineSource<'a> {
    #[cfg(feature = "http")]
    pub(crate) const fn prepared(method: Method<'a>, uri: &'a Uri) -> Self {
        Self::Prepared { method, uri }
    }

    pub(crate) const fn method(self) -> Method<'a> {
        match self {
            Self::Borrowed(line) => line.method,
            #[cfg(feature = "http")]
            Self::Prepared { method, .. } => method,
        }
    }

    pub(crate) const fn version(self) -> Version {
        match self {
            Self::Borrowed(line) => line.version,
            #[cfg(feature = "http")]
            Self::Prepared { .. } => Version::ICAP_10,
        }
    }

    #[cfg(feature = "std")]
    pub(crate) fn uri_len(self) -> Result<usize, EncodeError> {
        match self {
            Self::Borrowed(line) => Ok(line.uri.as_bytes().len()),
            #[cfg(feature = "http")]
            Self::Prepared { uri, .. } => encoded_prepared_uri_len(uri),
        }
    }

    #[cfg(feature = "std")]
    pub(crate) fn prepared_host_len(self) -> Result<Option<usize>, EncodeError> {
        match self {
            Self::Borrowed(_) => Ok(None),
            #[cfg(feature = "http")]
            Self::Prepared { uri, .. } => encoded_prepared_host_len(uri).map(Some),
        }
    }

    const fn has_prepared_host(self) -> bool {
        match self {
            Self::Borrowed(_) => false,
            #[cfg(feature = "http")]
            Self::Prepared { .. } => true,
        }
    }

    fn authority_matches_host(self, host: &[u8]) -> bool {
        match self {
            Self::Borrowed(line) => line
                .uri
                .authority_ref()
                .is_some_and(|authority| authority_matches_host(authority, host)),
            #[cfg(feature = "http")]
            Self::Prepared { .. } => false,
        }
    }
}

impl<'a> From<RequestLine<'a>> for RequestLineSource<'a> {
    fn from(line: RequestLine<'a>) -> Self {
        Self::Borrowed(line)
    }
}

impl<'a> RequestLine<'a> {
    /// Construct a request line for an absolute ICAP URI with a service path.
    pub fn new(method: Method<'a>, uri: &'a str) -> Result<Self, ParseError> {
        let uri = parse_icap_uri(uri.as_bytes())?;
        Ok(Self {
            method,
            uri,
            version: Version::ICAP_10,
        })
    }

    /// Return the request method.
    #[must_use]
    pub const fn method(self) -> Method<'a> {
        self.method
    }

    /// Return the absolute ICAP URI.
    #[must_use]
    pub const fn uri(self) -> AbsoluteUriRef<'a> {
        self.uri
    }

    /// Return the ICAP version.
    #[must_use]
    pub const fn version(self) -> Version {
        self.version
    }
}

/// A decoded ICAP request head.
#[derive(Clone)]
pub struct RequestHead<'headers, 'src> {
    line: RequestLine<'src>,
    src: &'src [u8],
    headers: &'headers [HeaderSlot],
}

impl fmt::Debug for RequestHead<'_, '_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RequestHead")
            .field("line", &self.line)
            .field("header_count", &self.headers.len())
            .finish()
    }
}

impl<'headers, 'src> RequestHead<'headers, 'src> {
    /// Return the parsed request line.
    #[must_use]
    pub const fn line(&self) -> RequestLine<'src> {
        self.line
    }

    /// Return the parsed ICAP header fields.
    #[must_use]
    pub const fn headers(&self) -> ParsedHeaders<'headers, 'src> {
        ParsedHeaders {
            src: self.src,
            slots: self.headers,
            index: 0,
        }
    }

    /// Return the number of parsed ICAP header fields.
    #[must_use]
    pub const fn header_count(&self) -> usize {
        self.headers.len()
    }

    /// Find the first field with the given case-insensitive name.
    #[must_use]
    pub fn header(&self, name: &str) -> Option<HeaderValue<'src>> {
        self.headers().find_map(|header| {
            header
                .name
                .eq_ignore_ascii_case(name)
                .then_some(header.value)
        })
    }

    /// Return the typed `Preview` field, when present.
    #[must_use]
    pub fn preview(&self) -> Option<Preview> {
        self.header(header::PREVIEW)
            .and_then(HeaderValue::as_bytes)
            .and_then(|value| Preview::from_bytes(value).ok())
    }

    /// Return the structurally validated `Encapsulated` field, when present.
    #[must_use]
    pub fn encapsulated(&self) -> Option<Encapsulated<'src>> {
        self.header(header::ENCAPSULATED)
            .and_then(HeaderValue::as_bytes)
            .and_then(|value| parse_encapsulated(value).ok())
    }

    /// Validate method-specific message-body composition.
    pub fn validate(&self) -> Result<(), InvalidComposition> {
        validate_request_composition(self.line.into(), self.headers())
    }
}

impl PartialEq for RequestHead<'_, '_> {
    fn eq(&self, other: &Self) -> bool {
        self.line == other.line && self.headers().eq(other.headers())
    }
}

impl Eq for RequestHead<'_, '_> {}

/// A borrowed ICAP response status line.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ResponseLine<'a> {
    version: Version,
    status: StatusCode,
    reason: &'a [u8],
}

impl<'a> ResponseLine<'a> {
    /// Construct and validate an ICAP response line.
    pub fn new(status: StatusCode, reason: &'a [u8]) -> Result<Self, ParseError> {
        validate_reason(reason)?;
        Ok(Self {
            version: Version::ICAP_10,
            status,
            reason,
        })
    }

    /// Return the ICAP version.
    #[must_use]
    pub const fn version(self) -> Version {
        self.version
    }

    /// Return the response status.
    #[must_use]
    pub const fn status(self) -> StatusCode {
        self.status
    }

    /// Return the borrowed reason phrase.
    #[must_use]
    pub const fn reason(self) -> &'a [u8] {
        self.reason
    }
}

/// A decoded ICAP response head.
#[derive(Clone)]
pub struct ResponseHead<'headers, 'src> {
    line: ResponseLine<'src>,
    src: &'src [u8],
    headers: &'headers [HeaderSlot],
}

impl fmt::Debug for ResponseHead<'_, '_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ResponseHead")
            .field("line", &self.line)
            .field("header_count", &self.headers.len())
            .finish()
    }
}

impl<'headers, 'src> ResponseHead<'headers, 'src> {
    /// Return the parsed response line.
    #[must_use]
    pub const fn line(&self) -> ResponseLine<'src> {
        self.line
    }

    /// Return the parsed ICAP header fields.
    #[must_use]
    pub const fn headers(&self) -> ParsedHeaders<'headers, 'src> {
        ParsedHeaders {
            src: self.src,
            slots: self.headers,
            index: 0,
        }
    }

    /// Return the number of parsed ICAP header fields.
    #[must_use]
    pub const fn header_count(&self) -> usize {
        self.headers.len()
    }

    /// Find the first field with the given case-insensitive name.
    #[must_use]
    pub fn header(&self, name: &str) -> Option<HeaderValue<'src>> {
        self.headers().find_map(|header| {
            header
                .name
                .eq_ignore_ascii_case(name)
                .then_some(header.value)
        })
    }

    /// Return the typed `Preview` field on an OPTIONS response.
    #[must_use]
    pub fn preview(&self) -> Option<Preview> {
        self.header(header::PREVIEW)
            .and_then(HeaderValue::as_bytes)
            .and_then(|value| Preview::from_bytes(value).ok())
    }

    /// Return the structurally validated `Encapsulated` field, when present.
    #[must_use]
    pub fn encapsulated(&self) -> Option<Encapsulated<'src>> {
        self.header(header::ENCAPSULATED)
            .and_then(HeaderValue::as_bytes)
            .and_then(|value| parse_encapsulated(value).ok())
    }

    /// Validate status- and request-method-specific composition.
    pub fn validate(&self, method: MethodKind) -> Result<(), InvalidComposition> {
        self.validate_with(method, InterimServiceTag::Required)
    }

    fn validate_with(
        &self,
        method: MethodKind,
        interim_service_tag: InterimServiceTag,
    ) -> Result<(), InvalidComposition> {
        validate_response_composition(
            method,
            self.line.status,
            self.headers(),
            interim_service_tag,
        )
    }
}

impl PartialEq for ResponseHead<'_, '_> {
    fn eq(&self, other: &Self) -> bool {
        self.line == other.line && self.headers().eq(other.headers())
    }
}

impl Eq for ResponseHead<'_, '_> {}

/// A malformed ICAP message head.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum ParseError {
    /// The start line does not have the required shape.
    InvalidStartLine,
    /// The method is not a valid token.
    InvalidMethod,
    /// The request target is not an absolute ICAP URI.
    InvalidUri,
    /// The protocol version is malformed.
    InvalidVersion,
    /// The protocol version is well-formed but unsupported.
    UnsupportedVersion,
    /// The response status is not a three-digit number.
    InvalidStatus,
    /// The response reason phrase contains prohibited bytes.
    InvalidReason,
    /// A header field is malformed.
    InvalidHeader,
    /// The encapsulated sections do not fit the method and status.
    InvalidComposition,
    /// Obsolete header line folding is disabled by the parser policy.
    ObsoleteLineFolding,
    /// The supplied header capacity was exceeded.
    TooManyHeaders,
    /// The configured encoded head size was exceeded.
    HeadTooLarge,
    /// A line did not end with CRLF.
    InvalidLineEnding,
}

impl fmt::Display for ParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::InvalidStartLine => "invalid ICAP start line",
            Self::InvalidMethod => "invalid ICAP method",
            Self::InvalidUri => "invalid ICAP URI",
            Self::InvalidVersion => "invalid ICAP version",
            Self::UnsupportedVersion => "unsupported ICAP version",
            Self::InvalidStatus => "invalid ICAP status",
            Self::InvalidReason => "invalid ICAP reason phrase",
            Self::InvalidHeader => "invalid ICAP header field",
            Self::InvalidComposition => "invalid ICAP message composition",
            Self::ObsoleteLineFolding => "obsolete ICAP header line folding is disabled",
            Self::TooManyHeaders => "too many ICAP header fields",
            Self::HeadTooLarge => "ICAP message head is too large",
            Self::InvalidLineEnding => "invalid ICAP line ending",
        })
    }
}

impl core::error::Error for ParseError {}

impl From<InvalidMethod> for ParseError {
    fn from(_: InvalidMethod) -> Self {
        Self::InvalidMethod
    }
}

impl From<InvalidVersion> for ParseError {
    fn from(_: InvalidVersion) -> Self {
        Self::InvalidVersion
    }
}

impl From<InvalidStatusCode> for ParseError {
    fn from(_: InvalidStatusCode) -> Self {
        Self::InvalidStatus
    }
}

/// An invalid ICAP header field.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct InvalidHeader;

impl fmt::Display for InvalidHeader {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("invalid ICAP header field")
    }
}

impl core::error::Error for InvalidHeader {}

/// Encapsulated sections do not fit an ICAP method, direction, or status.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct InvalidComposition;

impl fmt::Display for InvalidComposition {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("invalid ICAP message composition")
    }
}

impl core::error::Error for InvalidComposition {}

/// An ICAP value could not be encoded.
///
/// On error, bytes already written to the destination are unspecified. A
/// caller reusing a scratch buffer must discard its contents.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum EncodeError {
    /// The fixed output buffer was too small.
    BufferTooSmall,
    /// The supplied protocol values form an invalid message.
    InvalidInput,
}

impl fmt::Display for EncodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::BufferTooSmall => "ICAP output buffer is too small",
            Self::InvalidInput => "invalid ICAP encoder input",
        })
    }
}

impl core::error::Error for EncodeError {}

/// Parse one trailer field block into caller-owned storage.
///
/// ```
/// use rama_icap::codec::{HeaderSlot, ParseStatus, parse_trailers};
///
/// let wire = b"Content-MD5: abc\r\n\r\nnext";
/// let mut slots = [HeaderSlot::EMPTY; 4];
/// let ParseStatus::Complete(trailers, consumed) =
///     parse_trailers(wire, &mut slots)?
/// else {
///     panic!("complete trailer block expected");
/// };
/// assert_eq!(trailers.header_count(), 1);
/// assert_eq!(&wire[consumed..], b"next");
/// # Ok::<(), rama_icap::codec::ParseError>(())
/// ```
pub fn parse_trailers<'headers, 'src>(
    src: &'src [u8],
    headers: &'headers mut [HeaderSlot],
) -> Result<ParseStatus<Trailers<'headers, 'src>>, ParseError> {
    parse_trailers_with_config(src, headers, HeadParserConfig::new())
}

/// Parse one trailer field block with explicit bounds and folding.
pub fn parse_trailers_with_config<'headers, 'src>(
    src: &'src [u8],
    headers: &'headers mut [HeaderSlot],
    config: HeadParserConfig,
) -> Result<ParseStatus<Trailers<'headers, 'src>>, ParseError> {
    let bounded_len = src.len().min(config.max_bytes);
    let bounded = &src[..bounded_len];
    let parsed = parse_headers(bounded, 0, headers, config, HeaderBlockKind::Trailer)?;
    let Some((headers, consumed)) = parsed else {
        return if src.len() > config.max_bytes {
            Err(ParseError::HeadTooLarge)
        } else {
            Ok(ParseStatus::Partial)
        };
    };
    Ok(ParseStatus::Complete(
        Trailers {
            src: &bounded[..consumed],
            headers,
        },
        consumed,
    ))
}

/// Parse an ICAP request head into caller-owned header storage.
///
/// ```
/// use rama_icap::codec::{HeaderSlot, ParseStatus, parse_request_head};
/// use rama_icap::proto::Method;
///
/// let wire = b"OPTIONS icap://icap.test/service ICAP/1.0\r\n\
/// Host: icap.test\r\n\r\n";
/// let mut slots = [HeaderSlot::EMPTY; 8];
/// let ParseStatus::Complete(head, consumed) =
///     parse_request_head(wire, &mut slots)?
/// else {
///     panic!("complete ICAP head expected");
/// };
/// assert_eq!(head.line().method(), Method::Options);
/// assert_eq!(consumed, wire.len());
/// # Ok::<(), rama_icap::codec::ParseError>(())
/// ```
pub fn parse_request_head<'headers, 'src>(
    src: &'src [u8],
    headers: &'headers mut [HeaderSlot],
) -> Result<ParseStatus<RequestHead<'headers, 'src>>, ParseError> {
    parse_request_head_with_config(src, headers, HeadParserConfig::new())
}

/// Parse an ICAP request head with explicit bounds and compatibility policy.
pub fn parse_request_head_with_config<'headers, 'src>(
    src: &'src [u8],
    headers: &'headers mut [HeaderSlot],
    config: HeadParserConfig,
) -> Result<ParseStatus<RequestHead<'headers, 'src>>, ParseError> {
    let bounded_len = src.len().min(config.max_bytes);
    match parse_request_head_inner(&src[..bounded_len], headers, config)? {
        ParseStatus::Partial if src.len() > config.max_bytes => Err(ParseError::HeadTooLarge),
        status => Ok(status),
    }
}

fn parse_request_head_inner<'headers, 'src>(
    src: &'src [u8],
    headers: &'headers mut [HeaderSlot],
    config: HeadParserConfig,
) -> Result<ParseStatus<RequestHead<'headers, 'src>>, ParseError> {
    let Some((line, line_len)) = take_line(src)? else {
        return Ok(ParseStatus::Partial);
    };
    let line = parse_request_line(line)?;
    let Some((headers, consumed)) =
        parse_headers(src, line_len, headers, config, HeaderBlockKind::Icap)?
    else {
        return Ok(ParseStatus::Partial);
    };
    let head = RequestHead {
        line,
        src: &src[..consumed],
        headers,
    };
    match config.composition_validation {
        CompositionValidation::Strict | CompositionValidation::Compatible => head
            .validate()
            .map_err(|_error| ParseError::InvalidComposition)?,
        CompositionValidation::SyntaxOnly => {}
    }

    Ok(ParseStatus::Complete(head, consumed))
}

/// Parse an ICAP response head into caller-owned header storage.
pub fn parse_response_head<'headers, 'src>(
    method: MethodKind,
    src: &'src [u8],
    headers: &'headers mut [HeaderSlot],
) -> Result<ParseStatus<ResponseHead<'headers, 'src>>, ParseError> {
    parse_response_head_with_config(method, src, headers, HeadParserConfig::new())
}

/// Parse an ICAP response head with explicit bounds and compatibility policy.
pub fn parse_response_head_with_config<'headers, 'src>(
    method: MethodKind,
    src: &'src [u8],
    headers: &'headers mut [HeaderSlot],
    config: HeadParserConfig,
) -> Result<ParseStatus<ResponseHead<'headers, 'src>>, ParseError> {
    let bounded_len = src.len().min(config.max_bytes);
    match parse_response_head_inner(method, &src[..bounded_len], headers, config)? {
        ParseStatus::Partial if src.len() > config.max_bytes => Err(ParseError::HeadTooLarge),
        status => Ok(status),
    }
}

fn parse_response_head_inner<'headers, 'src>(
    method: MethodKind,
    src: &'src [u8],
    headers: &'headers mut [HeaderSlot],
    config: HeadParserConfig,
) -> Result<ParseStatus<ResponseHead<'headers, 'src>>, ParseError> {
    let Some((line, line_len)) = take_line(src)? else {
        return Ok(ParseStatus::Partial);
    };
    let line = parse_response_line(line)?;
    let Some((headers, consumed)) =
        parse_headers(src, line_len, headers, config, HeaderBlockKind::Icap)?
    else {
        return Ok(ParseStatus::Partial);
    };

    let head = ResponseHead {
        line,
        src: &src[..consumed],
        headers,
    };
    match config.composition_validation {
        CompositionValidation::Strict => head
            .validate_with(method, config.interim_service_tag)
            .map_err(|_error| ParseError::InvalidComposition)?,
        CompositionValidation::Compatible => {
            validate_response_composition_compatible(method, head.line.status, head.headers())
                .map_err(|_error| ParseError::InvalidComposition)?
        }
        CompositionValidation::SyntaxOnly => {}
    }
    Ok(ParseStatus::Complete(head, consumed))
}

/// Encode an ICAP request line and header block into `dst`.
pub fn encode_request_head(
    line: RequestLine<'_>,
    headers: &[Header<'_>],
    dst: &mut [u8],
) -> Result<usize, EncodeError> {
    let line = RequestLineSource::from(line);
    validate_request_composition(line, headers.iter().copied())
        .map_err(|_error| EncodeError::InvalidInput)?;
    encode_request_head_fields(line, headers.iter().copied(), HeaderEncoding::Strict, dst)
}

#[cfg(feature = "std")]
pub(crate) fn encode_request_head_source_iter<'a, I>(
    line: RequestLineSource<'_>,
    headers: I,
    dst: &mut [u8],
) -> Result<usize, EncodeError>
where
    I: Clone + Iterator<Item = Header<'a>>,
{
    validate_request_composition(line, headers.clone())
        .map_err(|_error| EncodeError::InvalidInput)?;
    encode_request_head_fields(line, headers, HeaderEncoding::Strict, dst)
}

/// Encode a previously parsed ICAP request head into `dst`.
pub fn encode_parsed_request_head(
    head: &RequestHead<'_, '_>,
    dst: &mut [u8],
) -> Result<usize, EncodeError> {
    let line = RequestLineSource::from(head.line);
    validate_request_composition(line, head.headers())
        .map_err(|_error| EncodeError::InvalidInput)?;
    encode_request_head_fields(
        line,
        head.headers(),
        HeaderEncoding::CanonicalizeUnquotedServiceTag,
        dst,
    )
}

fn encode_request_head_fields<'a>(
    line: RequestLineSource<'_>,
    headers: impl IntoIterator<Item = Header<'a>>,
    header_encoding: HeaderEncoding,
    dst: &mut [u8],
) -> Result<usize, EncodeError> {
    let mut dst = Output::new(dst);
    dst.put(line.method().as_str().as_bytes())?;
    dst.put(b" ")?;
    match line {
        RequestLineSource::Borrowed(line) => dst.put(line.uri.as_bytes())?,
        #[cfg(feature = "http")]
        RequestLineSource::Prepared { uri, .. } => {
            write_prepared_uri(uri, &mut dst)?;
        }
    }
    dst.put(b" ")?;
    dst.put(line.version().as_str().as_bytes())?;
    dst.put(b"\r\n")?;
    #[cfg(feature = "http")]
    if let RequestLineSource::Prepared { uri, .. } = line {
        dst.put(b"Host: ")?;
        write_prepared_host(uri, &mut dst)?;
        dst.put(b"\r\n")?;
    }
    encode_headers(headers, header_encoding, &mut dst)?;
    Ok(dst.len())
}

#[cfg(feature = "http")]
fn encoded_prepared_uri_len(uri: &Uri) -> Result<usize, EncodeError> {
    let mut output = EncodedLen::new();
    write_prepared_uri(uri, &mut output)?;
    Ok(output.len())
}

#[cfg(feature = "http")]
fn encoded_prepared_host_len(uri: &Uri) -> Result<usize, EncodeError> {
    let mut output = EncodedLen::new();
    write_prepared_host(uri, &mut output)?;
    Ok(output.len())
}

#[cfg(feature = "http")]
fn write_prepared_uri(uri: &Uri, output: &mut impl OctetOutput) -> Result<(), EncodeError> {
    let scheme = uri.scheme().ok_or(EncodeError::InvalidInput)?;
    if !scheme.is_icap() {
        return Err(EncodeError::InvalidInput);
    }
    let authority = uri.authority().ok_or(EncodeError::InvalidInput)?;
    let port = icap_wire_port(scheme, authority.port().canonicalize());
    let mut output = FmtOctetOutput::new(output);
    uri.write_absolute_form_with_overrides(&Protocol::ICAP, port, &mut output)
        .map_err(|wire_error| {
            let encode_error = output.error();
            rama_core::telemetry::tracing::trace!(
                ?wire_error,
                ?encode_error,
                "failed to write an ICAP service URI",
            );
            encode_error
        })
}

#[cfg(feature = "http")]
fn write_prepared_host(uri: &Uri, output: &mut impl OctetOutput) -> Result<(), EncodeError> {
    let scheme = uri.scheme().ok_or(EncodeError::InvalidInput)?;
    let authority = uri.authority().ok_or(EncodeError::InvalidInput)?;
    let port = icap_wire_port(scheme, authority.port().canonicalize());
    write_prepared_address(output, authority, port)
}

#[cfg(feature = "http")]
fn icap_wire_port(configured_protocol: &Protocol, configured_port: OptPort) -> OptPort {
    // Direct TLS uses an `icaps` configuration scheme, but ICAP request
    // targets always use `icap`. Preserve the ICAPS default explicitly so the
    // normalized request target cannot acquire ICAP's port 1344 instead.
    if configured_protocol == &Protocol::ICAPS && configured_port.as_u16().is_none() {
        OptPort::Set(Protocol::ICAPS_DEFAULT_PORT)
    } else {
        configured_port
    }
}

#[cfg(feature = "http")]
fn write_prepared_address(
    output: &mut impl OctetOutput,
    authority: AuthorityRef<'_>,
    port: OptPort,
) -> Result<(), EncodeError> {
    let mut output = FmtOctetOutput::new(output);
    authority
        .write_address_with_port(&mut output, port)
        .map_err(|fmt_error| {
            let encode_error = output.error();
            rama_core::telemetry::tracing::trace!(
                ?fmt_error,
                ?encode_error,
                "failed to format an ICAP service authority",
            );
            encode_error
        })
}

/// Encode an ICAP response line and header block into `dst`.
pub fn encode_response_head(
    method: MethodKind,
    line: ResponseLine<'_>,
    headers: &[Header<'_>],
    dst: &mut [u8],
) -> Result<usize, EncodeError> {
    validate_response_composition(
        method,
        line.status,
        headers.iter().copied(),
        InterimServiceTag::Required,
    )
    .map_err(|_error| EncodeError::InvalidInput)?;
    encode_response_head_fields(line, headers.iter().copied(), HeaderEncoding::Strict, dst)
}

#[cfg(feature = "std")]
pub(crate) fn encode_response_head_iter<'a, I>(
    method: MethodKind,
    line: ResponseLine<'_>,
    headers: I,
    dst: &mut [u8],
) -> Result<usize, EncodeError>
where
    I: Clone + Iterator<Item = Header<'a>>,
{
    validate_response_composition(
        method,
        line.status,
        headers.clone(),
        InterimServiceTag::Required,
    )
    .map_err(|_error| EncodeError::InvalidInput)?;
    encode_response_head_fields(line, headers, HeaderEncoding::Strict, dst)
}

/// Encode a previously parsed ICAP response head into `dst`.
pub fn encode_parsed_response_head(
    method: MethodKind,
    head: &ResponseHead<'_, '_>,
    dst: &mut [u8],
) -> Result<usize, EncodeError> {
    head.validate(method)
        .map_err(|_error| EncodeError::InvalidInput)?;
    encode_response_head_fields(
        head.line,
        head.headers(),
        HeaderEncoding::CanonicalizeUnquotedServiceTag,
        dst,
    )
}

fn encode_response_head_fields<'a>(
    line: ResponseLine<'_>,
    headers: impl IntoIterator<Item = Header<'a>>,
    header_encoding: HeaderEncoding,
    dst: &mut [u8],
) -> Result<usize, EncodeError> {
    let mut dst = Output::new(dst);
    dst.put(line.version.as_str().as_bytes())?;
    dst.put(b" ")?;
    put_status(line.status, &mut dst)?;
    dst.put(b" ")?;
    dst.put(line.reason)?;
    dst.put(b"\r\n")?;
    encode_headers(headers, header_encoding, &mut dst)?;
    Ok(dst.len())
}

fn parse_request_line(line: &[u8]) -> Result<RequestLine<'_>, ParseError> {
    let mut parts = line.split(|byte| *byte == b' ');
    let method = parts.next().ok_or(ParseError::InvalidStartLine)?;
    let uri = parts.next().ok_or(ParseError::InvalidStartLine)?;
    let version = parts.next().ok_or(ParseError::InvalidStartLine)?;
    if parts.next().is_some() || uri.is_empty() {
        return Err(ParseError::InvalidStartLine);
    }

    let method = Method::from_bytes(method)?;
    let uri = parse_icap_uri(uri)?;
    let version = parse_request_version(version)?;
    Ok(RequestLine {
        method,
        uri,
        version,
    })
}

fn parse_request_version(value: &[u8]) -> Result<Version, ParseError> {
    if let Ok(version) = Version::from_bytes(value) {
        return Ok(version);
    }
    let Some(value) = value.strip_prefix(b"ICAP/") else {
        return Err(ParseError::InvalidVersion);
    };
    let Some(dot) = value.iter().position(|byte| *byte == b'.') else {
        return Err(ParseError::InvalidVersion);
    };
    let (major, minor) = (&value[..dot], &value[dot + 1..]);
    if major.is_empty() || minor.is_empty() || !major.iter().chain(minor).all(u8::is_ascii_digit) {
        return Err(ParseError::InvalidVersion);
    }
    Err(ParseError::UnsupportedVersion)
}

fn parse_response_line(line: &[u8]) -> Result<ResponseLine<'_>, ParseError> {
    let Some(version_end) = line.iter().position(|byte| *byte == b' ') else {
        return Err(ParseError::InvalidStartLine);
    };
    let version = Version::from_bytes(&line[..version_end])?;
    let rest = &line[version_end + 1..];
    if rest.len() < 4 || rest[3] != b' ' {
        return Err(ParseError::InvalidStartLine);
    }
    let status = StatusCode::from_bytes(&rest[..3])?;
    let reason = &rest[4..];
    validate_reason(reason)?;
    Ok(ResponseLine {
        version,
        status,
        reason,
    })
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum HeaderBlockKind {
    Icap,
    Trailer,
}

fn parse_headers<'headers>(
    src: &[u8],
    mut offset: usize,
    storage: &'headers mut [HeaderSlot],
    config: HeadParserConfig,
    block_kind: HeaderBlockKind,
) -> Result<Option<(&'headers [HeaderSlot], usize)>, ParseError> {
    let mut count = 0;
    let mut value_start = 0;

    loop {
        let Some((line, line_len)) = take_line(&src[offset..])? else {
            return Ok(None);
        };
        if line.is_empty() {
            let headers = &storage[..count];
            if block_kind == HeaderBlockKind::Icap {
                validate_parsed_headers(src, headers, config)?;
            }
            return Ok(Some((headers, offset + line_len)));
        }

        if is_ows(line[0]) {
            if config.header_folding == HeaderFolding::Reject {
                return Err(ParseError::ObsoleteLineFolding);
            }
            if count == 0 || !valid_header_value(line) {
                return Err(ParseError::InvalidHeader);
            }
            let value_end = offset + trim_folded_line_end(line);
            let Some(range) = storage[count - 1].0.as_mut() else {
                return Err(ParseError::InvalidHeader);
            };
            let name_range = range.name().ok_or(ParseError::InvalidHeader)?;
            let name = core::str::from_utf8(&src[name_range])
                .map_err(|_utf8_error| ParseError::InvalidHeader)?;
            if block_kind == HeaderBlockKind::Icap && is_framing_header(name) {
                return Err(ParseError::InvalidHeader);
            }
            // Preserve the first line's start so folded values remain a
            // zero-copy span and are exposed only through normalized segments.
            range.value_start =
                u32::try_from(value_start).map_err(|_error| ParseError::HeadTooLarge)?;
            range.value_end =
                u32::try_from(value_end).map_err(|_error| ParseError::HeadTooLarge)?;
            range.folded = true;
            offset += line_len;
            continue;
        }

        let colon = line
            .iter()
            .position(|byte| *byte == b':')
            .ok_or(ParseError::InvalidHeader)?;
        let name = &line[..colon];
        if count == storage.len() || !is_http_token(name) {
            return Err(if count == storage.len() {
                ParseError::TooManyHeaders
            } else {
                ParseError::InvalidHeader
            });
        }
        core::str::from_utf8(name).map_err(|_utf8_error| ParseError::InvalidHeader)?;
        let value = &line[colon + 1..];
        if !valid_header_value(value) {
            return Err(ParseError::InvalidHeader);
        }
        let leading = value.iter().take_while(|byte| is_ows(**byte)).count();
        let value = &value[leading..];
        let value = trim_header_end(value);
        value_start = offset + colon + 1 + leading;
        let value_end = value_start + value.len();
        storage[count].0 = Some(HeaderRange::new(
            offset,
            offset + colon,
            value_start,
            value_end,
        )?);
        count += 1;
        offset += line_len;
    }
}

fn header_from_range(src: &[u8], range: HeaderRange) -> Option<Header<'_>> {
    let name = core::str::from_utf8(src.get(range.name()?)?).ok()?;
    let raw = src.get(range.value()?)?;
    let value = if range.folded {
        HeaderValue::folded(raw)
    } else {
        HeaderValue::contiguous(raw)
    };
    Some(Header { name, value })
}

fn take_line(src: &[u8]) -> Result<Option<(&[u8], usize)>, ParseError> {
    for (index, byte) in src.iter().copied().enumerate() {
        match byte {
            b'\n' => {
                if index == 0 || src[index - 1] != b'\r' {
                    return Err(ParseError::InvalidLineEnding);
                }
                return Ok(Some((&src[..index - 1], index + 1)));
            }
            b'\r' if src.get(index + 1).is_some_and(|byte| *byte != b'\n') => {
                return Err(ParseError::InvalidLineEnding);
            }
            _ => {}
        }
    }
    Ok(None)
}

fn parse_icap_uri(uri: &[u8]) -> Result<AbsoluteUriRef<'_>, ParseError> {
    let uri = AbsoluteUriRef::parse_strict(uri).map_err(|_uri_error| ParseError::InvalidUri)?;
    // ICAP requires an absolute service path. RFC 3507 otherwise uses the
    // complete RFC 2396 authority grammar, including userinfo and an empty
    // port (which ICAP resolves to its default port).
    if !uri.scheme().eq_ignore_ascii_case(Protocol::ICAP_SCHEME)
        || uri.host().is_none_or(str::is_empty)
        || !uri.path_str().starts_with('/')
        || uri.fragment().is_some()
    {
        return Err(ParseError::InvalidUri);
    }
    Ok(uri)
}

#[cfg(feature = "http")]
pub(crate) fn validate_icap_uri(uri: &Uri) -> Result<(), ParseError> {
    if uri.scheme().is_none_or(|scheme| !scheme.is_icap())
        || uri.host().is_none_or(|host| host.is_empty())
        || !uri
            .path()
            .is_some_and(|path| path.as_encoded_str().starts_with('/'))
        || uri.fragment().is_some()
    {
        return Err(ParseError::InvalidUri);
    }
    Ok(())
}

fn validate_reason(reason: &[u8]) -> Result<(), ParseError> {
    if reason.iter().copied().all(is_field_value_byte) {
        Ok(())
    } else {
        Err(ParseError::InvalidReason)
    }
}

fn valid_header_value(value: &[u8]) -> bool {
    value.iter().copied().all(is_field_value_byte)
}

fn has_surrounding_whitespace(value: &[u8]) -> bool {
    value.first().is_some_and(|byte| is_ows(*byte))
        || value.last().is_some_and(|byte| is_ows(*byte))
}

fn is_framing_header(name: &str) -> bool {
    name.eq_ignore_ascii_case(header::ENCAPSULATED) || name.eq_ignore_ascii_case(header::PREVIEW)
}

fn validate_known_header(
    name: &str,
    value: HeaderValue<'_>,
    service_tag_syntax: ServiceTagSyntax,
) -> Result<(), InvalidHeader> {
    if name.eq_ignore_ascii_case(header::PREVIEW) {
        Preview::from_bytes(value.as_bytes().ok_or(InvalidHeader)?)
            .map(drop)
            .map_err(|_error| InvalidHeader)
    } else if name.eq_ignore_ascii_case(header::ENCAPSULATED) {
        parse_encapsulated(value.as_bytes().ok_or(InvalidHeader)?)
            .map(drop)
            .map_err(|_error| InvalidHeader)
    } else if name.eq_ignore_ascii_case(header::ISTAG) {
        if valid_istag(value.as_bytes().ok_or(InvalidHeader)?, service_tag_syntax) {
            Ok(())
        } else {
            Err(InvalidHeader)
        }
    } else if name.eq_ignore_ascii_case(header::METHODS) {
        if valid_methods(value) {
            Ok(())
        } else {
            Err(InvalidHeader)
        }
    } else {
        Ok(())
    }
}

fn valid_istag(value: &[u8], syntax: ServiceTagSyntax) -> bool {
    let Some(value) = value
        .strip_prefix(b"\"")
        .and_then(|value| value.strip_suffix(b"\""))
    else {
        return syntax == ServiceTagSyntax::AllowUnquotedToken
            && value.len() <= 32
            && is_http_token(value);
    };
    let mut escaped = false;
    let mut decoded_len = 0;
    for byte in value.iter().copied() {
        if escaped {
            if !is_field_value_byte(byte) {
                return false;
            }
            escaped = false;
        } else {
            match byte {
                b'\\' => {
                    escaped = true;
                    continue;
                }
                b'"' => return false,
                _ if is_field_value_byte(byte) => {}
                _ => return false,
            }
        }
        decoded_len += 1;
        if decoded_len > 32 {
            return false;
        }
    }
    !escaped
}

fn valid_methods(value: HeaderValue<'_>) -> bool {
    #[derive(Clone, Copy)]
    enum State {
        Before,
        In,
        After,
    }

    fn valid_completed_method(len: usize, is_options: bool) -> bool {
        len != 0 && !(len == b"OPTIONS".len() && is_options)
    }

    let mut state = State::Before;
    let mut method_len = 0;
    let mut is_options = true;

    for byte in NormalizedHeaderValueBytes::new(value) {
        match state {
            State::Before | State::After if is_ows(byte) => {}
            State::Before if is_http_tchar(byte) => {
                method_len = 1;
                is_options = b"OPTIONS".first() == Some(&byte);
                state = State::In;
            }
            State::In if is_http_tchar(byte) => {
                is_options &= b"OPTIONS".get(method_len) == Some(&byte);
                method_len += 1;
            }
            State::In if is_ows(byte) => {
                if !valid_completed_method(method_len, is_options) {
                    return false;
                }
                state = State::After;
            }
            State::In if byte == b',' => {
                if !valid_completed_method(method_len, is_options) {
                    return false;
                }
                method_len = 0;
                is_options = true;
                state = State::Before;
            }
            State::After if byte == b',' => {
                method_len = 0;
                is_options = true;
                state = State::Before;
            }
            _ => return false,
        }
    }

    match state {
        State::Before => false,
        State::In => valid_completed_method(method_len, is_options),
        State::After => true,
    }
}

fn validate_parsed_headers(
    src: &[u8],
    headers: &[HeaderSlot],
    config: HeadParserConfig,
) -> Result<(), ParseError> {
    let mut validation =
        HeaderValidation::new(config.service_tag_syntax, config.composition_validation);
    for slot in headers {
        let range = slot.0.ok_or(ParseError::InvalidHeader)?;
        let header = header_from_range(src, range).ok_or(ParseError::InvalidHeader)?;
        validation
            .validate(header)
            .map_err(|_error| ParseError::InvalidHeader)?;
    }
    Ok(())
}

fn validate_response_composition_compatible<'a>(
    method: MethodKind,
    status: StatusCode,
    headers: impl IntoIterator<Item = Header<'a>>,
) -> Result<(), InvalidComposition> {
    if status == StatusCode::PARTIAL_CONTENT
        && !matches!(method, MethodKind::Reqmod | MethodKind::Respmod)
    {
        return Err(InvalidComposition);
    }
    let mut encapsulated = None;
    for header in headers {
        if header.name.eq_ignore_ascii_case(header::TRANSFER_ENCODING) {
            return Err(InvalidComposition);
        }
        if header.name.eq_ignore_ascii_case(header::ENCAPSULATED) {
            if encapsulated.is_some() {
                return Err(InvalidComposition);
            }
            let value = header.value.as_bytes().ok_or(InvalidComposition)?;
            encapsulated = Some(parse_encapsulated(value).map_err(|_error| InvalidComposition)?);
        }
    }
    let Some(encapsulated) = encapsulated else {
        return Ok(());
    };
    if !has_message_body(encapsulated) {
        return Ok(());
    }
    let compatible_created =
        status == StatusCode::CREATED && matches!(method, MethodKind::Reqmod | MethodKind::Respmod);
    if !matches!(status, StatusCode::OK | StatusCode::PARTIAL_CONTENT) && !compatible_created {
        return Err(InvalidComposition);
    }
    let context = match method {
        MethodKind::Reqmod => EncapsulatedContext::ReqmodResponse,
        MethodKind::Respmod => EncapsulatedContext::RespmodResponse,
        MethodKind::Options => EncapsulatedContext::OptionsResponse,
        MethodKind::Extension => return Err(InvalidComposition),
    };
    encapsulated
        .validate(context)
        .map_err(|_error| InvalidComposition)
}

fn validate_request_composition<'a>(
    line: RequestLineSource<'_>,
    headers: impl IntoIterator<Item = Header<'a>>,
) -> Result<(), InvalidComposition> {
    let method = line.method();
    let mut encapsulated = None;
    let mut host = None;
    let mut saw_host = false;
    let mut saw_preview = false;
    for header in headers {
        if header.name.eq_ignore_ascii_case(header::TRANSFER_ENCODING) {
            return Err(InvalidComposition);
        }
        if header.name.eq_ignore_ascii_case(header::HOST) {
            if line.has_prepared_host() {
                return Err(InvalidComposition);
            }
            if core::mem::replace(&mut saw_host, true) {
                return Err(InvalidComposition);
            }
            host = header.value.as_bytes();
        } else if header.name.eq_ignore_ascii_case(header::PREVIEW) {
            if !matches!(method.kind(), MethodKind::Reqmod | MethodKind::Respmod)
                || core::mem::replace(&mut saw_preview, true)
                || header
                    .value
                    .as_bytes()
                    .and_then(|value| Preview::from_bytes(value).ok())
                    .is_none()
            {
                return Err(InvalidComposition);
            }
        } else if header.name.eq_ignore_ascii_case(header::ENCAPSULATED) {
            let value = header.value.as_bytes().ok_or(InvalidComposition)?;
            encapsulated = Some(parse_encapsulated(value).map_err(|_error| InvalidComposition)?);
        }
    }
    if !line.has_prepared_host() && !host.is_some_and(|host| line.authority_matches_host(host)) {
        return Err(InvalidComposition);
    }
    let Some(encapsulated) = encapsulated else {
        return if matches!(method.kind(), MethodKind::Options | MethodKind::Extension) {
            Ok(())
        } else {
            Err(InvalidComposition)
        };
    };
    let context = match method.kind() {
        MethodKind::Reqmod => EncapsulatedContext::ReqmodRequest,
        MethodKind::Respmod => EncapsulatedContext::RespmodRequest,
        MethodKind::Options => EncapsulatedContext::OptionsRequest,
        MethodKind::Extension => {
            if has_message_body(encapsulated) {
                return Err(InvalidComposition);
            }
            return Ok(());
        }
    };
    encapsulated
        .validate(context)
        .map_err(|_error| InvalidComposition)
}

fn validate_response_composition<'a>(
    method: MethodKind,
    status: StatusCode,
    headers: impl IntoIterator<Item = Header<'a>>,
    interim_service_tag: InterimServiceTag,
) -> Result<(), InvalidComposition> {
    if status == StatusCode::PARTIAL_CONTENT
        && !matches!(method, MethodKind::Reqmod | MethodKind::Respmod)
    {
        return Err(InvalidComposition);
    }
    let mut encapsulated = None;
    let mut saw_istag = false;
    let mut saw_methods = false;
    let mut saw_preview = false;
    let mut saw_transfer = false;
    let mut saw_allow_trailers = false;
    let mut saw_trailer_promise = false;
    let mut transfer_wildcards = 0_usize;
    for header in headers {
        if header.name.eq_ignore_ascii_case(header::TRANSFER_ENCODING) {
            return Err(InvalidComposition);
        }
        if header.name.eq_ignore_ascii_case(header::ISTAG) {
            saw_istag = true;
        } else if header.name.eq_ignore_ascii_case(header::METHODS) {
            saw_methods = true;
        } else if header.name.eq_ignore_ascii_case(header::PREVIEW) {
            saw_preview = true;
        } else if is_transfer_header(header.name) {
            saw_transfer = true;
            transfer_wildcards = transfer_wildcards
                .checked_add(transfer_wildcard_count(header.value))
                .ok_or(InvalidComposition)?;
        } else if header.name.eq_ignore_ascii_case(header::ALLOW) {
            saw_allow_trailers |= header_value_has_token(header.value, b"trailers");
        } else if header.name.eq_ignore_ascii_case(header::TRAILER) {
            if !valid_trailer_name_list(header.value) {
                return Err(InvalidComposition);
            }
            saw_trailer_promise = true;
        } else if header.name.eq_ignore_ascii_case(header::ENCAPSULATED) {
            let value = header.value.as_bytes().ok_or(InvalidComposition)?;
            encapsulated = Some(parse_encapsulated(value).map_err(|_error| InvalidComposition)?);
        }
    }
    let may_omit_istag =
        status == StatusCode::CONTINUE && interim_service_tag == InterimServiceTag::AllowMissing;
    if !saw_istag && !may_omit_istag {
        return Err(InvalidComposition);
    }
    let successful_options = method == MethodKind::Options && status == StatusCode::OK;
    if saw_preview && !successful_options {
        return Err(InvalidComposition);
    }
    if saw_transfer && (!successful_options || transfer_wildcards != 1) {
        return Err(InvalidComposition);
    }
    if successful_options && (!saw_methods || encapsulated.is_none()) {
        return Err(InvalidComposition);
    }
    if saw_trailer_promise
        && (!saw_allow_trailers
            || !matches!(method, MethodKind::Reqmod | MethodKind::Respmod)
            || matches!(
                status,
                StatusCode::CONTINUE | StatusCode::NO_MODIFICATION_NEEDED
            )
            || encapsulated.is_none_or(|value| !has_message_body(value)))
    {
        return Err(InvalidComposition);
    }
    let Some(encapsulated) = encapsulated else {
        return Ok(());
    };
    if !has_message_body(encapsulated) {
        return Ok(());
    }
    // RFC 3507 erratum e1 permits bodies only when recipient support is
    // known. The strict codec recognizes that support for 200 and 206 only.
    if !matches!(status, StatusCode::OK | StatusCode::PARTIAL_CONTENT) {
        return Err(InvalidComposition);
    }
    let context = match method {
        MethodKind::Reqmod => EncapsulatedContext::ReqmodResponse,
        MethodKind::Respmod => EncapsulatedContext::RespmodResponse,
        MethodKind::Options => EncapsulatedContext::OptionsResponse,
        MethodKind::Extension => return Err(InvalidComposition),
    };
    encapsulated
        .validate(context)
        .map_err(|_error| InvalidComposition)
}

fn valid_trailer_name_list(value: HeaderValue<'_>) -> bool {
    let mut saw_name = false;
    let mut in_name = false;
    let mut after_name = false;
    for byte in NormalizedHeaderValueBytes::new(value) {
        match byte {
            byte if is_http_tchar(byte) && !after_name => {
                in_name = true;
                saw_name = true;
            }
            b' ' | b'\t' if in_name => {
                in_name = false;
                after_name = true;
            }
            b' ' | b'\t' => {}
            b',' if in_name || after_name => {
                in_name = false;
                after_name = false;
            }
            _ => return false,
        }
    }
    saw_name && (in_name || after_name)
}

fn header_value_has_token(value: HeaderValue<'_>, expected: &[u8]) -> bool {
    value.segments().any(|segment| {
        comma_separated_items(segment).any(|token| token.eq_ignore_ascii_case(expected))
    })
}

fn authority_matches_host(authority: AuthorityRef<'_>, host: &[u8]) -> bool {
    let Ok(host) = AuthorityRef::parse_strict(host) else {
        return false;
    };
    host.userinfo().is_none()
        && authority.host() == host.host()
        && authority.port_u16().unwrap_or(Protocol::ICAP_DEFAULT_PORT)
            == host.port_u16().unwrap_or(Protocol::ICAP_DEFAULT_PORT)
}

fn is_transfer_header(name: &str) -> bool {
    name.eq_ignore_ascii_case(header::TRANSFER_PREVIEW)
        || name.eq_ignore_ascii_case(header::TRANSFER_IGNORE)
        || name.eq_ignore_ascii_case(header::TRANSFER_COMPLETE)
}

fn transfer_wildcard_count(value: HeaderValue<'_>) -> usize {
    #[derive(Clone, Copy, Eq, PartialEq)]
    enum Item {
        LeadingWhitespace,
        Wildcard,
        Other,
    }

    let mut count = 0;
    let mut item = Item::LeadingWhitespace;
    for byte in NormalizedHeaderValueBytes::new(value) {
        match byte {
            b',' => {
                count += usize::from(item == Item::Wildcard);
                item = Item::LeadingWhitespace;
            }
            b'*' if item == Item::LeadingWhitespace => item = Item::Wildcard,
            byte if is_ows(byte) && matches!(item, Item::LeadingWhitespace | Item::Wildcard) => {}
            _ => item = Item::Other,
        }
    }
    count + usize::from(item == Item::Wildcard)
}

fn has_message_body(encapsulated: Encapsulated<'_>) -> bool {
    let mut sections = encapsulated.iter();
    !matches!(
        (sections.next(), sections.next()),
        (Some(section), None)
            if section.kind() == crate::proto::EncapsulatedKind::NullBody
                && section.offset() == 0
    )
}

struct HeaderValidation {
    service_tag_syntax: ServiceTagSyntax,
    composition_validation: CompositionValidation,
    saw_preview: bool,
    saw_encapsulated: bool,
    saw_istag: bool,
}

impl HeaderValidation {
    const fn new(
        service_tag_syntax: ServiceTagSyntax,
        composition_validation: CompositionValidation,
    ) -> Self {
        Self {
            service_tag_syntax,
            composition_validation,
            saw_preview: false,
            saw_encapsulated: false,
            saw_istag: false,
        }
    }

    fn validate(&mut self, header: Header<'_>) -> Result<(), InvalidHeader> {
        if !is_http_token(header.name.as_bytes()) {
            return Err(InvalidHeader);
        }
        let compatible = self.composition_validation == CompositionValidation::Compatible;
        if !compatible || header.name.eq_ignore_ascii_case(header::ENCAPSULATED) {
            validate_known_header(header.name, header.value, self.service_tag_syntax)?;
        }
        let seen = if header.name.eq_ignore_ascii_case(header::PREVIEW) {
            if compatible {
                return Ok(());
            }
            &mut self.saw_preview
        } else if header.name.eq_ignore_ascii_case(header::ENCAPSULATED) {
            &mut self.saw_encapsulated
        } else if header.name.eq_ignore_ascii_case(header::ISTAG) {
            if compatible {
                return Ok(());
            }
            &mut self.saw_istag
        } else {
            return Ok(());
        };
        if core::mem::replace(seen, true) {
            Err(InvalidHeader)
        } else {
            Ok(())
        }
    }
}

impl Default for HeaderValidation {
    fn default() -> Self {
        Self::new(ServiceTagSyntax::Quoted, CompositionValidation::Strict)
    }
}

fn trim_header_end(mut value: &[u8]) -> &[u8] {
    while value.last().is_some_and(|byte| is_ows(*byte)) {
        value = &value[..value.len() - 1];
    }
    value
}

fn trim_folded_line_end(line: &[u8]) -> usize {
    let end = trim_header_end(line).len();
    end.max(1)
}

#[derive(Clone, Copy)]
enum HeaderEncoding {
    Strict,
    CanonicalizeUnquotedServiceTag,
}

fn encode_headers<'a>(
    headers: impl IntoIterator<Item = Header<'a>>,
    encoding: HeaderEncoding,
    dst: &mut Output<'_>,
) -> Result<(), EncodeError> {
    let syntax = match encoding {
        HeaderEncoding::Strict => ServiceTagSyntax::Quoted,
        HeaderEncoding::CanonicalizeUnquotedServiceTag => ServiceTagSyntax::AllowUnquotedToken,
    };
    let mut validation = HeaderValidation::new(syntax, CompositionValidation::Strict);
    for header in headers {
        validation
            .validate(header)
            .map_err(|_error| EncodeError::InvalidInput)?;
        dst.put(header.name.as_bytes())?;
        dst.put(b": ")?;
        let canonicalize_istag = matches!(encoding, HeaderEncoding::CanonicalizeUnquotedServiceTag)
            && header.name.eq_ignore_ascii_case(header::ISTAG)
            && header.value.as_bytes().is_some_and(|value| {
                valid_istag(value, syntax) && !valid_istag(value, ServiceTagSyntax::Quoted)
            });
        if canonicalize_istag {
            dst.put(b"\"")?;
        }
        put_header_value(header.value, dst)?;
        if canonicalize_istag {
            dst.put(b"\"")?;
        }
        dst.put(b"\r\n")?;
    }
    dst.put(b"\r\n")
}

fn put_header_value(value: HeaderValue<'_>, dst: &mut Output<'_>) -> Result<(), EncodeError> {
    let mut wrote_segment = false;
    for segment in value.segments() {
        if wrote_segment {
            dst.put(b" ")?;
        }
        dst.put(segment)?;
        wrote_segment = true;
    }
    Ok(())
}

fn put_status(status: StatusCode, dst: &mut Output<'_>) -> Result<(), EncodeError> {
    let status = status.as_u16();
    let bytes = [
        b'0' + u8::try_from(status / 100).map_err(|_conversion_error| EncodeError::InvalidInput)?,
        b'0' + u8::try_from((status / 10) % 10)
            .map_err(|_conversion_error| EncodeError::InvalidInput)?,
        b'0' + u8::try_from(status % 10).map_err(|_conversion_error| EncodeError::InvalidInput)?,
    ];
    dst.put(&bytes)
}

#[cfg(feature = "http")]
trait OctetOutput {
    fn put(&mut self, value: &[u8]) -> Result<(), EncodeError>;
}

#[cfg(feature = "http")]
struct EncodedLen {
    len: usize,
}

#[cfg(feature = "http")]
impl EncodedLen {
    const fn new() -> Self {
        Self { len: 0 }
    }

    const fn len(&self) -> usize {
        self.len
    }
}

#[cfg(feature = "http")]
impl OctetOutput for EncodedLen {
    fn put(&mut self, value: &[u8]) -> Result<(), EncodeError> {
        self.len = self
            .len
            .checked_add(value.len())
            // Overflow describes impossible-to-represent input, not a full
            // caller-provided output buffer.
            .ok_or(EncodeError::InvalidInput)?;
        Ok(())
    }
}

#[cfg(feature = "http")]
struct FmtOctetOutput<'a, O> {
    output: &'a mut O,
    error: Option<EncodeError>,
}

#[cfg(feature = "http")]
impl<'a, O> FmtOctetOutput<'a, O> {
    const fn new(output: &'a mut O) -> Self {
        Self {
            output,
            error: None,
        }
    }

    const fn error(&self) -> EncodeError {
        match self.error {
            Some(error) => error,
            None => EncodeError::InvalidInput,
        }
    }
}

#[cfg(feature = "http")]
impl<O: OctetOutput> fmt::Write for FmtOctetOutput<'_, O> {
    fn write_str(&mut self, value: &str) -> fmt::Result {
        self.output.put(value.as_bytes()).map_err(|error| {
            self.error = Some(error);
            fmt::Error
        })
    }
}

pub(super) struct Output<'a> {
    dst: &'a mut [u8],
    offset: usize,
}

#[cfg(feature = "http")]
impl OctetOutput for Output<'_> {
    fn put(&mut self, value: &[u8]) -> Result<(), EncodeError> {
        Self::put(self, value)
    }
}

impl<'a> Output<'a> {
    pub(super) const fn new(dst: &'a mut [u8]) -> Self {
        Self { dst, offset: 0 }
    }

    pub(super) fn put(&mut self, value: &[u8]) -> Result<(), EncodeError> {
        let end = self
            .offset
            .checked_add(value.len())
            .ok_or(EncodeError::BufferTooSmall)?;
        let target = self
            .dst
            .get_mut(self.offset..end)
            .ok_or(EncodeError::BufferTooSmall)?;
        target.copy_from_slice(value);
        self.offset = end;
        Ok(())
    }

    pub(super) const fn len(&self) -> usize {
        self.offset
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::assert_matches;

    fn request_result(src: &[u8]) -> Result<ParseStatus<()>, ParseError> {
        let mut headers = [HeaderSlot::EMPTY; DEFAULT_MAX_HEADERS];
        parse_request_head(src, &mut headers).map(|status| match status {
            ParseStatus::Partial => ParseStatus::Partial,
            ParseStatus::Complete(_, consumed) => ParseStatus::Complete((), consumed),
        })
    }

    fn response_result(src: &[u8]) -> Result<ParseStatus<()>, ParseError> {
        let mut headers = [HeaderSlot::EMPTY; DEFAULT_MAX_HEADERS];
        parse_response_head(MethodKind::Respmod, src, &mut headers).map(|status| match status {
            ParseStatus::Partial => ParseStatus::Partial,
            ParseStatus::Complete(_, consumed) => ParseStatus::Complete((), consumed),
        })
    }

    fn request_config_result(
        src: &[u8],
        config: HeadParserConfig,
    ) -> Result<ParseStatus<()>, ParseError> {
        let mut headers = [HeaderSlot::EMPTY; DEFAULT_MAX_HEADERS];
        parse_request_head_with_config(src, &mut headers, config).map(|status| match status {
            ParseStatus::Partial => ParseStatus::Partial,
            ParseStatus::Complete(_, consumed) => ParseStatus::Complete((), consumed),
        })
    }

    fn response_config_result(
        src: &[u8],
        config: HeadParserConfig,
    ) -> Result<ParseStatus<()>, ParseError> {
        let mut headers = [HeaderSlot::EMPTY; DEFAULT_MAX_HEADERS];
        parse_response_head_with_config(MethodKind::Respmod, src, &mut headers, config).map(
            |status| match status {
                ParseStatus::Partial => ParseStatus::Partial,
                ParseStatus::Complete(_, consumed) => ParseStatus::Complete((), consumed),
            },
        )
    }

    #[cfg(feature = "http")]
    #[test]
    fn prepared_uri_counts_encoded_userinfo_bytes() {
        let uri = Uri::parse("icaps://jöhn:p ass@icap.test/scan").unwrap();
        let expected = b"icap://j%C3%B6hn:p%20ass@icap.test:11344/scan";
        let len = encoded_prepared_uri_len(&uri).unwrap();
        assert_eq!(len, expected.len());
        let mut bytes = vec![0; len];
        let mut output = Output::new(&mut bytes);
        write_prepared_uri(&uri, &mut output).unwrap();
        assert_eq!(output.len(), len);
        assert_eq!(bytes, expected);
    }

    #[test]
    fn parses_request_head_without_copying_fields() {
        let src = b"REQMOD icap://icap.test/scan ICAP/1.0\r\n\
            Host: icap.test\r\n\
            Preview: 128\r\n\
            Encapsulated: req-body=0\r\n\r\nbody";
        let mut headers = [HeaderSlot::EMPTY; DEFAULT_MAX_HEADERS];
        let ParseStatus::Complete(head, consumed) = parse_request_head(src, &mut headers).unwrap()
        else {
            panic!("complete request expected");
        };
        assert_eq!(head.line().method(), Method::Reqmod);
        let uri = head.line().uri();
        assert_eq!(uri.as_str(), "icap://icap.test/scan");
        assert_eq!(uri.scheme(), Protocol::ICAP_SCHEME);
        assert_eq!(uri.host(), Some("icap.test"));
        assert_eq!(uri.path_str(), "/scan");
        assert_eq!(
            head.header("preview").and_then(HeaderValue::as_bytes),
            Some(b"128".as_slice())
        );
        assert_eq!(head.preview().map(Preview::as_u64), Some(128));
        assert_eq!(
            head.encapsulated()
                .and_then(|value| value.offset(crate::proto::EncapsulatedKind::RequestBody)),
            Some(0)
        );
        assert_eq!(&src[consumed..], b"body");
        let value = head.headers().next().unwrap().value().as_bytes().unwrap();
        let offset = value.as_ptr() as usize - src.as_ptr() as usize;
        assert_eq!(&src[offset..offset + value.len()], b"icap.test");
    }

    #[test]
    fn incrementally_parses_head() {
        let src = b"OPTIONS icap://icap.test/ ICAP/1.0\r\n";
        assert_eq!(request_result(src), Ok(ParseStatus::Partial));
    }

    #[test]
    fn enforces_encoded_head_bounds_incrementally() {
        assert_eq!(DEFAULT_MAX_HEAD_BYTES, 65_536);
        let src = b"OPTIONS icap://icap.test/ ICAP/1.0\r\n\
            Host: icap.test\r\n\r\n";
        let exact = HeadParserConfig::new().with_max_bytes(src.len());
        assert_eq!(
            request_config_result(src, exact),
            Ok(ParseStatus::Complete((), src.len()))
        );

        let with_body = [src.as_slice(), b"body"].concat();
        assert_eq!(
            request_config_result(&with_body, exact),
            Ok(ParseStatus::Complete((), src.len()))
        );

        let one_short = exact.with_max_bytes(src.len() - 1);
        assert_eq!(
            request_config_result(src, one_short),
            Err(ParseError::HeadTooLarge)
        );

        let mut unterminated = b"OPTIONS ".to_vec();
        let limit = unterminated.len();
        let config = HeadParserConfig::new().with_max_bytes(limit);
        assert_eq!(
            request_config_result(&unterminated, config),
            Ok(ParseStatus::Partial)
        );
        unterminated.push(b'x');
        assert_eq!(
            request_config_result(&unterminated, config),
            Err(ParseError::HeadTooLarge)
        );
        assert_eq!(config.max_bytes(), limit);
        assert_eq!(config.header_folding(), HeaderFolding::Reject);
        assert_eq!(
            CompositionValidation::default(),
            CompositionValidation::Strict
        );
        assert_eq!(
            config.composition_validation(),
            CompositionValidation::Strict
        );
        assert_eq!(config.service_tag_syntax(), ServiceTagSyntax::Quoted);
        assert_eq!(config.interim_service_tag(), InterimServiceTag::Required);
    }

    #[test]
    fn line_folding_is_explicit_and_reencodes_safely() {
        let src = b"OPTIONS icap://icap.test/ ICAP/1.0\r\n\
            Host: icap.test\r\n\
            X-Test: first\r\n second\r\n\tthird  \r\n\r\n";
        assert_eq!(request_result(src), Err(ParseError::ObsoleteLineFolding));

        let config = HeadParserConfig::new().with_header_folding(HeaderFolding::Allow);
        let mut headers = [HeaderSlot::EMPTY; DEFAULT_MAX_HEADERS];
        let ParseStatus::Complete(head, consumed) =
            parse_request_head_with_config(src, &mut headers, config).unwrap()
        else {
            panic!("complete request expected");
        };
        assert_eq!(consumed, src.len());
        assert_eq!(config.header_folding(), HeaderFolding::Allow);
        let value = head.header("x-test").unwrap();
        assert!(value.as_bytes().is_none());
        assert_eq!(
            value.segments().collect::<std::vec::Vec<_>>(),
            [
                b"first".as_slice(),
                b"second".as_slice(),
                b"third".as_slice()
            ]
        );

        let mut encoded = [0; 128];
        let len = encode_parsed_request_head(&head, &mut encoded).unwrap();
        assert_eq!(
            &encoded[..len],
            b"OPTIONS icap://icap.test/ ICAP/1.0\r\n\
              Host: icap.test\r\n\
              X-Test: first second third\r\n\r\n"
        );
        let mut reparsed_headers = [HeaderSlot::EMPTY; DEFAULT_MAX_HEADERS];
        let ParseStatus::Complete(reparsed, reparsed_len) =
            parse_request_head(&encoded[..len], &mut reparsed_headers).unwrap()
        else {
            panic!("canonical request expected");
        };
        assert_eq!(reparsed_len, len);
        assert_eq!(
            reparsed.header("x-test").and_then(HeaderValue::as_bytes),
            Some(b"first second third".as_slice())
        );

        for malformed in [
            b"OPTIONS icap://icap.test/ ICAP/1.0\r\n leading\r\n\r\n".as_slice(),
            b"OPTIONS icap://icap.test/ ICAP/1.0\r\nX: good\r\n \0bad\r\n\r\n".as_slice(),
        ] {
            assert_eq!(
                request_config_result(malformed, config),
                Err(ParseError::InvalidHeader)
            );
        }

        let trailing_fold = b"OPTIONS icap://icap.test/ ICAP/1.0\r\n\
            Host: icap.test\r\n\
            X-Test: value\r\n \r\n\r\n";
        let mut trailing_headers = [HeaderSlot::EMPTY; DEFAULT_MAX_HEADERS];
        let ParseStatus::Complete(head, _) =
            parse_request_head_with_config(trailing_fold, &mut trailing_headers, config).unwrap()
        else {
            panic!("complete request expected");
        };
        let len = encode_parsed_request_head(&head, &mut encoded).unwrap();
        assert_eq!(
            &encoded[..len],
            b"OPTIONS icap://icap.test/ ICAP/1.0\r\n\
              Host: icap.test\r\nX-Test: value\r\n\r\n"
        );
    }

    #[test]
    fn compatible_folding_rejects_ambiguous_host() {
        let config = HeadParserConfig::compatible();
        for wire in [
            b"OPTIONS icap://icap.test/service ICAP/1.0\r\n\
              Host: icap.test\r\n folded\r\n\r\n"
                .as_slice(),
            b"OPTIONS icap://icap.test/service ICAP/1.0\r\n\
              Host: wrong.test\r\n folded\r\n\
              Host: icap.test\r\n\r\n"
                .as_slice(),
            b"OPTIONS icap://icap.test/service ICAP/1.0\r\n\
              Host: icap.test\r\n\
              Host: icap.test\r\n\r\n"
                .as_slice(),
        ] {
            assert_eq!(
                request_config_result(wire, config),
                Err(ParseError::InvalidComposition),
                "accepted ambiguous Host: {wire:?}",
            );
        }

        let wire = b"OPTIONS icap://icap.test/service ICAP/1.0\r\n\
            Host: icap.test\r\n\
            X-Test: first\r\n second\r\n\r\n";
        let mut headers = [HeaderSlot::EMPTY; 4];
        let ParseStatus::Complete(head, consumed) =
            parse_request_head_with_config(wire, &mut headers, config).unwrap()
        else {
            panic!("complete compatible request expected");
        };
        assert_eq!(consumed, wire.len());

        let mut encoded = [0; 160];
        let len = encode_parsed_request_head(&head, &mut encoded).unwrap();
        let mut reparsed_headers = [HeaderSlot::EMPTY; 4];
        let ParseStatus::Complete(_, reparsed_len) =
            parse_request_head(&encoded[..len], &mut reparsed_headers).unwrap()
        else {
            panic!("canonical request expected");
        };
        assert_eq!(reparsed_len, len);
    }

    #[test]
    fn folding_normalization_handles_empty_initial_values() {
        let config = HeadParserConfig::new().with_header_folding(HeaderFolding::Allow);
        let cases: &[(&[u8], &[u8])] = &[
            (
                b"OPTIONS icap://icap.test/ ICAP/1.0\r\nHost: icap.test\r\nX:\r\n text\r\n\r\n",
                b"OPTIONS icap://icap.test/ ICAP/1.0\r\nHost: icap.test\r\nX: text\r\n\r\n",
            ),
            (
                b"OPTIONS icap://icap.test/ ICAP/1.0\r\nHost: icap.test\r\nX:\r\n \t \r\n\r\n",
                b"OPTIONS icap://icap.test/ ICAP/1.0\r\nHost: icap.test\r\nX: \r\n\r\n",
            ),
        ];
        for (wire, expected) in cases {
            let mut headers = [HeaderSlot::EMPTY; 4];
            let ParseStatus::Complete(head, _) =
                parse_request_head_with_config(wire, &mut headers, config).unwrap()
            else {
                panic!("complete request expected");
            };
            let mut encoded = [0; 128];
            let len = encode_parsed_request_head(&head, &mut encoded).unwrap();
            assert_eq!(&encoded[..len], *expected);
        }

        let responses: &[(&[u8], &[u8])] = &[
            (
                b"ICAP/1.0 200 OK\r\nISTag: \"rama\"\r\nX:\r\n text\r\n\r\n",
                b"ICAP/1.0 200 OK\r\nISTag: \"rama\"\r\nX: text\r\n\r\n",
            ),
            (
                b"ICAP/1.0 200 OK\r\nISTag: \"rama\"\r\nX:\r\n \t \r\n\r\n",
                b"ICAP/1.0 200 OK\r\nISTag: \"rama\"\r\nX: \r\n\r\n",
            ),
        ];
        for (wire, expected) in responses {
            let mut headers = [HeaderSlot::EMPTY; 4];
            let ParseStatus::Complete(head, _) =
                parse_response_head_with_config(MethodKind::Respmod, wire, &mut headers, config)
                    .unwrap()
            else {
                panic!("complete response expected");
            };
            let mut encoded = [0; 64];
            let len =
                encode_parsed_response_head(MethodKind::Respmod, &head, &mut encoded).unwrap();
            assert_eq!(&encoded[..len], *expected);
        }
    }

    #[test]
    fn validates_framing_headers_and_request_composition() {
        assert_eq!(
            Header::new("X-Test", b"opaque value")
                .unwrap()
                .value()
                .as_bytes(),
            Some(b"opaque value".as_slice())
        );
        for value in [
            b" leading".as_slice(),
            b"trailing\t".as_slice(),
            b"embedded\r\nline".as_slice(),
            b"control\0byte".as_slice(),
        ] {
            assert_eq!(Header::new("X-Test", value), Err(InvalidHeader));
        }
        assert_eq!(Header::new("Preview", b"-1"), Err(InvalidHeader));
        assert_eq!(
            Header::new("Encapsulated", b"req-hdr=0, null-body=0"),
            Err(InvalidHeader)
        );

        for wire in [
            b"OPTIONS icap://icap.test/ ICAP/1.0\r\n\r\n".as_slice(),
            b"OPTIONS icap://icap.test/ ICAP/1.0\r\nHost: icap.test\r\nHost: icap.test\r\n\r\n"
                .as_slice(),
            b"OPTIONS icap://icap.test/ ICAP/1.0\r\nHost: other.test\r\n\r\n".as_slice(),
            b"OPTIONS icap://icap.test/ ICAP/1.0\r\nHost: icap.test\r\nTransfer-Encoding: chunked\r\n\r\n"
                .as_slice(),
        ] {
            assert_eq!(request_result(wire), Err(ParseError::InvalidComposition));
        }
        let transfer = Header::new(header::TRANSFER_ENCODING, b"chunked").unwrap();
        let options = RequestLine::new(Method::Options, "icap://icap.test/").unwrap();
        assert_eq!(
            encode_request_head(
                options,
                &[Header::new(header::HOST, b"icap.test").unwrap(), transfer],
                &mut [0; 128],
            ),
            Err(EncodeError::InvalidInput)
        );
        let response = ResponseLine::new(StatusCode::BAD_REQUEST, b"Bad Request").unwrap();
        assert_eq!(
            encode_response_head(
                MethodKind::Options,
                response,
                &[Header::new(header::ISTAG, b"\"rama\"").unwrap(), transfer,],
                &mut [0; 128],
            ),
            Err(EncodeError::InvalidInput)
        );

        for (uri, host) in [
            ("icap://icap.test:1344/", b"icap.test".as_slice()),
            ("icap://icap.test/", b"icap.test:1344".as_slice()),
            ("icap://icap.test:/", b"icap.test".as_slice()),
            ("icap://user:secret@icap.test/", b"icap.test".as_slice()),
            ("icap://@icap.test:1344/", b"icap.test:".as_slice()),
            ("icap://icap.test:01344/", b"icap.test:1344".as_slice()),
            ("icap://icap.test:031344/", b"icap.test:31344".as_slice()),
            ("icap://[0:0:0:0:0:0:0:1]:1344/", b"[::1]".as_slice()),
            ("icap://EXAMPLE.com/", b"example.com:".as_slice()),
            ("icap://exa%6dple.com/", b"example.com".as_slice()),
        ] {
            let line = RequestLine::new(Method::Options, uri).unwrap();
            encode_request_head(
                line,
                &[Header::new(header::HOST, host).unwrap()],
                &mut [0; 128],
            )
            .unwrap();
        }

        for (uri, host) in [
            ("icap://icap.test/", b"user@icap.test".as_slice()),
            ("icap://icap.test/", b"icap.test:1345".as_slice()),
            ("icap://[::1]/", b"[::2]".as_slice()),
            ("icap://icap.test/", b"".as_slice()),
        ] {
            let line = RequestLine::new(Method::Options, uri).unwrap();
            assert_eq!(
                encode_request_head(
                    line,
                    &[Header::new(header::HOST, host).unwrap()],
                    &mut [0; 128],
                ),
                Err(EncodeError::InvalidInput),
            );
        }

        for wire in [
            b"REQMOD icap://icap.test/ ICAP/1.0\r\nPreview: 1\r\nPreview: 2\r\n\r\n".as_slice(),
            b"REQMOD icap://icap.test/ ICAP/1.0\r\nEncapsulated: res-hdr=0, res-body=1\r\n\r\n"
                .as_slice(),
        ] {
            request_result(wire).unwrap_err();
        }

        for wire in [
            b"REQMOD icap://icap.test/ ICAP/1.0\r\n\r\n".as_slice(),
            b"REQMOD icap://icap.test/ ICAP/1.0\r\nEncapsulated: null-body=0\r\n\r\n".as_slice(),
            b"RESPMOD icap://icap.test/ ICAP/1.0\r\nEncapsulated: null-body=0\r\n\r\n".as_slice(),
            b"RESPMOD icap://icap.test/ ICAP/1.0\r\n\
              Encapsulated: req-hdr=0, null-body=10\r\n\r\n"
                .as_slice(),
        ] {
            assert_eq!(request_result(wire), Err(ParseError::InvalidComposition));
        }

        let folded = b"REQMOD icap://icap.test/ ICAP/1.0\r\nPreview: 1\r\n 0\r\n\r\n";
        let config = HeadParserConfig::new().with_header_folding(HeaderFolding::Allow);
        assert_eq!(
            request_config_result(folded, config),
            Err(ParseError::InvalidHeader)
        );

        let line = RequestLine::new(Method::Reqmod, "icap://icap.test/").unwrap();
        let duplicate = [
            Header::new("Preview", b"1").unwrap(),
            Header::new("preview", b"2").unwrap(),
        ];
        assert_eq!(
            encode_request_head(line, &duplicate, &mut [0; 128]),
            Err(EncodeError::InvalidInput)
        );
        let wrong_composition = [Header::new("Encapsulated", b"res-hdr=0, res-body=1").unwrap()];
        assert_eq!(
            encode_request_head(line, &wrong_composition, &mut [0; 128]),
            Err(EncodeError::InvalidInput)
        );
        assert_eq!(
            encode_request_head(line, &[], &mut [0; 128]),
            Err(EncodeError::InvalidInput)
        );
    }

    #[test]
    fn validates_response_composition_with_method_and_status() {
        let tag = Header::new("ISTag", b"\"rama\"").unwrap();
        let body = [
            tag,
            Header::new("Encapsulated", b"res-hdr=0, res-body=10").unwrap(),
        ];
        for status in [StatusCode::CONTINUE, StatusCode::NO_MODIFICATION_NEEDED] {
            let line = ResponseLine::new(status, b"No Body").unwrap();
            assert_eq!(
                encode_response_head(MethodKind::Respmod, line, &body, &mut [0; 128]),
                Err(EncodeError::InvalidInput)
            );
        }

        let wire = b"ICAP/1.0 204 No Content\r\n\
            ISTag: \"rama\"\r\n\
            Encapsulated: res-hdr=0, res-body=10\r\n\r\n";
        assert_eq!(response_result(wire), Err(ParseError::InvalidComposition));

        let ok = ResponseLine::new(StatusCode::OK, b"OK").unwrap();
        encode_response_head(MethodKind::Respmod, ok, &body, &mut [0; 128]).unwrap();
        assert_eq!(
            encode_response_head(MethodKind::Options, ok, &body, &mut [0; 128]),
            Err(EncodeError::InvalidInput)
        );
        let options_body = [
            tag,
            Header::new("Methods", b"RESPMOD").unwrap(),
            Header::new("Encapsulated", b"opt-body=0").unwrap(),
        ];
        encode_response_head(MethodKind::Options, ok, &options_body, &mut [0; 128]).unwrap();
        let partial = ResponseLine::new(StatusCode::PARTIAL_CONTENT, b"Partial").unwrap();
        assert_eq!(
            encode_response_head(MethodKind::Options, partial, &options_body, &mut [0; 128]),
            Err(EncodeError::InvalidInput)
        );

        let empty = [tag, Header::new("Encapsulated", b"null-body=0").unwrap()];
        for method in [MethodKind::Reqmod, MethodKind::Respmod] {
            encode_response_head(method, partial, &[tag], &mut [0; 128]).unwrap();
            encode_response_head(method, partial, &empty, &mut [0; 128]).unwrap();
        }
        for method in [MethodKind::Options, MethodKind::Extension] {
            assert_eq!(
                encode_response_head(method, partial, &[tag], &mut [0; 128]),
                Err(EncodeError::InvalidInput)
            );
            assert_eq!(
                encode_response_head(method, partial, &empty, &mut [0; 128]),
                Err(EncodeError::InvalidInput)
            );
            for wire in [
                b"ICAP/1.0 206 Partial Content\r\nISTag: \"rama\"\r\n\r\n".as_slice(),
                b"ICAP/1.0 206 Partial Content\r\n\
                  ISTag: \"rama\"\r\n\
                  Encapsulated: null-body=0\r\n\r\n"
                    .as_slice(),
            ] {
                let mut headers = [HeaderSlot::EMPTY; 4];
                assert_eq!(
                    parse_response_head(method, wire, &mut headers).unwrap_err(),
                    ParseError::InvalidComposition
                );
            }
        }
        let no_content =
            ResponseLine::new(StatusCode::NO_MODIFICATION_NEEDED, b"No Content").unwrap();
        encode_response_head(MethodKind::Respmod, no_content, &empty, &mut [0; 128]).unwrap();

        assert_eq!(
            encode_response_head(MethodKind::Respmod, ok, &[], &mut [0; 128]),
            Err(EncodeError::InvalidInput)
        );
    }

    #[test]
    fn strict_rejects_trailer_promises_outside_body_bearing_adaptation_results() {
        let options = b"ICAP/1.0 200 OK\r\n\
            Methods: RESPMOD\r\n\
            ISTag: \"rama\"\r\n\
            Allow: trailers\r\n\
            Trailer: X-Scan\r\n\
            Encapsulated: opt-body=0\r\n\r\n";
        let mut headers = [HeaderSlot::EMPTY; 8];
        assert_eq!(
            parse_response_head(MethodKind::Options, options, &mut headers),
            Err(ParseError::InvalidComposition)
        );

        let bodyless = b"ICAP/1.0 200 OK\r\n\
            ISTag: \"rama\"\r\n\
            Allow: trailers\r\n\
            Trailer: X-Scan\r\n\
            Encapsulated: null-body=0\r\n\r\n";
        assert_eq!(
            parse_response_head(MethodKind::Respmod, bodyless, &mut headers),
            Err(ParseError::InvalidComposition)
        );
    }

    #[test]
    fn compatible_accepts_created_adaptation_responses() {
        let wire = b"ICAP/1.0 201 Created\r\n\
            ISTag: \"rama\"\r\n\
            Encapsulated: res-body=0\r\n\r\n";
        let compatible = HeadParserConfig::compatible();

        for method in [MethodKind::Reqmod, MethodKind::Respmod] {
            let mut headers = [HeaderSlot::EMPTY; 4];
            let ParseStatus::Complete(head, consumed) =
                parse_response_head_with_config(method, wire, &mut headers, compatible).unwrap()
            else {
                panic!("complete compatible response expected");
            };
            assert_eq!(consumed, wire.len());
            assert_eq!(head.line().status(), StatusCode::CREATED);

            let mut strict_headers = [HeaderSlot::EMPTY; 4];
            assert_eq!(
                parse_response_head(method, wire, &mut strict_headers),
                Err(ParseError::InvalidComposition),
            );
        }

        let options_wire = b"ICAP/1.0 201 Created\r\n\
            ISTag: \"rama\"\r\n\
            Encapsulated: opt-body=0\r\n\r\n";
        let mut options_headers = [HeaderSlot::EMPTY; 4];
        assert_eq!(
            parse_response_head_with_config(
                MethodKind::Options,
                options_wire,
                &mut options_headers,
                compatible,
            ),
            Err(ParseError::InvalidComposition),
        );

        let mut extension_headers = [HeaderSlot::EMPTY; 4];
        assert_eq!(
            parse_response_head_with_config(
                MethodKind::Extension,
                wire,
                &mut extension_headers,
                compatible,
            ),
            Err(ParseError::InvalidComposition),
        );
    }

    #[test]
    fn gates_preview_by_method_and_direction() {
        for wire in [
            b"OPTIONS icap://icap.test/ ICAP/1.0\r\nPreview: 1\r\n\r\n".as_slice(),
            b"LOG icap://icap.test/ ICAP/1.0\r\nPreview: 1\r\n\r\n".as_slice(),
        ] {
            assert_eq!(request_result(wire), Err(ParseError::InvalidComposition));
        }

        let mut storage = [HeaderSlot::EMPTY; 8];
        for wire in [
            b"ICAP/1.0 100 Continue\r\nISTag: \"rama\"\r\nPreview: 1\r\n\r\n".as_slice(),
            b"ICAP/1.0 204 No Content\r\nISTag: \"rama\"\r\nPreview: 1\r\n\r\n".as_slice(),
        ] {
            assert_eq!(
                parse_response_head(MethodKind::Respmod, wire, &mut storage),
                Err(ParseError::InvalidComposition)
            );
        }

        let wire = b"ICAP/1.0 200 OK\r\n\
            Methods: RESPMOD\r\n\
            ISTag: \"rama\"\r\n\
            Encapsulated: null-body=0\r\n\
            Preview: 1024\r\n\r\n";
        let ParseStatus::Complete(head, _) =
            parse_response_head(MethodKind::Options, wire, &mut storage).unwrap()
        else {
            panic!("OPTIONS response expected");
        };
        assert_eq!(head.preview().and_then(Preview::as_usize), Some(1024));
    }

    #[test]
    fn validates_istag_and_options_response_fields() {
        Header::new("ISTag", b"\"has spaces & !@#\"").unwrap();
        Header::new("ISTag", b"\"12345678901234567890123456789012\"").unwrap();
        assert!(!valid_istag(b"\"bad\0\"", ServiceTagSyntax::Quoted));
        assert!(!valid_istag(b"\"bad\\\0\"", ServiceTagSyntax::Quoted));
        let mut escaped = Vec::from(b"\"".as_slice());
        for _ in 0..32 {
            escaped.extend_from_slice(b"\\\"");
        }
        escaped.push(b'"');
        Header::new("ISTag", &escaped).unwrap();
        escaped.splice(escaped.len() - 1..escaped.len() - 1, *b"\\\"");
        assert_eq!(Header::new("ISTag", &escaped), Err(InvalidHeader));
        for value in [
            b"unquoted".as_slice(),
            b"\"unterminated".as_slice(),
            b"\"bad\\\"".as_slice(),
            b"\"bad\"quote\"".as_slice(),
            b"\"123456789012345678901234567890123\"".as_slice(),
        ] {
            assert_eq!(Header::new("ISTag", value), Err(InvalidHeader));
        }

        let mut storage = [HeaderSlot::EMPTY; 8];
        assert_eq!(
            parse_response_head(
                MethodKind::Respmod,
                b"ICAP/1.0 200 OK\r\n\r\n",
                &mut storage,
            ),
            Err(ParseError::InvalidComposition)
        );
        for wire in [
            b"ICAP/1.0 200 OK\r\nMethods: RESPMOD\r\nISTag: \"rama\"\r\n\r\n".as_slice(),
            b"ICAP/1.0 200 OK\r\nISTag: \"rama\"\r\nEncapsulated: null-body=0\r\n\r\n".as_slice(),
        ] {
            assert_eq!(
                parse_response_head(MethodKind::Options, wire, &mut storage),
                Err(ParseError::InvalidComposition)
            );
        }
    }

    #[test]
    fn validates_methods_header_values() {
        for value in [
            b"RESPMOD".as_slice(),
            b"REQMOD, RESPMOD".as_slice(),
            b"REQMOD , RESPMOD".as_slice(),
            b"RESPMOD, LOG".as_slice(),
            b"XPTIONS".as_slice(),
            b"options".as_slice(),
        ] {
            Header::new(header::METHODS, value).unwrap();
        }
        for value in [
            b"".as_slice(),
            b"OPTIONS".as_slice(),
            b"RESPMOD, OPTIONS".as_slice(),
            b"@@@".as_slice(),
            b",REQMOD".as_slice(),
            b"REQMOD,".as_slice(),
            b"REQMOD,,RESPMOD".as_slice(),
            b"REQ MOD".as_slice(),
            b"REQMOD@RESPMOD".as_slice(),
        ] {
            assert_eq!(Header::new(header::METHODS, value), Err(InvalidHeader));
        }

        let valid = b"ICAP/1.0 200 OK\r\n\
            Methods: REQMOD,\r\n RESPMOD\r\n\
            ISTag: \"rama\"\r\n\
            Encapsulated: null-body=0\r\n\r\n";
        let config = HeadParserConfig::new().with_header_folding(HeaderFolding::Allow);
        let mut storage = [HeaderSlot::EMPTY; 8];
        assert_matches!(
            parse_response_head_with_config(MethodKind::Options, valid, &mut storage, config),
            Ok(ParseStatus::Complete(_, _)),
        );

        for value in [
            b"OPTIONS".as_slice(),
            b"@@@".as_slice(),
            b"REQ MOD".as_slice(),
        ] {
            let mut wire = b"ICAP/1.0 200 OK\r\nMethods: ".to_vec();
            wire.extend_from_slice(value);
            wire.extend_from_slice(b"\r\nISTag: \"rama\"\r\nEncapsulated: null-body=0\r\n\r\n");
            assert_eq!(
                parse_response_head(MethodKind::Options, &wire, &mut storage),
                Err(ParseError::InvalidHeader)
            );
        }
    }

    #[test]
    fn supports_explicit_c_icap_service_tag_compatibility() {
        let wire = b"ICAP/1.0 200 OK\r\n\
            ISTag: CI0001-NgJDaXzq7eNcJYIO4MFnugAA\r\n\r\n";
        let mut storage = [HeaderSlot::EMPTY; 4];
        assert_eq!(
            parse_response_head(MethodKind::Respmod, wire, &mut storage),
            Err(ParseError::InvalidHeader)
        );

        let config =
            HeadParserConfig::new().with_service_tag_syntax(ServiceTagSyntax::AllowUnquotedToken);
        assert_eq!(
            config.service_tag_syntax(),
            ServiceTagSyntax::AllowUnquotedToken
        );
        let ParseStatus::Complete(head, _) =
            parse_response_head_with_config(MethodKind::Respmod, wire, &mut storage, config)
                .unwrap()
        else {
            panic!("complete response expected");
        };
        let mut encoded = [0; 128];
        let written =
            encode_parsed_response_head(MethodKind::Respmod, &head, &mut encoded).unwrap();
        assert_eq!(
            &encoded[..written],
            b"ICAP/1.0 200 OK\r\n\
                ISTag: \"CI0001-NgJDaXzq7eNcJYIO4MFnugAA\"\r\n\r\n"
        );
        let mut strict_storage = [HeaderSlot::EMPTY; 4];
        assert_matches!(
            parse_response_head(
                MethodKind::Respmod,
                &encoded[..written],
                &mut strict_storage,
            ),
            Ok(ParseStatus::Complete(_, _)),
        );

        for value in [
            b"".as_slice(),
            b"bad tag".as_slice(),
            b"123456789012345678901234567890123".as_slice(),
        ] {
            assert!(!valid_istag(value, ServiceTagSyntax::AllowUnquotedToken));
        }
    }

    #[test]
    fn permits_syntax_only_parsing_by_explicit_policy() {
        let request = b"REQMOD icap://icap.test/scan ICAP/1.0\r\n\r\n";
        assert_eq!(request_result(request), Err(ParseError::InvalidComposition));
        let config =
            HeadParserConfig::new().with_composition_validation(CompositionValidation::SyntaxOnly);
        assert_eq!(
            config.composition_validation(),
            CompositionValidation::SyntaxOnly
        );
        let mut request_storage = [HeaderSlot::EMPTY; 4];
        let ParseStatus::Complete(head, _) =
            parse_request_head_with_config(request, &mut request_storage, config).unwrap()
        else {
            panic!("complete request expected");
        };
        assert_eq!(head.validate(), Err(InvalidComposition));

        let response = b"ICAP/1.0 200 OK\r\n\r\n";
        assert_eq!(
            response_result(response),
            Err(ParseError::InvalidComposition)
        );
        let mut response_storage = [HeaderSlot::EMPTY; 4];
        let ParseStatus::Complete(head, _) = parse_response_head_with_config(
            MethodKind::Respmod,
            response,
            &mut response_storage,
            config,
        )
        .unwrap() else {
            panic!("complete response expected");
        };
        assert_eq!(head.validate(MethodKind::Respmod), Err(InvalidComposition));
    }

    #[test]
    fn requires_service_tags_on_every_response() {
        for wire in [
            b"ICAP/1.0 100 Continue\r\n\r\n".as_slice(),
            b"ICAP/1.0 204 No Content\r\n\r\n".as_slice(),
            b"ICAP/1.0 400 Bad Request\r\n\r\n".as_slice(),
            b"ICAP/1.0 500 Server Error\r\n\r\n".as_slice(),
        ] {
            let mut storage = [HeaderSlot::EMPTY; 1];
            assert_eq!(
                parse_response_head(MethodKind::Respmod, wire, &mut storage),
                Err(ParseError::InvalidComposition)
            );
        }

        for status in [
            StatusCode::CONTINUE,
            StatusCode::NO_MODIFICATION_NEEDED,
            StatusCode::BAD_REQUEST,
            StatusCode::INTERNAL_SERVER_ERROR,
        ] {
            let line = ResponseLine::new(status, b"status").unwrap();
            assert_eq!(
                encode_response_head(MethodKind::Respmod, line, &[], &mut [0; 64]),
                Err(EncodeError::InvalidInput)
            );
            let tag = Header::new(header::ISTAG, b"\"rama\"").unwrap();
            encode_response_head(MethodKind::Respmod, line, &[tag], &mut [0; 64]).unwrap();
        }

        let config =
            HeadParserConfig::new().with_interim_service_tag(InterimServiceTag::AllowMissing);
        let mut storage = [HeaderSlot::EMPTY; 1];
        assert_matches!(
            parse_response_head_with_config(
                MethodKind::Respmod,
                b"ICAP/1.0 100 Continue\r\n\r\n",
                &mut storage,
                config,
            ),
            Ok(ParseStatus::Complete(_, _)),
        );
        assert_eq!(
            parse_response_head_with_config(
                MethodKind::Respmod,
                b"ICAP/1.0 204 No Content\r\n\r\n",
                &mut storage,
                config,
            ),
            Err(ParseError::InvalidComposition)
        );
    }

    #[test]
    fn validates_options_transfer_wildcard() {
        let line = ResponseLine::new(StatusCode::OK, b"OK").unwrap();
        let required = [
            Header::new("ISTag", b"\"rama\"").unwrap(),
            Header::new("Methods", b"RESPMOD").unwrap(),
            Header::new("Encapsulated", b"null-body=0").unwrap(),
        ];
        let valid = [
            required[0],
            required[1],
            required[2],
            Header::new("Transfer-Preview", b"*").unwrap(),
            Header::new("Transfer-Ignore", b"html").unwrap(),
        ];
        encode_response_head(MethodKind::Options, line, &valid, &mut [0; 256]).unwrap();

        let missing = [
            required[0],
            required[1],
            required[2],
            Header::new("Transfer-Ignore", b"html").unwrap(),
        ];
        assert_eq!(
            encode_response_head(MethodKind::Options, line, &missing, &mut [0; 256]),
            Err(EncodeError::InvalidInput)
        );
        let embedded = [
            required[0],
            required[1],
            required[2],
            Header::new("Transfer-Preview", b"html*").unwrap(),
        ];
        assert_eq!(
            encode_response_head(MethodKind::Options, line, &embedded, &mut [0; 256]),
            Err(EncodeError::InvalidInput)
        );
        let leading_whitespace = [
            required[0],
            required[1],
            required[2],
            Header::new("Transfer-Preview", b"html, *").unwrap(),
        ];
        encode_response_head(
            MethodKind::Options,
            line,
            &leading_whitespace,
            &mut [0; 256],
        )
        .unwrap();
        let duplicate = [
            required[0],
            required[1],
            required[2],
            Header::new("Transfer-Preview", b"*").unwrap(),
            Header::new("Transfer-Complete", b"*").unwrap(),
        ];
        assert_eq!(
            encode_response_head(MethodKind::Options, line, &duplicate, &mut [0; 256]),
            Err(EncodeError::InvalidInput)
        );
        assert_eq!(
            encode_response_head(MethodKind::Respmod, line, &valid, &mut [0; 256]),
            Err(EncodeError::InvalidInput)
        );

        let invalid_fold = b"ICAP/1.0 200 OK\r\n\
            Methods: RESPMOD\r\n\
            ISTag: \"rama\"\r\n\
            Encapsulated: null-body=0\r\n\
            Transfer-Preview: *\r\n\
            \x20html\r\n\r\n";
        let config = HeadParserConfig::new().with_header_folding(HeaderFolding::Allow);
        let mut storage = [HeaderSlot::EMPTY; 8];
        assert_eq!(
            parse_response_head_with_config(
                MethodKind::Options,
                invalid_fold,
                &mut storage,
                config,
            ),
            Err(ParseError::InvalidComposition)
        );

        let valid_fold = b"ICAP/1.0 200 OK\r\n\
            Methods: RESPMOD\r\n\
            ISTag: \"rama\"\r\n\
            Encapsulated: null-body=0\r\n\
            Transfer-Preview: *,\r\n\
            \x20html\r\n\r\n";
        let ParseStatus::Complete(head, _) =
            parse_response_head_with_config(MethodKind::Options, valid_fold, &mut storage, config)
                .unwrap()
        else {
            panic!("complete response expected");
        };
        let mut encoded = [0; 256];
        let written =
            encode_parsed_response_head(MethodKind::Options, &head, &mut encoded).unwrap();
        let mut strict_storage = [HeaderSlot::EMPTY; 8];
        assert_matches!(
            parse_response_head(
                MethodKind::Options,
                &encoded[..written],
                &mut strict_storage,
            ),
            Ok(ParseStatus::Complete(_, _)),
        );
    }

    #[test]
    fn head_scanner_consumes_each_stream_byte_once() {
        let head = b"OPTIONS icap://icap.test/ ICAP/1.0\r\nX: y\r\n\r\nbody";
        let consumed = head.len() - 4;
        let config = HeadParserConfig::new().with_max_bytes(consumed);
        let mut scanner = HeadScanner::new();
        for byte in &head[..consumed - 1] {
            let ScanStatus::Partial(next) =
                scanner.scan(core::slice::from_ref(byte), config).unwrap()
            else {
                panic!("partial head expected");
            };
            scanner = next;
        }
        let ScanStatus::Complete(framed) = scanner.scan(&head[consumed - 1..], config).unwrap()
        else {
            panic!("complete head expected");
        };
        assert_eq!(framed.consumed(), consumed);

        let ScanStatus::Complete(framed) = HeadScanner::new().scan(head, config).unwrap() else {
            panic!("complete head expected");
        };
        assert_eq!(framed.consumed(), consumed);

        let short = HeadParserConfig::new().with_max_bytes(3);
        assert_eq!(
            HeadScanner::new().scan(b"abcd", short),
            Err(ParseError::HeadTooLarge)
        );
        assert_matches!(
            HeadScanner::new().scan(b"abc", short),
            Ok(ScanStatus::Partial(_)),
        );
        let ScanStatus::Partial(scanner) = HeadScanner::new()
            .scan(b"abc", HeadParserConfig::new().with_max_bytes(3))
            .unwrap()
        else {
            panic!("partial head expected");
        };
        assert_matches!(
            scanner
                .clone()
                .scan(b"", HeadParserConfig::new().with_max_bytes(3)),
            Ok(ScanStatus::Partial(_)),
        );
        let lowered = HeadParserConfig::new().with_max_bytes(2);
        assert_eq!(
            scanner.clone().scan(b"", lowered),
            Err(ParseError::HeadTooLarge)
        );
        assert_eq!(scanner.scan(b"d", lowered), Err(ParseError::HeadTooLarge));

        assert_eq!(
            HeadScanner::new().scan(b"OPTIONS icap://host/ ICAP/1.0\n", config),
            Err(ParseError::InvalidLineEnding)
        );
        assert_eq!(
            HeadScanner::new().scan(b"OPTIONS icap://host/ ICAP/1.0\rX", config),
            Err(ParseError::InvalidLineEnding)
        );
        assert_eq!(
            HeadScanner::new().scan(b"A\rX", HeadParserConfig::new().with_max_bytes(2)),
            Err(ParseError::HeadTooLarge)
        );
        assert_eq!(
            HeadScanner::new().scan(b"A\rX", HeadParserConfig::new().with_max_bytes(3)),
            Err(ParseError::InvalidLineEnding)
        );
        assert_eq!(
            HeadScanner::new().scan(b"A\r\n\r\n", HeadParserConfig::new().with_max_bytes(2)),
            Err(ParseError::HeadTooLarge)
        );
        let ScanStatus::Complete(framed) = HeadScanner::new()
            .scan(b"A\r\n\r\n", HeadParserConfig::new().with_max_bytes(5))
            .unwrap()
        else {
            panic!("complete head expected");
        };
        assert_eq!(framed.consumed(), 5);
    }

    #[test]
    fn scanner_handles_split_line_endings_after_long_values() {
        let mut prefix = b"X: ".to_vec();
        prefix.extend_from_slice(&[b'x'; 129]);
        let config = HeadParserConfig::new();
        for (ending, expected) in [
            (&b"\r\n\r\nbody"[..], Ok(prefix.len() + 4)),
            (&b"\r\nX\ny"[..], Err(ParseError::InvalidLineEnding)),
            (&b"\r\n\rx"[..], Err(ParseError::InvalidLineEnding)),
        ] {
            let bytes = [prefix.as_slice(), ending].concat();
            for split in 0..=bytes.len() {
                let mut scanner = HeadScanner::new();
                let result = [&bytes[..split], &bytes[split..]]
                    .into_iter()
                    .find_map(
                        |chunk| match core::mem::take(&mut scanner).scan(chunk, config) {
                            Ok(ScanStatus::Partial(next)) => {
                                scanner = next;
                                None
                            }
                            Ok(ScanStatus::Complete(frame)) => Some(Ok(frame.consumed())),
                            Err(err) => Some(Err(err)),
                        },
                    );
                assert_eq!(result, Some(expected), "split {split}");
            }
        }
    }

    #[test]
    fn head_scanner_handles_recycled_input_as_new_stream_bytes() {
        let config = HeadParserConfig::new();
        let partial = b"OPTIONS icap://icap.test/ ICAP/1.0\r\nX: y\r\n";
        let ScanStatus::Partial(scanner) = HeadScanner::new().scan(partial, config).unwrap() else {
            panic!("partial head expected");
        };
        let ScanStatus::Complete(framed) = scanner.scan(b"\r\nbody", config).unwrap() else {
            panic!("complete head expected");
        };
        assert_eq!(framed.consumed(), partial.len() + 2);

        let ScanStatus::Partial(scanner) = HeadScanner::new()
            .scan(b"Header: value\r\n", config)
            .unwrap()
        else {
            panic!("partial head expected");
        };
        assert_eq!(
            scanner.scan(b"0\nAAAAAAAAAA", config),
            Err(ParseError::InvalidLineEnding)
        );

        let replacement = b"OPTIONS icap://new.test/ ICAP/1.0\r\n\r\n";
        let ScanStatus::Complete(framed) = HeadScanner::new().scan(replacement, config).unwrap()
        else {
            panic!("complete head expected");
        };
        assert_eq!(framed.consumed(), replacement.len());
    }

    #[test]
    fn parses_and_frames_encapsulated_http_trailers() {
        let wire = b"Content-MD5: abc\r\nPreview: opaque-http-value\r\n\r\nNEXT";
        let mut storage = [HeaderSlot::EMPTY; 4];
        let ParseStatus::Complete(trailers, consumed) = parse_trailers(wire, &mut storage).unwrap()
        else {
            panic!("complete trailers expected");
        };
        assert_eq!(consumed, wire.len() - 4);
        assert_eq!(trailers.header_count(), 2);
        assert_eq!(
            trailers
                .header("content-md5")
                .and_then(HeaderValue::as_bytes),
            Some(b"abc".as_slice())
        );
        assert_eq!(&wire[consumed..], b"NEXT");

        let mut empty_storage = [HeaderSlot::EMPTY; 1];
        let ParseStatus::Complete(empty, consumed) =
            parse_trailers(b"\r\nNEXT", &mut empty_storage).unwrap()
        else {
            panic!("empty trailers expected");
        };
        assert_eq!(consumed, 2);
        assert_eq!(empty.header_count(), 0);

        let ScanStatus::Complete(framed) = TrailerScanner::new()
            .scan(b"\r\nNEXT", HeadParserConfig::new())
            .unwrap()
        else {
            panic!("empty trailer frame expected");
        };
        assert_eq!(framed.consumed(), 2);

        let ScanStatus::Partial(scanner) = TrailerScanner::new()
            .scan(b"Content-MD5: abc\r\n", HeadParserConfig::new())
            .unwrap()
        else {
            panic!("partial trailers expected");
        };
        let ScanStatus::Complete(framed) =
            scanner.scan(b"\r\nNEXT", HeadParserConfig::new()).unwrap()
        else {
            panic!("complete trailers expected");
        };
        assert_eq!(framed.consumed(), 20);

        let ScanStatus::Partial(scanner) = TrailerScanner::new()
            .scan(b"X: y\r\n", HeadParserConfig::new().with_max_bytes(6))
            .unwrap()
        else {
            panic!("partial trailers expected");
        };
        assert_matches!(
            scanner
                .clone()
                .scan(b"", HeadParserConfig::new().with_max_bytes(6)),
            Ok(ScanStatus::Partial(_)),
        );
        let lowered = HeadParserConfig::new().with_max_bytes(4);
        assert_eq!(
            scanner.clone().scan(b"", lowered),
            Err(ParseError::HeadTooLarge)
        );
        assert_eq!(scanner.scan(b"x", lowered), Err(ParseError::HeadTooLarge));

        let partial = b"X-Test: value\r\n";
        let mut partial_storage = [HeaderSlot::EMPTY; 1];
        let exact = HeadParserConfig::new().with_max_bytes(partial.len());
        assert_matches!(
            parse_trailers_with_config(partial, &mut partial_storage, exact,),
            Ok(ParseStatus::Partial),
        );
        let larger = HeadParserConfig::new().with_max_bytes(partial.len() + 1);
        assert_matches!(
            parse_trailers_with_config(partial, &mut partial_storage, larger,),
            Ok(ParseStatus::Partial),
        );
        let smaller = HeadParserConfig::new().with_max_bytes(partial.len() - 1);
        assert_eq!(
            parse_trailers_with_config(partial, &mut partial_storage, smaller,),
            Err(ParseError::HeadTooLarge)
        );
    }

    #[test]
    fn header_storage_is_compact_and_equality_is_semantic() {
        assert_eq!(core::mem::size_of::<HeaderSlot>(), 20);

        let strict = b"OPTIONS icap://icap.test/ ICAP/1.0\r\nHost: icap.test\r\nX-Test: first second\r\n\r\n";
        let folded = b"OPTIONS icap://icap.test/ ICAP/1.0\r\nHost: icap.test\r\nX-Test: first\r\n second\r\n\r\n";
        let mut strict_storage = [HeaderSlot::EMPTY; 2];
        let ParseStatus::Complete(strict, _) =
            parse_request_head(strict, &mut strict_storage).unwrap()
        else {
            panic!("strict head expected");
        };
        let mut folded_storage = [HeaderSlot::EMPTY; 2];
        let config = HeadParserConfig::new().with_header_folding(HeaderFolding::Allow);
        let ParseStatus::Complete(folded, _) =
            parse_request_head_with_config(folded, &mut folded_storage, config).unwrap()
        else {
            panic!("folded head expected");
        };
        assert_eq!(strict, folded);
        assert_eq!(strict.header_count(), 2);
        assert_eq!(strict.headers().size_hint(), (0, Some(2)));
    }

    #[test]
    fn header_storage_is_reusable_across_buffer_changes() {
        let mut input =
            b"OPTIONS icap://icap.test/ ICAP/1.0\r\nHost: icap.test\r\nX: one\r\n".to_vec();
        let mut headers = [HeaderSlot::EMPTY; 4];
        assert_matches!(
            parse_request_head(&input, &mut headers),
            Ok(ParseStatus::Partial),
        );

        input.extend_from_slice(b"\r\n");
        {
            let ParseStatus::Complete(head, consumed) =
                parse_request_head(&input, &mut headers).unwrap()
            else {
                panic!("complete request expected");
            };
            assert_eq!(consumed, input.len());
            assert_eq!(
                head.header("x").and_then(HeaderValue::as_bytes),
                Some(b"one".as_slice())
            );
        }

        input.clear();
        input.extend_from_slice(
            b"REQMOD icap://icap.test/ ICAP/1.0\r\n\
              Host: icap.test\r\n\
              Encapsulated: req-body=0\r\n\r\n",
        );
        let ParseStatus::Complete(head, consumed) =
            parse_request_head(&input, &mut headers).unwrap()
        else {
            panic!("complete recycled request expected");
        };
        assert_eq!(consumed, input.len());
        assert_eq!(head.line().method(), Method::Reqmod);
    }

    #[test]
    fn rejects_lf_only_messages() {
        let src = b"OPTIONS icap://icap.test/ ICAP/1.0\n\n";
        assert_eq!(request_result(src), Err(ParseError::InvalidLineEnding));
    }

    #[test]
    fn enforces_header_limit() {
        let src = b"OPTIONS icap://icap.test/ ICAP/1.0\r\n\
            Host: icap.test\r\nPreview: 0\r\n\r\n";
        let mut headers = [HeaderSlot::EMPTY; 1];
        assert_eq!(
            parse_request_head(src, &mut headers),
            Err(ParseError::TooManyHeaders)
        );

        let src = b"OPTIONS icap://icap.test/ ICAP/1.0\r\n\
            Host: icap.test\r\n\r\n";
        let mut headers = [HeaderSlot::EMPTY; 1];
        let ParseStatus::Complete(head, _) = parse_request_head(src, &mut headers).unwrap() else {
            panic!("complete request expected");
        };
        assert_eq!(head.header_count(), 1);
    }

    #[test]
    fn parses_response_head_and_binary_reason() {
        let src = b"ICAP/1.0 204 N\xf6 Content\r\nISTag: \"abc\"\r\n\r\n";
        let mut headers = [HeaderSlot::EMPTY; DEFAULT_MAX_HEADERS];
        let ParseStatus::Complete(head, consumed) =
            parse_response_head(MethodKind::Respmod, src, &mut headers).unwrap()
        else {
            panic!("complete response expected");
        };
        assert_eq!(head.line().status(), StatusCode::NO_MODIFICATION_NEEDED);
        assert_eq!(head.line().reason(), b"N\xf6 Content");
        assert_eq!(head.line().version(), Version::ICAP_10);
        assert_eq!(
            head.header("istag").and_then(HeaderValue::as_bytes),
            Some(b"\"abc\"".as_slice())
        );
        assert_eq!(head.headers().next().unwrap().name(), "ISTag");
        assert_eq!(consumed, src.len());

        let src = b"ICAP/1.0 200 \r\nISTag: \"rama\"\r\n\r\n";
        let mut headers = [HeaderSlot::EMPTY; DEFAULT_MAX_HEADERS];
        let ParseStatus::Complete(head, _) =
            parse_response_head(MethodKind::Respmod, src, &mut headers).unwrap()
        else {
            panic!("complete response expected");
        };
        assert_eq!(head.line().reason(), b"");
    }

    #[test]
    fn response_parser_honors_bounds_and_folding_policy() {
        let src = b"ICAP/1.0 200 OK\r\n\
            ISTag: \"rama\"\r\n\
            Service: first\r\n second\r\n\r\n";
        let allow = HeadParserConfig::new().with_header_folding(HeaderFolding::Allow);
        let mut headers = [HeaderSlot::EMPTY; DEFAULT_MAX_HEADERS];
        let ParseStatus::Complete(head, consumed) =
            parse_response_head_with_config(MethodKind::Respmod, src, &mut headers, allow).unwrap()
        else {
            panic!("complete response expected");
        };
        assert_eq!(consumed, src.len());
        assert_eq!(
            head.header("service")
                .unwrap()
                .segments()
                .collect::<std::vec::Vec<_>>(),
            [b"first".as_slice(), b"second".as_slice()]
        );

        let too_small = allow.with_max_bytes(src.len() - 1);
        assert_eq!(
            response_config_result(src, too_small),
            Err(ParseError::HeadTooLarge)
        );
    }

    #[test]
    fn request_head_round_trip() {
        let line = RequestLine::new(Method::Respmod, "icap://icap.test/a").unwrap();
        let headers = [
            Header::new("Host", b"icap.test").unwrap(),
            Header::new("Encapsulated", b"res-hdr=0, null-body=1").unwrap(),
        ];
        let mut dst = [0; 256];
        let len = encode_request_head(line, &headers, &mut dst).unwrap();
        let mut parsed_headers = [HeaderSlot::EMPTY; DEFAULT_MAX_HEADERS];
        let ParseStatus::Complete(parsed, consumed) =
            parse_request_head(&dst[..len], &mut parsed_headers).unwrap()
        else {
            panic!("complete request expected");
        };
        assert_eq!(consumed, len);
        assert_eq!(parsed.line(), line);
        assert_eq!(parsed.headers().collect::<std::vec::Vec<_>>(), headers);
        assert_eq!(
            parsed
                .encapsulated()
                .unwrap()
                .offset(crate::proto::EncapsulatedKind::NullBody),
            Some(1)
        );
    }

    #[test]
    fn response_head_round_trip() {
        for (status, expected) in [
            (StatusCode::CONTINUE, b"ICAP/1.0 100 OK\r\n".as_slice()),
            (
                StatusCode::from_u16(101).unwrap(),
                b"ICAP/1.0 101 OK\r\n".as_slice(),
            ),
            (
                StatusCode::from_u16(999).unwrap(),
                b"ICAP/1.0 999 OK\r\n".as_slice(),
            ),
        ] {
            let line = ResponseLine::new(status, b"OK").unwrap();
            let headers = [Header::new("ISTag", b"\"rama\"").unwrap()];
            let mut dst = [0; 128];
            let len = encode_response_head(MethodKind::Respmod, line, &headers, &mut dst).unwrap();
            assert!(dst[..len].starts_with(expected));
            let mut parsed_headers = [HeaderSlot::EMPTY; DEFAULT_MAX_HEADERS];
            let ParseStatus::Complete(parsed, consumed) =
                parse_response_head(MethodKind::Respmod, &dst[..len], &mut parsed_headers).unwrap()
            else {
                panic!("complete response expected");
            };
            assert_eq!(consumed, len);
            assert_eq!(parsed.line(), line);
            assert_eq!(parsed.headers().collect::<std::vec::Vec<_>>(), headers);
        }
    }

    #[test]
    fn encoder_reports_small_buffer() {
        let line = ResponseLine::new(StatusCode::OK, b"OK").unwrap();
        let headers = [Header::new("ISTag", b"\"rama\"").unwrap()];
        assert_eq!(
            encode_response_head(MethodKind::Respmod, line, &headers, &mut [0; 4]),
            Err(EncodeError::BufferTooSmall)
        );
    }

    #[test]
    fn validates_public_head_components() {
        assert_eq!(Header::new("", b"ok"), Err(InvalidHeader));
        assert_eq!(Header::new("bad name", b"ok"), Err(InvalidHeader));
        assert_eq!(Header::new("Good", b"bad\n"), Err(InvalidHeader));
        let header = Header::new("X-Test", b"value").unwrap();
        assert_eq!(header.name(), "X-Test");
        assert_eq!(header.value().as_bytes(), Some(b"value".as_slice()));
        assert_eq!(Header::new("X-Test", b" value"), Err(InvalidHeader));
        assert_eq!(Header::new("X-Test", b"value "), Err(InvalidHeader));

        let extension = Method::extension("X-ICAP").unwrap();
        let line = RequestLine::new(extension, "icap://icap.test/service").unwrap();
        let host = Header::new(header::HOST, b"icap.test").unwrap();
        let mut encoded = [0; 128];
        let written = encode_request_head(line, &[host], &mut encoded).unwrap();
        let mut slots = [HeaderSlot::EMPTY; 2];
        let ParseStatus::Complete(reparsed, consumed) =
            parse_request_head(&encoded[..written], &mut slots).unwrap()
        else {
            panic!("extension request expected");
        };
        assert_eq!(consumed, written);
        assert_eq!(reparsed.line(), line);

        for (method, encapsulated) in [
            (Method::Reqmod, Some(b"req-body=0".as_slice())),
            (Method::Respmod, Some(b"res-body=0".as_slice())),
            (Method::Options, None),
        ] {
            let header = encapsulated
                .map(|value| Header::new("Encapsulated", value))
                .transpose()
                .unwrap();
            let mut headers = std::vec![host];
            headers.extend(header);
            let line = RequestLine::new(method, "icap://icap.test/service").unwrap();
            let written = encode_request_head(line, &headers, &mut encoded).unwrap();
            let ParseStatus::Complete(reparsed, consumed) =
                parse_request_head(&encoded[..written], &mut slots).unwrap()
            else {
                panic!("standard request expected");
            };
            assert_eq!(consumed, written);
            assert_eq!(reparsed.line(), line);
        }

        for uri in [
            "icap://icap.test/service",
            "ICAP://icap.test:1344/service?mode=%20",
            "icap://[::1]:1344/service",
            "icap://icap.test:/service",
            "icap://user:secret@icap.test/service",
        ] {
            assert!(
                RequestLine::new(Method::Reqmod, uri).is_ok(),
                "rejected {uri}"
            );
        }

        assert_eq!(
            RequestLine::new(Method::Reqmod, "http://icap.test/a"),
            Err(ParseError::InvalidUri)
        );
        assert_eq!(
            RequestLine::new(Method::Reqmod, "icap:///a"),
            Err(ParseError::InvalidUri)
        );
        for uri in ["icap://icap.test", "icap://icap.test?mode=scan"] {
            assert_eq!(
                RequestLine::new(Method::Options, uri),
                Err(ParseError::InvalidUri)
            );
        }
        RequestLine::new(Method::Options, "icap://icap.test/service?mode=scan").unwrap();
        assert_eq!(
            ResponseLine::new(StatusCode::OK, b"bad\n"),
            Err(ParseError::InvalidReason)
        );
        assert_eq!(InvalidHeader.to_string(), "invalid ICAP header field");
        assert_eq!(
            EncodeError::BufferTooSmall.to_string(),
            "ICAP output buffer is too small"
        );
        assert_eq!(
            EncodeError::InvalidInput.to_string(),
            "invalid ICAP encoder input"
        );
    }

    #[test]
    fn rejects_malformed_request_lines_and_uris() {
        for src in [
            b"REQMOD  ICAP/1.0\r\n\r\n".as_slice(),
            b"REQMOD icap://host/a ICAP/1.0 extra\r\n\r\n".as_slice(),
            b"REQMOD icap://host/a\r\n\r\n".as_slice(),
            b"REQMOD /relative ICAP/1.0\r\n\r\n".as_slice(),
            b"REQMOD icap:///path ICAP/1.0\r\n\r\n".as_slice(),
            b"REQMOD icap://?query ICAP/1.0\r\n\r\n".as_slice(),
            b"REQMOD icap://host ICAP/1.0\r\n\r\n".as_slice(),
            b"REQMOD icap://host?query ICAP/1.0\r\n\r\n".as_slice(),
            b"REQMOD icap://#fragment ICAP/1.0\r\n\r\n".as_slice(),
            b"REQMOD icap://host/a#fragment ICAP/1.0\r\n\r\n".as_slice(),
            b"REQMOD icap://:/service ICAP/1.0\r\n\r\n".as_slice(),
            b"REQMOD icap://host:abc/service ICAP/1.0\r\n\r\n".as_slice(),
            b"REQMOD icap://host:+1/service ICAP/1.0\r\n\r\n".as_slice(),
            b"REQMOD icap://user@/service ICAP/1.0\r\n\r\n".as_slice(),
            b"REQMOD icap://[::1/service ICAP/1.0\r\n\r\n".as_slice(),
            b"REQMOD icap://host/%zz ICAP/1.0\r\n\r\n".as_slice(),
            b"REQMOD icap://host/a\x7f ICAP/1.0\r\n\r\n".as_slice(),
            b"REQMOD icap://host/a ICAP/1.1\r\n\r\n".as_slice(),
        ] {
            assert!(request_result(src).is_err(), "accepted {src:?}");
        }
    }

    #[test]
    fn distinguishes_malformed_and_unsupported_request_versions() {
        assert_eq!(
            request_result(b"OPTIONS icap://host/a ICAP/1.1\r\nHost: host\r\n\r\n"),
            Err(ParseError::UnsupportedVersion),
        );
        for version in [b"HTTP/1.0".as_slice(), b"ICAP/1", b"ICAP/a.0"] {
            let mut request = b"OPTIONS icap://host/a ".to_vec();
            request.extend_from_slice(version);
            request.extend_from_slice(b"\r\nHost: host\r\n\r\n");
            assert_eq!(request_result(&request), Err(ParseError::InvalidVersion));
        }
    }

    #[test]
    fn debug_views_do_not_dump_raw_head_buffers() {
        let request = b"OPTIONS icap://host/service?arg=87 ICAP/1.0\r\n\
            X-Secret: request-secret\r\n\
            Host: host\r\n\r\n";
        let mut request_storage = [HeaderSlot::EMPTY; 2];
        let ParseStatus::Complete(head, _) =
            parse_request_head(request, &mut request_storage).unwrap()
        else {
            panic!("complete request expected");
        };
        let head_debug = std::format!("{head:?}");
        assert!(head_debug.contains("RequestHead"));
        assert!(head_debug.contains("service?arg=87"));
        assert!(head_debug.contains("header_count: 2"));
        assert!(!head_debug.contains("request-secret"));
        let headers_debug = std::format!("{:?}", head.headers());
        assert!(headers_debug.contains("ParsedHeaders"));
        assert!(headers_debug.contains("header_count: 2"));
        assert!(!headers_debug.contains("request-secret"));
        let header = head.headers().next().unwrap();
        assert_eq!(
            std::format!("{header:?}"),
            "Header { name: \"X-Secret\", value: HeaderValue { kind: \
             \"contiguous\", len: 14 } }"
        );
        assert_eq!(
            std::format!("{:?}", header.value()),
            "HeaderValue { kind: \"contiguous\", len: 14 }"
        );
        assert_eq!(
            std::format!("{:?}", header.value().segments()),
            "HeaderValueSegments { remaining_len: 14, contiguous: true }"
        );

        let response = b"ICAP/1.0 204 No Content\r\n\
            X-Secret: response-secret\r\n\
            ISTag: \"rama\"\r\n\r\n";
        let mut response_storage = [HeaderSlot::EMPTY; 2];
        let ParseStatus::Complete(head, _) =
            parse_response_head(MethodKind::Respmod, response, &mut response_storage).unwrap()
        else {
            panic!("complete response expected");
        };
        let head_debug = std::format!("{head:?}");
        assert!(head_debug.contains("ResponseHead"));
        assert!(head_debug.contains("header_count: 2"));
        assert!(!head_debug.contains("response-secret"));
        let headers_debug = std::format!("{:?}", head.headers());
        assert!(headers_debug.contains("ParsedHeaders"));
        assert!(headers_debug.contains("header_count: 2"));
        assert!(!headers_debug.contains("response-secret"));

        let mut trailer_storage = [HeaderSlot::EMPTY; 2];
        let ParseStatus::Complete(trailers, _) =
            parse_trailers(b"X-Secret: trailer-secret\r\n\r\n", &mut trailer_storage).unwrap()
        else {
            panic!("complete trailers expected");
        };
        let debug = std::format!("{trailers:?}");
        assert!(debug.contains("Trailers"));
        assert!(debug.contains("header_count: 1"));
        assert!(!debug.contains("trailer-secret"));

        let header = trailers.headers().next().unwrap();
        assert_eq!(
            std::format!("{header:?}"),
            "Header { name: \"X-Secret\", value: HeaderValue { kind: \
             \"contiguous\", len: 14 } }"
        );
        assert_eq!(
            std::format!("{:?}", header.value()),
            "HeaderValue { kind: \"contiguous\", len: 14 }"
        );
        assert_eq!(
            std::format!("{:?}", header.value().segments()),
            "HeaderValueSegments { remaining_len: 14, contiguous: true }"
        );
    }

    #[test]
    fn rejects_malformed_response_lines() {
        for src in [
            b"ICAP/1.0\r\n\r\n".as_slice(),
            b"ICAP/1.0 20 OK\r\n\r\n".as_slice(),
            b"ICAP/1.0 200\r\n\r\n".as_slice(),
            b"ICAP/1.0 200OK\r\n\r\n".as_slice(),
            b"ICAP/1.0 abc OK\r\n\r\n".as_slice(),
            b"ICAP/1.0 000 Nope\r\n\r\n".as_slice(),
            b"ICAP/1.0 200 bad\x00reason\r\n\r\n".as_slice(),
            b"ICAP/1.1 200 OK\r\n\r\n".as_slice(),
        ] {
            assert!(response_result(src).is_err(), "accepted {src:?}");
        }
    }

    #[test]
    fn rejects_invalid_crlf_in_every_head_part() {
        for src in [
            b"OPTIONS icap://host/a ICAP/1.0\rX".as_slice(),
            b"OPTIONS icap://host/a ICAP/1.0\r\nX: a\n\n".as_slice(),
            b"OPTIONS icap://host/a ICAP/1.0\r\nX: a\rX".as_slice(),
            b"OPTIONS icap://host/a ICAP/1.0\r\nX: a\r\n\n".as_slice(),
        ] {
            assert!(request_result(src).is_err(), "accepted {src:?}");
        }
    }

    #[test]
    fn compatible_policy_degrades_advisory_options_metadata_only() {
        let config = HeadParserConfig::compatible();
        assert_eq!(config.header_folding(), HeaderFolding::Allow);
        assert_eq!(
            config.composition_validation(),
            CompositionValidation::Compatible
        );
        assert_eq!(
            config.service_tag_syntax(),
            ServiceTagSyntax::AllowUnquotedToken
        );
        assert_eq!(
            config.interim_service_tag(),
            InterimServiceTag::AllowMissing
        );

        let wire = b"ICAP/1.0 200 OK\r\n\
Methods: RESPMOD, REQMOD\r\n\
Preview: unusable\r\n\
ISTag: invalid service tag\r\n\
ISTag: duplicate\r\n\r\n";
        let mut slots = [HeaderSlot::EMPTY; 8];
        let ParseStatus::Complete(head, consumed) =
            parse_response_head_with_config(MethodKind::Options, wire, &mut slots, config).unwrap()
        else {
            panic!("complete compatible head expected");
        };
        assert_eq!(consumed, wire.len());
        assert_eq!(head.header_count(), 4);

        for wire in [
            b"ICAP/1.0 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n".as_slice(),
            b"ICAP/1.0 200 OK\r\nEncapsulated: opt-body=nope\r\n\r\n".as_slice(),
            b"ICAP/1.0 200 OK\n\n".as_slice(),
        ] {
            let mut slots = [HeaderSlot::EMPTY; 8];
            assert!(
                parse_response_head_with_config(MethodKind::Options, wire, &mut slots, config,)
                    .is_err(),
                "accepted unsafe head: {wire:?}"
            );
        }

        for wire in [
            b"REQMOD icap://icap.test/req ICAP/1.0\r\n\
Host: icap.test\r\n\
Preview: invalid\r\n\
Encapsulated: req-body=0\r\n\r\n"
                .as_slice(),
            b"REQMOD icap://icap.test/req ICAP/1.0\r\n\
Host: icap.test\r\n\
Preview: 1\r\n\
Preview: 2\r\n\
Encapsulated: req-body=0\r\n\r\n"
                .as_slice(),
        ] {
            let mut slots = [HeaderSlot::EMPTY; 8];
            assert!(
                parse_request_head_with_config(wire, &mut slots, config).is_err(),
                "accepted ambiguous request Preview: {wire:?}"
            );
        }
    }

    #[test]
    fn formats_all_parse_errors() {
        let cases = [
            (ParseError::InvalidStartLine, "invalid ICAP start line"),
            (ParseError::InvalidMethod, "invalid ICAP method"),
            (ParseError::InvalidUri, "invalid ICAP URI"),
            (ParseError::InvalidVersion, "invalid ICAP version"),
            (ParseError::UnsupportedVersion, "unsupported ICAP version"),
            (ParseError::InvalidStatus, "invalid ICAP status"),
            (ParseError::InvalidReason, "invalid ICAP reason phrase"),
            (ParseError::InvalidHeader, "invalid ICAP header field"),
            (
                ParseError::InvalidComposition,
                "invalid ICAP message composition",
            ),
            (
                ParseError::ObsoleteLineFolding,
                "obsolete ICAP header line folding is disabled",
            ),
            (ParseError::TooManyHeaders, "too many ICAP header fields"),
            (ParseError::HeadTooLarge, "ICAP message head is too large"),
            (ParseError::InvalidLineEnding, "invalid ICAP line ending"),
        ];
        for (error, expected) in cases {
            assert_eq!(error.to_string(), expected);
        }
        assert_eq!(
            InvalidComposition.to_string(),
            "invalid ICAP message composition"
        );
    }
}
