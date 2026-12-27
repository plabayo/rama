use super::{StreamDependency, StreamId, util};
use crate::{
    HeaderMap, HeaderName, HeaderValue, IntoOrderedIter, Method, Request, StatusCode, Uri, Version,
    header,
    proto::{
        ReceivedHeaderValueWhitespace,
        ext::Protocol,
        h2::{
            PseudoHeader, PseudoHeaderOrder, PseudoHeaderOrderIter, PseudoHeaderSensitivity,
            frame::{Error, Frame, Head, Kind},
            hpack::{self, BytesStr, Header, NeverIndexedPseudo},
        },
    },
};

use rama_core::bytes::{Buf, BufMut, Bytes, BytesMut};
use rama_core::telemetry::tracing;

use std::fmt;
use std::io::Cursor;
use std::mem;
use std::ops::{ControlFlow, Range};
use std::sync::Arc;

type EncodeBuf<'a> = rama_core::bytes::buf::Limit<&'a mut BytesMut>;

const MAX_HEADER_LIST_ABUSE_MULTIPLIER: usize = 4;

/// Header frame
///
/// This could be either a request or a response.
#[derive(Eq, PartialEq)]
pub struct Headers {
    /// The ID of the stream with which this frame is associated.
    stream_id: StreamId,

    /// The stream dependency information, if any.
    stream_dep: Option<StreamDependency>,

    /// The header block fragment
    header_block: HeaderBlock,

    /// The associated flags
    flags: HeadersFlag,
}

#[derive(Copy, Clone, Eq, PartialEq)]
pub struct HeadersFlag(u8);

#[derive(Eq, PartialEq)]
pub struct PushPromise {
    /// The ID of the stream with which this frame is associated.
    stream_id: StreamId,

    /// The ID of the stream being reserved by this PushPromise.
    promised_id: StreamId,

    /// The header block fragment
    header_block: HeaderBlock,

    /// The associated flags
    flags: PushPromiseFlag,
}

#[derive(Copy, Clone, Eq, PartialEq)]
pub struct PushPromiseFlag(u8);

#[derive(Debug)]
pub struct Continuation {
    /// Stream ID of continuation frame
    stream_id: StreamId,

    header_block: EncodingHeaderBlock,
}

// TODO: These fields shouldn't be `pub`
#[derive(Debug, Default)]
pub struct Pseudo {
    // Request
    pub method: Option<Method>,
    pub scheme: Option<BytesStr>,
    pub authority: Option<BytesStr>,
    pub path: Option<BytesStr>,
    pub protocol: Option<Protocol>,

    // Response
    pub status: Option<StatusCode>,

    // Order
    pub order: PseudoHeaderOrder,

    /// Never-index requirements retained across HTTP/2 and HTTP/3 forwarding.
    pub sensitivity: PseudoHeaderSensitivity,
}

impl PartialEq for Pseudo {
    fn eq(&self, other: &Self) -> bool {
        let Self {
            method,
            scheme,
            authority,
            path,
            protocol,
            status,
            order: _,
            sensitivity,
        } = self;
        let Self {
            method: other_method,
            scheme: other_scheme,
            authority: other_authority,
            path: other_path,
            protocol: other_protocol,
            status: other_status,
            order: _,
            sensitivity: other_sensitivity,
        } = other;
        (
            method,
            scheme,
            authority,
            path,
            protocol,
            status,
            sensitivity,
        ) == (
            other_method,
            other_scheme,
            other_authority,
            other_path,
            other_protocol,
            other_status,
            other_sensitivity,
        )
    }
}

impl Eq for Pseudo {}

#[derive(Debug)]
struct Iter {
    /// Pseudo headers
    pseudo: Option<Pseudo>,

    /// Desired Pseudo header order
    pseudo_order: PseudoHeaderOrderIter,

    /// Header fields
    fields: IntoOrderedIter<HeaderValue>,
}

/// A header block's fields: its own, or shared with the [`RequestHeaders`] of the
/// request they are sent for.
///
/// [`RequestHeaders`]: crate::proto::RequestHeaders
#[derive(Debug)]
enum Fields {
    Owned(HeaderMap),
    Shared(Arc<HeaderMap>),
}

impl Fields {
    fn get(&self) -> &HeaderMap {
        match self {
            Self::Owned(fields) => fields,
            Self::Shared(fields) => fields,
        }
    }

    fn get_mut(&mut self) -> &mut HeaderMap {
        match self {
            Self::Owned(fields) => fields,
            Self::Shared(fields) => Arc::make_mut(fields),
        }
    }

    fn into_owned(self) -> HeaderMap {
        match self {
            Self::Owned(fields) => fields,
            Self::Shared(fields) => Arc::unwrap_or_clone(fields),
        }
    }
}

#[derive(Debug)]
struct HeaderBlock {
    /// The decoded header fields
    fields: Fields,

    /// Precomputed size of all of our header fields, for perf reasons
    field_size: usize,

    decode_state: DecodeState,

    /// Pseudo headers, these are broken out as they must be sent as part of the
    /// headers frame.
    pseudo: Pseudo,
}

#[derive(Debug, Default)]
struct DecodeState {
    discarded_size: u64,
    decoded_pseudo: u8,
    wire_field_seen: bool,
    saw_regular_wire_field: bool,

    /// Set to true if decoding went over the max header list size.
    is_over_size: bool,

    /// Set to true if a field name or value is not valid: the message is malformed.
    is_malformed: bool,
}

impl PartialEq for HeaderBlock {
    fn eq(&self, other: &Self) -> bool {
        self.fields.get() == other.fields.get()
            && self.field_size == other.field_size
            && self.decode_state.is_over_size == other.decode_state.is_over_size
            && self.decode_state.is_malformed == other.decode_state.is_malformed
            && self.pseudo == other.pseudo
    }
}

impl Eq for HeaderBlock {}

#[derive(Debug)]
struct EncodingHeaderBlock {
    hpack: BytesMut,
}

const END_STREAM: u8 = 0x1;
const END_HEADERS: u8 = 0x4;
const PADDED: u8 = 0x8;
const PRIORITY: u8 = 0x20;
const ALL: u8 = END_STREAM | END_HEADERS | PADDED | PRIORITY;

// ===== impl Headers =====

impl Headers {
    /// Create a new HEADERS frame
    pub fn new(
        stream_id: StreamId,
        pseudo: Pseudo,
        fields: HeaderMap,
        stream_dep: Option<StreamDependency>,
    ) -> Self {
        Self {
            stream_id,
            stream_dep,
            header_block: HeaderBlock::new(pseudo, fields),
            flags: HeadersFlag::default(),
        }
    }

    #[must_use]
    pub fn trailers(stream_id: StreamId, fields: HeaderMap) -> Self {
        let mut flags = HeadersFlag::default();
        flags.set_end_stream();

        Self {
            stream_id,
            stream_dep: None,
            header_block: HeaderBlock::new(Pseudo::default(), fields),
            flags,
        }
    }

    /// Loads the header frame but doesn't actually do HPACK decoding.
    ///
    /// HPACK decoding is done in the `load_hpack` step.
    pub fn load(head: Head, mut src: BytesMut) -> Result<(Self, BytesMut), Error> {
        let flags = HeadersFlag(head.flag());
        let mut pad = 0;

        tracing::trace!("loading headers; flags={:?}", flags);

        if head.stream_id().is_zero() {
            return Err(Error::InvalidStreamId);
        }

        // Read the padding length
        if flags.is_padded() {
            if src.is_empty() {
                return Err(Error::MalformedMessage);
            }
            pad = src[0] as usize;

            // Drop the padding
            src.advance(1);
        }

        // Read the stream dependency
        let stream_dep = if flags.is_priority() {
            if src.len() < 5 {
                return Err(Error::MalformedMessage);
            }
            let stream_dep = StreamDependency::load(&src[..5])?;

            // Drop the next 5 bytes
            src.advance(5);

            Some(stream_dep)
        } else {
            None
        };

        if pad > 0 {
            if pad > src.len() {
                return Err(Error::TooMuchPadding);
            }

            let len = src.len() - pad;
            src.truncate(len);
        }

        let headers = Self {
            stream_id: head.stream_id(),
            stream_dep,
            header_block: HeaderBlock {
                fields: Fields::Owned(HeaderMap::new()),
                field_size: 0,
                decode_state: DecodeState::default(),
                pseudo: Pseudo::default(),
            },
            // The prefix has been consumed. Keep one source of truth for
            // priority, as for a locally constructed frame.
            flags: HeadersFlag(flags.0 & (END_STREAM | END_HEADERS)),
        };

        Ok((headers, src))
    }

    pub fn load_hpack(
        &mut self,
        src: &mut BytesMut,
        max_header_list_size: usize,
        max_headers: usize,
        decoder: &mut hpack::Decoder,
        header_value_whitespace: ReceivedHeaderValueWhitespace,
    ) -> Result<(), Error> {
        self.header_block.load(
            src,
            max_header_list_size,
            max_headers,
            decoder,
            header_value_whitespace,
        )
    }

    pub fn stream_id(&self) -> StreamId {
        self.stream_id
    }

    pub fn is_end_headers(&self) -> bool {
        self.flags.is_end_headers()
    }

    /// Priority carried on these HEADERS, including explicit defaults.
    pub fn stream_dependency(&self) -> Option<&StreamDependency> {
        self.stream_dep.as_ref()
    }

    /// Set or omit the priority prefix of this frame.
    pub fn set_stream_dependency(&mut self, dependency: Option<StreamDependency>) {
        self.stream_dep = dependency;
    }

    /// Whether the stream depends on itself: a stream error once its field block is decoded,
    /// as the HPACK state it updates is the connection's (RFC 9113 §5.3.1).
    pub fn depends_on_itself(&self) -> bool {
        self.stream_dep
            .as_ref()
            .is_some_and(|dep| dep.dependency_id == self.stream_id)
    }

    pub fn set_end_headers(&mut self) {
        self.flags.set_end_headers();
    }

    pub fn is_end_stream(&self) -> bool {
        self.flags.is_end_stream()
    }

    pub fn set_end_stream(&mut self) {
        self.flags.set_end_stream()
    }

    pub fn is_over_size(&self) -> bool {
        self.header_block.decode_state.is_over_size
    }

    /// Whether a field name or value in the decoded block is not valid.
    pub fn is_malformed(&self) -> bool {
        self.header_block.decode_state.is_malformed
    }

    pub fn calculate_header_list_size(&self) -> usize {
        self.header_block.calculate_header_list_size()
    }

    pub fn into_parts(self) -> (Pseudo, HeaderMap) {
        (
            self.header_block.pseudo,
            self.header_block.fields.into_owned(),
        )
    }

    /// Shares the fields of this frame, as they will be sent, with the caller.
    pub fn share_fields(&mut self) -> Arc<HeaderMap> {
        let fields = match mem::replace(
            &mut self.header_block.fields,
            Fields::Owned(HeaderMap::new()),
        ) {
            Fields::Owned(fields) => Arc::new(fields),
            Fields::Shared(fields) => fields,
        };
        self.header_block.fields = Fields::Shared(fields.clone());
        fields
    }

    pub fn pseudo_mut(&mut self) -> &mut Pseudo {
        &mut self.header_block.pseudo
    }

    pub fn pseudo(&self) -> &Pseudo {
        &self.header_block.pseudo
    }

    /// Whether it has status 1xx
    pub fn is_informational(&self) -> bool {
        self.header_block.pseudo.is_informational()
    }

    pub fn fields(&self) -> &HeaderMap {
        self.header_block.fields.get()
    }

    pub fn into_fields(self) -> HeaderMap {
        self.header_block.fields.into_owned()
    }

    pub fn encode(
        self,
        encoder: &mut hpack::Encoder,
        dst: &mut EncodeBuf<'_>,
    ) -> Option<Continuation> {
        // At this point, the `is_end_headers` flag should always be set
        debug_assert!(self.flags.is_end_headers());

        // Get the HEADERS frame head
        let head = self.head();

        self.header_block
            .into_encoding(encoder)
            .encode(head, dst, Some(encoder), |dst| {
                if let Some(dep) = self.stream_dep {
                    dep.encode(dst);
                }
            })
    }

    fn head(&self) -> Head {
        let mut flags = u8::from(self.flags);
        if self.stream_dep.is_some() {
            flags |= PRIORITY;
        }
        Head::new(Kind::Headers, flags, self.stream_id)
    }
}

impl<T> From<Headers> for Frame<T> {
    fn from(src: Headers) -> Self {
        Self::Headers(Box::new(src))
    }
}

impl fmt::Debug for Headers {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        let mut builder = f.debug_struct("Headers");
        builder
            .field("stream_id", &self.stream_id)
            .field("flags", &self.flags);

        if let Some(ref protocol) = self.header_block.pseudo.protocol {
            builder.field("protocol", protocol);
        }

        if let Some(ref dep) = self.stream_dep {
            builder.field("stream_dep", dep);
        }

        // `fields` and `pseudo` purposefully not included
        builder.finish()
    }
}

// ===== util =====

#[derive(Debug, PartialEq, Eq)]
pub struct ParseU64Error;

pub fn parse_u64(src: &[u8]) -> Result<u64, ParseU64Error> {
    if src.is_empty() || src.len() > 19 {
        // Require at least one digit and avoid overflow.
        return Err(ParseU64Error);
    }

    let mut ret = 0;

    for &d in src {
        if !d.is_ascii_digit() {
            return Err(ParseU64Error);
        }

        ret *= 10;
        ret += (d - b'0') as u64;
    }

    Ok(ret)
}

// ===== impl PushPromise =====

#[derive(Debug)]
pub enum PushPromiseHeaderError {
    InvalidContentLength(Result<u64, ParseU64Error>),
    NotSafeAndCacheable,
}

impl PushPromise {
    pub fn new(
        stream_id: StreamId,
        promised_id: StreamId,
        pseudo: Pseudo,
        fields: HeaderMap,
    ) -> Self {
        Self {
            flags: PushPromiseFlag::default(),
            header_block: HeaderBlock::new(pseudo, fields),
            promised_id,
            stream_id,
        }
    }

    pub fn validate_request(req: &Request<()>) -> Result<(), PushPromiseHeaderError> {
        // The spec has some requirements for promised request headers
        // [https://httpwg.org/specs/rfc7540.html#PushRequests]

        // A promised request "that indicates the presence of a request body
        // MUST reset the promised stream with a stream error"
        // Every line counts.
        for content_length in req.headers().get_all(header::CONTENT_LENGTH) {
            let parsed_length = parse_u64(content_length.as_bytes());
            if parsed_length != Ok(0) {
                return Err(PushPromiseHeaderError::InvalidContentLength(parsed_length));
            }
        }
        // "The server MUST include a method in the :method pseudo-header field
        // that is safe and cacheable"
        if !Self::safe_and_cacheable(req.method()) {
            return Err(PushPromiseHeaderError::NotSafeAndCacheable);
        }

        Ok(())
    }

    fn safe_and_cacheable(method: &Method) -> bool {
        // Cacheable: https://httpwg.org/specs/rfc7231.html#cacheable.methods
        // Safe: https://httpwg.org/specs/rfc7231.html#safe.methods
        //
        // QUERY (RFC 10008) is safe and cacheable too, but it is deliberately
        // excluded here: a promised request must not carry a body, and a QUERY
        // without its body (which *is* the query) is meaningless to push.
        method == Method::GET || method == Method::HEAD
    }

    pub fn fields(&self) -> &HeaderMap {
        self.header_block.fields.get()
    }

    pub fn into_fields(self) -> HeaderMap {
        self.header_block.fields.into_owned()
    }

    /// Loads the push promise frame but doesn't actually do HPACK decoding.
    ///
    /// HPACK decoding is done in the `load_hpack` step.
    pub fn load(head: Head, mut src: BytesMut) -> Result<(Self, BytesMut), Error> {
        let flags = PushPromiseFlag(head.flag());
        let mut pad = 0;

        if head.stream_id().is_zero() {
            return Err(Error::InvalidStreamId);
        }

        // Read the padding length
        if flags.is_padded() {
            if src.is_empty() {
                return Err(Error::MalformedMessage);
            }

            // TODO: Ensure payload is sized correctly
            pad = src[0] as usize;

            // Drop the padding
            src.advance(1);
        }

        if src.len() < 5 {
            return Err(Error::MalformedMessage);
        }

        let (promised_id, _) = StreamId::parse(&src[..4])?;
        // Drop promised_id bytes
        src.advance(4);

        if pad > 0 {
            if pad > src.len() {
                return Err(Error::TooMuchPadding);
            }

            let len = src.len() - pad;
            src.truncate(len);
        }

        let frame = Self {
            flags,
            header_block: HeaderBlock {
                fields: Fields::Owned(HeaderMap::new()),
                field_size: 0,
                decode_state: DecodeState::default(),
                pseudo: Pseudo::default(),
            },
            promised_id,
            stream_id: head.stream_id(),
        };
        Ok((frame, src))
    }

    pub fn load_hpack(
        &mut self,
        src: &mut BytesMut,
        max_header_list_size: usize,
        max_headers: usize,
        decoder: &mut hpack::Decoder,
        header_value_whitespace: ReceivedHeaderValueWhitespace,
    ) -> Result<(), Error> {
        self.header_block.load(
            src,
            max_header_list_size,
            max_headers,
            decoder,
            header_value_whitespace,
        )
    }

    pub fn calculate_header_list_size(&self) -> usize {
        self.header_block.calculate_header_list_size()
    }

    pub fn stream_id(&self) -> StreamId {
        self.stream_id
    }

    pub fn promised_id(&self) -> StreamId {
        self.promised_id
    }

    pub fn is_end_headers(&self) -> bool {
        self.flags.is_end_headers()
    }

    pub fn set_end_headers(&mut self) {
        self.flags.set_end_headers();
    }

    pub fn is_over_size(&self) -> bool {
        self.header_block.decode_state.is_over_size
    }

    /// Whether a field name or value in the decoded block is not valid.
    pub fn is_malformed(&self) -> bool {
        self.header_block.decode_state.is_malformed
    }

    pub fn encode(
        self,
        encoder: &mut hpack::Encoder,
        dst: &mut EncodeBuf<'_>,
    ) -> Option<Continuation> {
        // At this point, the `is_end_headers` flag should always be set
        debug_assert!(self.flags.is_end_headers());

        let head = self.head();
        let promised_id = self.promised_id;

        self.header_block
            .into_encoding(encoder)
            .encode(head, dst, Some(encoder), |dst| {
                dst.put_u32(promised_id.into());
            })
    }

    fn head(&self) -> Head {
        Head::new(Kind::PushPromise, self.flags.into(), self.stream_id)
    }

    /// Consume `self`, returning the parts of the frame
    pub fn into_parts(self) -> (Pseudo, HeaderMap) {
        (
            self.header_block.pseudo,
            self.header_block.fields.into_owned(),
        )
    }
}

impl<T> From<PushPromise> for Frame<T> {
    fn from(src: PushPromise) -> Self {
        Self::PushPromise(Box::new(src))
    }
}

impl fmt::Debug for PushPromise {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.debug_struct("PushPromise")
            .field("stream_id", &self.stream_id)
            .field("promised_id", &self.promised_id)
            .field("flags", &self.flags)
            // `fields` and `pseudo` purposefully not included
            .finish()
    }
}

// ===== impl Continuation =====

impl Continuation {
    fn head(&self) -> Head {
        Head::new(Kind::Continuation, END_HEADERS, self.stream_id)
    }

    pub fn encode(self, dst: &mut EncodeBuf<'_>) -> Option<Self> {
        // Get the CONTINUATION frame head
        let head = self.head();
        self.header_block.encode(head, dst, None, |_| {})
    }
}

// ===== impl Pseudo =====

impl Pseudo {
    fn take_header(&mut self, name: PseudoHeader) -> Option<hpack::Header<Option<HeaderName>>> {
        let header = match name {
            PseudoHeader::Method => self.method.take().map(hpack::Header::Method),
            PseudoHeader::Scheme => self.scheme.take().map(hpack::Header::Scheme),
            PseudoHeader::Authority => self.authority.take().map(hpack::Header::Authority),
            PseudoHeader::Path => self.path.take().map(hpack::Header::Path),
            PseudoHeader::Protocol => self.protocol.take().map(hpack::Header::Protocol),
            PseudoHeader::Status => self.status.take().map(hpack::Header::Status),
        }?;
        // Userinfo, kept only outside the HTTP family, is never indexed.
        let credentials = matches!(&header, hpack::Header::Authority(value) if value.contains('@'));
        Some(header.with_sensitive(self.sensitivity.is_sensitive(name) || credentials))
    }

    pub fn request(method: Method, uri: &Uri, protocol: Option<Protocol>) -> Self {
        // `:authority` and `:path` are rendered into one buffer, shared once frozen.
        let mut target = Vec::with_capacity(128);
        let authority_len = uri
            .write_h2_authority(&mut target)
            .is_ok()
            .then_some(target.len());

        let (scheme, path) = if method == Method::CONNECT && protocol.is_none() {
            // CONNECT (non-extended): no `:scheme`/`:path`.
            (None, None)
        } else {
            let wire_scheme = uri.scheme().map(|scheme| {
                if protocol.is_some() {
                    crate::proto::ext::extended_connect_pseudo_scheme(scheme)
                } else {
                    scheme
                }
            });
            // RFC 9113 §8.3.1: an OPTIONS request without a path is the "OPTIONS *"
            // form and carries `:path = *`, required for http(s) and how a received
            // `*` reads back for every scheme. The origin-form writer normalises an
            // absent path to `/`, so the absent path is detected via the typed accessor.
            let path = if method == Method::OPTIONS
                && !uri.is_asterisk()
                && uri.is_path_empty()
                && uri.query().is_none()
            {
                PathSource::Static("*")
            } else if wire_scheme
                .is_some_and(|scheme| crate::proto::ext::sends_empty_path(uri, scheme))
            {
                PathSource::Static("")
            } else {
                // `:path` mirrors origin-form, except that asterisk-form carries `*`.
                uri.write_h2_path(&mut target);
                PathSource::Rendered
            };
            (wire_scheme.map(pseudo_scheme), Some(path))
        };

        let target = Bytes::from(target);
        let rendered = |range: Range<usize>| {
            BytesStr::rendered(target.slice(range)).unwrap_or_else(|_| BytesStr::from_static(""))
        };
        let path = path.map(|path| match path {
            PathSource::Static(value) => BytesStr::from_static(value),
            PathSource::Rendered => rendered(authority_len.unwrap_or(0)..target.len()),
        });

        let mut pseudo = Self {
            method: Some(method),
            scheme,
            authority: None,
            path,
            protocol,
            status: None,
            order: PseudoHeaderOrder::default(),
            sensitivity: PseudoHeaderSensitivity::default(),
        };
        if let Some(authority_len) = authority_len {
            // The path shares this buffer: an indexed authority copies itself rather than
            // keep a long path alive.
            let authority = BytesStr::try_from(target.slice(0..authority_len))
                .unwrap_or_else(|_| BytesStr::from_static(""));
            pseudo.set_authority(authority);
        }
        pseudo
    }

    /// Returns true if no pseudo-header fields are present.
    ///
    /// Used to validate trailers, which MUST NOT contain pseudo-headers
    /// (RFC 9113 §8.1).
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.method.is_none()
            && self.scheme.is_none()
            && self.authority.is_none()
            && self.path.is_none()
            && self.protocol.is_none()
            && self.status.is_none()
    }

    /// The value of the pseudo-header `name`, if present.
    #[must_use]
    pub fn value(&self, name: PseudoHeader) -> Option<&str> {
        match name {
            PseudoHeader::Method => self.method.as_ref().map(Method::as_str),
            PseudoHeader::Scheme => self.scheme.as_deref(),
            PseudoHeader::Authority => self.authority.as_deref(),
            PseudoHeader::Path => self.path.as_deref(),
            PseudoHeader::Protocol => self.protocol.as_ref().map(Protocol::as_str),
            PseudoHeader::Status => self.status.as_ref().map(StatusCode::as_str),
        }
    }

    #[must_use]
    pub fn response(status: StatusCode) -> Self {
        Self {
            method: None,
            scheme: None,
            authority: None,
            path: None,
            protocol: None,
            status: Some(status),
            order: PseudoHeaderOrder::default(),
            sensitivity: PseudoHeaderSensitivity::default(),
        }
    }

    pub fn set_status(&mut self, value: StatusCode) {
        self.status = Some(value);
    }

    pub fn set_scheme(&mut self, scheme: &rama_net::Protocol) {
        self.scheme = Some(pseudo_scheme(scheme));
    }

    pub fn set_protocol(&mut self, protocol: Protocol) {
        self.protocol = Some(protocol);
    }

    pub fn set_authority(&mut self, authority: BytesStr) {
        self.authority = Some(authority);
    }

    /// Whether it has status 1xx
    pub fn is_informational(&self) -> bool {
        self.status.is_some_and(|status| status.is_informational())
    }
}

// ===== impl EncodingHeaderBlock =====

impl EncodingHeaderBlock {
    fn encode<F>(
        mut self,
        head: Head,
        dst: &mut EncodeBuf<'_>,
        encoder: Option<&mut hpack::Encoder>,
        f: F,
    ) -> Option<Continuation>
    where
        F: FnOnce(&mut EncodeBuf<'_>),
    {
        let head_pos = dst.get_ref().len();

        // At this point, we don't know how big the h2 frame will be.
        // So, we write the head with length 0, then write the body, and
        // finally write the length once we know the size.
        head.encode(0, dst);

        let payload_pos = dst.get_ref().len();

        f(dst);

        // Now, encode the header payload
        let continuation = if self.hpack.len() > dst.remaining_mut() {
            let head_part = self.hpack.split_to(dst.remaining_mut());
            dst.put_slice(&head_part);

            Some(Continuation {
                stream_id: head.stream_id(),
                header_block: self,
            })
        } else {
            dst.put_slice(&self.hpack);
            // The block is fully written, so the buffer can be reused by the
            // next frame on this connection.
            if let Some(encoder) = encoder {
                encoder.return_scratch(self.hpack);
            }

            None
        };

        // Compute the header block length
        let payload_len = (dst.get_ref().len() - payload_pos) as u64;

        // Write the frame length
        let payload_len_be = payload_len.to_be_bytes();
        assert!(payload_len_be[0..5].iter().all(|b| *b == 0));
        (dst.get_mut()[head_pos..head_pos + 3]).copy_from_slice(&payload_len_be[5..]);

        if continuation.is_some() {
            // There will be continuation frames, so the `is_end_headers` flag
            // must be unset
            debug_assert!(dst.get_ref()[head_pos + 4] & END_HEADERS == END_HEADERS);

            dst.get_mut()[head_pos + 4] -= END_HEADERS;
        }

        continuation
    }
}

// ===== impl Iter =====

impl Iterator for Iter {
    type Item = hpack::Header<Option<HeaderName>>;

    fn next(&mut self) -> Option<Self::Item> {
        if let Some(ref mut pseudo) = self.pseudo {
            for name in self.pseudo_order.by_ref() {
                if let Some(header) = pseudo.take_header(name) {
                    return Some(header);
                }
            }

            // Fields added by middleware may not occur in the recorded order.
            for name in [
                PseudoHeader::Method,
                PseudoHeader::Scheme,
                PseudoHeader::Authority,
                PseudoHeader::Path,
                PseudoHeader::Protocol,
                PseudoHeader::Status,
            ] {
                if let Some(header) = pseudo.take_header(name) {
                    return Some(header);
                }
            }
        }

        self.pseudo = None;

        self.fields
            .next()
            .map(|(name, value)| hpack::Header::Field {
                name: Some(name),
                value,
            })
    }
}

// ===== impl HeadersFlag =====

impl HeadersFlag {
    pub fn empty() -> Self {
        Self(0)
    }

    pub fn load(bits: u8) -> Self {
        Self(bits & ALL)
    }

    pub fn is_end_stream(self) -> bool {
        self.0 & END_STREAM == END_STREAM
    }

    pub fn set_end_stream(&mut self) {
        self.0 |= END_STREAM;
    }

    pub fn is_end_headers(self) -> bool {
        self.0 & END_HEADERS == END_HEADERS
    }

    pub fn set_end_headers(&mut self) {
        self.0 |= END_HEADERS;
    }

    pub fn is_padded(self) -> bool {
        self.0 & PADDED == PADDED
    }

    pub fn is_priority(self) -> bool {
        self.0 & PRIORITY == PRIORITY
    }
}

impl Default for HeadersFlag {
    /// Returns a `HeadersFlag` value with `END_HEADERS` set.
    fn default() -> Self {
        Self(END_HEADERS)
    }
}

impl From<HeadersFlag> for u8 {
    fn from(src: HeadersFlag) -> Self {
        src.0
    }
}

impl fmt::Debug for HeadersFlag {
    fn fmt(&self, fmt: &mut fmt::Formatter) -> fmt::Result {
        util::debug_flags(fmt, self.0)
            .flag_if(self.is_end_headers(), "END_HEADERS")
            .flag_if(self.is_end_stream(), "END_STREAM")
            .flag_if(self.is_padded(), "PADDED")
            .flag_if(self.is_priority(), "PRIORITY")
            .finish()
    }
}

// ===== impl PushPromiseFlag =====

impl PushPromiseFlag {
    pub fn empty() -> Self {
        Self(0)
    }

    pub fn load(bits: u8) -> Self {
        Self(bits & ALL)
    }

    pub fn is_end_headers(self) -> bool {
        self.0 & END_HEADERS == END_HEADERS
    }

    pub fn set_end_headers(&mut self) {
        self.0 |= END_HEADERS;
    }

    pub fn is_padded(self) -> bool {
        self.0 & PADDED == PADDED
    }
}

impl Default for PushPromiseFlag {
    /// Returns a `PushPromiseFlag` value with `END_HEADERS` set.
    fn default() -> Self {
        Self(END_HEADERS)
    }
}

impl From<PushPromiseFlag> for u8 {
    fn from(src: PushPromiseFlag) -> Self {
        src.0
    }
}

impl fmt::Debug for PushPromiseFlag {
    fn fmt(&self, fmt: &mut fmt::Formatter) -> fmt::Result {
        util::debug_flags(fmt, self.0)
            .flag_if(self.is_end_headers(), "END_HEADERS")
            .flag_if(self.is_padded(), "PADDED")
            .finish()
    }
}

// ===== HeaderBlock =====

impl HeaderBlock {
    fn new(pseudo: Pseudo, fields: HeaderMap) -> Self {
        Self {
            field_size: calculate_headermap_size(&fields),
            fields: Fields::Owned(fields),
            decode_state: DecodeState::default(),
            pseudo,
        }
    }

    fn load(
        &mut self,
        src: &mut BytesMut,
        max_header_list_size: usize,
        max_headers: usize,
        decoder: &mut hpack::Decoder,
        header_value_whitespace: ReceivedHeaderValueWhitespace,
    ) -> Result<(), Error> {
        // Sizes are counted in 64 bits so neither limit can be hidden by `usize` overflow.
        let max_header_list_size = max_header_list_size as u64;
        let max_header_list_abuse_size =
            max_header_list_size.saturating_mul(MAX_HEADER_LIST_ABUSE_MULTIPLIER as u64);
        let has_retained_regular_field = !self.fields.get().is_empty();
        let mut headers_size = self
            .retained_header_list_size()
            .saturating_add(self.decode_state.discarded_size);
        let state = &mut self.decode_state;

        macro_rules! set_pseudo {
            ($name:expr, $field:ident, $val:expr) => {{
                let bit = $name as u8;
                let seen = state.decoded_pseudo & bit != 0 || self.pseudo.$field.is_some();
                state.decoded_pseudo |= bit;
                self.pseudo.order.push($name);
                if has_retained_regular_field || state.saw_regular_wire_field {
                    tracing::trace!("load_hpack; header malformed -- pseudo not at head of block");
                    state.is_malformed = true;
                } else if seen {
                    tracing::trace!("load_hpack; header malformed -- repeated pseudo");
                    state.is_malformed = true;
                } else if !header::is_valid_h2_h3_field_value($val.as_str().as_bytes()) {
                    tracing::trace!("load_hpack; header malformed -- invalid pseudo value");
                    state.is_malformed = true;
                } else if !state.is_over_size {
                    self.pseudo.$field = Some($val);
                    return ControlFlow::Continue(());
                }
            }};
        }

        let mut cursor = Cursor::new(src);

        // Discarded fields still update the connection's HPACK table.
        let mut header_list_way_too_large = false;
        let res = decoder.decode_fragment(&mut cursor, !state.wire_field_seen, |header| {
            state.wire_field_seen = true;
            let field_size = match &header {
                Ok(header) => header.len(),
                Err(field) => field.len(),
            } as u64;
            headers_size = headers_size.saturating_add(field_size);
            if headers_size > max_header_list_abuse_size {
                state.discarded_size = state.discarded_size.saturating_add(field_size);
                header_list_way_too_large = true;
                return ControlFlow::Break(());
            }
            if headers_size > max_header_list_size && !state.is_over_size {
                tracing::trace!("load_hpack; header list size over max");
                state.is_over_size = true;
            }

            let header = match header {
                Ok(header) => header,
                Err(field) => {
                    tracing::trace!("load_hpack; invalid field name or value");
                    state.is_malformed = true;
                    if let Ok(name) = PseudoHeader::from_bytes(field.name()) {
                        state.decoded_pseudo |= name as u8;
                    } else {
                        state.saw_regular_wire_field |= !field.name().starts_with(b":");
                    }
                    state.discarded_size = state.discarded_size.saturating_add(field_size);
                    return ControlFlow::Continue(());
                }
            };
            if let Header::NeverIndexed(ref value) = header {
                self.pseudo.sensitivity.set_sensitive(value.name(), true);
            }
            match header {
                Header::Field { name, mut value } => {
                    state.saw_regular_wire_field = true;
                    // The size counted above is that of the field as received, before trimming.
                    let Ok(()) =
                        header_value_whitespace.apply_to(Version::HTTP_2, &name, &mut value)
                    else {
                        state.is_malformed = true;
                        state.discarded_size = state.discarded_size.saturating_add(field_size);
                        return ControlFlow::Continue(());
                    };
                    if header::hop_by_hop::is_connection_specific_header(&name) {
                        tracing::trace!("load_hpack; connection level header");
                        state.is_malformed = true;
                    } else if name == header::TE
                        && !header::hop_by_hop::is_te_trailers(value.as_bytes())
                    {
                        tracing::trace!("load_hpack; TE header not set to trailers");
                        state.is_malformed = true;
                    } else if !state.is_over_size {
                        if self.fields.get().len() >= max_headers {
                            tracing::trace!("load_hpack; header count over max");
                            state.is_over_size = true;
                        } else if self.fields.get_mut().try_append(name, value).is_err() {
                            state.is_over_size = true;
                        } else {
                            self.field_size = self
                                .field_size
                                .saturating_add(usize::try_from(field_size).unwrap_or(usize::MAX));
                            return ControlFlow::Continue(());
                        }
                    }
                }
                Header::Authority(v) | Header::NeverIndexed(NeverIndexedPseudo::Authority(v)) => {
                    set_pseudo!(PseudoHeader::Authority, authority, v)
                }
                Header::Method(v) | Header::NeverIndexed(NeverIndexedPseudo::Method(v)) => {
                    set_pseudo!(PseudoHeader::Method, method, v)
                }
                Header::Scheme(v) | Header::NeverIndexed(NeverIndexedPseudo::Scheme(v)) => {
                    set_pseudo!(PseudoHeader::Scheme, scheme, v)
                }
                Header::Path(v) | Header::NeverIndexed(NeverIndexedPseudo::Path(v)) => {
                    set_pseudo!(PseudoHeader::Path, path, v)
                }
                Header::Protocol(v) | Header::NeverIndexed(NeverIndexedPseudo::Protocol(v)) => {
                    set_pseudo!(PseudoHeader::Protocol, protocol, v)
                }
                Header::Status(v) | Header::NeverIndexed(NeverIndexedPseudo::Status(v)) => {
                    set_pseudo!(PseudoHeader::Status, status, v)
                }
            }
            state.discarded_size = state.discarded_size.saturating_add(field_size);
            ControlFlow::Continue(())
        });

        match res {
            Ok(()) => {}
            Err(e) => {
                tracing::trace!("hpack decoding error; err={:?}", e);
                return Err(e.into());
            }
        }

        if header_list_way_too_large {
            tracing::trace!("header list way too large; aborting connection");
            return Err(Error::HeaderListWayTooLarge);
        }

        Ok(())
    }

    fn into_encoding(self, encoder: &mut hpack::Encoder) -> EncodingHeaderBlock {
        let mut hpack = encoder.take_scratch();
        hpack.clear();
        let pseudo_order = self.pseudo.order.iter();
        match self.fields {
            Fields::Owned(fields) => encoder.encode(
                Iter {
                    pseudo_order,
                    pseudo: Some(self.pseudo),
                    fields: fields.into_ordered_iter(),
                },
                &mut hpack,
            ),
            // Values are reference counted, so encoding from the shared map copies none.
            Fields::Shared(fields) => encoder.encode(
                Iter {
                    pseudo_order,
                    pseudo: Some(self.pseudo),
                    fields: HeaderMap::new().into_ordered_iter(),
                }
                .chain(fields.ordered_iter().map(|(name, value)| {
                    hpack::Header::Field {
                        name: Some(name.clone()),
                        value: value.clone(),
                    }
                })),
                &mut hpack,
            ),
        }

        EncodingHeaderBlock { hpack }
    }

    /// Calculates the size of the currently decoded header list.
    ///
    /// According to http://httpwg.org/specs/rfc7540.html#SETTINGS_MAX_HEADER_LIST_SIZE
    ///
    /// > The value is based on the uncompressed size of header fields,
    /// > including the length of the name and value in octets plus an
    /// > overhead of 32 octets for each header field.
    fn calculate_header_list_size(&self) -> usize {
        usize::try_from(self.retained_header_list_size()).unwrap_or(usize::MAX)
    }

    fn retained_header_list_size(&self) -> u64 {
        macro_rules! pseudo_size {
            ($name:ident) => {{
                self.pseudo.$name.as_ref().map_or(0, |m| {
                    decoded_header_size(stringify!($name).len() + 1, m.as_str().len()) as u64
                })
            }};
        }

        pseudo_size!(method)
            + pseudo_size!(scheme)
            + pseudo_size!(status)
            + pseudo_size!(authority)
            + pseudo_size!(path)
            + pseudo_size!(protocol)
            + self.field_size as u64
    }
}

fn calculate_headermap_size(map: &HeaderMap) -> usize {
    map.iter()
        .map(|(name, value)| decoded_header_size(name.as_str().len(), value.len()))
        .fold(0, usize::saturating_add)
}

fn decoded_header_size(name: usize, value: usize) -> usize {
    name.saturating_add(value).saturating_add(32)
}

/// Where a request's `:path` comes from.
enum PathSource {
    Static(&'static str),
    Rendered,
}

/// `:scheme` for `scheme`, without a copy for http(s).
fn pseudo_scheme(scheme: &rama_net::Protocol) -> BytesStr {
    match scheme.as_str() {
        "https" => BytesStr::from_static("https"),
        "http" => BytesStr::from_static("http"),
        other => BytesStr::from(other),
    }
}

#[cfg(test)]
mod test {
    use super::*;
    use crate::proto::h2::hpack::DecoderError;

    #[test]
    fn headers_priority_wire_bytes() {
        for (dep, prefix) in [
            (None, &[][..]),
            (
                Some(StreamDependency::new(StreamId::ZERO, 15, false)),
                &[0, 0, 0, 0, 15],
            ),
            (
                Some(StreamDependency::new(StreamId::new(3), 0, true)),
                &[0x80, 0, 0, 3, 0],
            ),
            (
                Some(StreamDependency::new(StreamId::MAX, 255, false)),
                &[0x7f, 255, 255, 255, 255],
            ),
        ] {
            let mut frame = Headers::new(
                StreamId::new(5),
                Pseudo::default(),
                HeaderMap::new(),
                dep.clone(),
            );
            frame.set_end_stream();
            let mut buf = BytesMut::new();
            assert!(
                frame
                    .encode(
                        &mut hpack::Encoder::default(),
                        &mut (&mut buf).limit(16_384 + 9)
                    )
                    .is_none()
            );
            let flags = if dep.is_some() { 0x25 } else { 5 };
            assert_eq!(&buf[..9], &[0, 0, prefix.len() as u8, 1, flags, 0, 0, 0, 5]);
            assert_eq!(&buf[9..], prefix);
            let (decoded, rest) = Headers::load(
                Head::new(Kind::Headers, flags, StreamId::new(5)),
                buf.split_off(9),
            )
            .unwrap();
            assert!(rest.is_empty());
            assert_eq!(decoded.stream_dependency(), dep.as_ref());
        }
    }

    #[test]
    fn priority_consumes_only_first_frame_capacity() {
        fn encode(max: usize, dep: Option<StreamDependency>) -> BytesMut {
            let mut fields = HeaderMap::new();
            fields.insert(
                HeaderName::from_static("x-big"),
                HeaderValue::from_str(&"b".repeat(48_000)).unwrap(),
            );
            let mut frame = Headers::new(StreamId::new(3), Pseudo::default(), fields, dep);
            frame.set_end_stream();
            let mut buf = BytesMut::new();
            let mut next = frame.encode(
                &mut hpack::Encoder::default(),
                &mut (&mut buf).limit(max + 9),
            );
            while let Some(frame) = next {
                next = frame.encode(&mut (&mut buf).limit(max + 9));
            }
            buf
        }
        let plain = encode(65_535, None);
        let hpack = &plain[9..];
        for max in [16_384, hpack.len(), hpack.len() + 4, hpack.len() + 5] {
            let mut buf = encode(
                max,
                Some(StreamDependency::new(StreamId::new(1), 255, true)),
            );
            let mut remaining = hpack;
            let mut first = true;
            while !buf.is_empty() {
                let size = buf.get_uint(3) as usize;
                let prefix = if first { 5 } else { 0 };
                assert_eq!(size, max.min(remaining.len() + prefix));
                assert_eq!(buf.get_u8(), if first { 1 } else { 9 });
                let end = size == remaining.len() + prefix;
                assert_eq!(
                    buf.get_u8(),
                    (if first { 0x21 } else { 0 }) | if end { 4 } else { 0 }
                );
                assert_eq!(buf.get_u32(), 3);
                if first {
                    assert_eq!(&buf.split_to(5)[..], &[0x80, 0, 0, 1, 255]);
                }
                let (part, rest) = remaining.split_at(size - prefix);
                assert_eq!(&buf.split_to(part.len())[..], part);
                remaining = rest;
                first = false;
            }
            assert!(remaining.is_empty());
        }
    }

    /// A shared block encodes byte for byte as an owned one: order, duplicates,
    /// casing, never-index, empty values, removed fields and CONTINUATION, also
    /// against a dynamic table an earlier block filled.
    #[test]
    fn shared_fields_encode_like_owned_fields() {
        fn fields() -> HeaderMap {
            let mut fields = HeaderMap::new();
            fields.append(
                HeaderName::from_static("x-a"),
                HeaderValue::from_static("1"),
            );
            fields.append(header::COOKIE, HeaderValue::from_static("a=1"));
            let mut secret = HeaderValue::from_static("token");
            secret.set_sensitive(true);
            fields.append(header::AUTHORIZATION, secret);
            fields.append(
                HeaderName::from_bytes(b"X-Mixed-Case").unwrap(),
                HeaderValue::from_static("v"),
            );
            fields.append(
                HeaderName::from_static("x-a"),
                HeaderValue::from_static("2"),
            );
            fields.append(
                HeaderName::from_static("x-gone"),
                HeaderValue::from_static("g"),
            );
            fields.append(
                HeaderName::from_static("x-empty"),
                HeaderValue::from_static(""),
            );
            fields.append(
                HeaderName::from_static("x-big"),
                HeaderValue::from_str(&"b".repeat(40_000)).unwrap(),
            );
            fields.remove("x-gone");
            fields
        }

        fn encode(share: bool) -> Vec<u8> {
            let mut encoder = hpack::Encoder::default();
            let mut wire = Vec::new();
            for id in [1u32, 3] {
                let pseudo =
                    Pseudo::request(Method::GET, &"https://example.com/p".parse().unwrap(), None);
                let mut frame = Headers::new(StreamId::from(id), pseudo, fields(), None);
                if share {
                    let shared = frame.share_fields();
                    assert_eq!(Arc::strong_count(&shared), 2);
                }
                let mut buf = BytesMut::new();
                let mut next = frame.encode(&mut encoder, &mut (&mut buf).limit(16_384 + 9));
                while let Some(continuation) = next {
                    next = continuation.encode(&mut (&mut buf).limit(16_384 + 9));
                }
                wire.extend_from_slice(&buf);
            }
            wire
        }

        let owned = encode(false);
        assert!(owned.len() > 40_000);
        assert_eq!(encode(true), owned);
    }

    #[test]
    fn every_promised_content_length_line_counts() {
        for (lengths, valid) in [
            (&[][..], true),
            (&["0"][..], true),
            (&["0", "0"][..], true),
            (&[""][..], false),
            (&["00"][..], true),
            (&["5"][..], false),
            (&["0", "5"][..], false),
            (&["5", "0"][..], false),
        ] {
            let mut req = Request::new(());
            for length in lengths {
                req.headers_mut()
                    .append(header::CONTENT_LENGTH, HeaderValue::from_static(length));
            }
            assert_eq!(
                PushPromise::validate_request(&req).is_ok(),
                valid,
                "{lengths:?}"
            );
        }
    }

    #[test]
    fn authority_userinfo_is_kept_outside_the_http_family_and_never_indexed() {
        for (uri, authority, sensitive) in [
            ("https://user@example.com/", "example.com", false),
            ("ftp://user:pw@example.com/f", "user:pw@example.com", true),
            (
                "ftp://jöhn:p ass@example.com/f",
                "j%C3%B6hn:p%20ass@example.com",
                true,
            ),
            ("https://jöhn:p ass@example.com/", "example.com", false),
        ] {
            let mut pseudo = Pseudo::request(Method::GET, &uri.parse().unwrap(), None);
            let (value, never_indexed) = match pseudo.take_header(PseudoHeader::Authority) {
                Some(hpack::Header::Authority(value)) => (value, false),
                Some(hpack::Header::NeverIndexed(value)) => {
                    match value.into_header::<Option<HeaderName>>() {
                        hpack::Header::Authority(value) => (value, true),
                        other => panic!("{other:?}"),
                    }
                }
                other => panic!("{other:?}"),
            };
            assert_eq!(
                (value.as_str(), never_indexed),
                (authority, sensitive),
                "{uri}"
            );
        }
    }

    #[test]
    fn removed_pseudo_fields_do_not_discard_remaining_order_or_sensitivity() {
        let mut pseudo =
            Pseudo::request(Method::GET, &"https://example.com/".parse().unwrap(), None);
        pseudo.order.extend([
            PseudoHeader::Protocol,
            PseudoHeader::Path,
            PseudoHeader::Method,
        ]);
        pseudo.sensitivity.set_sensitive(PseudoHeader::Path, true);
        let iter = Iter {
            pseudo_order: pseudo.order.iter(),
            pseudo: Some(pseudo),
            fields: HeaderMap::new().into_ordered_iter(),
        };
        let headers: Vec<_> = iter.map(|header| header.reify().unwrap()).collect();
        assert_eq!(
            headers
                .iter()
                .map(|header| header.name().as_slice().to_vec())
                .collect::<Vec<_>>(),
            [b":path".as_slice(), b":method", b":scheme", b":authority"]
        );
        assert!(headers[0].is_sensitive());
        assert!(headers[1..].iter().all(|header| !header.is_sensitive()));
    }

    #[test]
    fn test_connect_request_pseudo_headers_omits_path_and_scheme() {
        // CONNECT requests MUST NOT include :scheme & :path pseudo-header fields
        // See: https://datatracker.ietf.org/doc/html/rfc9113#section-8.5

        assert_eq!(
            Pseudo::request(
                Method::CONNECT,
                &Uri::from_static("https://example.com:8443"),
                None
            ),
            Pseudo {
                method: Method::CONNECT.into(),
                authority: BytesStr::from_static("example.com:8443").into(),
                ..Default::default()
            }
        );

        assert_eq!(
            Pseudo::request(
                Method::CONNECT,
                &Uri::from_static("https://example.com/test"),
                None
            ),
            Pseudo {
                method: Method::CONNECT.into(),
                authority: BytesStr::from_static("example.com").into(),
                ..Default::default()
            }
        );

        assert_eq!(
            Pseudo::request(
                Method::CONNECT,
                &Uri::parse_authority_form("example.com:8443").unwrap(),
                None
            ),
            Pseudo {
                method: Method::CONNECT.into(),
                authority: BytesStr::from_static("example.com:8443").into(),
                ..Default::default()
            }
        );
    }

    #[test]
    fn extended_connect_websocket_uses_the_http_scheme() {
        // RFC 8441 §5: `https` for `wss`-schemed WebSockets, `http` for `ws`.
        for (uri, scheme) in [
            ("wss://example.com/chat", "https"),
            ("ws://example.com/chat", "http"),
        ] {
            let pseudo = Pseudo::request(
                Method::CONNECT,
                &Uri::from_static(uri),
                Protocol::WEBSOCKET.into(),
            );
            assert_eq!(pseudo.scheme.as_deref(), Some(scheme), "{uri}");
            assert_eq!(pseudo.path.as_deref(), Some("/chat"));
        }
    }

    #[test]
    fn test_extended_connect_request_pseudo_headers_includes_path_and_scheme() {
        // On requests that contain the :protocol pseudo-header field, the
        // :scheme and :path pseudo-header fields of the target URI (see
        // Section 5) MUST also be included.
        // See: https://datatracker.ietf.org/doc/html/rfc8441#section-4

        assert_eq!(
            Pseudo::request(
                Method::CONNECT,
                &Uri::from_static("https://example.com:8443"),
                Protocol::from_static("the-bread-protocol").into()
            ),
            Pseudo {
                method: Method::CONNECT.into(),
                authority: BytesStr::from_static("example.com:8443").into(),
                scheme: BytesStr::from_static("https").into(),
                path: BytesStr::from_static("/").into(),
                protocol: Protocol::from_static("the-bread-protocol").into(),
                ..Default::default()
            }
        );

        assert_eq!(
            Pseudo::request(
                Method::CONNECT,
                &Uri::from_static("https://example.com:8443/test"),
                Protocol::from_static("the-bread-protocol").into()
            ),
            Pseudo {
                method: Method::CONNECT.into(),
                authority: BytesStr::from_static("example.com:8443").into(),
                scheme: BytesStr::from_static("https").into(),
                path: BytesStr::from_static("/test").into(),
                protocol: Protocol::from_static("the-bread-protocol").into(),
                ..Default::default()
            }
        );

        assert_eq!(
            Pseudo::request(
                Method::CONNECT,
                &Uri::from_static("http://example.com/a/b/c"),
                Protocol::from_static("the-bread-protocol").into()
            ),
            Pseudo {
                method: Method::CONNECT.into(),
                authority: BytesStr::from_static("example.com").into(),
                scheme: BytesStr::from_static("http").into(),
                path: BytesStr::from_static("/a/b/c").into(),
                protocol: Protocol::from_static("the-bread-protocol").into(),
                ..Default::default()
            }
        );
    }

    #[test]
    fn test_options_request_with_empty_path_has_asterisk_as_pseudo_path() {
        // an OPTIONS request for an "http" or "https" URI that does not include a path component;
        // these MUST include a ":path" pseudo-header field with a value of '*' (see Section 7.1 of [HTTP]).
        // See: https://datatracker.ietf.org/doc/html/rfc9113#section-8.3.1
        assert_eq!(
            Pseudo::request(
                Method::OPTIONS,
                &Uri::parse_authority_form("example.com:8080").unwrap(),
                None,
            ),
            Pseudo {
                method: Method::OPTIONS.into(),
                authority: BytesStr::from_static("example.com:8080").into(),
                path: BytesStr::from_static("*").into(),
                ..Default::default()
            }
        );
    }

    #[test]
    fn options_without_a_path_is_asterisk_for_every_scheme() {
        for (uri, path) in [
            ("https://example.com", "*"),
            ("http://example.com:8080", "*"),
            ("foo://example.com", "*"),
            ("foo://example.com/", "/"),
        ] {
            let pseudo = Pseudo::request(Method::OPTIONS, &Uri::parse(uri).unwrap(), None);
            assert_eq!(pseudo.path.as_deref(), Some(path), "{uri}");
        }
    }

    #[test]
    fn request_pseudo_fields_share_one_rendered_target() {
        for (uri, scheme, authority, path) in [
            (
                "https://example.com/a?b",
                Some("https"),
                Some("example.com"),
                "/a?b",
            ),
            ("http://[::1]:8080", Some("http"), Some("[::1]:8080"), "/"),
            ("file:///etc/hosts", Some("file"), Some(""), "/etc/hosts"),
            ("urn:isbn:123", Some("urn"), None, "/isbn:123"),
        ] {
            let pseudo = Pseudo::request(Method::GET, &Uri::parse(uri).unwrap(), None);
            assert_eq!(pseudo.scheme.as_deref(), scheme, "{uri}");
            assert_eq!(pseudo.authority.as_deref(), authority, "{uri}");
            assert_eq!(pseudo.path.as_deref(), Some(path), "{uri}");
        }
    }

    #[test]
    #[expect(clippy::vec_init_then_push)]
    fn test_try_append_prevents_panic_on_max_size_reached() {
        // Verify that decoding >24,577 unique headers sets `is_over_size`
        // instead of panicking via HeaderMap::append().
        //
        // HeaderMap::MAX_SIZE = 32,768. With 75% load factor, max entries = 24,576.
        // try_append returns Err(MaxSizeReached) at entry 24,577.
        // Before the fix (using append), this panicked.
        //
        // We manually construct HPACK bytes for 25,000 unique headers because
        // creating a HeaderMap with that many entries also panics on construction.

        // Build HPACK-encoded block:
        // Pseudo-headers (indexed refs to static table):
        //   :method GET         → 0x82 (static index 2)
        //   :scheme http        → 0x86 (static index 6)
        //   :path /             → 0x84 (static index 4)
        //   :authority "localhost" → literal with indexing (name index 0)
        //
        // Then 25,000 unique headers: "literal without indexing, new name"
        //   0x00 → literal without indexing, name index 0
        //   <name_len> <name_bytes>
        //   <value_len> <value_bytes>

        let num_headers = 25_000;

        // Build the HPACK block
        let mut hpack = Vec::new();

        // Pseudo-headers
        hpack.push(0x82u8); // :method GET (static index 2)
        hpack.push(0x86); // :scheme http (static index 6)
        hpack.push(0x84); // :path / (static index 4)

        // :authority "localhost" — literal with incremental indexing
        hpack.push(0x41); // literal with indexing, name index 1 (= ":authority")
        hpack.push(0x09); // value length 9
        hpack.extend_from_slice(b"localhost");

        // 25,000 unique headers: "literal without indexing, new name"
        // Format: 0x00 + name_len + name + value_len + value
        for i in 0..num_headers {
            let name = format!("x-h-{i}");
            hpack.push(0x00u8); // literal without indexing, name index 0
            hpack.push(name.len() as u8);
            hpack.extend_from_slice(name.as_bytes());
            hpack.push(1u8); // value length 1
            hpack.push(b'v');
        }

        // Build the HTTP/2 HEADERS frame: 9-byte header + HPACK payload
        let payload_len = hpack.len();
        let mut frame = BytesMut::with_capacity(9 + payload_len);

        // Frame header: 3 bytes length, 1 byte type (0x01=HEADERS), 1 byte flags, 4 bytes stream_id
        frame.put_u8(((payload_len >> 16) & 0xFF) as u8);
        frame.put_u8(((payload_len >> 8) & 0xFF) as u8);
        frame.put_u8((payload_len & 0xFF) as u8);
        frame.put_u8(0x01); // type: HEADERS
        frame.put_u8(0x04); // flags: END_HEADERS
        frame.put_u32(1); // stream_id: 1

        frame.extend_from_slice(&hpack);

        // Parse the HEADERS frame
        let head = Head::parse(&frame[..9]).unwrap();
        let payload = BytesMut::from(&frame[9..]);
        let (mut headers, mut hpack_data) = Headers::load(head, payload).unwrap();
        // hpack_data contains the HPACK payload (no padding/priority in our frame)

        // Decode the HPACK block — this should NOT panic
        let mut decoder = hpack::Decoder::new(4096);
        const DEFAULT_MAX_HEADER_LIST_SIZE: usize = 16 << 20; // 16 MB
        headers
            .load_hpack(
                &mut hpack_data,
                DEFAULT_MAX_HEADER_LIST_SIZE,
                usize::MAX,
                &mut decoder,
                ReceivedHeaderValueWhitespace::Reject,
            )
            .expect("load_hpack should return Ok");

        // Verify that is_over_size was set (try_append returned Err)
        assert!(
            headers.is_over_size(),
            "is_over_size should be true when HeaderMap capacity is exceeded"
        );
    }

    fn load_block(
        block: &[u8],
        stream_id: u32,
        decoder: &mut hpack::Decoder,
    ) -> (Headers, Result<(), Error>) {
        load_block_with(
            block,
            stream_id,
            decoder,
            16 << 20,
            ReceivedHeaderValueWhitespace::Reject,
        )
    }

    fn load_block_with(
        block: &[u8],
        stream_id: u32,
        decoder: &mut hpack::Decoder,
        max_header_list_size: usize,
        header_value_whitespace: ReceivedHeaderValueWhitespace,
    ) -> (Headers, Result<(), Error>) {
        let head = Head::new(Kind::Headers, 0x04, StreamId::from(stream_id));
        let (mut headers, mut hpack_data) = Headers::load(head, BytesMut::from(block)).unwrap();
        let res = headers.load_hpack(
            &mut hpack_data,
            max_header_list_size,
            usize::MAX,
            decoder,
            header_value_whitespace,
        );
        (headers, res)
    }

    #[test]
    fn populated_headers_count_existing_fields_and_reject_late_pseudo_fields() {
        let stream_id = StreamId::from(1);
        let method = Pseudo {
            method: Some(Method::GET),
            ..Pseudo::default()
        };
        let mut fields = HeaderMap::new();
        fields.append(
            HeaderName::from_static("x-a"),
            HeaderValue::from_static("v"),
        );

        for mut headers in [
            Headers::new(stream_id, method, fields.clone(), None),
            Headers::trailers(stream_id, fields),
        ] {
            let mut payload = BytesMut::from(&b"\x84"[..]);
            let limit = headers.calculate_header_list_size()
                + decoded_header_size(":path".len(), "/".len())
                - 1;
            headers
                .load_hpack(
                    &mut payload,
                    limit,
                    usize::MAX,
                    &mut hpack::Decoder::default(),
                    ReceivedHeaderValueWhitespace::Reject,
                )
                .unwrap();
            assert!(headers.is_malformed());
            assert!(headers.is_over_size());
        }
    }

    #[test]
    fn populated_push_promise_counts_existing_fields_and_rejects_late_pseudo_fields() {
        let method = Pseudo {
            method: Some(Method::GET),
            ..Pseudo::default()
        };
        let mut fields = HeaderMap::new();
        fields.append(
            HeaderName::from_static("x-a"),
            HeaderValue::from_static("v"),
        );
        let mut push = PushPromise::new(StreamId::from(1), StreamId::from(2), method, fields);
        let mut payload = BytesMut::from(&b"\x84"[..]);
        let limit =
            push.calculate_header_list_size() + decoded_header_size(":path".len(), "/".len()) - 1;
        push.load_hpack(
            &mut payload,
            limit,
            usize::MAX,
            &mut hpack::Decoder::default(),
            ReceivedHeaderValueWhitespace::Reject,
        )
        .unwrap();
        assert!(push.is_malformed());
        assert!(push.is_over_size());
    }

    #[test]
    fn first_load_counts_pseudo_fields_added_after_construction() {
        let mut headers =
            Headers::new(StreamId::from(1), Pseudo::default(), HeaderMap::new(), None);
        headers.pseudo_mut().status = Some(StatusCode::OK);

        let mut payload = BytesMut::from(&b"\x00\x01x\x01v"[..]);
        headers
            .load_hpack(
                &mut payload,
                64,
                usize::MAX,
                &mut hpack::Decoder::default(),
                ReceivedHeaderValueWhitespace::Reject,
            )
            .unwrap();

        assert!(headers.is_over_size());
        assert!(!headers.is_malformed());
        assert!(!headers.fields().contains_key("x"));
        assert_eq!(headers.pseudo().status, Some(StatusCode::OK));
    }

    #[test]
    fn continuation_counts_pseudo_fields_added_between_loads() {
        let head = Head::new(Kind::Headers, 0, StreamId::from(1));
        let (mut headers, mut payload) = Headers::load(head, BytesMut::new()).unwrap();
        let mut decoder = hpack::Decoder::default();
        let limit = 64;
        headers
            .load_hpack(
                &mut payload,
                limit,
                usize::MAX,
                &mut decoder,
                ReceivedHeaderValueWhitespace::Reject,
            )
            .unwrap();

        headers.pseudo_mut().status = Some(StatusCode::OK);
        payload.extend_from_slice(b"\x00\x01x\x01v");
        headers
            .load_hpack(
                &mut payload,
                limit,
                usize::MAX,
                &mut decoder,
                ReceivedHeaderValueWhitespace::Reject,
            )
            .unwrap();

        assert!(headers.is_over_size());
        assert!(!headers.is_malformed());
        assert!(!headers.fields().contains_key("x"));
        assert_eq!(headers.pseudo().status, Some(StatusCode::OK));
    }

    #[test]
    fn only_a_wire_field_crossing_the_limit_marks_the_block_over_size() {
        let head = Head::new(Kind::Headers, 0, StreamId::from(1));
        let (mut headers, mut payload) = Headers::load(head, BytesMut::new()).unwrap();
        let mut decoder = hpack::Decoder::default();
        let limit = 100;

        // Retained content alone, even past the abuse threshold, is not a wire violation.
        for len in [80, 400] {
            headers.pseudo_mut().path = Some(BytesStr::from("/".repeat(len).as_str()));
            headers
                .load_hpack(
                    &mut payload,
                    limit,
                    usize::MAX,
                    &mut decoder,
                    ReceivedHeaderValueWhitespace::Reject,
                )
                .unwrap();
            assert!(!headers.is_over_size());
        }

        headers.pseudo_mut().path = Some(BytesStr::from("/"));
        payload.extend_from_slice(b"\x00\x01x\x01v");
        headers
            .load_hpack(
                &mut payload,
                limit,
                usize::MAX,
                &mut decoder,
                ReceivedHeaderValueWhitespace::Reject,
            )
            .unwrap();

        assert!(!headers.is_over_size());
        assert_eq!(headers.fields()["x"], "v");
    }

    #[test]
    fn continuation_rejects_duplicate_of_pseudo_field_added_between_loads() {
        let head = Head::new(Kind::Headers, 0, StreamId::from(1));
        let (mut headers, mut payload) = Headers::load(head, BytesMut::new()).unwrap();
        let mut decoder = hpack::Decoder::default();
        headers
            .load_hpack(
                &mut payload,
                usize::MAX,
                usize::MAX,
                &mut decoder,
                ReceivedHeaderValueWhitespace::Reject,
            )
            .unwrap();

        headers.pseudo_mut().status = Some(StatusCode::OK);
        payload.extend_from_slice(b"\x89");
        headers
            .load_hpack(
                &mut payload,
                usize::MAX,
                usize::MAX,
                &mut decoder,
                ReceivedHeaderValueWhitespace::Reject,
            )
            .unwrap();

        assert!(headers.is_malformed());
        assert_eq!(headers.pseudo().status, Some(StatusCode::OK));
    }

    #[test]
    fn populated_headers_accept_leading_hpack_size_update() {
        let mut headers = Headers::new(
            StreamId::from(1),
            Pseudo::response(StatusCode::OK),
            HeaderMap::new(),
            None,
        );
        let mut payload = BytesMut::from(&b"\x20\x00\x01x\x01v"[..]);
        headers
            .load_hpack(
                &mut payload,
                usize::MAX,
                usize::MAX,
                &mut hpack::Decoder::default(),
                ReceivedHeaderValueWhitespace::Reject,
            )
            .unwrap();

        assert!(!headers.is_malformed());
        assert_eq!(headers.pseudo().status, Some(StatusCode::OK));
        assert_eq!(headers.fields()["x"], "v");
    }

    #[test]
    fn preferred_pseudo_order_allows_first_occurrence() {
        let mut pseudo = Pseudo::default();
        pseudo.order.push(PseudoHeader::Status);
        let mut headers = Headers::new(StreamId::from(1), pseudo, HeaderMap::new(), None);

        let mut payload = BytesMut::from(&b"\x88"[..]);
        headers
            .load_hpack(
                &mut payload,
                usize::MAX,
                usize::MAX,
                &mut hpack::Decoder::default(),
                ReceivedHeaderValueWhitespace::Reject,
            )
            .unwrap();

        assert!(!headers.is_malformed());
        assert_eq!(headers.pseudo().status, Some(StatusCode::OK));
        assert_eq!(headers.pseudo().order.as_slice(), [PseudoHeader::Status]);
    }

    #[test]
    fn first_load_rejects_duplicate_of_present_pseudo_field_without_preferred_order() {
        let pseudo = Pseudo {
            status: Some(StatusCode::NO_CONTENT),
            ..Pseudo::default()
        };
        let mut headers = Headers::new(StreamId::from(1), pseudo, HeaderMap::new(), None);

        let mut payload = BytesMut::from(&b"\x88"[..]);
        headers
            .load_hpack(
                &mut payload,
                usize::MAX,
                usize::MAX,
                &mut hpack::Decoder::default(),
                ReceivedHeaderValueWhitespace::Reject,
            )
            .unwrap();

        assert!(headers.is_malformed());
        assert_eq!(headers.pseudo().status, Some(StatusCode::NO_CONTENT));
    }

    #[test]
    fn header_list_size_limit_includes_equality() {
        let limit = ":status".len() + "200".len() + 32;
        for (limit, expected_status) in [(limit, Some(StatusCode::OK)), (limit - 1, None)] {
            let head = Head::new(Kind::Headers, 0x04, StreamId::from(1));
            let (mut headers, mut payload) =
                Headers::load(head, BytesMut::from(&b"\x88"[..])).unwrap();
            headers
                .load_hpack(
                    &mut payload,
                    limit,
                    usize::MAX,
                    &mut hpack::Decoder::default(),
                    ReceivedHeaderValueWhitespace::Reject,
                )
                .unwrap();
            assert_eq!(headers.pseudo().status, expected_status);
            assert_eq!(headers.is_over_size(), expected_status.is_none());
        }
    }

    #[test]
    fn fragmented_block_keeps_regular_field_order_and_sensitivity() {
        let head = Head::new(Kind::Headers, 0, StreamId::from(1));
        let first = BytesMut::from(&b"\x10\x03x-b\x01b\x00\x03x-a\x01a"[..]);
        let (mut headers, mut payload) = Headers::load(head, first).unwrap();
        let mut decoder = hpack::Decoder::new(4096);
        headers
            .load_hpack(
                &mut payload,
                usize::MAX,
                usize::MAX,
                &mut decoder,
                ReceivedHeaderValueWhitespace::Reject,
            )
            .unwrap();
        payload.extend_from_slice(b"\x00\x03x-b\x01c");
        headers
            .load_hpack(
                &mut payload,
                usize::MAX,
                usize::MAX,
                &mut decoder,
                ReceivedHeaderValueWhitespace::Reject,
            )
            .unwrap();

        assert!(!headers.is_malformed());
        let fields = headers
            .fields()
            .ordered_iter()
            .map(|(name, value)| (name.as_str(), value.as_bytes(), value.is_sensitive()))
            .collect::<Vec<_>>();
        assert_eq!(
            fields,
            [
                ("x-b", &b"b"[..], true),
                ("x-a", b"a", false),
                ("x-b", b"c", false)
            ]
        );
    }

    #[test]
    fn fragmented_oversized_block_indexes_discarded_fields() {
        let mut decoder = hpack::Decoder::new(4096);
        let head = Head::new(Kind::Headers, 0, StreamId::from(1));
        let first = BytesMut::from(&b"\x00\x03x-a\x01v\x40\x03x-b\x01"[..]);
        let (mut headers, mut payload) = Headers::load(head, first).unwrap();
        let limit = 64;

        assert!(matches!(
            headers.load_hpack(
                &mut payload,
                limit,
                usize::MAX,
                &mut decoder,
                ReceivedHeaderValueWhitespace::Reject
            ),
            Err(Error::Hpack(DecoderError::NeedMore(_)))
        ));
        assert!(!headers.is_over_size());
        payload.extend_from_slice(b"w");
        headers
            .load_hpack(
                &mut payload,
                limit,
                usize::MAX,
                &mut decoder,
                ReceivedHeaderValueWhitespace::Reject,
            )
            .unwrap();
        assert!(headers.is_over_size());
        assert!(!headers.is_malformed());
        assert_eq!(headers.fields()["x-a"], "v");
        assert!(!headers.fields().contains_key("x-b"));

        let (next_headers, res) = load_block(b"\xbe", 3, &mut decoder);
        res.unwrap();
        assert_eq!(next_headers.fields()["x-b"], "w");
    }

    #[test]
    fn fragmented_block_allows_hpack_size_updates_only_before_fields() {
        for (first, allows_resize) in [
            (&b""[..], true),
            (b"\x20", true),
            (b"\x82", false),
            (b"\x00\x03X-A\x01v", false),
        ] {
            let mut decoder = hpack::Decoder::new(4096);
            let head = Head::new(Kind::Headers, 0, StreamId::from(1));
            let (mut headers, mut payload) = Headers::load(head, BytesMut::from(first)).unwrap();
            headers
                .load_hpack(
                    &mut payload,
                    usize::MAX,
                    usize::MAX,
                    &mut decoder,
                    ReceivedHeaderValueWhitespace::Reject,
                )
                .unwrap();
            payload.extend_from_slice(b"\x20\x84");
            let res = headers.load_hpack(
                &mut payload,
                usize::MAX,
                usize::MAX,
                &mut decoder,
                ReceivedHeaderValueWhitespace::Reject,
            );
            if allows_resize {
                res.unwrap();
                assert_eq!(headers.pseudo().path.as_deref(), Some("/"));
            } else {
                assert_eq!(res, Err(Error::Hpack(DecoderError::InvalidMaxDynamicSize)));
            }
        }
    }

    #[test]
    fn a_block_with_more_fields_than_allowed_is_over_size() {
        let mut hpack = vec![0x82u8, 0x86, 0x84];
        for _ in 0..3 {
            hpack.extend_from_slice(b"\x00\x03x-a\x01v");
        }
        for (max_headers, over_size) in [(3, false), (2, true)] {
            let head = Head::new(Kind::Headers, 0x04, StreamId::from(1));
            let (mut headers, mut hpack_data) =
                Headers::load(head, BytesMut::from(&hpack[..])).unwrap();
            let mut decoder = hpack::Decoder::new(4096);
            headers
                .load_hpack(
                    &mut hpack_data,
                    16 << 20,
                    max_headers,
                    &mut decoder,
                    ReceivedHeaderValueWhitespace::Reject,
                )
                .unwrap();
            assert_eq!(headers.is_over_size(), over_size, "{max_headers}");
        }
    }

    #[test]
    fn every_malformed_field_marks_the_block_and_keeps_hpack_in_sync() {
        let mut decoder = hpack::Decoder::new(4096);
        for block in [
            // connection-specific field, as a literal with incremental indexing
            &b"\x82\x86\x84\x40\x0aconnection\x05close"[..],
            // `te` other than trailers
            b"\x82\x86\x84\x00\x02te\x04gzip",
            // pseudo-header after a regular field
            b"\x82\x86\x00\x03x-a\x01v\x84",
            // repeated pseudo-header
            b"\x82\x86\x84\x84",
        ] {
            let (headers, res) = load_block(block, 1, &mut decoder);
            res.unwrap();
            assert!(headers.is_malformed(), "{block:?}");
        }
        // the indexed `connection: close` is still where the peer put it
        let (headers, res) = load_block(b"\x82\x86\x84\x00\x03x-z\x02ok", 3, &mut decoder);
        res.unwrap();
        assert!(!headers.is_malformed());
        assert_eq!(decoder_table_newest(&mut decoder), "connection");
    }

    /// The name of the newest dynamic table entry, read back through an indexed field.
    fn decoder_table_newest(decoder: &mut hpack::Decoder) -> String {
        let mut src = BytesMut::from(&b"\xBE"[..]);
        let mut name = String::new();
        decoder
            .decode(&mut Cursor::new(&mut src), |field| {
                if let Ok(hpack::Header::Field { name: field, .. }) = field {
                    name = field.as_str().to_owned();
                }
                ControlFlow::Continue(())
            })
            .unwrap();
        name
    }

    #[test]
    fn a_self_dependent_block_is_still_decoded() {
        let mut decoder = hpack::Decoder::new(4096);
        // PRIORITY flag, stream 1 depending on itself, then `x-a: v` with incremental indexing
        let mut payload = vec![0, 0, 0, 1, 16];
        payload.extend_from_slice(b"\x82\x86\x84\x40\x03x-a\x01v");
        let head = Head::new(Kind::Headers, 0x24, StreamId::from(1));
        let (mut headers, mut hpack_data) =
            Headers::load(head, BytesMut::from(&payload[..])).unwrap();
        headers
            .load_hpack(
                &mut hpack_data,
                16 << 20,
                usize::MAX,
                &mut decoder,
                ReceivedHeaderValueWhitespace::Reject,
            )
            .unwrap();
        assert!(headers.depends_on_itself());
        assert_eq!(decoder_table_newest(&mut decoder), "x-a");
    }

    #[test]
    fn invalid_field_names_and_values_mark_the_message_malformed() {
        let mut decoder = hpack::Decoder::new(4096);
        for field in [
            &b"\x40\x03X-A\x01v"[..],
            b"\x40\x03x-b\x03a\x01b",
            b"\x00\x04:foo\x01v",
            b"\x00\x00\x01v",
            // `:path` (index 4) with a control byte
            b"\x04\x03/\x00a",
        ] {
            let mut hpack = vec![0x82u8, 0x86];
            hpack.extend_from_slice(field);
            hpack.extend_from_slice(b"\x00\x03x-z\x02ok");
            let (headers, res) = load_block(&hpack, 1, &mut decoder);
            res.unwrap();
            assert!(headers.is_malformed(), "{field:?}");
            assert!(!headers.is_over_size(), "{field:?}");
        }
        let (headers, res) = load_block(b"\x82\x86\x84\x00\x03x-z\x02ok", 3, &mut decoder);
        res.unwrap();
        assert!(!headers.is_malformed());
        assert_eq!(headers.fields()["x-z"], "ok");
    }

    #[test]
    fn rejected_header_value_whitespace_makes_the_message_malformed() {
        let mut decoder = hpack::Decoder::new(4096);
        for value in [&b" v"[..], b"v ", b"\tv", b"v\t"] {
            let mut hpack = vec![0x82u8, 0x86, 0x84, 0x00, 0x03];
            hpack.extend_from_slice(b"x-a");
            hpack.push(value.len() as u8);
            hpack.extend_from_slice(value);
            let (headers, res) = load_block(&hpack, 1, &mut decoder);
            res.unwrap();
            assert!(headers.is_malformed(), "{value:?}");
        }
        // pseudo-header values are field values too: `:path` (index 4) with outer whitespace
        let (headers, res) = load_block(b"\x82\x86\x04\x03/a ", 5, &mut decoder);
        res.unwrap();
        assert!(headers.is_malformed());
        // inner whitespace stays part of the value
        let (headers, res) = load_block(b"\x82\x86\x84\x00\x03x-a\x03v w", 3, &mut decoder);
        res.unwrap();
        assert!(!headers.is_malformed());
        assert_eq!(headers.fields()["x-a"], "v w");
    }

    #[test]
    fn a_malformed_block_keeps_the_hpack_table_in_sync() {
        let mut decoder = hpack::Decoder::new(4096);
        // literal with incremental indexing: `x-a: " v "` (malformed) then `x-b: ok`
        let (headers, res) = load_block(
            b"\x82\x86\x84\x40\x03x-a\x03 v \x40\x03x-b\x02ok",
            1,
            &mut decoder,
        );
        res.unwrap();
        assert!(headers.is_malformed());
        // index 62 is the newest entry, index 63 the one before it
        let (headers, res) = load_block(b"\x82\x86\x84\xBE", 3, &mut decoder);
        res.unwrap();
        assert!(!headers.is_malformed());
        assert_eq!(headers.fields()["x-b"], "ok");
        let (headers, res) = load_block(b"\x82\x86\x84\xBF", 5, &mut decoder);
        res.unwrap();
        assert!(headers.is_malformed());
    }

    /// A GET request block whose regular fields are `fields`, as literals without indexing.
    fn request_block(fields: &[(&[u8], &[u8])]) -> Vec<u8> {
        let mut block = vec![0x82u8, 0x86, 0x84];
        for (name, value) in fields {
            block.push(0x00);
            block.push(name.len() as u8);
            block.extend_from_slice(name);
            block.push(value.len() as u8);
            block.extend_from_slice(value);
        }
        block
    }

    #[test]
    fn header_value_whitespace_policies_decide_received_field_values() {
        for (value, trimmed) in [
            (&b" v"[..], &b"v"[..]),
            (b"v ", b"v"),
            (b"\tv", b"v"),
            (b"v\t", b"v"),
            (b" \t v w \t ", b"v w"),
            (b"default-src 'self'; ", b"default-src 'self';"),
            (b" ", b""),
            (b"\t\t", b""),
            (b"", b""),
            (b"v \t w", b"v \t w"),
        ] {
            for (policy, expected) in [
                (ReceivedHeaderValueWhitespace::Trim, trimmed),
                (ReceivedHeaderValueWhitespace::Preserve, value),
            ] {
                let mut decoder = hpack::Decoder::new(4096);
                let block = request_block(&[(b"x-a", value), (b"x-b", b"after")]);
                let (headers, res) = load_block_with(&block, 1, &mut decoder, 16 << 20, policy);
                res.unwrap();
                assert!(!headers.is_malformed(), "{policy:?} {value:?}");
                assert_eq!(headers.fields()["x-a"].as_bytes(), expected, "{policy:?}");
                assert_eq!(headers.fields()["x-b"], "after");
            }
        }
    }

    #[test]
    fn permissive_header_value_whitespace_keeps_every_other_field_check() {
        for policy in [
            ReceivedHeaderValueWhitespace::Trim,
            ReceivedHeaderValueWhitespace::Preserve,
        ] {
            let mut decoder = hpack::Decoder::new(4096);
            // pseudo-header values: `:path` (index 4) with outer whitespace
            let (headers, res) =
                load_block_with(b"\x82\x86\x04\x03/a ", 1, &mut decoder, 16 << 20, policy);
            res.unwrap();
            assert!(headers.is_malformed(), "{policy:?}");
            for (name, value) in [
                (&b"connection"[..], &b" close"[..]),
                (b"keep-alive", b"timeout=5 "),
                (b"transfer-encoding", b" chunked"),
                (b"te", b" gzip"),
                (b"x-a", b" v\x00"),
                (b"x-a", b"\rv "),
                (b"X-A", b" v"),
            ] {
                let block = request_block(&[(name, value)]);
                let (headers, res) = load_block_with(&block, 3, &mut decoder, 16 << 20, policy);
                res.unwrap();
                assert!(headers.is_malformed(), "{policy:?} {name:?} {value:?}");
            }
            // `te` and the fields framing or routing a message are trimmed in any case
            let block = request_block(&[
                (b"te", b" trailers\t"),
                (b"content-length", b"0 "),
                (b"host", b" example.com"),
            ]);
            let (headers, res) = load_block_with(&block, 5, &mut decoder, 16 << 20, policy);
            res.unwrap();
            assert!(!headers.is_malformed(), "{policy:?}");
            assert_eq!(headers.fields()["te"], "trailers");
            assert_eq!(headers.fields()["content-length"], "0");
            assert_eq!(headers.fields()["host"], "example.com");
        }
    }

    #[test]
    fn permissive_header_value_whitespace_keeps_repeated_and_never_indexed_fields() {
        // never indexed literal (0x10) `cookie: " a=1 "`, then two `x-a` lines
        let mut block = vec![0x82u8, 0x86, 0x84, 0x10, 0x06];
        block.extend_from_slice(b"cookie\x05 a=1 ");
        block.extend_from_slice(&request_block(&[(b"x-a", b" one"), (b"x-a", b"two ")])[3..]);
        for (policy, cookie, values) in [
            (
                ReceivedHeaderValueWhitespace::Trim,
                &b"a=1"[..],
                [&b"one"[..], b"two"],
            ),
            (
                ReceivedHeaderValueWhitespace::Preserve,
                b" a=1 ",
                [b" one", b"two "],
            ),
        ] {
            let mut decoder = hpack::Decoder::new(4096);
            let (headers, res) = load_block_with(&block, 1, &mut decoder, 16 << 20, policy);
            res.unwrap();
            assert!(!headers.is_malformed());
            let cookie_value = &headers.fields()["cookie"];
            assert_eq!(cookie_value.as_bytes(), cookie);
            assert!(cookie_value.is_sensitive());
            let received: Vec<_> = headers
                .fields()
                .get_all("x-a")
                .iter()
                .map(HeaderValue::as_bytes)
                .collect();
            assert_eq!(received, values);
        }
    }

    #[test]
    fn dynamic_table_entries_keep_their_received_value_under_every_policy() {
        for (policy, expected) in [
            (ReceivedHeaderValueWhitespace::Reject, None),
            (ReceivedHeaderValueWhitespace::Trim, Some(&b"v"[..])),
            (ReceivedHeaderValueWhitespace::Preserve, Some(&b" v "[..])),
        ] {
            let mut decoder = hpack::Decoder::new(4096);
            // literal with incremental indexing: `x-a: " v "` then `x-b: ok`
            let (headers, res) = load_block_with(
                b"\x82\x86\x84\x40\x03x-a\x03 v \x40\x03x-b\x02ok",
                1,
                &mut decoder,
                16 << 20,
                policy,
            );
            res.unwrap();
            assert_eq!(headers.is_malformed(), expected.is_none());
            // index 63 is the older entry, `x-a` as received, index 62 the newest
            for stream_id in [3, 5] {
                let (headers, res) = load_block_with(
                    b"\x82\x86\x84\xBF\xBE",
                    stream_id,
                    &mut decoder,
                    16 << 20,
                    policy,
                );
                res.unwrap();
                match expected {
                    None => assert!(headers.is_malformed()),
                    Some(expected) => {
                        assert!(!headers.is_malformed());
                        assert_eq!(headers.fields()["x-a"].as_bytes(), expected);
                        assert_eq!(headers.fields()["x-b"], "ok");
                    }
                }
            }
        }
    }

    #[test]
    fn dynamic_table_keeps_values_differing_only_in_header_value_whitespace_apart() {
        for (policy, expected) in [
            (ReceivedHeaderValueWhitespace::Trim, [&b"v"[..], b"v"]),
            (ReceivedHeaderValueWhitespace::Preserve, [b"v", b"v "]),
        ] {
            let mut decoder = hpack::Decoder::new(4096);
            // incrementally indexed `x-a: v`, then `x-a: "v "` naming index 62
            let (headers, res) = load_block_with(
                b"\x82\x86\x84\x40\x03x-a\x01v\x7e\x02v ",
                1,
                &mut decoder,
                16 << 20,
                policy,
            );
            res.unwrap();
            assert!(!headers.is_malformed(), "{policy:?}");
            // index 63 is `x-a: v`, index 62 `x-a: "v "`
            let (headers, res) =
                load_block_with(b"\x82\x86\x84\xBF\xBE", 3, &mut decoder, 16 << 20, policy);
            res.unwrap();
            assert!(!headers.is_malformed(), "{policy:?}");
            let received: Vec<_> = headers
                .fields()
                .get_all("x-a")
                .iter()
                .map(HeaderValue::as_bytes)
                .collect();
            assert_eq!(received, expected, "{policy:?}");
        }
    }

    #[test]
    fn padded_field_split_across_continuation_counts_as_received() {
        // :method GET (42), :scheme http (43), :path / (38) and `x-a: "v   "` (39)
        let block = request_block(&[(b"x-a", b"v   ")]);
        for policy in [
            ReceivedHeaderValueWhitespace::Trim,
            ReceivedHeaderValueWhitespace::Preserve,
        ] {
            for split in 3..block.len() {
                for (limit, over_size) in [(162, false), (161, true)] {
                    let mut decoder = hpack::Decoder::new(4096);
                    let head = Head::new(Kind::Headers, 0, StreamId::from(1));
                    let (mut headers, mut payload) =
                        Headers::load(head, BytesMut::from(&block[..split])).unwrap();
                    match headers.load_hpack(&mut payload, limit, usize::MAX, &mut decoder, policy)
                    {
                        Ok(()) | Err(Error::Hpack(DecoderError::NeedMore(_))) => {}
                        Err(err) => panic!("{policy:?} {split}: {err:?}"),
                    }
                    payload.extend_from_slice(&block[split..]);
                    headers
                        .load_hpack(&mut payload, limit, usize::MAX, &mut decoder, policy)
                        .unwrap();
                    assert!(!headers.is_malformed(), "{policy:?} {split}");
                    assert_eq!(
                        headers.is_over_size(),
                        over_size,
                        "{policy:?} {split} {limit}"
                    );
                    if !over_size {
                        let expected: &[u8] = match policy {
                            ReceivedHeaderValueWhitespace::Preserve => b"v   ",
                            _ => b"v",
                        };
                        assert_eq!(headers.fields()["x-a"].as_bytes(), expected);
                    }
                }
            }
        }
    }

    #[test]
    fn header_list_size_counts_fields_as_received() {
        // :method GET (42), :scheme http (43), :path / (38) and `x-a: "v   "` (39)
        let block = request_block(&[(b"x-a", b"v   ")]);
        for policy in [
            ReceivedHeaderValueWhitespace::Trim,
            ReceivedHeaderValueWhitespace::Preserve,
        ] {
            let mut decoder = hpack::Decoder::new(4096);
            let (headers, res) = load_block_with(&block, 1, &mut decoder, 162, policy);
            res.unwrap();
            assert!(!headers.is_over_size());
            let (headers, res) = load_block_with(&block, 3, &mut decoder, 161, policy);
            res.unwrap();
            assert!(headers.is_over_size(), "{policy:?}");
        }
    }

    #[test]
    fn test_non_option_and_non_connect_requests_include_path_and_scheme() {
        let methods = [
            Method::GET,
            Method::POST,
            Method::PUT,
            Method::DELETE,
            Method::HEAD,
            Method::PATCH,
            Method::TRACE,
        ];

        for method in methods {
            assert_eq!(
                Pseudo::request(
                    method.clone(),
                    &Uri::from_static("http://example.com:8080"),
                    None,
                ),
                Pseudo {
                    method: method.clone().into(),
                    authority: BytesStr::from_static("example.com:8080").into(),
                    scheme: BytesStr::from_static("http").into(),
                    path: BytesStr::from_static("/").into(),
                    ..Default::default()
                }
            );
            assert_eq!(
                Pseudo::request(
                    method.clone(),
                    &Uri::from_static("https://example.com/a/b/c"),
                    None,
                ),
                Pseudo {
                    method: method.into(),
                    authority: BytesStr::from_static("example.com").into(),
                    scheme: BytesStr::from_static("https").into(),
                    path: BytesStr::from_static("/a/b/c").into(),
                    ..Default::default()
                }
            );
        }
    }

    /// RFC 9113 §8.1: trailers MUST NOT contain pseudo-header fields.
    /// Used by `Recv::recv_trailers` to short-circuit malformed trailers.
    #[test]
    fn pseudo_is_empty_detects_emptiness() {
        let empty = Pseudo::default();
        assert!(empty.is_empty());

        let with_method = Pseudo {
            method: Some(Method::GET),
            ..Default::default()
        };
        assert!(!with_method.is_empty());

        let with_status = Pseudo::response(StatusCode::OK);
        assert!(!with_status.is_empty());

        let with_path = Pseudo {
            path: Some(BytesStr::from_static("/")),
            ..Default::default()
        };
        assert!(!with_path.is_empty());
    }

    /// A trailers frame built by us is always pseudo-empty. After HPACK
    /// decode of a malicious peer's HEADERS frame carrying trailers, the
    /// pseudo block can be non-empty — mirror that with `pseudo_mut` and
    /// verify the guard precondition used by `Recv::recv_trailers` fires.
    #[test]
    fn trailers_with_injected_pseudo_is_detected() {
        let mut frame = Headers::trailers(StreamId::from(1), HeaderMap::new());
        assert!(
            frame.pseudo().is_empty(),
            "freshly-built trailers must have an empty pseudo block"
        );

        // Simulate what HPACK decode would do for malformed trailers
        // carrying a pseudo-header (here `:status`).
        frame.pseudo_mut().status = Some(StatusCode::OK);
        assert!(
            !frame.pseudo().is_empty(),
            "trailers with an injected pseudo must NOT report is_empty"
        );
    }
}
