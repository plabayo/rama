//! Strict incremental JSON tokenizer.
//!
//! The tokenizer accepts byte chunks through [`Tokenizer::write`] and emits
//! borrowed [`Token`] views into the written chunk, or into an owned buffer for
//! a token that straddles a chunk boundary (see [`TokenOrigin`]). Whitespace
//! and punctuation are emitted as tokens too so an identity sink can reproduce
//! the original byte stream exactly.
//!
//! The shape follows JSON's small grammar, shown here in an ASCII form inspired
//! by the diagrams at <https://www.json.org/json-en.html>:
//!
//! ```text
//! json
//!   -> ws value ws
//!
//! value
//!   -> object
//!   -> array
//!   -> string
//!   -> number
//!   -> "true"
//!   -> "false"
//!   -> "null"
//!
//! object
//!   -> "{" ws "}"
//!   -> "{" members "}"
//!
//! members
//!   -> member
//!   -> member "," members
//!
//! member
//!   -> ws string ws ":" element
//!
//! array
//!   -> "[" ws "]"
//!   -> "[" elements "]"
//!
//! elements
//!   -> element
//!   -> element "," elements
//!
//! element
//!   -> ws value ws
//! ```

#[cfg(test)]
use std::cell::Cell;
use std::{borrow::Cow, fmt};

use rama_core::bytes::{Bytes, BytesMut};
use rama_utils::octets::mib;

use crate::{JsonError, JsonErrorKind};

/// Default maximum length of a single JSON token.
///
/// A string, number or literal longer than this fails with
/// [`JsonErrorKind::InputBufferLimitExceeded`], however the input is chunked.
/// A number also needs its terminating byte within the limit unless the input
/// ends right after it. Callers that accept very large scalar values can raise
/// the limit explicitly.
pub const DEFAULT_MAX_BUFFERED_BYTES: usize = mib(8);

/// Consumes JSON tokens emitted by [`Tokenizer`].
pub trait TokenSink {
    /// Error a sink returns to stop tokenization.
    type Error;

    /// Handles one token.
    ///
    /// `origin` tells where the raw bytes of `token` live. Returning an error
    /// aborts tokenization and surfaces it as [`TokenizeError::Sink`] from
    /// [`Tokenizer::write`] or [`Tokenizer::end`].
    fn token(&mut self, token: Token<'_>, origin: TokenOrigin<'_>) -> Result<(), Self::Error>;
}

/// Where the raw bytes of an emitted [`Token`] live.
#[derive(Debug, Clone, Copy)]
pub enum TokenOrigin<'a> {
    /// The token lies in the chunk passed to the current
    /// [`Tokenizer::write`], starting at `offset`; its length is the length of
    /// [`Token::raw`].
    Chunk {
        /// Start of the token in the written chunk.
        offset: usize,
    },
    /// The token straddled a chunk boundary and was buffered; these bytes are
    /// exactly [`Token::raw`] and can be kept without copying.
    Buffered(&'a Bytes),
}

/// Error returned by [`Tokenizer::write`] and [`Tokenizer::end`].
#[derive(Debug, Clone)]
pub enum TokenizeError<E> {
    /// The input is not valid JSON or exceeds a tokenizer limit.
    Json(JsonError),
    /// The sink stopped tokenization.
    Sink(E),
}

impl<E> TokenizeError<E> {
    /// Merges a tokenizer error into the sink error type.
    pub fn flatten(self) -> E
    where
        E: From<JsonError>,
    {
        match self {
            Self::Json(err) => err.into(),
            Self::Sink(err) => err,
        }
    }
}

impl<E> From<JsonError> for TokenizeError<E> {
    fn from(err: JsonError) -> Self {
        Self::Json(err)
    }
}

impl From<TokenizeError<Self>> for JsonError {
    fn from(err: TokenizeError<Self>) -> Self {
        err.flatten()
    }
}

impl<E: fmt::Display> fmt::Display for TokenizeError<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Json(err) => err.fmt(f),
            Self::Sink(err) => err.fmt(f),
        }
    }
}

impl<E: std::error::Error + 'static> std::error::Error for TokenizeError<E> {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Json(err) => err.source(),
            Self::Sink(err) => err.source(),
        }
    }
}

/// A borrowed JSON token.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Token<'a> {
    /// One or more JSON whitespace bytes.
    Whitespace(&'a [u8]),
    /// `{`.
    StartObject(&'a [u8]),
    /// `}`.
    EndObject(&'a [u8]),
    /// `[`.
    StartArray(&'a [u8]),
    /// `]`.
    EndArray(&'a [u8]),
    /// `:`.
    Colon(&'a [u8]),
    /// `,`.
    Comma(&'a [u8]),
    /// An object member name, including surrounding quotes in [`Self::raw`].
    ObjectKey(JsonString<'a>),
    /// A string value, including surrounding quotes in [`Self::raw`].
    String(JsonString<'a>),
    /// A JSON number.
    Number(JsonNumber<'a>),
    /// `true`.
    True(&'a [u8]),
    /// `false`.
    False(&'a [u8]),
    /// `null`.
    Null(&'a [u8]),
}

impl<'a> Token<'a> {
    /// Raw source bytes for this token.
    #[must_use]
    pub const fn raw(self) -> &'a [u8] {
        match self {
            Self::Whitespace(raw)
            | Self::StartObject(raw)
            | Self::EndObject(raw)
            | Self::StartArray(raw)
            | Self::EndArray(raw)
            | Self::Colon(raw)
            | Self::Comma(raw)
            | Self::True(raw)
            | Self::False(raw)
            | Self::Null(raw) => raw,
            Self::ObjectKey(s) | Self::String(s) => s.raw(),
            Self::Number(n) => n.raw(),
        }
    }
}

/// Borrowed JSON string token.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct JsonString<'a> {
    raw: &'a [u8],
}

impl<'a> JsonString<'a> {
    /// Raw source bytes including the surrounding quotes.
    #[must_use]
    pub const fn raw(self) -> &'a [u8] {
        self.raw
    }

    /// String body bytes excluding the surrounding quotes.
    #[must_use]
    pub fn body(self) -> &'a [u8] {
        self.raw
            .get(1..self.raw.len().saturating_sub(1))
            .unwrap_or(b"")
    }

    /// Decodes this JSON string.
    ///
    /// Unescaped strings borrow from the source. Escaped strings are decoded
    /// into an owned string.
    #[must_use]
    pub fn as_str(self) -> Option<Cow<'a, str>> {
        match self.body() {
            body if !body.contains(&b'\\') => std::str::from_utf8(body).map(Cow::Borrowed).ok(),
            _ => self.decode().map(Cow::Owned).ok(),
        }
    }

    /// Decodes this JSON string into an owned Rust [`String`].
    ///
    /// This is intentionally explicit: most tokenizer consumers can keep using
    /// [`raw`](Self::raw), [`body`](Self::body), or [`as_str`](Self::as_str)
    /// and avoid allocation.
    pub fn decode(self) -> Result<String, JsonError> {
        serde_json::from_slice(self.raw).map_err(|_err| JsonError::new(JsonErrorKind::InvalidUtf8))
    }
}

/// Borrowed JSON number token.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct JsonNumber<'a> {
    raw: &'a [u8],
}

impl<'a> JsonNumber<'a> {
    /// Raw source bytes for the number.
    #[must_use]
    pub const fn raw(self) -> &'a [u8] {
        self.raw
    }
}

/// Incremental strict JSON tokenizer.
///
/// Tokens are scanned in place in the written chunk. Only a token that
/// straddles a chunk boundary is copied into an internal buffer, and every
/// input byte is scanned once however the input is chunked.
#[derive(Debug)]
pub struct Tokenizer {
    // Holds exactly the bytes of `pending` seen so far, and nothing else.
    buf: BytesMut,
    pending: Option<Pending>,
    max_buffered_bytes: usize,
    // Absolute offset of `buf[0]`, or of the next unread byte when no token is pending.
    absolute: usize,
    stack: Vec<Frame>,
    top: TopState,
    ended: bool,
}

impl Tokenizer {
    /// Creates an empty tokenizer.
    #[must_use]
    pub fn new() -> Self {
        Self {
            buf: BytesMut::new(),
            pending: None,
            max_buffered_bytes: DEFAULT_MAX_BUFFERED_BYTES,
            absolute: 0,
            stack: Vec::new(),
            top: TopState::Value,
            ended: false,
        }
    }

    /// Creates an empty tokenizer with a custom token length limit.
    ///
    /// See [`DEFAULT_MAX_BUFFERED_BYTES`] for what the limit bounds.
    #[must_use]
    pub fn with_max_buffered_bytes(max_buffered_bytes: usize) -> Self {
        Self {
            max_buffered_bytes,
            ..Self::new()
        }
    }

    /// Returns the configured token length limit.
    #[must_use]
    pub const fn max_buffered_bytes(&self) -> usize {
        self.max_buffered_bytes
    }

    /// Sets the token length limit.
    pub fn set_max_buffered_bytes(&mut self, max_buffered_bytes: usize) {
        self.max_buffered_bytes = max_buffered_bytes;
    }

    /// Feeds a chunk into the tokenizer.
    ///
    /// Complete tokens are emitted to `sink`; an incomplete final token is kept
    /// until a later [`write`](Self::write) or [`end`](Self::end).
    pub fn write<S: TokenSink>(
        &mut self,
        chunk: &[u8],
        sink: &mut S,
    ) -> Result<(), TokenizeError<S::Error>> {
        if self.ended {
            return Err(JsonError::at(
                JsonErrorKind::UnexpectedToken("write after end"),
                self.absolute + self.buf.len(),
            )
            .into());
        }
        if chunk.is_empty() {
            return Ok(());
        }
        if self.buf.len() >= self.max_buffered_bytes {
            return Err(self.limit_error(self.absolute + self.buf.len()).into());
        }

        let pos = match self.pending {
            Some(pending) => self.resume(pending, chunk, sink)?,
            None => 0,
        };
        if self.pending.is_some() {
            return Ok(());
        }
        self.scan(chunk, pos, sink)
    }

    /// Finalizes the tokenizer.
    pub fn end<S: TokenSink>(&mut self, sink: &mut S) -> Result<(), TokenizeError<S::Error>> {
        self.ended = true;
        if let Some(pending) = self.pending {
            if let Err((kind, at)) = pending.finish(self.buf.len()) {
                return Err(JsonError::at(kind, self.absolute + at).into());
            }
            self.pending = None;
            let raw = self.buf.split().freeze();
            let offset = self.absolute;
            self.absolute += raw.len();
            self.complete(pending, &raw, offset, TokenOrigin::Buffered(&raw), sink)?;
        }
        if !self.stack.is_empty() || self.top != TopState::Done {
            return Err(JsonError::at(JsonErrorKind::UnexpectedEnd, self.absolute).into());
        }
        Ok(())
    }

    fn limit_error(&self, offset: usize) -> JsonError {
        JsonError::at(
            JsonErrorKind::InputBufferLimitExceeded(self.max_buffered_bytes),
            offset,
        )
    }

    /// Continues the pending token into `chunk`; returns the bytes it used.
    fn resume<S: TokenSink>(
        &mut self,
        mut pending: Pending,
        chunk: &[u8],
        sink: &mut S,
    ) -> Result<usize, TokenizeError<S::Error>> {
        let seen = self.buf.len();
        // `write` rejects a pending token that already reached the limit.
        let window = chunk.len().min(self.max_buffered_bytes - seen);
        match pending.scan(&chunk[..window], seen) {
            Step::Done(len) => {
                self.buf.extend_from_slice(&chunk[..len]);
                self.pending = None;
                let raw = self.buf.split().freeze();
                let offset = self.absolute;
                self.absolute += raw.len();
                self.complete(pending, &raw, offset, TokenOrigin::Buffered(&raw), sink)?;
                Ok(len)
            }
            Step::More if window < chunk.len() => Err(self
                .limit_error(self.absolute + self.max_buffered_bytes)
                .into()),
            Step::More => {
                self.buf.extend_from_slice(chunk);
                self.pending = Some(pending);
                Ok(chunk.len())
            }
            Step::Invalid(fault, at) => Err(JsonError::at(fault.kind(), self.absolute + at).into()),
        }
    }

    /// Tokenizes `chunk[pos..]` in place, keeping an incomplete final token.
    fn scan<S: TokenSink>(
        &mut self,
        chunk: &[u8],
        mut pos: usize,
        sink: &mut S,
    ) -> Result<(), TokenizeError<S::Error>> {
        let base = self.absolute - pos;
        while pos < chunk.len() {
            let offset = base + pos;
            let len = match chunk[pos] {
                b' ' | b'\n' | b'\r' | b'\t' => {
                    let len = scan_ws(&chunk[pos..]);
                    emit(
                        sink,
                        Token::Whitespace(&chunk[pos..pos + len]),
                        TokenOrigin::Chunk { offset: pos },
                    )?;
                    len
                }
                b'{' => {
                    self.start_container(offset)?;
                    emit(
                        sink,
                        Token::StartObject(&chunk[pos..=pos]),
                        TokenOrigin::Chunk { offset: pos },
                    )?;
                    self.stack.push(Frame::Object(ObjectState::KeyOrEnd));
                    1
                }
                b'}' => {
                    self.end_object(offset)?;
                    emit(
                        sink,
                        Token::EndObject(&chunk[pos..=pos]),
                        TokenOrigin::Chunk { offset: pos },
                    )?;
                    1
                }
                b'[' => {
                    self.start_container(offset)?;
                    emit(
                        sink,
                        Token::StartArray(&chunk[pos..=pos]),
                        TokenOrigin::Chunk { offset: pos },
                    )?;
                    self.stack.push(Frame::Array(ArrayState::ValueOrEnd));
                    1
                }
                b']' => {
                    self.end_array(offset)?;
                    emit(
                        sink,
                        Token::EndArray(&chunk[pos..=pos]),
                        TokenOrigin::Chunk { offset: pos },
                    )?;
                    1
                }
                b':' => {
                    self.colon(offset)?;
                    emit(
                        sink,
                        Token::Colon(&chunk[pos..=pos]),
                        TokenOrigin::Chunk { offset: pos },
                    )?;
                    1
                }
                b',' => {
                    self.comma(offset)?;
                    emit(
                        sink,
                        Token::Comma(&chunk[pos..=pos]),
                        TokenOrigin::Chunk { offset: pos },
                    )?;
                    1
                }
                b'"' => {
                    let window_end = self.window_end(chunk, pos);
                    let mut scan = StringScan::default();
                    match scan.scan(&chunk[pos + 1..window_end], 1) {
                        Step::Done(len) => {
                            let raw = &chunk[pos..pos + 1 + len];
                            let origin = TokenOrigin::Chunk { offset: pos };
                            self.emit_string(scan, raw, offset, origin, sink)?;
                            1 + len
                        }
                        step => {
                            let pending = Pending::String(scan);
                            return Ok(self.suspend(pending, step, chunk, pos, offset, window_end)?);
                        }
                    }
                }
                first @ (b'-' | b'0'..=b'9') => {
                    let window_end = self.window_end(chunk, pos);
                    let mut phase = NumberPhase::start(first);
                    match phase.scan(&chunk[pos + 1..window_end], 1) {
                        Step::Done(len) => {
                            let raw = &chunk[pos..pos + 1 + len];
                            let origin = TokenOrigin::Chunk { offset: pos };
                            self.emit_number(raw, offset, origin, sink)?;
                            1 + len
                        }
                        step => {
                            let pending = Pending::Number(phase);
                            return Ok(self.suspend(pending, step, chunk, pos, offset, window_end)?);
                        }
                    }
                }
                first @ (b't' | b'f' | b'n') => {
                    let window_end = self.window_end(chunk, pos);
                    let mut scan = LiteralScan::start(first);
                    match scan.scan(&chunk[pos + 1..window_end]) {
                        Step::Done(len) => {
                            let raw = &chunk[pos..pos + 1 + len];
                            let origin = TokenOrigin::Chunk { offset: pos };
                            self.emit_literal(scan.kind, raw, offset, origin, sink)?;
                            1 + len
                        }
                        step => {
                            let pending = Pending::Literal(scan);
                            return Ok(self.suspend(pending, step, chunk, pos, offset, window_end)?);
                        }
                    }
                }
                other => {
                    return Err(JsonError::at(JsonErrorKind::UnexpectedByte(other), offset).into());
                }
            };
            pos += len;
        }
        self.absolute = base + pos;
        Ok(())
    }

    /// End of the bytes a token starting at `chunk[pos]` may span.
    fn window_end(&self, chunk: &[u8], pos: usize) -> usize {
        // `write` rejects a zero limit, so the window holds at least the first byte.
        pos + (chunk.len() - pos).min(self.max_buffered_bytes)
    }

    /// Keeps the token at `chunk[pos..]` as pending, or fails it.
    #[cold]
    #[inline(never)]
    fn suspend(
        &mut self,
        pending: Pending,
        step: Step,
        chunk: &[u8],
        pos: usize,
        offset: usize,
        window_end: usize,
    ) -> Result<(), JsonError> {
        match step {
            Step::Invalid(fault, at) => Err(JsonError::at(fault.kind(), offset + at)),
            _ if window_end < chunk.len() => {
                Err(self.limit_error(offset + self.max_buffered_bytes))
            }
            _ => {
                self.absolute = offset;
                self.buf.extend_from_slice(&chunk[pos..]);
                self.pending = Some(pending);
                Ok(())
            }
        }
    }

    /// Validates a completed buffered token against the grammar and emits it.
    fn complete<S: TokenSink>(
        &mut self,
        pending: Pending,
        raw: &[u8],
        offset: usize,
        origin: TokenOrigin<'_>,
        sink: &mut S,
    ) -> Result<(), TokenizeError<S::Error>> {
        match pending {
            Pending::String(scan) => self.emit_string(scan, raw, offset, origin, sink),
            Pending::Number(_) => self.emit_number(raw, offset, origin, sink),
            Pending::Literal(scan) => self.emit_literal(scan.kind, raw, offset, origin, sink),
        }
    }

    fn emit_string<S: TokenSink>(
        &mut self,
        scan: StringScan,
        raw: &[u8],
        offset: usize,
        origin: TokenOrigin<'_>,
        sink: &mut S,
    ) -> Result<(), TokenizeError<S::Error>> {
        if scan.non_ascii {
            count_scanned(raw.len());
            if simdutf8::compat::from_utf8(raw).is_err() {
                return Err(JsonError::at(JsonErrorKind::InvalidUtf8, offset).into());
            }
        }
        let token = if self.object_expects_key() {
            self.object_key(offset)?;
            Token::ObjectKey(JsonString { raw })
        } else {
            self.scalar_value("string", offset)?;
            Token::String(JsonString { raw })
        };
        emit(sink, token, origin)
    }

    fn emit_number<S: TokenSink>(
        &mut self,
        raw: &[u8],
        offset: usize,
        origin: TokenOrigin<'_>,
        sink: &mut S,
    ) -> Result<(), TokenizeError<S::Error>> {
        self.scalar_value("number", offset)?;
        emit(sink, Token::Number(JsonNumber { raw }), origin)
    }

    fn emit_literal<S: TokenSink>(
        &mut self,
        kind: LiteralKind,
        raw: &[u8],
        offset: usize,
        origin: TokenOrigin<'_>,
        sink: &mut S,
    ) -> Result<(), TokenizeError<S::Error>> {
        self.scalar_value(kind.name(), offset)?;
        let token = match kind {
            LiteralKind::True => Token::True(raw),
            LiteralKind::False => Token::False(raw),
            LiteralKind::Null => Token::Null(raw),
        };
        emit(sink, token, origin)
    }

    fn object_expects_key(&self) -> bool {
        matches!(
            self.stack.last(),
            Some(Frame::Object(ObjectState::KeyOrEnd | ObjectState::Key))
        )
    }

    fn start_container(&self, offset: usize) -> Result<(), JsonError> {
        self.expect_value("container", offset)
    }

    fn scalar_value(&mut self, token: &'static str, offset: usize) -> Result<(), JsonError> {
        self.expect_value(token, offset)?;
        self.finish_value(offset)
    }

    fn expect_value(&self, token: &'static str, offset: usize) -> Result<(), JsonError> {
        match self.stack.last() {
            Some(
                Frame::Object(ObjectState::Value)
                | Frame::Array(ArrayState::ValueOrEnd | ArrayState::Value),
            ) => Ok(()),
            Some(Frame::Object(_) | Frame::Array(_)) => {
                Err(JsonError::at(JsonErrorKind::UnexpectedToken(token), offset))
            }
            None if self.top == TopState::Value => Ok(()),
            None if self.top == TopState::Done => {
                Err(JsonError::at(JsonErrorKind::TrailingValue, offset))
            }
            None => Err(JsonError::at(JsonErrorKind::UnexpectedToken(token), offset)),
        }
    }

    fn finish_value(&mut self, offset: usize) -> Result<(), JsonError> {
        match self.stack.last_mut() {
            Some(Frame::Object(state @ ObjectState::Value)) => {
                *state = ObjectState::CommaOrEnd;
                Ok(())
            }
            Some(Frame::Array(state @ (ArrayState::ValueOrEnd | ArrayState::Value))) => {
                *state = ArrayState::CommaOrEnd;
                Ok(())
            }
            Some(_) => Err(JsonError::at(
                JsonErrorKind::UnexpectedToken("value"),
                offset,
            )),
            None if self.top == TopState::Value => {
                self.top = TopState::Done;
                Ok(())
            }
            None => Err(JsonError::at(JsonErrorKind::TrailingValue, offset)),
        }
    }

    fn object_key(&mut self, offset: usize) -> Result<(), JsonError> {
        match self.stack.last_mut() {
            Some(Frame::Object(state @ (ObjectState::KeyOrEnd | ObjectState::Key))) => {
                *state = ObjectState::Colon;
                Ok(())
            }
            _ => Err(JsonError::at(
                JsonErrorKind::UnexpectedToken("object key"),
                offset,
            )),
        }
    }

    fn colon(&mut self, offset: usize) -> Result<(), JsonError> {
        match self.stack.last_mut() {
            Some(Frame::Object(state @ ObjectState::Colon)) => {
                *state = ObjectState::Value;
                Ok(())
            }
            _ => Err(JsonError::at(JsonErrorKind::UnexpectedToken(":"), offset)),
        }
    }

    fn comma(&mut self, offset: usize) -> Result<(), JsonError> {
        match self.stack.last_mut() {
            Some(Frame::Object(state @ ObjectState::CommaOrEnd)) => {
                *state = ObjectState::Key;
                Ok(())
            }
            Some(Frame::Array(state @ ArrayState::CommaOrEnd)) => {
                *state = ArrayState::Value;
                Ok(())
            }
            _ => Err(JsonError::at(JsonErrorKind::UnexpectedToken(","), offset)),
        }
    }

    fn end_object(&mut self, offset: usize) -> Result<(), JsonError> {
        match self.stack.last() {
            Some(Frame::Object(ObjectState::KeyOrEnd | ObjectState::CommaOrEnd)) => {
                self.stack.pop();
                self.finish_value(offset)
            }
            Some(Frame::Object(_)) => {
                Err(JsonError::at(JsonErrorKind::UnexpectedToken("}"), offset))
            }
            _ => Err(JsonError::at(JsonErrorKind::UnexpectedToken("}"), offset)),
        }
    }

    fn end_array(&mut self, offset: usize) -> Result<(), JsonError> {
        match self.stack.last() {
            Some(Frame::Array(ArrayState::ValueOrEnd | ArrayState::CommaOrEnd)) => {
                self.stack.pop();
                self.finish_value(offset)
            }
            Some(Frame::Array(_)) => {
                Err(JsonError::at(JsonErrorKind::UnexpectedToken("]"), offset))
            }
            _ => Err(JsonError::at(JsonErrorKind::UnexpectedToken("]"), offset)),
        }
    }
}

impl Default for Tokenizer {
    fn default() -> Self {
        Self::new()
    }
}

fn emit<S: TokenSink>(
    sink: &mut S,
    token: Token<'_>,
    origin: TokenOrigin<'_>,
) -> Result<(), TokenizeError<S::Error>> {
    sink.token(token, origin).map_err(TokenizeError::Sink)
}

/// Tokenizes a complete byte slice.
pub fn tokenize<S>(input: &[u8], sink: &mut S) -> Result<(), S::Error>
where
    S: TokenSink<Error: From<JsonError>>,
{
    tokenize_with_max_buffered_bytes(input, DEFAULT_MAX_BUFFERED_BYTES, sink)
}

/// Tokenizes a complete byte slice with a custom token length limit.
pub fn tokenize_with_max_buffered_bytes<S>(
    input: &[u8],
    max_buffered_bytes: usize,
    sink: &mut S,
) -> Result<(), S::Error>
where
    S: TokenSink<Error: From<JsonError>>,
{
    let mut tokenizer = Tokenizer::with_max_buffered_bytes(max_buffered_bytes);
    tokenizer
        .write(input, sink)
        .and_then(|()| tokenizer.end(sink))
        .map_err(TokenizeError::flatten)
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
enum TopState {
    #[default]
    Value,
    Done,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Frame {
    Object(ObjectState),
    Array(ArrayState),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ObjectState {
    KeyOrEnd,
    Key,
    Colon,
    Value,
    CommaOrEnd,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ArrayState {
    ValueOrEnd,
    Value,
    CommaOrEnd,
}

/// Outcome of scanning more bytes of a multi-byte token.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Step {
    /// The token ends after this many bytes of the scanned slice.
    Done(usize),
    /// The scanned slice ended before the token did.
    More,
    /// Malformed token; the offset is relative to the token start.
    Invalid(Fault, usize),
}

impl Step {
    fn counted(self, scanned: usize) -> Self {
        count_scanned(match self {
            Self::Done(len) => len,
            Self::More => scanned,
            Self::Invalid(..) => 0,
        });
        self
    }
}

/// What makes a token malformed; small so that [`Step`] stays in registers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Fault {
    Control,
    Escape,
    Number,
    Literal(u8),
}

impl Fault {
    fn kind(self) -> JsonErrorKind {
        match self {
            Self::Control => JsonErrorKind::ControlCharacterInString,
            Self::Escape => JsonErrorKind::InvalidEscape,
            Self::Number => JsonErrorKind::InvalidNumber,
            Self::Literal(first) => JsonErrorKind::UnexpectedByte(first),
        }
    }
}

/// Scan state of a multi-byte token, so that resuming never rescans a byte.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Pending {
    String(StringScan),
    Number(NumberPhase),
    Literal(LiteralScan),
}

impl Pending {
    /// Scans `input`, which starts at token offset `at`.
    fn scan(&mut self, input: &[u8], at: usize) -> Step {
        match self {
            Self::String(scan) => scan.scan(input, at),
            Self::Number(phase) => phase.scan(input, at),
            Self::Literal(scan) => scan.scan(input),
        }
    }

    /// Completes the token at the end of input, `len` bytes after its start.
    fn finish(self, len: usize) -> Result<(), (JsonErrorKind, usize)> {
        match self {
            Self::String(_) => Err((JsonErrorKind::UnexpectedEnd, len)),
            Self::Number(phase) => phase.finish(len),
            Self::Literal(scan) => Err((JsonErrorKind::UnexpectedByte(scan.kind.first()), 0)),
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct StringScan {
    escape: Escape,
    // Strings without bytes >= 0x80 skip UTF-8 validation.
    non_ascii: bool,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
enum Escape {
    #[default]
    None,
    Backslash,
    // `\u` escapes are judged once all four digits are in.
    Unicode {
        at: usize,
        seen: u8,
        bad: bool,
    },
}

impl StringScan {
    #[inline(always)]
    fn scan(&mut self, input: &[u8], at: usize) -> Step {
        self.scan_uncounted(input, at).counted(input.len())
    }

    #[inline(always)]
    fn scan_uncounted(&mut self, input: &[u8], at: usize) -> Step {
        let mut i = 0;
        loop {
            match self.escape {
                Escape::None => {
                    i += plain_string_len(&input[i..], &mut self.non_ascii);
                    match input.get(i) {
                        None => return Step::More,
                        Some(b'"') => return Step::Done(i + 1),
                        // An escape that lies fully in `input` is skipped in one step.
                        Some(b'\\') => match input.get(i + 1) {
                            Some(b'"' | b'\\' | b'/' | b'b' | b'f' | b'n' | b'r' | b't') => {
                                i += 2;
                                continue;
                            }
                            Some(b'u') => match input.get(i + 2..i + 6) {
                                Some(hex) if hex.iter().all(u8::is_ascii_hexdigit) => {
                                    i += 6;
                                    continue;
                                }
                                Some(_) => return Step::Invalid(Fault::Escape, at + i + 1),
                                None => self.escape = Escape::Backslash,
                            },
                            _ => self.escape = Escape::Backslash,
                        },
                        Some(_) => {
                            return Step::Invalid(Fault::Control, at + i);
                        }
                    }
                }
                Escape::Backslash => match input.get(i) {
                    None => return Step::More,
                    Some(b'"' | b'\\' | b'/' | b'b' | b'f' | b'n' | b'r' | b't') => {
                        self.escape = Escape::None;
                    }
                    Some(b'u') => {
                        self.escape = Escape::Unicode {
                            at: at + i,
                            seen: 0,
                            bad: false,
                        };
                    }
                    Some(_) => return Step::Invalid(Fault::Escape, at + i),
                },
                Escape::Unicode {
                    at: escape_at,
                    seen,
                    bad,
                } => {
                    let Some(b) = input.get(i) else {
                        return Step::More;
                    };
                    let bad = bad || !b.is_ascii_hexdigit();
                    if seen < 3 {
                        self.escape = Escape::Unicode {
                            at: escape_at,
                            seen: seen + 1,
                            bad,
                        };
                    } else if bad {
                        return Step::Invalid(Fault::Escape, escape_at);
                    } else {
                        self.escape = Escape::None;
                    }
                }
            }
            i += 1;
        }
    }
}

/// Length of the leading run of string bytes that need no special handling.
#[inline(always)]
fn plain_string_len(input: &[u8], non_ascii: &mut bool) -> usize {
    // Short strings end within the byte loop; long runs continue word-wise.
    let head = input.len().min(16);
    let len = plain_string_len_bytewise(&input[..head], non_ascii);
    if len < head || head == input.len() {
        return len;
    }
    let len = head + plain_string_len_wordwise(&input[head..], non_ascii);
    len + plain_string_len_bytewise(&input[len..], non_ascii)
}

#[inline(always)]
fn plain_string_len_bytewise(input: &[u8], non_ascii: &mut bool) -> usize {
    let mut seen = 0u8;
    for (i, &b) in input.iter().enumerate() {
        if b == b'"' || b == b'\\' || b < 0x20 {
            *non_ascii |= seen >= 0x80;
            return i;
        }
        seen |= b;
    }
    *non_ascii |= seen >= 0x80;
    input.len()
}

/// Skips whole eight-byte words without a quote, backslash or control byte.
fn plain_string_len_wordwise(input: &[u8], non_ascii: &mut bool) -> usize {
    const LOW: u64 = u64::from_ne_bytes([0x01; 8]);
    const HIGH: u64 = u64::from_ne_bytes([0x80; 8]);
    const QUOTE: u64 = u64::from_ne_bytes([b'"'; 8]);
    const BACKSLASH: u64 = u64::from_ne_bytes([b'\\'; 8]);
    const SPACE: u64 = u64::from_ne_bytes([0x20; 8]);

    let mut seen = 0;
    let mut len = 0;
    for word in input.as_chunks::<8>().0 {
        let word = u64::from_ne_bytes(*word);
        let quote = word ^ QUOTE;
        let backslash = word ^ BACKSLASH;
        // A high bit is set in some byte iff a byte is zero (below 0x20 for the last term).
        let special = (quote.wrapping_sub(LOW) & !quote)
            | (backslash.wrapping_sub(LOW) & !backslash)
            | (word.wrapping_sub(SPACE) & !word);
        if special & HIGH != 0 {
            break;
        }
        seen |= word;
        len += 8;
    }
    *non_ascii |= seen & HIGH != 0;
    len
}

/// Position in the JSON number grammar after the bytes scanned so far.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum NumberPhase {
    Minus,
    Zero,
    Int,
    Dot,
    Frac,
    Exp,
    ExpSign,
    ExpDigits,
}

impl NumberPhase {
    fn start(first: u8) -> Self {
        match first {
            b'-' => Self::Minus,
            b'0' => Self::Zero,
            _ => Self::Int,
        }
    }

    #[inline(always)]
    fn scan(&mut self, input: &[u8], at: usize) -> Step {
        if at == 1 {
            self.scan_fresh(input)
        } else {
            self.scan_resumed(input, at)
        }
        .counted(input.len())
    }

    fn scan_resumed(&mut self, input: &[u8], at: usize) -> Step {
        let mut i = 0;
        while let Some(&b) = input.get(i) {
            let offset = at + i;
            *self = match *self {
                Self::Minus => match b {
                    b'0' => Self::Zero,
                    b'1'..=b'9' => Self::Int,
                    _ => return Step::Invalid(Fault::Number, offset),
                },
                Self::Zero => match b {
                    b'0'..=b'9' => return Step::Invalid(Fault::Number, offset),
                    b'.' => Self::Dot,
                    b'e' | b'E' => Self::Exp,
                    b if is_value_delimiter(b) => return Step::Done(i),
                    _ => return Step::Invalid(Fault::Number, offset),
                },
                Self::Int | Self::Frac | Self::ExpDigits => {
                    let digits = digit_run(&input[i..]);
                    if digits > 0 {
                        i += digits;
                        continue;
                    }
                    match b {
                        b'.' if *self == Self::Int => Self::Dot,
                        b'e' | b'E' if *self != Self::ExpDigits => Self::Exp,
                        b if is_value_delimiter(b) => return Step::Done(i),
                        _ => return Step::Invalid(Fault::Number, offset),
                    }
                }
                Self::Dot => match b {
                    b'0'..=b'9' => Self::Frac,
                    _ => return Step::Invalid(Fault::Number, offset),
                },
                Self::Exp => match b {
                    b'+' | b'-' => Self::ExpSign,
                    b'0'..=b'9' => Self::ExpDigits,
                    _ => return Step::Invalid(Fault::Number, offset),
                },
                Self::ExpSign => match b {
                    b'0'..=b'9' => Self::ExpDigits,
                    _ => return Step::Invalid(Fault::Number, offset),
                },
            };
            i += 1;
        }
        Step::More
    }

    /// Straight-line scan of the bytes after the first one of a number.
    #[inline(always)]
    fn scan_fresh(&mut self, input: &[u8]) -> Step {
        // Offsets below are relative to `input`; token offsets are one more.
        let mut i = 0;
        if *self == Self::Minus {
            match input.first() {
                None => return Step::More,
                Some(b'0') => *self = Self::Zero,
                Some(b'1'..=b'9') => *self = Self::Int,
                Some(_) => return Step::Invalid(Fault::Number, 1),
            }
            i = 1;
        }
        if *self == Self::Zero {
            if matches!(input.get(i), Some(b'0'..=b'9')) {
                return Step::Invalid(Fault::Number, i + 1);
            }
        } else {
            i += digit_run(&input[i..]);
        }
        if input.get(i) == Some(&b'.') {
            i += 1;
            let digits = digit_run(&input[i..]);
            if digits == 0 {
                if input.get(i).is_some() {
                    return Step::Invalid(Fault::Number, i + 1);
                }
                *self = Self::Dot;
                return Step::More;
            }
            i += digits;
            *self = Self::Frac;
        }
        if matches!(input.get(i), Some(b'e' | b'E')) {
            i += 1;
            *self = Self::Exp;
            if matches!(input.get(i), Some(b'+' | b'-')) {
                i += 1;
                *self = Self::ExpSign;
            }
            let digits = digit_run(&input[i..]);
            if digits == 0 {
                if input.get(i).is_some() {
                    return Step::Invalid(Fault::Number, i + 1);
                }
                return Step::More;
            }
            i += digits;
            *self = Self::ExpDigits;
        }
        match input.get(i) {
            None => Step::More,
            Some(&b) if is_value_delimiter(b) => Step::Done(i),
            Some(_) => Step::Invalid(Fault::Number, i + 1),
        }
    }

    fn finish(self, len: usize) -> Result<(), (JsonErrorKind, usize)> {
        match self {
            Self::Zero | Self::Int | Self::Frac | Self::ExpDigits => Ok(()),
            Self::Minus | Self::Dot | Self::Exp | Self::ExpSign => {
                Err((JsonErrorKind::InvalidNumber, len))
            }
        }
    }
}

fn digit_run(input: &[u8]) -> usize {
    input
        .iter()
        .position(|b| !b.is_ascii_digit())
        .unwrap_or(input.len())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct LiteralScan {
    kind: LiteralKind,
    matched: usize,
}

impl LiteralScan {
    fn start(first: u8) -> Self {
        let kind = match first {
            b't' => LiteralKind::True,
            b'f' => LiteralKind::False,
            _ => LiteralKind::Null,
        };
        Self { kind, matched: 1 }
    }

    #[inline(always)]
    fn scan(&mut self, input: &[u8]) -> Step {
        self.scan_uncounted(input).counted(input.len())
    }

    #[inline(always)]
    fn scan_uncounted(&mut self, input: &[u8]) -> Step {
        let lit = self.kind.bytes();
        let rest = lit.get(self.matched..).unwrap_or_default();
        let len = rest.len().min(input.len());
        // A byte loop: a slice comparison would call `memcmp` for three bytes.
        for (expected, actual) in rest.iter().zip(input) {
            if expected != actual {
                return Step::Invalid(Fault::Literal(lit[0]), 0);
            }
        }
        self.matched += len;
        if len == rest.len() {
            Step::Done(len)
        } else {
            Step::More
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LiteralKind {
    True,
    False,
    Null,
}

impl LiteralKind {
    const fn bytes(self) -> &'static [u8] {
        match self {
            Self::True => b"true",
            Self::False => b"false",
            Self::Null => b"null",
        }
    }

    const fn first(self) -> u8 {
        match self {
            Self::True => b't',
            Self::False => b'f',
            Self::Null => b'n',
        }
    }

    const fn name(self) -> &'static str {
        match self {
            Self::True => "true",
            Self::False => "false",
            Self::Null => "null",
        }
    }
}

fn scan_ws(input: &[u8]) -> usize {
    let len = input
        .iter()
        .position(|b| !matches!(b, b' ' | b'\n' | b'\r' | b'\t'))
        .unwrap_or(input.len());
    count_scanned(len);
    len
}

fn is_value_delimiter(b: u8) -> bool {
    matches!(b, b' ' | b'\n' | b'\r' | b'\t' | b',' | b']' | b'}')
}

#[cfg(test)]
thread_local! {
    static SCANNED: Cell<usize> = const { Cell::new(0) };
}

/// Counts scanned bytes, so tests can prove scanning stays linear.
#[cfg(test)]
fn count_scanned(len: usize) {
    SCANNED.with(|scanned| scanned.set(scanned.get() + len));
}

#[cfg(not(test))]
#[inline(always)]
fn count_scanned(_len: usize) {}

#[cfg(test)]
mod tests;
