//! A buffer-everything tokenizer used as a differential oracle: it copies each
//! chunk into one buffer and rescans incomplete tokens from their start. A
//! number fails as soon as a byte is present where a digit is required. The
//! streaming tokenizer must emit the same tokens and fail with the same error
//! kind and offset for every input, limit and chunking.

use crate::{
    JsonError, JsonErrorKind,
    tokenizer::{DEFAULT_MAX_BUFFERED_BYTES, JsonNumber, JsonString, Token},
};

/// Sink of the reference tokenizer.
pub(super) trait ReferenceSink {
    fn token(&mut self, token: Token<'_>) -> Result<(), JsonError>;
}

#[derive(Debug)]
pub(super) struct ReferenceTokenizer {
    buf: Vec<u8>,
    max_buffered_bytes: usize,
    absolute: usize,
    stack: Vec<Frame>,
    top: TopState,
    ended: bool,
}

impl ReferenceTokenizer {
    fn new() -> Self {
        Self {
            buf: Vec::new(),
            max_buffered_bytes: DEFAULT_MAX_BUFFERED_BYTES,
            absolute: 0,
            stack: Vec::new(),
            top: TopState::Value,
            ended: false,
        }
    }

    pub(super) fn with_max_buffered_bytes(max_buffered_bytes: usize) -> Self {
        Self {
            max_buffered_bytes,
            ..Self::new()
        }
    }

    pub(super) fn write(
        &mut self,
        chunk: &[u8],
        sink: &mut impl ReferenceSink,
    ) -> Result<(), JsonError> {
        if self.ended {
            return Err(JsonError::at(
                JsonErrorKind::UnexpectedToken("write after end"),
                self.absolute + self.buf.len(),
            ));
        }
        let mut chunk = chunk;
        while !chunk.is_empty() {
            let available = self.max_buffered_bytes.saturating_sub(self.buf.len());
            if available == 0 {
                self.parse_available(false, sink)?;
                if self.buf.len() >= self.max_buffered_bytes {
                    return Err(JsonError::at(
                        JsonErrorKind::InputBufferLimitExceeded(self.max_buffered_bytes),
                        self.absolute + self.buf.len(),
                    ));
                }
                continue;
            }

            let len = chunk.len().min(available);
            self.buf.extend_from_slice(&chunk[..len]);
            chunk = &chunk[len..];
            self.parse_available(false, sink)?;
        }
        Ok(())
    }

    pub(super) fn end(&mut self, sink: &mut impl ReferenceSink) -> Result<(), JsonError> {
        self.ended = true;
        self.parse_available(true, sink)?;
        if !self.buf.is_empty() {
            return Err(JsonError::at(JsonErrorKind::UnexpectedEnd, self.absolute));
        }
        if !self.stack.is_empty() || self.top != TopState::Done {
            return Err(JsonError::at(JsonErrorKind::UnexpectedEnd, self.absolute));
        }
        Ok(())
    }

    fn parse_available(
        &mut self,
        final_input: bool,
        sink: &mut impl ReferenceSink,
    ) -> Result<(), JsonError> {
        let mut pos = 0;

        while pos < self.buf.len() {
            let b = self.buf[pos];
            let offset = self.absolute + pos;
            let parsed = match b {
                b' ' | b'\n' | b'\r' | b'\t' => {
                    let len = scan_ws(&self.buf[pos..]);
                    let raw = &self.buf[pos..pos + len];
                    sink.token(Token::Whitespace(raw))?;
                    Parsed::Complete(len)
                }
                b'{' => {
                    self.start_container(offset)?;
                    sink.token(Token::StartObject(&self.buf[pos..pos + 1]))?;
                    self.stack.push(Frame::Object(ObjectState::KeyOrEnd));
                    Parsed::Complete(1)
                }
                b'}' => {
                    self.end_object(offset)?;
                    sink.token(Token::EndObject(&self.buf[pos..pos + 1]))?;
                    Parsed::Complete(1)
                }
                b'[' => {
                    self.start_container(offset)?;
                    sink.token(Token::StartArray(&self.buf[pos..pos + 1]))?;
                    self.stack.push(Frame::Array(ArrayState::ValueOrEnd));
                    Parsed::Complete(1)
                }
                b']' => {
                    self.end_array(offset)?;
                    sink.token(Token::EndArray(&self.buf[pos..pos + 1]))?;
                    Parsed::Complete(1)
                }
                b':' => {
                    self.colon(offset)?;
                    sink.token(Token::Colon(&self.buf[pos..pos + 1]))?;
                    Parsed::Complete(1)
                }
                b',' => {
                    self.comma(offset)?;
                    sink.token(Token::Comma(&self.buf[pos..pos + 1]))?;
                    Parsed::Complete(1)
                }
                b'"' => match scan_string(&self.buf[pos..], final_input) {
                    Scan::Complete(len) => {
                        if self.object_expects_key() {
                            self.object_key(offset)?;
                            let raw = &self.buf[pos..pos + len];
                            sink.token(Token::ObjectKey(JsonString { raw }))?;
                        } else {
                            self.scalar_value("string", offset)?;
                            let raw = &self.buf[pos..pos + len];
                            sink.token(Token::String(JsonString { raw }))?;
                        }
                        Parsed::Complete(len)
                    }
                    Scan::Incomplete => Parsed::Incomplete,
                    Scan::Invalid(kind, at) => {
                        return Err(JsonError::at(kind, offset + at));
                    }
                },
                b'-' | b'0'..=b'9' => match scan_number(&self.buf[pos..], final_input) {
                    Scan::Complete(len) => {
                        self.scalar_value("number", offset)?;
                        sink.token(Token::Number(JsonNumber {
                            raw: &self.buf[pos..pos + len],
                        }))?;
                        Parsed::Complete(len)
                    }
                    Scan::Incomplete => Parsed::Incomplete,
                    Scan::Invalid(kind, at) => {
                        return Err(JsonError::at(kind, offset + at));
                    }
                },
                b't' => self.literal(pos, b"true", LiteralKind::True, final_input, sink)?,
                b'f' => self.literal(pos, b"false", LiteralKind::False, final_input, sink)?,
                b'n' => self.literal(pos, b"null", LiteralKind::Null, final_input, sink)?,
                other => {
                    return Err(JsonError::at(JsonErrorKind::UnexpectedByte(other), offset));
                }
            };

            match parsed {
                Parsed::Complete(len) => pos += len,
                Parsed::Incomplete => break,
            }
        }

        if pos > 0 {
            self.buf.drain(..pos);
            self.absolute += pos;
        }
        Ok(())
    }

    fn literal(
        &mut self,
        pos: usize,
        lit: &'static [u8],
        kind: LiteralKind,
        final_input: bool,
        sink: &mut impl ReferenceSink,
    ) -> Result<Parsed, JsonError> {
        let offset = self.absolute + pos;
        if self.buf.len() - pos < lit.len() {
            if final_input || !lit.starts_with(&self.buf[pos..]) {
                return Err(JsonError::at(
                    JsonErrorKind::UnexpectedByte(self.buf[pos]),
                    offset,
                ));
            }
            return Ok(Parsed::Incomplete);
        }
        if &self.buf[pos..pos + lit.len()] != lit {
            return Err(JsonError::at(
                JsonErrorKind::UnexpectedByte(self.buf[pos]),
                offset,
            ));
        }
        self.scalar_value(std::str::from_utf8(lit).unwrap_or("literal"), offset)?;
        let raw = &self.buf[pos..pos + lit.len()];
        let token = match kind {
            LiteralKind::True => Token::True(raw),
            LiteralKind::False => Token::False(raw),
            LiteralKind::Null => Token::Null(raw),
        };
        sink.token(token)?;
        Ok(Parsed::Complete(lit.len()))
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Parsed {
    Complete(usize),
    Incomplete,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Scan {
    Complete(usize),
    Incomplete,
    Invalid(JsonErrorKind, usize),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LiteralKind {
    True,
    False,
    Null,
}

fn scan_ws(input: &[u8]) -> usize {
    input
        .iter()
        .position(|b| !matches!(b, b' ' | b'\n' | b'\r' | b'\t'))
        .unwrap_or(input.len())
}

fn scan_string(input: &[u8], final_input: bool) -> Scan {
    let mut i = 1;
    while i < input.len() {
        match input[i] {
            b'"' => {
                let raw = &input[..=i];
                if std::str::from_utf8(raw).is_err() {
                    return Scan::Invalid(JsonErrorKind::InvalidUtf8, 0);
                }
                return Scan::Complete(i + 1);
            }
            b'\\' => {
                i += 1;
                if i >= input.len() {
                    return if final_input {
                        Scan::Invalid(JsonErrorKind::UnexpectedEnd, i)
                    } else {
                        Scan::Incomplete
                    };
                }
                match input[i] {
                    b'"' | b'\\' | b'/' | b'b' | b'f' | b'n' | b'r' | b't' => i += 1,
                    b'u' => {
                        if input.len() < i + 5 {
                            return if final_input {
                                Scan::Invalid(JsonErrorKind::UnexpectedEnd, input.len())
                            } else {
                                Scan::Incomplete
                            };
                        }
                        if input[i + 1..i + 5].iter().all(u8::is_ascii_hexdigit) {
                            i += 5;
                        } else {
                            return Scan::Invalid(JsonErrorKind::InvalidEscape, i);
                        }
                    }
                    _ => return Scan::Invalid(JsonErrorKind::InvalidEscape, i),
                }
            }
            b if b < 0x20 => return Scan::Invalid(JsonErrorKind::ControlCharacterInString, i),
            _ => i += 1,
        }
    }

    if final_input {
        Scan::Invalid(JsonErrorKind::UnexpectedEnd, input.len())
    } else {
        Scan::Incomplete
    }
}

fn scan_number(input: &[u8], final_input: bool) -> Scan {
    let mut i = 0;
    if input.get(i) == Some(&b'-') {
        i += 1;
        if i == input.len() {
            return incomplete_or_invalid(final_input, i);
        }
    }

    match input.get(i).copied() {
        Some(b'0') => {
            i += 1;
            if matches!(input.get(i), Some(b'0'..=b'9')) {
                return Scan::Invalid(JsonErrorKind::InvalidNumber, i);
            }
        }
        Some(b'1'..=b'9') => {
            i += 1;
            while matches!(input.get(i), Some(b'0'..=b'9')) {
                i += 1;
            }
        }
        _ => return Scan::Invalid(JsonErrorKind::InvalidNumber, i),
    }

    if input.get(i) == Some(&b'.') {
        i += 1;
        let start = i;
        while matches!(input.get(i), Some(b'0'..=b'9')) {
            i += 1;
        }
        if i == start {
            if i < input.len() {
                return Scan::Invalid(JsonErrorKind::InvalidNumber, i);
            }
            return incomplete_or_invalid(final_input, i);
        }
    }

    if matches!(input.get(i), Some(b'e' | b'E')) {
        i += 1;
        if matches!(input.get(i), Some(b'+' | b'-')) {
            i += 1;
        }
        let start = i;
        while matches!(input.get(i), Some(b'0'..=b'9')) {
            i += 1;
        }
        if i == start {
            if i < input.len() {
                return Scan::Invalid(JsonErrorKind::InvalidNumber, i);
            }
            return incomplete_or_invalid(final_input, i);
        }
    }

    match input.get(i).copied() {
        None if final_input => Scan::Complete(i),
        None => Scan::Incomplete,
        Some(b) if is_value_delimiter(b) => Scan::Complete(i),
        Some(_) => Scan::Invalid(JsonErrorKind::InvalidNumber, i),
    }
}

fn incomplete_or_invalid(final_input: bool, offset: usize) -> Scan {
    if final_input {
        Scan::Invalid(JsonErrorKind::InvalidNumber, offset)
    } else {
        Scan::Incomplete
    }
}

fn is_value_delimiter(b: u8) -> bool {
    matches!(b, b' ' | b'\n' | b'\r' | b'\t' | b',' | b']' | b'}')
}
