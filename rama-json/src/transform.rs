//! Streaming JSON transformation with zero-copy pass-through.
//!
//! A [`JsonTransform`] sees every token together with its [`TokenOrigin`] and
//! writes what it keeps into a [`JsonOutput`]. When the input arrives as
//! [`Bytes`] (see [`JsonTransformer::write_bytes`]), forwarded tokens become
//! slices of that input, so a transform that keeps most of a document only
//! copies what it changes.

use std::{collections::VecDeque, mem, ops::Range};

use rama_core::bytes::{Bytes, BytesMut};
use rama_utils::octets::kib;

use crate::tokenizer::{
    DEFAULT_MAX_BUFFERED_BYTES, Token, TokenOrigin, TokenSink, TokenizeError, Tokenizer,
};

/// Forwarded runs shorter than this are copied, longer ones are sliced; below
/// it a copy beats a refcounted slice plus a separate output chunk.
const MIN_SLICE_LEN: usize = kib(2);

/// Upper bound of the first copy buffer reserved per write, so that a small
/// copied chunk does not pin a large allocation.
const MAX_COPY_RESERVE: usize = kib(16);

/// Transforms a JSON token stream into output bytes.
pub trait JsonTransform {
    /// Error a transform returns to stop the stream.
    type Error;

    /// Handles one token, writing whatever it keeps or produces to `out`.
    fn token(
        &mut self,
        token: Token<'_>,
        origin: TokenOrigin<'_>,
        out: &mut JsonOutput,
    ) -> Result<(), Self::Error>;
}

/// Output of a [`JsonTransform`], gathered as [`Bytes`] chunks.
///
/// [`forward`](Self::forward) passes input tokens through: adjacent forwarded
/// tokens coalesce into one run, which leaves as a slice of the input when the
/// input was written as [`Bytes`] and the run is long enough, and is copied
/// otherwise. [`hold`](Self::hold) defers output until the transform decides to
/// [`commit`](Self::commit) or [`discard`](Self::discard) it, e.g. an object
/// key whose value may still be dropped.
#[derive(Debug)]
pub struct JsonOutput {
    input: Option<Input>,
    main: Lane,
    held: Lane,
    holding: bool,
    copy_reserve: usize,
}

/// The [`Bytes`] chunk of the current write and the runs forwarded from it.
#[derive(Debug)]
struct Input {
    bytes: Bytes,
    main_run: Option<Range<usize>>,
    held_run: Option<Range<usize>>,
}

/// Ordered output: `chunks`, then `scratch`, then the lane's pending input run.
#[derive(Debug, Default)]
struct Lane {
    chunks: VecDeque<Bytes>,
    scratch: BytesMut,
}

impl Lane {
    fn copy(&mut self, bytes: &[u8], reserve: usize) {
        if self.scratch.capacity() - self.scratch.len() < bytes.len() {
            self.scratch.reserve(bytes.len().max(reserve));
        }
        self.scratch.extend_from_slice(bytes);
    }

    fn push(&mut self, bytes: Bytes) {
        self.flush_scratch();
        self.chunks.push_back(bytes);
    }

    fn flush_scratch(&mut self) {
        if !self.scratch.is_empty() {
            self.chunks.push_back(self.scratch.split().freeze());
        }
    }

    fn flush_run(&mut self, input: &Bytes, run: Range<usize>, reserve: usize) {
        if run.len() >= MIN_SLICE_LEN {
            self.push(input.slice(run));
        } else {
            self.copy(&input[run], reserve);
        }
    }

    /// Appends `run` to the pending run, flushing that one first unless they touch.
    fn extend_run(
        &mut self,
        input: &Bytes,
        pending: &mut Option<Range<usize>>,
        run: Range<usize>,
        reserve: usize,
    ) {
        match pending {
            Some(pending) if pending.end == run.start => pending.end = run.end,
            _ => {
                if let Some(previous) = pending.replace(run) {
                    self.flush_run(input, previous, reserve);
                }
            }
        }
    }

    fn is_empty(&self) -> bool {
        self.chunks.is_empty() && self.scratch.is_empty()
    }
}

impl JsonOutput {
    fn new() -> Self {
        Self {
            input: None,
            main: Lane::default(),
            held: Lane::default(),
            holding: false,
            copy_reserve: 0,
        }
    }

    /// Passes an input token through unchanged.
    ///
    /// Without a matching [`Bytes`] input (or for a short buffered token) the
    /// token bytes are copied.
    pub fn forward(&mut self, token: Token<'_>, origin: TokenOrigin<'_>) {
        let raw = token.raw();
        if raw.is_empty() {
            return;
        }
        match origin {
            TokenOrigin::Chunk { offset } => {
                if let Some(input) = self.input.as_mut()
                    && let Some(end) = offset.checked_add(raw.len())
                    && input
                        .bytes
                        .get(offset..end)
                        .is_some_and(|slice| slice.as_ptr() == raw.as_ptr())
                {
                    let (lane, pending) = if self.holding {
                        (&mut self.held, &mut input.held_run)
                    } else {
                        (&mut self.main, &mut input.main_run)
                    };
                    lane.extend_run(&input.bytes, pending, offset..end, self.copy_reserve);
                    return;
                }
                self.write(raw);
            }
            TokenOrigin::Buffered(bytes) => {
                if raw.len() >= MIN_SLICE_LEN
                    && bytes.as_ptr() == raw.as_ptr()
                    && bytes.len() == raw.len()
                {
                    self.push(bytes.clone());
                } else {
                    self.write(raw);
                }
            }
        }
    }

    /// Appends bytes produced by the transform.
    pub fn write(&mut self, bytes: &[u8]) {
        if bytes.is_empty() {
            return;
        }
        self.flush_active_run();
        let reserve = self.copy_reserve;
        self.active_lane().copy(bytes, reserve);
    }

    /// Appends an owned chunk without copying it.
    pub fn push(&mut self, bytes: Bytes) {
        if bytes.is_empty() {
            return;
        }
        self.flush_active_run();
        self.active_lane().push(bytes);
    }

    /// Holds back all following output until [`commit`](Self::commit) or
    /// [`discard`](Self::discard).
    ///
    /// Holding while already holding keeps the current held output. Output
    /// still held when the stream ends is never emitted.
    pub fn hold(&mut self) {
        self.holding = true;
    }

    /// Emits the held output and stops holding.
    ///
    /// Does nothing when not holding.
    pub fn commit(&mut self) {
        if !self.holding {
            return;
        }
        self.holding = false;
        let reserve = self.copy_reserve;
        let held_run = self.input.as_mut().and_then(|input| input.held_run.take());
        if !self.held.is_empty() {
            self.flush_active_run();
            if !self.held.chunks.is_empty() {
                self.main.flush_scratch();
                self.main.chunks.append(&mut self.held.chunks);
            }
            self.main.copy(&self.held.scratch, reserve);
            self.held.scratch.clear();
        }
        if let (Some(run), Some(input)) = (held_run, self.input.as_mut()) {
            self.main
                .extend_run(&input.bytes, &mut input.main_run, run, reserve);
        }
    }

    /// Drops the held output and stops holding.
    ///
    /// Does nothing when not holding.
    pub fn discard(&mut self) {
        if !self.holding {
            return;
        }
        self.holding = false;
        self.held.chunks.clear();
        self.held.scratch.clear();
        if let Some(input) = self.input.as_mut() {
            input.held_run = None;
        }
    }

    fn active_lane(&mut self) -> &mut Lane {
        if self.holding {
            &mut self.held
        } else {
            &mut self.main
        }
    }

    fn flush_active_run(&mut self) {
        let Some(input) = self.input.as_mut() else {
            return;
        };
        let (lane, pending) = if self.holding {
            (&mut self.held, &mut input.held_run)
        } else {
            (&mut self.main, &mut input.main_run)
        };
        if let Some(run) = pending.take() {
            lane.flush_run(&input.bytes, run, self.copy_reserve);
        }
    }

    /// Starts a write of `len` bytes, sliceable when `input` is given.
    fn begin_write(&mut self, input: Option<Bytes>, len: usize) {
        self.copy_reserve = len.min(MAX_COPY_RESERVE);
        self.input = input.map(|bytes| Input {
            bytes,
            main_run: None,
            held_run: None,
        });
    }

    /// Settles the runs of the current input, which goes out of scope.
    fn finish_write(&mut self) {
        if let Some(input) = self.input.take() {
            if let Some(run) = input.main_run {
                self.main.flush_run(&input.bytes, run, self.copy_reserve);
            }
            if let Some(run) = input.held_run {
                self.held.flush_run(&input.bytes, run, self.copy_reserve);
            }
        }
    }

    fn pop_chunk(&mut self) -> Option<Bytes> {
        self.main
            .chunks
            .pop_front()
            .or_else(|| (!self.main.scratch.is_empty()).then(|| self.main.scratch.split().freeze()))
    }

    /// Takes all emitted output as one contiguous buffer.
    pub(crate) fn take_vec(&mut self) -> Vec<u8> {
        let scratch = mem::take(&mut self.main.scratch);
        if self.main.chunks.is_empty() {
            return Vec::from(scratch);
        }
        let len = self.main.chunks.iter().map(Bytes::len).sum::<usize>() + scratch.len();
        let mut out = Vec::with_capacity(len);
        for chunk in self.main.chunks.drain(..) {
            out.extend_from_slice(&chunk);
        }
        out.extend_from_slice(&scratch);
        out
    }
}

/// Drives a [`JsonTransform`] over a streamed JSON document.
#[derive(Debug)]
pub struct JsonTransformer<T> {
    tokenizer: Tokenizer,
    transform: T,
    output: JsonOutput,
}

impl<T> JsonTransformer<T> {
    /// Creates a transformer.
    #[must_use]
    pub fn new(transform: T) -> Self {
        Self::with_max_buffered_bytes(transform, DEFAULT_MAX_BUFFERED_BYTES)
    }

    /// Creates a transformer with a custom tokenizer token length limit.
    #[must_use]
    pub fn with_max_buffered_bytes(transform: T, max_buffered_bytes: usize) -> Self {
        Self {
            tokenizer: Tokenizer::with_max_buffered_bytes(max_buffered_bytes),
            transform,
            output: JsonOutput::new(),
        }
    }

    /// Returns the tokenizer token length limit.
    #[must_use]
    pub const fn max_buffered_bytes(&self) -> usize {
        self.tokenizer.max_buffered_bytes()
    }

    /// Sets the tokenizer token length limit.
    pub fn set_max_buffered_bytes(&mut self, max_buffered_bytes: usize) {
        self.tokenizer.set_max_buffered_bytes(max_buffered_bytes);
    }

    /// Returns the transform.
    #[must_use]
    pub const fn transform(&self) -> &T {
        &self.transform
    }

    /// Returns the transform mutably.
    pub const fn transform_mut(&mut self) -> &mut T {
        &mut self.transform
    }

    /// Consumes the transformer and returns the transform.
    #[must_use]
    pub fn into_transform(self) -> T {
        self.transform
    }

    /// Takes the next chunk of output produced so far, in order.
    pub fn pop_chunk(&mut self) -> Option<Bytes> {
        self.output.pop_chunk()
    }

    pub(crate) fn take_output(&mut self) -> Vec<u8> {
        self.output.take_vec()
    }
}

impl<T: JsonTransform> JsonTransformer<T> {
    /// Feeds a JSON chunk; forwarded tokens are copied into the output.
    pub fn write(&mut self, chunk: &[u8]) -> Result<(), TokenizeError<T::Error>> {
        self.output.begin_write(None, chunk.len());
        let mut sink = TransformSink {
            transform: &mut self.transform,
            output: &mut self.output,
        };
        let result = self.tokenizer.write(chunk, &mut sink);
        self.output.finish_write();
        result
    }

    /// Feeds a JSON chunk; long forwarded runs become slices of `chunk`.
    pub fn write_bytes(&mut self, chunk: &Bytes) -> Result<(), TokenizeError<T::Error>> {
        self.output.begin_write(Some(chunk.clone()), chunk.len());
        let mut sink = TransformSink {
            transform: &mut self.transform,
            output: &mut self.output,
        };
        let result = self.tokenizer.write(chunk, &mut sink);
        self.output.finish_write();
        result
    }

    /// Finalizes the JSON stream.
    pub fn end(&mut self) -> Result<(), TokenizeError<T::Error>> {
        self.output.begin_write(None, 0);
        let mut sink = TransformSink {
            transform: &mut self.transform,
            output: &mut self.output,
        };
        let result = self.tokenizer.end(&mut sink);
        self.output.finish_write();
        result
    }
}

struct TransformSink<'a, T> {
    transform: &'a mut T,
    output: &'a mut JsonOutput,
}

impl<T: JsonTransform> TokenSink for TransformSink<'_, T> {
    type Error = T::Error;

    fn token(&mut self, token: Token<'_>, origin: TokenOrigin<'_>) -> Result<(), T::Error> {
        self.transform.token(token, origin, self.output)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        JsonError,
        path::JsonPath,
        rewrite::{JsonRewriter, JsonValue, RewriteTransform, raw_json},
    };

    struct Identity;

    impl JsonTransform for Identity {
        type Error = JsonError;

        fn token(
            &mut self,
            token: Token<'_>,
            origin: TokenOrigin<'_>,
            out: &mut JsonOutput,
        ) -> Result<(), JsonError> {
            out.forward(token, origin);
            Ok(())
        }
    }

    fn document() -> Vec<u8> {
        let mut doc = br#"{"items":[{"id":1,"name":"short"},{"id":2,"blob":""#.to_vec();
        doc.extend(std::iter::repeat_n(b'x', 3000));
        doc.extend_from_slice(br#""}], "tail" : [true, false, null, -1.5e3]}"#);
        doc
    }

    fn drain<T>(transformer: &mut JsonTransformer<T>) -> Vec<Bytes> {
        std::iter::from_fn(|| transformer.pop_chunk()).collect()
    }

    fn concat(chunks: &[Bytes]) -> Vec<u8> {
        chunks
            .iter()
            .flat_map(|chunk| chunk.iter().copied())
            .collect()
    }

    fn is_within(chunk: &Bytes, input: &Bytes) -> bool {
        let start = input.as_ptr() as usize;
        let ptr = chunk.as_ptr() as usize;
        ptr >= start && ptr + chunk.len() <= start + input.len()
    }

    #[test]
    fn identity_output_equals_input_for_every_chunking() {
        let doc = document();
        for width in [1, 2, 3, 7, 64, 300, 4096, doc.len()] {
            let mut bytes_fed = JsonTransformer::new(Identity);
            let mut slice_fed = JsonTransformer::new(Identity);
            let mut from_bytes = Vec::new();
            let mut from_slice = Vec::new();
            for chunk in doc.chunks(width) {
                bytes_fed
                    .write_bytes(&Bytes::copy_from_slice(chunk))
                    .unwrap();
                from_bytes.extend(drain(&mut bytes_fed));
                slice_fed.write(chunk).unwrap();
                from_slice.extend(drain(&mut slice_fed));
            }
            bytes_fed.end().unwrap();
            from_bytes.extend(drain(&mut bytes_fed));
            slice_fed.end().unwrap();
            from_slice.extend(drain(&mut slice_fed));
            assert_eq!(concat(&from_bytes), doc, "width {width}");
            assert_eq!(concat(&from_slice), doc, "width {width}");
        }
    }

    #[test]
    fn forwarded_input_coalesces_into_one_slice() {
        let input = Bytes::from(document());
        let mut transformer = JsonTransformer::new(Identity);
        transformer.write_bytes(&input).unwrap();
        let chunks = drain(&mut transformer);
        assert_eq!(chunks.len(), 1);
        assert_eq!(chunks[0].as_ptr(), input.as_ptr());
        assert_eq!(chunks[0].len(), input.len());
        transformer.end().unwrap();
        assert!(transformer.pop_chunk().is_none());
    }

    #[test]
    fn long_runs_are_slices_and_short_runs_are_copied() {
        let doc = document();
        let input = Bytes::from(doc.clone());
        // Drop every number: the long middle run stays a slice of the input.
        struct DropNumbers;
        impl JsonTransform for DropNumbers {
            type Error = JsonError;

            fn token(
                &mut self,
                token: Token<'_>,
                origin: TokenOrigin<'_>,
                out: &mut JsonOutput,
            ) -> Result<(), JsonError> {
                match token {
                    Token::Number(_) => out.write(b"0"),
                    _ => out.forward(token, origin),
                }
                Ok(())
            }
        }
        let mut transformer = JsonTransformer::new(DropNumbers);
        transformer.write_bytes(&input).unwrap();
        transformer.end().unwrap();
        let chunks = drain(&mut transformer);
        let expected = String::from_utf8(doc)
            .unwrap()
            .replace(":1,", ":0,")
            .replace(":2,", ":0,")
            .replace("-1.5e3", "0");
        assert_eq!(concat(&chunks), expected.as_bytes());
        let sliced: Vec<_> = chunks
            .iter()
            .filter(|chunk| is_within(chunk, &input))
            .collect();
        assert_eq!(sliced.len(), 1);
        assert!(sliced[0].len() >= 3000);
        assert!(
            chunks
                .iter()
                .filter(|chunk| !is_within(chunk, &input))
                .all(|chunk| chunk.len() < MIN_SLICE_LEN)
        );
    }

    #[test]
    fn straddled_long_token_is_kept_as_its_buffer() {
        let doc = document();
        let mut transformer = JsonTransformer::new(Identity);
        let mut chunks = Vec::new();
        for chunk in doc.chunks(1000) {
            transformer
                .write_bytes(&Bytes::copy_from_slice(chunk))
                .unwrap();
            chunks.extend(drain(&mut transformer));
        }
        transformer.end().unwrap();
        chunks.extend(drain(&mut transformer));
        assert_eq!(concat(&chunks), doc);
        assert!(chunks.iter().any(|chunk| chunk.len() == 3002));
    }

    #[test]
    fn write_push_and_forward_keep_their_order() {
        struct Mixed;
        impl JsonTransform for Mixed {
            type Error = JsonError;

            fn token(
                &mut self,
                token: Token<'_>,
                origin: TokenOrigin<'_>,
                out: &mut JsonOutput,
            ) -> Result<(), JsonError> {
                match token {
                    Token::StartArray(_) => {
                        out.forward(token, origin);
                        out.write(b"0,");
                        out.push(Bytes::from_static(b"1,"));
                    }
                    Token::EndArray(_) => {
                        out.push(Bytes::from_static(b",8"));
                        out.write(b",9");
                        out.forward(token, origin);
                    }
                    _ => out.forward(token, origin),
                }
                Ok(())
            }
        }
        for width in [1, 3, 100] {
            let mut transformer = JsonTransformer::new(Mixed);
            let mut chunks = Vec::new();
            for chunk in b"[2, 3,4]".chunks(width) {
                transformer
                    .write_bytes(&Bytes::copy_from_slice(chunk))
                    .unwrap();
                chunks.extend(drain(&mut transformer));
            }
            transformer.end().unwrap();
            chunks.extend(drain(&mut transformer));
            assert_eq!(concat(&chunks), b"[0,1,2, 3,4,8,9]", "width {width}");
        }
    }

    #[test]
    fn held_output_is_committed_or_discarded_across_writes() {
        // Holds each member name until its value: drops members whose value is null.
        struct DropNulls {
            depth: usize,
        }
        impl JsonTransform for DropNulls {
            type Error = JsonError;

            fn token(
                &mut self,
                token: Token<'_>,
                origin: TokenOrigin<'_>,
                out: &mut JsonOutput,
            ) -> Result<(), JsonError> {
                match token {
                    Token::StartObject(_) => {
                        self.depth += 1;
                        out.forward(token, origin);
                    }
                    Token::EndObject(_) => {
                        self.depth -= 1;
                        out.commit();
                        out.forward(token, origin);
                    }
                    Token::ObjectKey(_) | Token::Colon(_) | Token::Whitespace(_)
                        if self.depth > 0 =>
                    {
                        out.hold();
                        out.forward(token, origin);
                    }
                    Token::Null(_) => out.discard(),
                    _ => {
                        out.commit();
                        out.forward(token, origin);
                    }
                }
                Ok(())
            }
        }
        let doc = br#"{ "a": null , "b" : 1 }"#;
        for width in [1, 2, 5, doc.len()] {
            for bytes in [false, true] {
                let mut transformer = JsonTransformer::new(DropNulls { depth: 0 });
                let mut chunks = Vec::new();
                for chunk in doc.chunks(width) {
                    if bytes {
                        transformer
                            .write_bytes(&Bytes::copy_from_slice(chunk))
                            .unwrap();
                    } else {
                        transformer.write(chunk).unwrap();
                    }
                    chunks.extend(drain(&mut transformer));
                }
                transformer.end().unwrap();
                chunks.extend(drain(&mut transformer));
                assert_eq!(concat(&chunks), br#"{ , "b" : 1 }"#, "width {width}");
            }
        }
    }

    #[test]
    fn hold_commit_and_discard_are_idempotent() {
        struct Twice;
        impl JsonTransform for Twice {
            type Error = JsonError;

            fn token(
                &mut self,
                token: Token<'_>,
                origin: TokenOrigin<'_>,
                out: &mut JsonOutput,
            ) -> Result<(), JsonError> {
                out.commit();
                out.discard();
                out.hold();
                out.hold();
                out.forward(token, origin);
                out.commit();
                out.commit();
                out.discard();
                Ok(())
            }
        }
        let mut transformer = JsonTransformer::new(Twice);
        transformer.write(b"[1, 2]").unwrap();
        transformer.end().unwrap();
        assert_eq!(concat(&drain(&mut transformer)), b"[1, 2]");
    }

    #[test]
    fn mismatched_origins_fall_back_to_copying() {
        struct Liar;
        impl JsonTransform for Liar {
            type Error = JsonError;

            fn token(
                &mut self,
                token: Token<'_>,
                _origin: TokenOrigin<'_>,
                out: &mut JsonOutput,
            ) -> Result<(), JsonError> {
                let other = Bytes::from_static(b"zzzzzzzz");
                out.forward(token, TokenOrigin::Chunk { offset: 0 });
                out.forward(token, TokenOrigin::Chunk { offset: usize::MAX });
                out.forward(token, TokenOrigin::Buffered(&other));
                Ok(())
            }
        }
        let mut transformer = JsonTransformer::new(Liar);
        transformer
            .write_bytes(&Bytes::from_static(b"[1]"))
            .unwrap();
        transformer.end().unwrap();
        assert_eq!(concat(&drain(&mut transformer)), b"[[[111]]]");
    }

    #[test]
    fn rewrite_transform_slices_unchanged_input() {
        let doc = document();
        let input = Bytes::from(doc.clone());
        let selectors = [JsonPath::builder().member("tail").build()];
        let mut transformer = JsonTransformer::new(RewriteTransform::new(
            selectors,
            |_: usize, value: &mut JsonValue<'_>| value.replace(raw_json(b"[]")),
        ));
        transformer.write_bytes(&input).unwrap();
        transformer.end().unwrap();
        let chunks = drain(&mut transformer);
        let expected = String::from_utf8(doc)
            .unwrap()
            .replace("[true, false, null, -1.5e3]", "[]");
        assert_eq!(concat(&chunks), expected.as_bytes());
        assert!(is_within(&chunks[0], &input));
        assert!(chunks[0].len() > 3000);
    }

    #[test]
    fn rewrite_transform_matches_rewriter_for_every_chunking() {
        let doc = br#"{"keep":1, "drop" : {"x":[1,2]}, "items":[ {"id":1,"secret":"s"} , {"secret":2,"id":3} ],"last":"v"}"#;
        let removals = [
            "$.drop",
            "$..secret",
            "$.items[0]",
            "$.keep",
            "$.last",
            "$.*",
        ];
        for selector in removals {
            let selector: JsonPath = selector.parse().unwrap();
            let remove = |_: usize, value: &mut JsonValue<'_>| {
                value.remove();
                Ok(())
            };
            let mut reference = JsonRewriter::new([selector.clone()], remove);
            reference.write(doc).unwrap();
            reference.end().unwrap();
            let expected = reference.take_output();
            serde_json::from_slice::<serde_json::Value>(&expected).unwrap();
            for width in [1, 2, 3, 7, 64, doc.len()] {
                let mut transformer =
                    JsonTransformer::new(RewriteTransform::new([selector.clone()], remove));
                let mut chunks = Vec::new();
                for chunk in doc.chunks(width) {
                    transformer
                        .write_bytes(&Bytes::copy_from_slice(chunk))
                        .unwrap();
                    chunks.extend(drain(&mut transformer));
                }
                transformer.end().unwrap();
                chunks.extend(drain(&mut transformer));
                assert_eq!(concat(&chunks), expected, "{selector} width {width}");
            }
        }
    }
}
