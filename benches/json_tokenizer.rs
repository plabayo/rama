#![expect(
    clippy::expect_used,
    reason = "bench: panic-on-error validates the fixture outside timing"
)]

//! Incremental tokenization at transport and one-byte chunk sizes, and
//! pass-through of transport frames through the rewriter and transform paths.

use divan::{black_box, counter::BytesCount};
use rama::bytes::Bytes;
use rama::json::JsonError;
use rama::json::path::JsonPath;
use rama::json::rewrite::{JsonRewriter, JsonValue, RewriteTransform};
use rama::json::tokenizer::{Token, TokenOrigin, TokenSink, Tokenizer};
use rama::json::transform::{JsonOutput, JsonTransform, JsonTransformer};
use rama::utils::octets::{kib, mib};

mod bench_alloc;

struct Count(usize);

impl TokenSink for Count {
    type Error = JsonError;

    fn token(&mut self, token: Token<'_>, _origin: TokenOrigin<'_>) -> Result<(), JsonError> {
        self.0 += token.raw().len();
        Ok(())
    }
}

fn tokenize(input: &[u8], width: usize) -> usize {
    let mut tokenizer = Tokenizer::new();
    let mut sink = Count(0);
    for chunk in input.chunks(width) {
        tokenizer.write(chunk, &mut sink).expect("valid JSON");
    }
    tokenizer.end(&mut sink).expect("complete JSON");
    sink.0
}

fn scalar(number: bool, len: usize) -> Vec<u8> {
    if number {
        let mut input = b"0.".to_vec();
        input.resize(len - 2, b'7');
        input.extend_from_slice(b"e1");
        input
    } else {
        let mut input = vec![b'"'];
        input.resize(len - 1, b'a');
        input.push(b'"');
        input
    }
}

fn main() {
    for number in [false, true] {
        let input = scalar(number, kib(16));
        for width in [1, 64, kib(16)] {
            assert_eq!(tokenize(&input, width), input.len());
        }
    }
    divan::main();
}

#[divan::bench(args = [1, 64, 16384], consts = [false, true])]
fn incremental_scalar<const NUMBER: bool>(bencher: divan::Bencher, width: usize) {
    let input = scalar(NUMBER, kib(16));
    bencher
        .counter(BytesCount::new(input.len()))
        .bench_local(|| tokenize(black_box(&input), width));
}

#[divan::bench(args = [64, 16 * 1024])]
fn multibyte_strings(bencher: divan::Bencher, width: usize) {
    let field = format!("\"{}\"", "é".repeat(2048));
    let input = format!("[{}]", vec![field.as_str(); 128].join(","));
    let bytes = input.as_bytes();
    assert_eq!(tokenize(bytes, width), bytes.len());
    bencher
        .counter(BytesCount::new(bytes.len()))
        .bench_local(|| tokenize(black_box(bytes), width));
}

fn document(escaped: bool) -> Vec<u8> {
    if escaped {
        let mut input = vec![b'"'];
        for _ in 0..1024 {
            input.extend_from_slice(br#"a\n\u00e9\""#);
        }
        input.push(b'"');
        input
    } else {
        let entry = br#"{"id":1234,"value":-1.25e+2,"ok":true,"name":"short","tag":"x"},"#;
        let mut input = vec![b'['];
        for _ in 0..256 {
            input.extend_from_slice(entry);
        }
        input.pop();
        input.push(b']');
        input
    }
}

#[divan::bench(args = [1, 64, 16384], consts = [false, true])]
fn incremental_document<const ESCAPED: bool>(bencher: divan::Bencher, width: usize) {
    let input = document(ESCAPED);
    assert_eq!(tokenize(&input, width), input.len());
    bencher
        .counter(BytesCount::new(input.len()))
        .bench_local(|| tokenize(black_box(&input), width));
}

fn large_scalar(number: bool, len: usize) -> Vec<u8> {
    if number {
        let mut input = b"0.".to_vec();
        input.resize(len, b'7');
        input
    } else {
        let mut input = vec![b'"'];
        input.resize(len - 1, b'a');
        input.push(b'"');
        input
    }
}

fn small_tokens(len: usize) -> Vec<u8> {
    let entry = br#"{"id":1234,"value":-1.25e+2,"ok":true,"name":"short","tag":"x"},"#;
    let mut input = vec![b'['];
    while input.len() + entry.len() < len {
        input.extend_from_slice(entry);
    }
    input.pop();
    input.push(b']');
    input
}

/// One large string or number scalar, fed whole or in transport-sized chunks.
#[divan::bench(args = [1, 8], consts = [false, true], sample_count = 10, sample_size = 1)]
fn large_scalar_whole<const NUMBER: bool>(bencher: divan::Bencher, size_mib: usize) {
    let input = large_scalar(NUMBER, mib(size_mib));
    bencher
        .counter(BytesCount::new(input.len()))
        .bench_local(|| tokenize(black_box(&input), input.len()));
}

/// Kept at a low sample count so a quadratic tokenizer still finishes.
#[divan::bench(args = [1, 8], consts = [false, true], sample_count = 3, sample_size = 1)]
fn large_scalar_16k<const NUMBER: bool>(bencher: divan::Bencher, size_mib: usize) {
    let input = large_scalar(NUMBER, mib(size_mib));
    bencher
        .counter(BytesCount::new(input.len()))
        .bench_local(|| tokenize(black_box(&input), kib(16)));
}

/// A 1 MiB document of small tokens, fed whole or in transport-sized chunks.
#[divan::bench(args = [0, 16384], sample_count = 20, sample_size = 1)]
fn small_tokens_1mib(bencher: divan::Bencher, width: usize) {
    let input = small_tokens(mib(1));
    let width = if width == 0 { input.len() } else { width };
    assert_eq!(tokenize(&input, width), input.len());
    bencher
        .counter(BytesCount::new(input.len()))
        .bench_local(|| tokenize(black_box(&input), width));
}

fn large_strings_document() -> Vec<u8> {
    let mut input = br#"{"readme":""#.to_vec();
    input.resize(input.len() + mib(4), b'a');
    input.extend_from_slice(br#"","id":1,"notes":""#);
    input.resize(input.len() + mib(4), b'b');
    input.extend_from_slice(br#""}"#);
    input
}

/// Transport frames of a document: small tokens (1 MiB) or two 4 MiB strings.
fn frames(large_strings: bool) -> Vec<Bytes> {
    let mut input = Bytes::from(if large_strings {
        large_strings_document()
    } else {
        small_tokens(mib(1))
    });
    let mut frames = Vec::new();
    while !input.is_empty() {
        frames.push(input.split_to(kib(16).min(input.len())));
    }
    frames
}

fn keep_all(_selector: usize, _value: &mut JsonValue<'_>) -> Result<(), JsonError> {
    Ok(())
}

/// Rewriter without matches, fed `&[u8]` and drained after every frame.
#[divan::bench(consts = [false, true], sample_count = 20, sample_size = 1)]
fn rewrite_passthrough_slices<const LARGE_STRINGS: bool>(bencher: divan::Bencher) {
    let frames = frames(LARGE_STRINGS);
    let len: usize = frames.iter().map(Bytes::len).sum();
    let selectors = [JsonPath::builder().member("absent").build()];
    bencher.counter(BytesCount::new(len)).bench_local(|| {
        let mut rewriter = JsonRewriter::new(selectors.clone(), keep_all);
        let mut out = 0;
        for frame in &frames {
            rewriter.write(black_box(frame)).expect("valid JSON");
            out += rewriter.take_output().len();
        }
        rewriter.end().expect("complete JSON");
        out += rewriter.take_output().len();
        assert_eq!(out, len);
    });
}

fn drain_len<T>(transformer: &mut JsonTransformer<T>) -> usize {
    std::iter::from_fn(|| transformer.pop_chunk())
        .map(|chunk| black_box(chunk).len())
        .sum()
}

/// The rewrite body path: rewriter without matches, fed `Bytes` frames.
#[divan::bench(consts = [false, true], sample_count = 20, sample_size = 1)]
fn rewrite_passthrough_bytes<const LARGE_STRINGS: bool>(bencher: divan::Bencher) {
    let frames = frames(LARGE_STRINGS);
    let len: usize = frames.iter().map(Bytes::len).sum();
    let selectors = [JsonPath::builder().member("absent").build()];
    bencher.counter(BytesCount::new(len)).bench_local(|| {
        let transform = RewriteTransform::new(selectors.clone(), keep_all);
        let mut transformer = JsonTransformer::new(transform);
        let mut out = 0;
        for frame in &frames {
            transformer
                .write_bytes(black_box(frame))
                .expect("valid JSON");
            out += drain_len(&mut transformer);
        }
        transformer.end().expect("complete JSON");
        out += drain_len(&mut transformer);
        assert_eq!(out, len);
    });
}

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

/// A custom transform forwarding every token, fed `Bytes` frames.
#[divan::bench(consts = [false, true], sample_count = 20, sample_size = 1)]
fn transform_identity_bytes<const LARGE_STRINGS: bool>(bencher: divan::Bencher) {
    let frames = frames(LARGE_STRINGS);
    let len: usize = frames.iter().map(Bytes::len).sum();
    bencher.counter(BytesCount::new(len)).bench_local(|| {
        let mut transformer = JsonTransformer::new(Identity);
        let mut out = 0;
        for frame in &frames {
            transformer
                .write_bytes(black_box(frame))
                .expect("valid JSON");
            out += drain_len(&mut transformer);
        }
        transformer.end().expect("complete JSON");
        out += drain_len(&mut transformer);
        assert_eq!(out, len);
    });
}
