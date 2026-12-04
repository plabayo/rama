use std::{assert_matches, borrow::Cow};

use quickcheck::{QuickCheck, TestResult};
use rama_core::bytes::Bytes;

use self::reference::{ReferenceSink, ReferenceTokenizer};
use super::*;

mod reference;

fn token_name(token: Token<'_>) -> &'static str {
    match token {
        Token::Whitespace(_) => "ws",
        Token::StartObject(_) => "{",
        Token::EndObject(_) => "}",
        Token::StartArray(_) => "[",
        Token::EndArray(_) => "]",
        Token::Colon(_) => ":",
        Token::Comma(_) => ",",
        Token::ObjectKey(_) => "key",
        Token::String(_) => "string",
        Token::Number(_) => "number",
        Token::True(_) => "true",
        Token::False(_) => "false",
        Token::Null(_) => "null",
    }
}

#[derive(Debug, Default)]
struct RawSink {
    out: Vec<u8>,
    names: Vec<&'static str>,
}

impl TokenSink for RawSink {
    type Error = JsonError;

    fn token(&mut self, token: Token<'_>, _origin: TokenOrigin<'_>) -> Result<(), JsonError> {
        self.out.extend_from_slice(token.raw());
        self.names.push(token_name(token));
        Ok(())
    }
}

fn tokenize_raw(input: &[u8]) -> Result<RawSink, JsonError> {
    let mut sink = RawSink::default();
    tokenize(input, &mut sink)?;
    Ok(sink)
}

#[test]
fn identity_tokenization() {
    let input = br#" { "a": [1, true, null, "xA"], "b": -12.3e+4 } "#;
    let sink = tokenize_raw(input).unwrap();
    assert_eq!(sink.out, input);
    assert!(sink.names.contains(&"key"));
    assert!(sink.names.contains(&"number"));
}

#[test]
fn coalesces_adjacent_whitespace_into_one_token() {
    let sink = tokenize_raw(b"  \n\ttrue").unwrap();
    assert_eq!(sink.names, vec!["ws", "true"]);
}

#[test]
fn supports_chunk_boundaries_inside_tokens() {
    let input = br#"{"key":"value","n":12345}"#;
    let mut tokenizer = Tokenizer::new();
    let mut sink = RawSink::default();
    for chunk in input.chunks(1) {
        tokenizer.write(chunk, &mut sink).unwrap();
    }
    tokenizer.end(&mut sink).unwrap();
    assert_eq!(sink.out, input);
}

#[test]
fn buffered_limit_can_be_configured() {
    let mut tokenizer = Tokenizer::new();
    assert_eq!(tokenizer.max_buffered_bytes(), DEFAULT_MAX_BUFFERED_BYTES);
    tokenizer.set_max_buffered_bytes(4);
    assert_eq!(tokenizer.max_buffered_bytes(), 4);
}

#[test]
fn limits_buffered_incomplete_tokens() {
    let mut tokenizer = Tokenizer::with_max_buffered_bytes(4);
    let mut sink = RawSink::default();
    tokenizer.write(br#""abc"#, &mut sink).unwrap();
    let err = JsonError::from(tokenizer.write(b"d", &mut sink).unwrap_err());
    assert_eq!(err.kind(), &JsonErrorKind::InputBufferLimitExceeded(4));
    assert_eq!(err.offset(), Some(4));
}

#[test]
fn limit_allows_large_chunks_when_tokens_make_progress() {
    let mut tokenizer = Tokenizer::with_max_buffered_bytes(4);
    let mut sink = RawSink::default();
    tokenizer.write(b"[1,2,3,4]", &mut sink).unwrap();
    tokenizer.end(&mut sink).unwrap();
    assert_eq!(sink.out, b"[1,2,3,4]");
}

#[test]
fn limit_applies_to_single_tokens_regardless_of_chunking() {
    let input = br#"["abcd","abcde"]"#;
    for width in [1, 2, 3, 7, input.len()] {
        let mut tokenizer = Tokenizer::with_max_buffered_bytes(6);
        let mut sink = RawSink::default();
        let mut result = Ok(());
        for chunk in input.chunks(width) {
            result = tokenizer.write(chunk, &mut sink).map_err(JsonError::from);
            if result.is_err() {
                break;
            }
        }
        let err = result.unwrap_err();
        assert_eq!(err.kind(), &JsonErrorKind::InputBufferLimitExceeded(6));
        assert_eq!(err.offset(), Some(14), "width {width}");
        assert_eq!(sink.out, br#"["abcd","#, "width {width}");
    }
}

#[test]
fn zero_limit_rejects_any_input() {
    let mut tokenizer = Tokenizer::with_max_buffered_bytes(0);
    let mut sink = RawSink::default();
    tokenizer.write(b"", &mut sink).unwrap();
    let err = JsonError::from(tokenizer.write(b" ", &mut sink).unwrap_err());
    assert_eq!(err.kind(), &JsonErrorKind::InputBufferLimitExceeded(0));
    assert_eq!(err.offset(), Some(0));
}

#[test]
fn tokenize_with_custom_limit() {
    let mut sink = RawSink::default();
    tokenize_with_max_buffered_bytes(br#"["abc"]"#, 5, &mut sink).unwrap();
    assert_eq!(sink.out, br#"["abc"]"#);

    let mut sink = RawSink::default();
    let err = tokenize_with_max_buffered_bytes(br#"["abcd"]"#, 5, &mut sink).unwrap_err();
    assert_eq!(err.kind(), &JsonErrorKind::InputBufferLimitExceeded(5));
    assert_eq!(err.offset(), Some(6));

    // A number needs its delimiter within the limit, unless the input ends.
    let mut sink = RawSink::default();
    tokenize_with_max_buffered_bytes(b"1234", 4, &mut sink).unwrap();
    let mut sink = RawSink::default();
    let err = tokenize_with_max_buffered_bytes(b"[1234]", 4, &mut sink).unwrap_err();
    assert_eq!(err.kind(), &JsonErrorKind::InputBufferLimitExceeded(4));
    assert_eq!(err.offset(), Some(5));
}

#[test]
fn write_after_end_reports_absolute_offset() {
    let mut tokenizer = Tokenizer::new();
    let mut sink = RawSink::default();
    tokenizer.write(b"true", &mut sink).unwrap();
    tokenizer.end(&mut sink).unwrap();
    let err = JsonError::from(tokenizer.write(b"false", &mut sink).unwrap_err());
    assert_eq!(
        err.kind(),
        &JsonErrorKind::UnexpectedToken("write after end")
    );
    assert_eq!(err.offset(), Some(4));
}

#[test]
fn write_after_failed_end_reports_buffered_offset() {
    let mut tokenizer = Tokenizer::new();
    let mut sink = RawSink::default();
    tokenizer.write(br#""abc"#, &mut sink).unwrap();
    let err = JsonError::from(tokenizer.end(&mut sink).unwrap_err());
    assert_eq!(err.kind(), &JsonErrorKind::UnexpectedEnd);

    let err = JsonError::from(tokenizer.write(b"\"", &mut sink).unwrap_err());
    assert_eq!(
        err.kind(),
        &JsonErrorKind::UnexpectedToken("write after end")
    );
    assert_eq!(err.offset(), Some(4));
}

#[test]
fn write_after_end_with_trailing_number_counts_the_number() {
    let mut tokenizer = Tokenizer::new();
    let mut sink = RawSink::default();
    tokenizer.write(b"true 12", &mut sink).unwrap();
    let err = JsonError::from(tokenizer.end(&mut sink).unwrap_err());
    assert_eq!(err.kind(), &JsonErrorKind::TrailingValue);
    assert_eq!(err.offset(), Some(5));
    let err = JsonError::from(tokenizer.write(b" ", &mut sink).unwrap_err());
    assert_eq!(err.offset(), Some(7));
}

#[test]
fn string_decode_borrows_when_possible() {
    #[derive(Default)]
    struct StringSink {
        values: Vec<(String, bool)>,
    }

    impl TokenSink for StringSink {
        type Error = JsonError;

        fn token(&mut self, token: Token<'_>, _origin: TokenOrigin<'_>) -> Result<(), JsonError> {
            if let Token::String(s) = token {
                let decoded = s.as_str().unwrap();
                let borrowed = matches!(decoded, Cow::Borrowed(_));
                self.values.push((decoded.into_owned(), borrowed));
            }
            Ok(())
        }
    }

    let mut sink = StringSink::default();
    tokenize(br#"["plain","A\nB"]"#, &mut sink).unwrap();
    assert_eq!(
        sink.values,
        vec![("plain".to_owned(), true), ("A\nB".to_owned(), false)]
    );
}

#[test]
fn rejects_invalid_inputs() {
    let cases: &[(&[u8], JsonErrorKind)] = &[
        (b"true false", JsonErrorKind::TrailingValue),
        (b"true {}", JsonErrorKind::TrailingValue),
        (b"01", JsonErrorKind::InvalidNumber),
        (b"tru", JsonErrorKind::UnexpectedByte(b't')),
        (br#""\x""#, JsonErrorKind::InvalidEscape),
        (br#"{"a" {}}"#, JsonErrorKind::UnexpectedToken("container")),
    ];

    for (input, expected) in cases {
        let err = tokenize_raw(input).unwrap_err();
        assert_eq!(err.kind(), expected, "input {input:?}");
    }

    let err = tokenize_raw(br#"{"a":1,}"#).unwrap_err();
    assert_matches!(
        err.kind(),
        JsonErrorKind::UnexpectedToken("object key" | "}"),
        "input {:?}",
        br#"{"a":1,}"#,
    );
}

#[test]
fn reports_offsets_after_leading_whitespace() {
    let cases: &[(&[u8], JsonErrorKind, usize)] = &[
        (br#" "\x""#, JsonErrorKind::InvalidEscape, 3),
        (b"  01", JsonErrorKind::InvalidNumber, 3),
        (b" truX", JsonErrorKind::UnexpectedByte(b't'), 1),
    ];

    for (input, expected_kind, expected_offset) in cases {
        let err = tokenize_raw(input).unwrap_err();
        assert_eq!(err.kind(), expected_kind, "input {input:?}");
        assert_eq!(err.offset(), Some(*expected_offset), "input {input:?}");
    }
}

#[test]
fn rejects_empty_input() {
    let err = tokenize_raw(b"").unwrap_err();
    assert_eq!(err.kind(), &JsonErrorKind::UnexpectedEnd);
    assert_eq!(err.offset(), Some(0));
}

#[test]
fn trailing_values_do_not_emit_extra_tokens() {
    let cases: &[(&[u8], &[u8])] = &[
        (b"true false", b"true "),
        (b"true {}", b"true "),
        (b"{} {}", b"{} "),
    ];

    for (input, expected_output) in cases {
        let mut tokenizer = Tokenizer::new();
        let mut sink = RawSink::default();
        let err = JsonError::from(tokenizer.write(input, &mut sink).unwrap_err());
        assert_eq!(err.kind(), &JsonErrorKind::TrailingValue, "input {input:?}");
        assert_eq!(sink.out, *expected_output, "input {input:?}");
    }
}

#[test]
fn missing_number_digits_fail_on_the_write_that_delivers_the_byte() {
    for (input, offset) in [(&b"[1.x"[..], 3), (b"[1ex", 3), (b"[1e+x", 4)] {
        for width in [1, input.len()] {
            let mut tokenizer = Tokenizer::new();
            let mut sink = RawSink::default();
            let mut written = 0;
            let err = input
                .chunks(width)
                .find_map(|chunk| {
                    written += chunk.len();
                    tokenizer.write(chunk, &mut sink).err()
                })
                .map(JsonError::from)
                .expect("fails before end");
            assert_eq!(err.kind(), &JsonErrorKind::InvalidNumber, "{input:?}");
            assert_eq!(err.offset(), Some(offset), "{input:?}");
            assert_eq!(written, input.len(), "{input:?} width {width}");
        }
    }

    // Over the limit the number still fails as invalid, not as too long.
    let mut input = b"[1.x".to_vec();
    input.resize(64, b' ');
    let mut sink = RawSink::default();
    let err = tokenize_with_max_buffered_bytes(&input, 8, &mut sink).unwrap_err();
    assert_eq!(err.kind(), &JsonErrorKind::InvalidNumber);
    assert_eq!(err.offset(), Some(3));
}

#[test]
fn end_rejects_unclosed_empty_container() {
    let mut tokenizer = Tokenizer::new();
    let mut sink = RawSink::default();
    tokenizer.write(b"[", &mut sink).unwrap();
    let err = JsonError::from(tokenizer.end(&mut sink).unwrap_err());
    assert_eq!(err.kind(), &JsonErrorKind::UnexpectedEnd);
    assert_eq!(err.offset(), Some(1));
}

#[derive(Debug, PartialEq, Eq)]
struct SinkStop;

#[test]
fn sink_errors_are_kept_apart_from_json_errors() {
    struct StopAtNumber;

    impl TokenSink for StopAtNumber {
        type Error = SinkStop;

        fn token(&mut self, token: Token<'_>, _origin: TokenOrigin<'_>) -> Result<(), SinkStop> {
            match token {
                Token::Number(_) => Err(SinkStop),
                _ => Ok(()),
            }
        }
    }

    let mut tokenizer = Tokenizer::new();
    let err = tokenizer
        .write(b"[true, 1]", &mut StopAtNumber)
        .unwrap_err();
    assert_matches!(err, TokenizeError::Sink(SinkStop));

    let mut tokenizer = Tokenizer::new();
    let err = tokenizer.write(b"[true 1]", &mut StopAtNumber).unwrap_err();
    assert_matches!(err, TokenizeError::Json(err) if err.offset() == Some(6));
}

// --- one scan per byte ---

fn scanned_while(f: impl FnOnce()) -> usize {
    SCANNED.with(|scanned| scanned.set(0));
    f();
    SCANNED.with(Cell::get)
}

fn scan_in_chunks(input: &[u8], width: usize) -> usize {
    scanned_while(|| {
        let mut tokenizer = Tokenizer::new();
        let mut sink = RawSink::default();
        for chunk in input.chunks(width) {
            tokenizer.write(chunk, &mut sink).unwrap();
        }
        tokenizer.end(&mut sink).unwrap();
        assert_eq!(sink.out, input);
    })
}

#[test]
fn scanning_large_tokens_in_small_chunks_is_linear() {
    let len = 1 << 20;
    let mut string = vec![b'"'];
    string.resize(len - 1, b'a');
    string.push(b'"');

    let mut number = b"-0.".to_vec();
    number.resize(len - 3, b'7');
    number.extend_from_slice(b"e+9");

    let mut escaped = vec![b'"'];
    while escaped.len() < len {
        escaped.extend_from_slice("\\u00e9\\n\\\"\u{e9}".as_bytes());
    }
    escaped.push(b'"');

    for input in [string, number, escaped] {
        let one_shot = scan_in_chunks(&input, input.len());
        assert!(
            one_shot <= 2 * input.len(),
            "one shot scanned {one_shot} for {}",
            input.len()
        );
        for width in [1, 7, 64, 1024] {
            let chunked = scan_in_chunks(&input, width);
            assert_eq!(chunked, one_shot, "width {width}");
        }
    }
}

// --- origins ---

#[derive(Default)]
struct OriginSink {
    chunk: Bytes,
    chunk_start: usize,
    emitted: usize,
    buffered: Vec<Bytes>,
    in_place: usize,
}

impl TokenSink for OriginSink {
    type Error = JsonError;

    fn token(&mut self, token: Token<'_>, origin: TokenOrigin<'_>) -> Result<(), JsonError> {
        let raw = token.raw();
        let start = self.emitted;
        self.emitted += raw.len();
        match origin {
            TokenOrigin::Chunk { offset } => {
                assert_eq!(self.chunk_start + offset, start);
                assert_eq!(self.chunk[offset..].as_ptr(), raw.as_ptr());
                assert!(offset + raw.len() <= self.chunk.len());
                self.in_place += 1;
            }
            TokenOrigin::Buffered(bytes) => {
                assert_eq!(bytes.as_ptr(), raw.as_ptr());
                assert_eq!(bytes.len(), raw.len());
                assert!(
                    start < self.chunk_start,
                    "only straddled tokens are buffered"
                );
                self.buffered.push(bytes.clone());
            }
        }
        Ok(())
    }
}

#[test]
fn origins_point_at_the_token_bytes() {
    let input = br#"{"key": "a fairly long string value", "n": [1, -2.5e3, true, null], "k2":"v"}"#;
    for width in [1, 2, 3, 7, 64, input.len()] {
        let mut tokenizer = Tokenizer::new();
        let mut sink = OriginSink::default();
        for chunk in input.chunks(width) {
            sink.chunk = Bytes::copy_from_slice(chunk);
            let chunk = sink.chunk.clone();
            tokenizer.write(&chunk, &mut sink).unwrap();
            sink.chunk_start += chunk.len();
        }
        tokenizer.end(&mut sink).unwrap();
        assert_eq!(sink.emitted, input.len());
        if width == input.len() {
            assert!(sink.buffered.is_empty());
        }
        if width == 7 {
            assert!(!sink.buffered.is_empty());
            assert!(sink.in_place > 0);
        }
    }
}

#[test]
fn buffered_tokens_can_be_kept_without_copying() {
    let mut tokenizer = Tokenizer::new();
    let mut sink = OriginSink::default();
    for chunk in [&br#"["abc"#[..], b"def", br#"ghi", 1"#, b"]"] {
        sink.chunk = Bytes::copy_from_slice(chunk);
        let chunk = sink.chunk.clone();
        tokenizer.write(&chunk, &mut sink).unwrap();
        sink.chunk_start += chunk.len();
    }
    tokenizer.end(&mut sink).unwrap();
    let buffered: Vec<&[u8]> = sink.buffered.iter().map(|bytes| &bytes[..]).collect();
    assert_eq!(buffered, [&br#""abcdefghi""#[..], b"1"]);
}

// --- differential: chunked == one shot == the reference tokenizer ---

#[derive(Debug, Default, PartialEq, Eq)]
struct Recorder {
    tokens: Vec<(&'static str, Vec<u8>)>,
}

impl Recorder {
    fn push(&mut self, token: Token<'_>) {
        let name = token_name(token);
        // Whitespace runs split at chunk boundaries, so compare them merged.
        if let (Token::Whitespace(raw), Some(("ws", last))) = (token, self.tokens.last_mut()) {
            last.extend_from_slice(raw);
            return;
        }
        self.tokens.push((name, token.raw().to_vec()));
    }
}

impl TokenSink for Recorder {
    type Error = JsonError;

    fn token(&mut self, token: Token<'_>, _origin: TokenOrigin<'_>) -> Result<(), JsonError> {
        self.push(token);
        Ok(())
    }
}

impl ReferenceSink for Recorder {
    fn token(&mut self, token: Token<'_>) -> Result<(), JsonError> {
        self.push(token);
        Ok(())
    }
}

type Outcome = (Recorder, Result<(), (JsonErrorKind, Option<usize>)>);

fn run(input: &[u8], cuts: &[usize], max: usize) -> Outcome {
    let mut tokenizer = Tokenizer::with_max_buffered_bytes(max);
    let mut recorder = Recorder::default();
    let mut start = 0;
    let mut result = Ok(());
    for &cut in cuts.iter().chain([&input.len()]) {
        result = tokenizer
            .write(&input[start..cut], &mut recorder)
            .map_err(JsonError::from);
        start = cut;
        if result.is_err() {
            break;
        }
    }
    if result.is_ok() {
        result = tokenizer.end(&mut recorder).map_err(JsonError::from);
    }
    (
        recorder,
        result.map_err(|err| (err.kind().clone(), err.offset())),
    )
}

fn run_reference(input: &[u8], cuts: &[usize], max: usize) -> Outcome {
    let mut tokenizer = ReferenceTokenizer::with_max_buffered_bytes(max);
    let mut recorder = Recorder::default();
    let mut start = 0;
    let mut result = Ok(());
    for &cut in cuts.iter().chain([&input.len()]) {
        result = tokenizer.write(&input[start..cut], &mut recorder);
        start = cut;
        if result.is_err() {
            break;
        }
    }
    if result.is_ok() {
        result = tokenizer.end(&mut recorder);
    }
    (
        recorder,
        result.map_err(|err| (err.kind().clone(), err.offset())),
    )
}

fn chunk_plans(len: usize) -> Vec<Vec<usize>> {
    let mut plans = vec![Vec::new()];
    plans.extend((1..len).map(|cut| vec![cut]));
    for width in [1, 2, 3, 7, 64] {
        plans.push((width..len).step_by(width).collect());
    }
    plans
}

const LIMITS: &[usize] = &[DEFAULT_MAX_BUFFERED_BYTES, 1, 2, 3, 4, 5, 6, 8, 16];

fn assert_differential(input: &[u8]) {
    for &max in LIMITS {
        let one_shot = run(input, &[], max);
        assert_eq!(
            one_shot,
            run_reference(input, &[], max),
            "reference, one shot, max {max}, input {:?}",
            String::from_utf8_lossy(input)
        );
        for cuts in chunk_plans(input.len()) {
            let chunked = run(input, &cuts, max);
            assert_eq!(
                chunked,
                one_shot,
                "cuts {cuts:?}, max {max}, input {:?}",
                String::from_utf8_lossy(input)
            );
            assert_eq!(
                chunked,
                run_reference(input, &cuts, max),
                "reference, cuts {cuts:?}, max {max}, input {:?}",
                String::from_utf8_lossy(input)
            );
        }
    }
}

const CORPUS: &[&[u8]] = &[
    // valid
    br#" { "a": [1, true, null, "xA"], "b": -12.3e+4 } "#,
    br#""esc \" \\ \/ \b \f \n \r \t \u00e9 \uD83D\uDE00""#,
    "\"h\u{e9}llo w\u{f6}rld \u{1F600} \u{6F22}\u{5B57}\"".as_bytes(),
    br#"{"k\u00e9y":"v\"al"}"#,
    b"0",
    b"-0",
    b"12",
    b"-12.5",
    b"1e10",
    b"1E+2",
    b"1e-2",
    b"0.5e3",
    b"[0,-0,1.0,2e5,3E-1,4.25e+10,-0.0e-0]",
    b"[true,false,null]",
    b"true",
    b"null ",
    b"  \n\t [ \r\n 1 , \t2 ]  \n",
    br#"{"a":{"b":[[],{},[{"c":[1,[2,[3]]]}]]}}"#,
    b"{}",
    b"[ ]",
    b"{ }",
    br#"["abcdefghijklmnop","q"]"#,
    // long strings: specials past the first word-wise skipped bytes
    br#"["abcdefghijklmnopqrstuvwxyz0123456789\n tail","abcdefghijklmnopqrstuvwxyz"0123"]"#,
    "\"abcdefghijklmnopqrstuvwx\u{e9}yzabcdefghijklmnop\"".as_bytes(),
    b"\"abcdefghijklmnopqrstuvwxyz\xff0123456789abcdef\"",
    b"\"abcdefghijklmnopqrstuvwxyz0123\x1f456789abcdef\"",
    b"\"abcdefghijklmnopqrstuvwxyz0123\x7f\x80456789abcdef\"",
    br#""abcdefghijklmnopqrstuvwxyz0123456789abcdefghijklmnop\x""#,
    br#""abcdefghijklmnopqrstuvwxyz\"0123456789abcdefghijklmnop\u00e9xyz""#,
    // malformed
    b"",
    b" ",
    b"[",
    b"{",
    br#"{"a""#,
    br#"{"a":"#,
    br#"{"a":1"#,
    b"[1,",
    b"[1,]",
    br#"{"a":1,}"#,
    b"{,}",
    b"[,1]",
    br#"{"a" 1}"#,
    b"{1:2}",
    b":",
    b"]",
    b"}",
    b"true false",
    b"true {}",
    b"{} {}",
    b"1 2",
    br#""abc"#,
    br#""\x""#,
    br#""\u12G4""#,
    br#""\uZ"#,
    br#""\u12"#,
    br#""\"#,
    br#""a\u00"#,
    b"\"a\x01b\"",
    b"\"\xff\"",
    b"\"\xc3\"",
    b"\"\xc3\x01\"",
    b"01",
    b"-",
    b"-x",
    b"1.",
    b"1.x",
    b"[1.x]",
    b"[1.x, \"a long tail after the invalid number\"]",
    b"1e",
    b"1ex",
    b"1e+",
    b"1e+x",
    b"[1e+]",
    b"0x",
    b"12a",
    b"1.5.",
    b"-01",
    b"1\"",
    br#"[1"a"]"#,
    b"tru",
    b"truX",
    b"nul",
    b"fals",
    b"trueX",
    b"[tru]",
    b"nulll",
    b"@",
    b"[1 2]",
    br#"{"a":1 "b":2}"#,
    br#""a"x"#,
    br#"{"a":"long value that exceeds small limits"}"#,
];

#[test]
fn chunking_and_limits_match_one_shot_and_reference() {
    for input in CORPUS {
        assert_differential(input);
    }
}

#[test]
fn quickcheck_chunking_matches_reference() {
    const ALPHABET: &[u8] = b"{}[]:,\"\\u0123456789aefElnrstux+-. \n\t\x01\xc3\xa9\xff";

    #[expect(
        clippy::needless_pass_by_value,
        reason = "quickcheck hands over owned inputs"
    )]
    fn prop(bytes: Vec<u8>, cuts: Vec<u8>, limit: u8) -> TestResult {
        let input: Vec<u8> = bytes
            .iter()
            .map(|b| ALPHABET[usize::from(*b) % ALPHABET.len()])
            .collect();
        let mut cuts: Vec<usize> = cuts
            .iter()
            .map(|cut| usize::from(*cut) % (input.len() + 1))
            .collect();
        cuts.sort_unstable();
        let max = match limit % 4 {
            0 => DEFAULT_MAX_BUFFERED_BYTES,
            _ => usize::from(limit % 24) + 1,
        };
        let chunked = run(&input, &cuts, max);
        if chunked != run(&input, &[], max) || chunked != run_reference(&input, &cuts, max) {
            return TestResult::failed();
        }
        TestResult::passed()
    }

    QuickCheck::new()
        .tests(5000)
        .quickcheck(prop as fn(Vec<u8>, Vec<u8>, u8) -> TestResult);
}

#[test]
fn quickcheck_valid_documents_match_reference() {
    fn value(seed: &[u8], depth: usize, out: &mut Vec<u8>) {
        let Some((&head, rest)) = seed.split_first() else {
            out.extend_from_slice(b"null");
            return;
        };
        match head % 9 {
            0 if depth < 4 => {
                out.push(b'[');
                for (index, part) in rest.chunks(3).take(3).enumerate() {
                    if index > 0 {
                        out.extend_from_slice(b", ");
                    }
                    value(part, depth + 1, out);
                }
                out.push(b']');
            }
            1 if depth < 4 => {
                out.extend_from_slice(b"{ ");
                for (index, part) in rest.chunks(3).take(3).enumerate() {
                    if index > 0 {
                        out.push(b',');
                    }
                    out.extend_from_slice(br#""k\u00e9":"#);
                    value(part, depth + 1, out);
                }
                out.extend_from_slice(b"\n}");
            }
            2 => out.extend_from_slice(b"-12.5e+3"),
            3 => out.extend_from_slice(b"0"),
            4 => out.extend_from_slice("\"\u{e9}\\n\\\"x\"".as_bytes()),
            5 => out.extend_from_slice(b"true"),
            6 => out.extend_from_slice(b"false"),
            7 => out.extend_from_slice(b"\t 42 \r\n"),
            _ => out.extend_from_slice(b"\"plain string\""),
        }
    }

    #[expect(
        clippy::needless_pass_by_value,
        reason = "quickcheck hands over owned inputs"
    )]
    fn prop(seed: Vec<u8>, cuts: Vec<u8>) -> TestResult {
        let mut input = Vec::new();
        value(&seed, 0, &mut input);
        let mut cuts: Vec<usize> = cuts
            .iter()
            .map(|cut| usize::from(*cut) % (input.len() + 1))
            .collect();
        cuts.sort_unstable();
        let chunked = run(&input, &cuts, DEFAULT_MAX_BUFFERED_BYTES);
        if chunked.1.is_err()
            || chunked != run(&input, &[], DEFAULT_MAX_BUFFERED_BYTES)
            || chunked != run_reference(&input, &cuts, DEFAULT_MAX_BUFFERED_BYTES)
        {
            return TestResult::failed();
        }
        TestResult::passed()
    }

    QuickCheck::new()
        .tests(2000)
        .quickcheck(prop as fn(Vec<u8>, Vec<u8>) -> TestResult);
}

#[test]
fn string_scan_reports_high_bytes_only_before_the_first_special() {
    for special in [b'"', b'\\', 0x1f] {
        for stop in 16..=145 {
            for high in [stop - 1, stop + 1] {
                let mut input = [b'a'; 148];
                input[stop] = special;
                input[high] = 0xff;
                let mut non_ascii = false;
                assert_eq!(plain_string_len(&input, &mut non_ascii), stop);
                assert_eq!(non_ascii, high < stop);
            }
        }
    }
}

#[test]
fn quickcheck_simd_string_scan_matches_bytewise() {
    const RARE: &[u8] = b"\"\\\x00\x1f\x20\x7f\x80\xff";

    #[expect(
        clippy::needless_pass_by_value,
        reason = "quickcheck hands over owned inputs"
    )]
    fn prop(seed: Vec<u8>) -> bool {
        let input: Vec<u8> = seed
            .iter()
            .map(|b| match RARE.get(usize::from(b % 64)) {
                Some(rare) => *rare,
                None => b'a' + b % 26,
            })
            .collect();
        let (mut fast, mut slow) = (false, false);
        plain_string_len(&input, &mut fast) == plain_string_len_bytewise(&input, &mut slow)
            && fast == slow
    }

    QuickCheck::new()
        .tests(10_000)
        .quickcheck(prop as fn(Vec<u8>) -> bool);
}
