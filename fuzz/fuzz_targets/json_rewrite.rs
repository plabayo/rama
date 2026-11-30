//! Fuzz target for streaming JSON rewriting.
//!
//! Invariants:
//! - rewrites are stable across arbitrary chunk boundaries;
//! - the zero-copy transform path on `Bytes` chunks rewrites like the rewriter;
//! - tokens, errors and error offsets do not depend on chunk boundaries or
//!   token origins;
//! - successful rewrites produce valid JSON;
//! - an empty handler set is an exact passthrough.
//!
//! Run with:
//!     cargo +nightly fuzz run json_rewrite
#![no_main]

use libfuzzer_sys::fuzz_target;
use rama::bytes::Bytes;
use rama::json::{
    JsonError,
    path::JsonPath,
    rewrite::{JsonHandlers, JsonRewriter, RewriteTransform, raw_json, rewrite_bytes},
    tokenizer::{Token, TokenOrigin, TokenSink, Tokenizer},
    transform::JsonTransformer,
};

const HEADER_LEN: usize = 4;

const REPLACEMENTS: &[&[u8]] = &[
    b"null",
    b"true",
    b"0",
    br#""redacted""#,
    br#"{}"#,
    br#"[]"#,
    br#"{"replaced":true}"#,
    br#"[{"id":9}]"#,
];

fuzz_target!(|data: &[u8]| {
    if data.len() <= HEADER_LEN {
        return;
    }

    let selector = selector(data[0]);
    let operation = data[1] % 3;
    let split = usize::from(data[2]) % (data.len() - HEADER_LEN + 1);
    let replacement = REPLACEMENTS[usize::from(data[3]) % REPLACEMENTS.len()];
    let json = &data[HEADER_LEN..];

    if let Ok(identity) = rewrite_bytes(json, JsonHandlers::new()) {
        assert_eq!(identity, json);
    }

    let one_shot = rewrite(json, &selector, operation, replacement, None);
    let chunked = rewrite(json, &selector, operation, replacement, Some(split));
    assert_eq!(one_shot, chunked);
    let transformed = transform(json, &selector, operation, replacement, split);
    assert_eq!(one_shot, transformed);

    let max = match data[3] % 4 {
        0 => usize::MAX,
        limit => usize::from(limit) * 3,
    };
    let second = split + usize::from(data[0]) % (json.len() - split + 1);
    let whole = tokens(json, &[], max);
    assert_eq!(whole, tokens(json, &[split], max));
    assert_eq!(whole, tokens(json, &[split, second], max));

    if let Some(output) = one_shot {
        assert!(
            serde_json::from_slice::<serde_json::Value>(&output).is_ok(),
            "successful rewrite output must be valid JSON"
        );
    }
});

fn handlers(selector: &JsonPath, operation: u8, replacement: &[u8]) -> JsonHandlers<'static> {
    let replacement = replacement.to_vec();
    JsonHandlers::new().on(selector.clone(), move |value| match operation {
        0 => Ok(()),
        1 => value.replace(raw_json(replacement.as_slice())),
        _ => {
            if value.path().segments().is_empty() {
                value.replace(raw_json(replacement.as_slice()))
            } else {
                value.remove();
                Ok(())
            }
        }
    })
}

fn transform(
    json: &[u8],
    selector: &JsonPath,
    operation: u8,
    replacement: &[u8],
    split: usize,
) -> Option<Vec<u8>> {
    let transform = RewriteTransform::from_handlers(handlers(selector, operation, replacement));
    let mut transformer = JsonTransformer::new(transform);
    let mut output = Vec::new();
    for chunk in [&json[..split], &json[split..]] {
        transformer
            .write_bytes(&Bytes::copy_from_slice(chunk))
            .ok()?;
        while let Some(chunk) = transformer.pop_chunk() {
            output.extend_from_slice(&chunk);
        }
    }
    transformer.end().ok()?;
    while let Some(chunk) = transformer.pop_chunk() {
        output.extend_from_slice(&chunk);
    }
    Some(output)
}

/// Records tokens (with whitespace runs merged) and checks each origin.
#[derive(Debug, Default, PartialEq, Eq)]
struct Recorder {
    tokens: Vec<(&'static str, Vec<u8>)>,
    chunk: Bytes,
}

impl TokenSink for Recorder {
    type Error = JsonError;

    fn token(&mut self, token: Token<'_>, origin: TokenOrigin<'_>) -> Result<(), JsonError> {
        let raw = token.raw();
        match origin {
            TokenOrigin::Chunk { offset } => {
                assert_eq!(self.chunk[offset..].as_ptr(), raw.as_ptr());
            }
            TokenOrigin::Buffered(bytes) => assert_eq!(&bytes[..], raw),
        }
        let kind = match token {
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
        };
        match (token, self.tokens.last_mut()) {
            (Token::Whitespace(_), Some(("ws", last))) => last.extend_from_slice(raw),
            _ => self.tokens.push((kind, raw.to_vec())),
        }
        Ok(())
    }
}

type TokenOutcome = (
    Vec<(&'static str, Vec<u8>)>,
    Option<(String, Option<usize>)>,
);

fn tokens(json: &[u8], cuts: &[usize], max: usize) -> TokenOutcome {
    let mut tokenizer = Tokenizer::with_max_buffered_bytes(max);
    let mut recorder = Recorder::default();
    let mut start = 0;
    let mut result = Ok(());
    for &cut in cuts.iter().chain([&json.len()]) {
        recorder.chunk = Bytes::copy_from_slice(&json[start..cut]);
        let chunk = recorder.chunk.clone();
        result = tokenizer
            .write(&chunk, &mut recorder)
            .map_err(JsonError::from);
        start = cut;
        if result.is_err() {
            break;
        }
    }
    if result.is_ok() {
        result = tokenizer.end(&mut recorder).map_err(JsonError::from);
    }
    let error = result
        .err()
        .map(|err| (format!("{:?}", err.kind()), err.offset()));
    (recorder.tokens, error)
}

fn rewrite(
    json: &[u8],
    selector: &JsonPath,
    operation: u8,
    replacement: &[u8],
    split: Option<usize>,
) -> Option<Vec<u8>> {
    let handlers = handlers(selector, operation, replacement);

    let mut rewriter = JsonRewriter::from_handlers(handlers);
    match split {
        Some(split) => {
            rewriter.write(&json[..split]).ok()?;
            rewriter.write(&json[split..]).ok()?;
        }
        None => rewriter.write(json).ok()?,
    }
    rewriter.end().ok()?;
    Some(rewriter.take_output())
}

fn selector(index: u8) -> JsonPath {
    match index % 12 {
        0 => JsonPath::builder().build(),
        1 | 2 => JsonPath::builder().wildcard().build(),
        3 => JsonPath::builder().member("prompt").build(),
        4 => JsonPath::builder().member("extensions").build(),
        5 => JsonPath::builder().member("extensions").wildcard().build(),
        6 => JsonPath::builder().member("extensions").index(0).build(),
        7 => JsonPath::builder().member("items").build(),
        8 => JsonPath::builder().member("items").wildcard().build(),
        9 => JsonPath::builder().member("items").index(0).build(),
        10 => JsonPath::builder().descendant_member("id").build(),
        _ => JsonPath::builder().descendant_member("secret").build(),
    }
}
