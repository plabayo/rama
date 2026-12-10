//! Encode and decode `application/x-www-form-urlencoded` data.
//!
//! Use this codec for query strings, form bodies, or form-encoded header
//! values. Pass only the encoded fields, without a leading question mark.
//! Fields may borrow unescaped UTF-8 directly from the input. Repeated names
//! collect into sequence fields. To preserve wire order, use [`pairs`].

use crate::std::{borrow::Cow, string::String, vec::Vec};

#[cfg(feature = "std")]
mod de;
#[cfg(feature = "std")]
pub use de::{DecodeError, from_bytes, from_str};
#[cfg(feature = "std")]
pub use serde_html_form::{ser::Error as EncodeError, to_string};

/// Iterate decoded fields in wire order, including repeated names.
/// Empty fragments are skipped. A bare name has an empty value.
pub fn pairs(input: &[u8]) -> impl Iterator<Item = (Cow<'_, str>, Cow<'_, str>)> + Clone {
    raw_fields(input).map(decode_field)
}

#[inline]
fn delimiter(input: &[u8], byte: u8) -> Option<usize> {
    if input.len() < 32 {
        input.iter().position(|&b| b == byte)
    } else {
        memchr::memchr(byte, input)
    }
}

fn raw_fields(mut input: &[u8]) -> impl Iterator<Item = &[u8]> + Clone {
    core::iter::from_fn(move || {
        while !input.is_empty() {
            let field = match delimiter(input, b'&') {
                Some(index) => {
                    let (field, tail) = input.split_at(index);
                    input = &tail[1..];
                    field
                }
                None => core::mem::take(&mut input),
            };
            if !field.is_empty() {
                return Some(field);
            }
        }
        None
    })
}

fn decode_field(field: &[u8]) -> (Cow<'_, str>, Cow<'_, str>) {
    let (key, value) = split_field(field);
    (decode(key), decode(value))
}

fn split_field(field: &[u8]) -> (&[u8], &[u8]) {
    match delimiter(field, b'=') {
        Some(i) => (&field[..i], &field[i + 1..]),
        None => (field, &[][..]),
    }
}

/// Form-urlencoded decode to bytes: `+` → ` `, `%XX` → byte.
///
/// Returns `Cow::Borrowed` when the input contains neither `+` nor `%`.
/// Invalid `%XX` (non-hex or truncated) passes through as a literal `%`.
///
/// Name matching compares these decoded BYTES, not a lossy-UTF-8
/// rendering — lossy decoding collapses every distinct invalid-UTF-8
/// byte to U+FFFD, which would make unrelated names compare equal
/// (mirrors `path::segment_eq`'s rationale).
pub(crate) fn decode_bytes(input: &[u8]) -> Cow<'_, [u8]> {
    // Fast path: nothing to decode.
    let start = memchr::memchr2_iter(b'+', b'%', input).find(|&i| {
        input[i] == b'+'
            || input
                .get(i + 1..i + 3)
                .is_some_and(|hex| rama_utils::hex::decode_pair(hex[0], hex[1]).is_some())
    });
    let Some(start) = start else {
        return Cow::Borrowed(input);
    };

    let escaped = &input[start..];
    // Dense percent encoding produces one byte per triplet. Estimate the
    // output capacity from percent signs. Malformed escapes are preserved
    // literally and the vector grows normally if the estimate is low.
    let capacity = if escaped.len() >= 64 && escaped[0] == b'%' && escaped[3] == b'%' {
        let triplets = memchr::memchr_iter(b'%', escaped)
            .count()
            .min(escaped.len() / 3);
        input.len() - 2 * triplets
    } else {
        input.len()
    };
    let mut out = Vec::with_capacity(capacity);
    out.extend_from_slice(&input[..start]);

    let mut i = start;
    while i < input.len() {
        match input[i] {
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b'%' if i + 2 < input.len() => {
                if let Some(byte) = rama_utils::hex::decode_pair(input[i + 1], input[i + 2]) {
                    out.push(byte);
                    i += 3;
                } else {
                    // Malformed `%XX` — emit the `%` literally and move on.
                    out.push(b'%');
                    i += 1;
                }
            }
            // Bulk-copy literal runs in longer components. Adjacent escapes
            // stay in the scalar loop without a fresh delimiter search per byte.
            b if b != b'%'
                && input.len() - i >= 32
                && !matches!(input[i + 1], b'+' | b'%')
                && !matches!(input[i + 2], b'+' | b'%') =>
            {
                let tail = i + 2;
                let end = memchr::memchr2(b'+', b'%', &input[tail..])
                    .map_or(input.len(), |offset| tail + offset);
                out.extend_from_slice(&input[i..end]);
                i = end;
            }
            b => {
                // Catches trailing `%` with < 2 chars remaining, and every
                // ordinary byte.
                out.push(b);
                i += 1;
            }
        }
    }

    Cow::Owned(out)
}

/// Form-urlencoded decode: `+` → ` `, `%XX` → byte.
///
/// String view over [`decode_bytes`]. Invalid UTF-8 in the decoded
/// bytes falls back to U+FFFD.
pub(crate) fn decode(input: &[u8]) -> Cow<'_, str> {
    match decode_bytes(input) {
        // Checked like the owned branch: pair bytes are not assumed UTF-8.
        Cow::Borrowed(bytes) => String::from_utf8_lossy(bytes),
        // Happy path: decoded bytes are valid UTF-8 — promote `Vec<u8>` →
        // `String` without re-allocating. Otherwise fall back to lossy.
        Cow::Owned(out) => match String::from_utf8(out) {
            Ok(s) => Cow::Owned(s),
            Err(e) => Cow::Owned(String::from_utf8_lossy(e.as_bytes()).into_owned()),
        },
    }
}

#[cfg(all(test, feature = "std"))]
mod tests;
