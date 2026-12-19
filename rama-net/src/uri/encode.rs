//! Per-component percent-encoding for URI setters.
//!
//! Each setter accepts arbitrary input and writes a valid URI component
//! to the wire. Bytes outside the relevant RFC 3986 grammar are
//! percent-encoded; bytes inside it pass through verbatim.

use core::{cmp::Ordering, fmt, hash::Hasher};

use crate::std::{borrow::Cow, string::String, vec::Vec};

use super::component_input::IntoUriComponent;
use crate::byte_sets::{is_path_byte, is_query_fragment_byte, is_userinfo_byte};

use rama_core::bytes::BytesMut;

use percent_encoding::{AsciiSet, CONTROLS, percent_encode};

// ---------------------------------------------------------------------------
// `AsciiSet`s used by the `percent_encoding` crate's encoder.
//
// These mirror the byte sets exposed by `parser::byte_sets` (so the fast-path
// check and the actual encoder agree on what's legal) — but with one
// difference: `%` is encoded by the setters (raw user content is treated as
// content, not pre-encoded), while the parser allows `%` as the lead byte of
// a percent-escape triple.
// ---------------------------------------------------------------------------

/// Bytes encoded inside a URI path. Legal pass-through: `pchar ∪ {'/'}`.
pub(super) const PATH_ENCODE_SET: &AsciiSet = &CONTROLS
    .add(b' ')
    .add(b'"')
    .add(b'#')
    .add(b'%')
    .add(b'<')
    .add(b'>')
    .add(b'?')
    .add(b'[')
    .add(b'\\')
    .add(b']')
    .add(b'^')
    .add(b'`')
    .add(b'{')
    .add(b'|')
    .add(b'}');

/// Bytes encoded in a URI Template value by every operator but `+` and `#`:
/// everything outside RFC 3986 `unreserved` (RFC 6570 §3.2.1).
pub(super) const TEMPLATE_UNRESERVED_ENCODE_SET: &AsciiSet = &percent_encoding::NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'.')
    .remove(b'_')
    .remove(b'~');

/// Bytes encoded in a URI Template value by the `+` and `#` operators: everything
/// outside `unreserved` and `reserved`. `%` is encoded here; existing pct-encoded
/// triplets are passed through by the caller (RFC 6570 §3.2.3).
pub(super) const TEMPLATE_RESERVED_ENCODE_SET: &AsciiSet = &TEMPLATE_UNRESERVED_ENCODE_SET
    .remove(b':')
    .remove(b'/')
    .remove(b'?')
    .remove(b'#')
    .remove(b'[')
    .remove(b']')
    .remove(b'@')
    .remove(b'!')
    .remove(b'$')
    .remove(b'&')
    .remove(b'\'')
    .remove(b'(')
    .remove(b')')
    .remove(b'*')
    .remove(b'+')
    .remove(b',')
    .remove(b';')
    .remove(b'=');

/// Bytes encoded inside a URI query. Legal pass-through:
/// `pchar ∪ {'/', '?'}`. `#` is encoded — it would otherwise start a
/// fragment.
pub(super) const QUERY_ENCODE_SET: &AsciiSet = &CONTROLS
    .add(b' ')
    .add(b'"')
    .add(b'#')
    .add(b'%')
    .add(b'<')
    .add(b'>')
    .add(b'[')
    .add(b'\\')
    .add(b']')
    .add(b'^')
    .add(b'`')
    .add(b'{')
    .add(b'|')
    .add(b'}');

/// Fragment grammar matches query (`pchar / "/" / "?"`).
pub(super) const FRAGMENT_ENCODE_SET: &AsciiSet = QUERY_ENCODE_SET;

/// Bytes encoded inside one path segment. Legal pass-through: `pchar`.
/// `/` is encoded — it would otherwise start a new segment.
pub(super) const SEGMENT_ENCODE_SET: &AsciiSet = &CONTROLS
    .add(b' ')
    .add(b'"')
    .add(b'#')
    .add(b'%')
    .add(b'/')
    .add(b'<')
    .add(b'>')
    .add(b'?')
    .add(b'[')
    .add(b'\\')
    .add(b']')
    .add(b'^')
    .add(b'`')
    .add(b'{')
    .add(b'|')
    .add(b'}');

/// Bytes encoded inside a query name-or-value (one half of a pair).
/// Legal pass-through: `pchar` minus `=`. `&`, `=`, `+` are encoded so
/// the pair structure stays intact and form-decoding round-trips.
pub(super) const PAIR_ENCODE_SET: &AsciiSet = &CONTROLS
    .add(b' ')
    .add(b'"')
    .add(b'#')
    .add(b'%')
    .add(b'&')
    .add(b'+')
    .add(b'<')
    .add(b'=')
    .add(b'>')
    .add(b'[')
    .add(b'\\')
    .add(b']')
    .add(b'^')
    .add(b'`')
    .add(b'{')
    .add(b'|')
    .add(b'}');

// ---------------------------------------------------------------------------
// Fast-path predicates — reuse the parser's `[bool; 256]` byte tables, plus
// the `%` exclusion (setter input is raw content, not pre-encoded).
// ---------------------------------------------------------------------------

#[inline]
fn path_needs_encoding(input: &[u8]) -> bool {
    input.iter().any(|&b| b == b'%' || !is_path_byte(b))
}

#[inline]
fn query_or_fragment_needs_encoding(input: &[u8]) -> bool {
    input
        .iter()
        .any(|&b| b == b'%' || !is_query_fragment_byte(b))
}

// ---------------------------------------------------------------------------
// Encoder entry points
// ---------------------------------------------------------------------------

/// Common encode driver shared by all component setters.
///
/// Fast-path: when `needs_encoding` returns `false` for the input
/// bytes, owned input types (`String`, `Vec<u8>`, `BytesMut`, `Bytes`)
/// move into storage without copying via
/// [`IntoUriComponent::into_uri_component_bytes_mut`].
///
/// Slow-path: percent-encode under the given `AsciiSet` into a fresh
/// `BytesMut` sized to the input.
#[inline]
fn encode<T: IntoUriComponent, F: Fn(&[u8]) -> bool>(
    input: T,
    needs_encoding: F,
    encode_set: &'static AsciiSet,
) -> BytesMut {
    if needs_encoding(&input.as_uri_component_bytes()) {
        let bytes = input.as_uri_component_bytes();
        let mut out = BytesMut::with_capacity(bytes.len());
        for chunk in percent_encode(&bytes, encode_set) {
            out.extend_from_slice(chunk.as_bytes());
        }
        out
    } else {
        input.into_uri_component_bytes_mut()
    }
}

/// Encode the path input into a [`BytesMut`]. Owned-input fast-path
/// avoids the copy when the bytes are already path-legal.
#[inline]
pub(super) fn encode_path<T: IntoUriComponent>(input: T) -> BytesMut {
    if input.is_already_uri_component() {
        let bytes = input.as_uri_component_bytes();
        let mut out = BytesMut::with_capacity(bytes.len());
        extend_encoded_path(&mut out, &bytes);
        return out;
    }
    encode(input, path_needs_encoding, PATH_ENCODE_SET)
}

/// Encode the query input.
#[inline]
pub(super) fn encode_query<T: IntoUriComponent>(input: T) -> BytesMut {
    encode(input, query_or_fragment_needs_encoding, QUERY_ENCODE_SET)
}

/// Encode the fragment input. The query and fragment grammars accept
/// the same bytes, so the `needs_encoding` predicate is shared with
/// `encode_query`; only the [`AsciiSet`] differs (fragment doesn't
/// encode `?`).
#[inline]
pub(super) fn encode_fragment<T: IntoUriComponent>(input: T) -> BytesMut {
    encode(input, query_or_fragment_needs_encoding, FRAGMENT_ENCODE_SET)
}

/// Append `input` to `target`, percent-encoding under the segment
/// policy. Used by [`PathMut::push_segment`](super::PathMut::push_segment)
/// where we always extend (no zero-copy opportunity).
pub(super) fn extend_encoded_segment<T: IntoUriComponent + ?Sized>(
    target: &mut BytesMut,
    input: &T,
) {
    if input.is_already_uri_component() {
        let bytes = input.as_uri_component_bytes();
        extend_encoded_preserving_pct(target, &bytes, is_segment_byte);
        return;
    }

    let bytes = input.as_uri_component_bytes();
    for chunk in percent_encode(&bytes, SEGMENT_ENCODE_SET) {
        target.extend_from_slice(chunk.as_bytes());
    }
}

/// Append `input` to `target`, percent-encoding under the pair policy.
/// Used by [`QueryMut::push_pair`](super::QueryMut::push_pair) /
/// [`QueryMut::push_key`](super::QueryMut::push_key).
pub(super) fn extend_encoded_pair<T: IntoUriComponent + ?Sized>(target: &mut BytesMut, input: &T) {
    let bytes = input.as_uri_component_bytes();
    for chunk in percent_encode(&bytes, PAIR_ENCODE_SET) {
        target.extend_from_slice(chunk.as_bytes());
    }
}

#[inline]
fn is_segment_byte(b: u8) -> bool {
    is_path_byte(b) && b != b'/'
}

#[inline]
fn is_pair_component_byte(b: u8) -> bool {
    is_query_fragment_byte(b) && !matches!(b, b'&' | b'=' | b'+')
}

#[inline]
fn is_pct_triplet(input: &[u8], i: usize) -> bool {
    i + 2 < input.len() && rama_utils::hex::decode_pair(input[i + 1], input[i + 2]).is_some()
}

#[inline]
fn push_pct_encoded(out: &mut String, b: u8) {
    let [high, low] = rama_utils::hex::encode_byte_upper(b);
    out.push('%');
    out.push(char::from(high));
    out.push(char::from(low));
}

/// A buffer the encoders append to through its own inlined `extend_from_slice`:
/// the URI's owned storage or a wire buffer.
pub(super) trait AppendBytes {
    fn append(&mut self, bytes: &[u8]);
}

impl AppendBytes for BytesMut {
    #[inline]
    fn append(&mut self, bytes: &[u8]) {
        self.extend_from_slice(bytes);
    }
}

impl AppendBytes for Vec<u8> {
    #[inline]
    fn append(&mut self, bytes: &[u8]) {
        self.extend_from_slice(bytes);
    }
}

#[inline]
fn extend_pct_encoded(out: &mut impl AppendBytes, b: u8) {
    let [high, low] = rama_utils::hex::encode_byte_upper(b);
    out.append(&[b'%', high, low]);
}

/// Identity only. Valid triplets keep their octet and use uppercase hex.
/// Wire writers above and below preserve the original spelling.
struct IdentityBytes<'a, F> {
    rest: &'a [u8],
    literal: F,
    pending: [u8; 2],
    len: usize,
}

impl<'a, F> IdentityBytes<'a, F> {
    #[inline]
    fn new(rest: &'a [u8], literal: F) -> Self {
        Self {
            rest,
            literal,
            pending: [0; 2],
            len: 0,
        }
    }
}

impl<F: Fn(u8) -> bool> Iterator for IdentityBytes<'_, F> {
    type Item = u8;

    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        if self.len != 0 {
            self.len -= 1;
            return Some(self.pending[self.len]);
        }

        let (&b, rest) = self.rest.split_first()?;
        self.rest = rest;
        let [high, low] = if b == b'%'
            && let [hi, lo, tail @ ..] = rest
            && let Some(byte) = rama_utils::hex::decode_pair(*hi, *lo)
        {
            self.rest = tail;
            rama_utils::hex::encode_byte_upper(byte)
        } else if (self.literal)(b) {
            return Some(b);
        } else {
            rama_utils::hex::encode_byte_upper(b)
        };
        self.pending = [low, high];
        self.len = 2;
        Some(b'%')
    }
}

/// Bytes passed through verbatim must be ASCII so the output stays `str`;
/// every `is_allowed` caller passes a [`crate::byte_sets`] predicate, which
/// is ASCII-only, so the extra `is_ascii` test changes nothing for them.
fn encode_preserving_pct<'a>(input: &'a [u8], is_allowed: impl Fn(u8) -> bool) -> Cow<'a, str> {
    // A branch-light scan over the plain prefix, which usually is the whole input.
    let mut i = input
        .iter()
        .position(|&b| b == b'%' || !(b.is_ascii() && is_allowed(b)))
        .unwrap_or(input.len());
    let mut needs_encoding = false;
    while i < input.len() {
        match input[i] {
            b'%' if is_pct_triplet(input, i) => i += 3,
            b'%' => {
                needs_encoding = true;
                break;
            }
            b if b.is_ascii() && is_allowed(b) => i += 1,
            _ => {
                needs_encoding = true;
                break;
            }
        }
    }

    if !needs_encoding {
        // SAFETY: `str::from_utf8_unchecked` requires valid UTF-8. The loop
        // above consumed all of `input` without breaking, so each byte was
        // either matched by the `is_ascii` arm or part of a pct triplet: `%`
        // plus two bytes `rama_utils::hex::decode_pair` accepted as hex
        // digits, which are ASCII. All-ASCII bytes are valid UTF-8.
        return Cow::Borrowed(unsafe { core::str::from_utf8_unchecked(input) });
    }

    let mut out = String::with_capacity(input.len());
    let mut i = 0;
    while i < input.len() {
        let b = input[i];
        if b == b'%' && is_pct_triplet(input, i) {
            out.push('%');
            out.push(input[i + 1] as char);
            out.push(input[i + 2] as char);
            i += 3;
        } else if b == b'%' {
            push_pct_encoded(&mut out, b);
            i += 1;
        } else if b.is_ascii() && is_allowed(b) {
            out.push(b as char);
            i += 1;
        } else {
            push_pct_encoded(&mut out, b);
            i += 1;
        }
    }
    Cow::Owned(out)
}

fn write_encoded_preserving_pct(
    f: &mut impl fmt::Write,
    input: &[u8],
    is_allowed: fn(u8) -> bool,
) -> fmt::Result {
    // Loop invariant: every byte of `input[start..i]` was matched by the
    // `is_ascii` arm or is part of a pct triplet (`%` plus two
    // `decode_pair`-accepted hex digits), so the range is ASCII.
    let mut i = 0;
    let mut start = 0;
    while i < input.len() {
        match input[i] {
            b'%' if is_pct_triplet(input, i) => i += 3,
            b'%' => {
                // SAFETY: `input[start..i]` is ASCII by the loop invariant.
                unsafe { write_encoded_prefix(f, &input[start..i]) }?;
                write_pct_encoded(f, input[i])?;
                i += 1;
                start = i;
            }
            b if b.is_ascii() && is_allowed(b) => i += 1,
            b => {
                // SAFETY: `input[start..i]` is ASCII by the loop invariant.
                unsafe { write_encoded_prefix(f, &input[start..i]) }?;
                write_pct_encoded(f, b)?;
                i += 1;
                start = i;
            }
        }
    }
    // SAFETY: `input[start..]` is ASCII by the loop invariant, which holds
    // with `i == input.len()` at loop exit.
    unsafe { write_encoded_prefix(f, &input[start..]) }
}

/// # Safety
///
/// The caller must ensure that every byte of `input` is ASCII.
unsafe fn write_encoded_prefix(f: &mut impl fmt::Write, input: &[u8]) -> fmt::Result {
    if input.is_empty() {
        return Ok(());
    }
    // SAFETY: `str::from_utf8_unchecked` requires valid UTF-8; `input` is
    // ASCII by this fn's `# Safety` contract, and ASCII is valid UTF-8.
    f.write_str(unsafe { core::str::from_utf8_unchecked(input) })
}

fn write_pct_encoded(f: &mut impl fmt::Write, b: u8) -> fmt::Result {
    let [high, low] = rama_utils::hex::encode_byte_upper(b);
    let bytes = [b'%', high, low];
    // SAFETY: `str::from_utf8_unchecked` requires valid UTF-8. `bytes` is the
    // ASCII '%' and the two ASCII hex digits `encode_byte_upper` documents.
    f.write_str(unsafe { core::str::from_utf8_unchecked(&bytes) })
}

// A malformed percent sign is quoted in paths, queries and fragments.
// Lenient userinfo and raw query pairs preserve it.
fn segment_literal(b: u8) -> bool {
    b != b'%' && is_segment_byte(b)
}

fn query_literal(b: u8) -> bool {
    b != b'%' && is_query_fragment_byte(b)
}

#[inline]
pub(super) fn identity_eq(a: &[u8], b: &[u8], literal: impl Fn(u8) -> bool + Copy) -> bool {
    a == b || IdentityBytes::new(a, literal).eq(IdentityBytes::new(b, literal))
}

#[inline]
pub(crate) fn identity_cmp(a: &[u8], b: &[u8], literal: impl Fn(u8) -> bool + Copy) -> Ordering {
    IdentityBytes::new(a, literal).cmp(IdentityBytes::new(b, literal))
}

const HASH_BLOCK: usize = 64;

/// Give equal components identical hasher write boundaries. Borrow complete
/// blocks until the first byte requiring quoting or triplet case folding.
#[inline]
pub(crate) fn hash_identity<H: Hasher>(state: &mut H, input: &[u8], literal: impl Fn(u8) -> bool) {
    let mut i = 0;
    while i < input.len() {
        let b = input[i];
        if b == b'%' {
            if !is_pct_triplet(input, i)
                || input[i + 1].is_ascii_lowercase()
                || input[i + 2].is_ascii_lowercase()
            {
                break;
            }
            i += 3;
        } else if literal(b) {
            i += 1;
        } else {
            break;
        }
    }
    if i == input.len() {
        for chunk in input.chunks(HASH_BLOCK) {
            state.write(chunk);
        }
        state.write_u8(0xff);
        return;
    }
    let (prefix, rest) = input.split_at(i);
    let (blocks, tail) = prefix.as_chunks::<HASH_BLOCK>();
    for chunk in blocks {
        state.write(chunk);
    }
    let mut block = [0; HASH_BLOCK];
    let mut len = tail.len();
    block[..len].copy_from_slice(tail);
    for byte in IdentityBytes::new(rest, literal) {
        block[len] = byte;
        len += 1;
        if len == block.len() {
            state.write(&block);
            len = 0;
        }
    }
    if len != 0 {
        state.write(&block[..len]);
    }
    state.write_u8(0xff);
}

fn extend_encoded_preserving_pct(
    out: &mut impl AppendBytes,
    input: &[u8],
    is_allowed: impl Fn(u8) -> bool,
) {
    // Runs of allowed bytes and pct triplets are copied whole.
    let mut run = 0;
    let mut i = 0;
    while i < input.len() {
        let b = input[i];
        if b == b'%' && is_pct_triplet(input, i) {
            i += 3;
        } else if b != b'%' && is_allowed(b) {
            i += 1;
        } else {
            out.append(&input[run..i]);
            extend_pct_encoded(out, b);
            i += 1;
            run = i;
        }
    }
    out.append(&input[run..]);
}

// Classify a byte once for both literal runs and percent escapes. A raw
// '%' is never a literal, even though it can start a valid triplet.
const LITERAL: u8 = 1;
const HEX: u8 = 2;
const USERINFO_CLASS: [u8; 256] = {
    let mut table = [0; 256];
    let mut i = 0;
    while i < table.len() {
        let b = i as u8;
        if is_userinfo_byte(b) && b != b'%' {
            table[i] = if b.is_ascii_hexdigit() {
                LITERAL | HEX
            } else {
                LITERAL
            };
        }
        i += 1;
    }
    table
};

#[inline]
fn userinfo_prefix(mut input: &[u8]) -> usize {
    let len = input.len();
    let class = |b: u8| USERINFO_CLASS[b as usize];
    // Check four literals together. Otherwise consume either two literals
    // or a complete escape starting at one of the first two positions.
    while let &[a, b, c, d, ref tail @ ..] = input {
        let first = class(a) & class(b);
        if first & class(c) & class(d) & LITERAL != 0 {
            input = tail;
        } else if first & LITERAL != 0 {
            input = &input[2..];
        } else if a == b'%' && class(b) & class(c) & HEX != 0 {
            input = &input[3..];
        } else if class(a) & LITERAL != 0 && b == b'%' && class(c) & class(d) & HEX != 0 {
            input = tail;
        } else {
            return len - input.len() + usize::from(class(a) & LITERAL != 0);
        }
    }
    // At most three bytes remain, so any escape must occupy the entire tail.
    if matches!(input, [b'%', hi, lo] if class(*hi) & class(*lo) & HEX != 0) {
        return len;
    }
    for (i, &b) in input.iter().enumerate() {
        if class(b) & LITERAL == 0 {
            return len - input.len() + i;
        }
    }
    len
}

#[inline]
pub(super) fn write_encoded_userinfo(out: &mut impl fmt::Write, mut input: &str) -> fmt::Result {
    while !input.is_empty() {
        let n = userinfo_prefix(input.as_bytes());
        if n == input.len() {
            return out.write_str(input);
        }
        // The entire prefix is ASCII, so this is a character boundary.
        let (prefix, rest) = input.split_at(n);
        if !prefix.is_empty() {
            out.write_str(prefix)?;
        }

        // The first byte needs escaping. Emit adjacent raw bytes together
        // so we only restart the block scan at a literal or valid escape.
        let bytes = rest.as_bytes();
        write_pct_encoded(out, bytes[0])?;
        let mut end = rest.len();
        for (i, &b) in bytes.iter().enumerate().skip(1) {
            if is_userinfo_byte(b) && (b != b'%' || is_pct_triplet(bytes, i)) {
                end = i;
                break;
            }
            write_pct_encoded(out, b)?;
        }
        // The loop consumed any UTF-8 continuation bytes.
        input = &rest[end..];
    }
    Ok(())
}

#[inline]
pub(super) fn encoded_path(input: &[u8]) -> Cow<'_, str> {
    encode_preserving_pct(input, is_path_byte)
}

#[inline]
pub(super) fn write_encoded_path(f: &mut fmt::Formatter<'_>, input: &[u8]) -> fmt::Result {
    write_encoded_preserving_pct(f, input, is_path_byte)
}

#[inline]
pub(super) fn extend_encoded_path(out: &mut impl AppendBytes, input: &[u8]) {
    extend_encoded_preserving_pct(out, input, is_path_byte);
}

#[inline]
pub(super) fn encoded_segment(input: &[u8]) -> Cow<'_, str> {
    encode_preserving_pct(input, is_segment_byte)
}

#[inline]
pub(super) fn extend_encoded_segment_bytes(out: &mut impl AppendBytes, input: &[u8]) {
    extend_encoded_preserving_pct(out, input, is_segment_byte);
}

#[inline]
pub(super) fn write_encoded_segment(f: &mut fmt::Formatter<'_>, input: &[u8]) -> fmt::Result {
    write_encoded_preserving_pct(f, input, is_segment_byte)
}

#[inline]
pub(super) fn encoded_segment_eq(a: &[u8], b: &[u8]) -> bool {
    identity_eq(a, b, segment_literal)
}

#[inline]
pub(super) fn encoded_segment_cmp(a: &[u8], b: &[u8]) -> Ordering {
    identity_cmp(a, b, segment_literal)
}

#[inline]
pub(super) fn hash_encoded_segment<H: Hasher>(state: &mut H, input: &[u8]) {
    hash_identity(state, input, segment_literal);
}

#[inline]
pub(super) fn encoded_query(input: &[u8]) -> Cow<'_, str> {
    encode_preserving_pct(input, is_query_fragment_byte)
}

#[inline]
pub(super) fn write_encoded_query(f: &mut fmt::Formatter<'_>, input: &[u8]) -> fmt::Result {
    write_encoded_preserving_pct(f, input, is_query_fragment_byte)
}

#[inline]
pub(super) fn extend_encoded_query(out: &mut impl AppendBytes, input: &[u8]) {
    extend_encoded_preserving_pct(out, input, is_query_fragment_byte);
}

#[inline]
pub(super) fn encoded_query_eq(a: &[u8], b: &[u8]) -> bool {
    identity_eq(a, b, query_literal)
}

#[inline]
pub(super) fn encoded_query_cmp(a: &[u8], b: &[u8]) -> Ordering {
    identity_cmp(a, b, query_literal)
}

#[inline]
pub(super) fn hash_encoded_query<H: Hasher>(state: &mut H, input: &[u8]) {
    hash_identity(state, input, query_literal);
}

#[inline]
pub(super) fn encoded_fragment(input: &[u8]) -> Cow<'_, str> {
    encode_preserving_pct(input, is_query_fragment_byte)
}

#[inline]
pub(super) fn write_encoded_fragment(f: &mut fmt::Formatter<'_>, input: &[u8]) -> fmt::Result {
    write_encoded_preserving_pct(f, input, is_query_fragment_byte)
}

#[inline]
pub(super) fn encoded_fragment_eq(a: &[u8], b: &[u8]) -> bool {
    identity_eq(a, b, query_literal)
}

#[inline]
pub(super) fn encoded_fragment_cmp(a: &[u8], b: &[u8]) -> Ordering {
    identity_cmp(a, b, query_literal)
}

#[inline]
pub(super) fn hash_encoded_fragment<H: Hasher>(state: &mut H, input: &[u8]) {
    hash_identity(state, input, query_literal);
}

#[inline]
pub(super) fn encoded_pair_component(input: &[u8]) -> Cow<'_, str> {
    encode_preserving_pct(input, is_pair_component_byte)
}

#[cfg(test)]
mod tests {
    use super::{encoded_path, encoded_query, extend_encoded_path, extend_encoded_query};

    use rama_core::bytes::BytesMut;

    #[test]
    fn userinfo_writer_follows_rfc3986() {
        for byte in 0..=127u8 {
            let expected = if byte.is_ascii_alphanumeric() || b"-._~!$&'()*+,;=:".contains(&byte) {
                char::from(byte).to_string()
            } else {
                format!("%{byte:02X}")
            };
            let mut formatted = String::new();
            super::write_encoded_userinfo(&mut formatted, &char::from(byte).to_string()).unwrap();
            assert_eq!(formatted, expected);
        }
    }

    #[test]
    fn userinfo_prefix_stops_at_the_first_invalid_byte() {
        // Include escapes that straddle a four-byte group or end at the tail.
        for offset in 0..48 {
            for byte in 0..=u8::MAX {
                for field in [[byte, b'x', b'y'], [b'%', byte, b'F'], [b'%', b'0', byte]] {
                    let mut input = [b'a'; 51];
                    input[offset..offset + 3].copy_from_slice(&field);
                    let encoded = super::encode_preserving_pct(&field, super::is_userinfo_byte);
                    let expected = if encoded.as_bytes() == field {
                        input.len()
                    } else {
                        offset
                    };
                    assert_eq!(
                        super::userinfo_prefix(&input),
                        expected,
                        "{field:?} at {offset}"
                    );
                }
            }
        }
    }

    #[test]
    fn userinfo_escapes_at_every_offset() {
        for offset in 0..48 {
            let prefix = "a".repeat(offset);
            for (raw, encoded) in [
                ("%2f", "%2f"),
                ("%Af%00%2B", "%Af%00%2B"),
                ("%2f x", "%2f%20x"),
                ("%2f%ZZ", "%2f%25ZZ"),
                ("%G0", "%25G0"),
                ("%0G", "%250G"),
                ("%%41", "%25%41"),
                (" %41", "%20%41"),
                ("a %41", "a%20%41"),
                ("%aabcd%20", "%aabcd%20"),
                ("%a", "%25a"),
                ("%", "%25"),
                ("@ö", "%40%C3%B6"),
                (" %20ö%2f%%AB", "%20%20%C3%B6%2f%25%AB"),
                ("💡 ö@%GG", "%F0%9F%92%A1%20%C3%B6%40%25GG"),
            ] {
                for suffix in ["", "xyz", "wxyz%20"] {
                    let input = format!("{prefix}{raw}{suffix}");
                    let expected = format!("{prefix}{encoded}{suffix}");
                    assert_eq!(
                        super::userinfo_prefix(input.as_bytes()) == input.len(),
                        input == expected,
                        "{input}"
                    );
                    let mut formatted = String::new();
                    super::write_encoded_userinfo(&mut formatted, &input).unwrap();
                    assert_eq!(formatted, expected, "{input}");
                }
            }
        }
    }

    #[test]
    fn direct_encoded_writers_match_string_views() {
        let inputs: &[&[u8]] = &[
            b"/simple/path",
            b"/hello world/%2F/%zz/%",
            b"a=1\r\nInjected: yes #frag",
            &[b'a', 0xff, b'%', b'2', b'F'],
        ];

        for input in inputs {
            let mut path = BytesMut::new();
            extend_encoded_path(&mut path, input);
            assert_eq!(&path[..], encoded_path(input).as_ref().as_bytes());

            let mut query = BytesMut::new();
            extend_encoded_query(&mut query, input);
            assert_eq!(&query[..], encoded_query(input).as_ref().as_bytes());
        }
    }
}
