//! Internal parser engine for [`crate::uri::Uri`].
//!
//! `Uri` is for *any* RFC 3986 URI — http(s), ws(s), ftp, mailto:, urn:,
//! file:, custom schemes — not just HTTP. HTTP-specific shapes (e.g. the
//! asterisk request-target from RFC 9112 §3.2.4) are called out in docs
//! and tests, but the parser itself is protocol-neutral.
//!
//! Two modes, one engine:
//!
//! - **Graceful** (`Uri::parse`) — accepts what real wire traffic looks like
//!   inside the differential-parse-safe envelope. Rejects: ASCII control
//!   chars (smuggling/header-injection vectors). Accepts: every non-control
//!   byte in path/query/fragment, even bytes RFC 3986 puts outside `pchar`
//!   (`{`, `}`, `^`, `|`, raw UTF-8, etc.). Browsers and curl do the same.
//!
//! - **Strict** (`Uri::parse_strict`) — RFC 3986 grammar. Anything outside
//!   the per-component byte set is [`ParseError::StrictViolation`].
//!
//! Things never accepted in either mode:
//!
//! - Any ASCII control byte (`< 0x20` or `0x7F`) anywhere in the input
//! - Inputs longer than [`MAX_URI_LEN`] (forced by 16-bit offsets in
//!   [`LazyUriRef`])
//!
//! Per-form scanners detect control chars inline during their walk — no
//! separate pre-pass.
//!
//! ## Forms parsed
//!
//! - Asterisk-form `*` — HTTP-only per RFC 9112 §3.2.4. Via [`parse`].
//! - Origin-form `/path?query#fragment`. Via [`parse`].
//! - Absolute-form `scheme:hier-part [ "?" query ] [ "#" fragment ]`, both
//!   shapes: `scheme://authority/path` and opaque `scheme:opaque-path`.
//!   Via [`parse`].
//! - Authority-form `[userinfo@]host[:port]` — HTTP CONNECT request-target
//!   per RFC 9112 §3.2.3. Via the dedicated [`parse_authority_form`]
//!   entry point, because the grammar is ambiguous with `scheme:opaque-path`
//!   and RFC 3986 picks the scheme reading.
//! - URI-reference grammar (relative refs, network-path, query-only,
//!   fragment-only). Via [`parse_uri_reference`].
//!
//! ## File layout
//!
//! - [`mod.rs`](self) — `ParserMode`, [`parse`] entry, `MAX_URI_LEN`,
//!   tiny shared helpers ([`check_pct_encoded`], [`check_utf8_sequence`])
//! - [`byte_sets`] — `[bool; 256]` lookup tables + `is_*` predicates
//! - [`scheme`] — scheme-end scanner
//! - [`path`] — single-pass walker for path / query / fragment
//! - [`authority`] — authority / host / port / userinfo parsing
//! - [`tests`](mod@tests) — large multi-file corpus

use super::lazy::{LazyAuthority, LazyUriRef};
use super::owned::OwnedUriRef;
use super::{AbsoluteUriRef, Component, ParseError, Query, Uri};

use rama_core::bytes::{ByteStr, Bytes, BytesMut};

pub(crate) mod authority;
mod path;
mod scheme;

#[cfg(test)]
mod tests;

/// Maximum input length the parser accepts.
///
/// Capped because [`LazyUriRef`] stores component offsets as `u16`. The
/// `- 1` keeps `u16::MAX` available as an internal sentinel if we ever
/// need one.
pub(in crate::uri) const MAX_URI_LEN: usize = u16::MAX as usize - 1;

/// Which parser mode is active.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum ParserMode {
    /// Browser/curl-compatible. Rejects only smuggling-class inputs.
    Graceful,
    /// RFC 3986 syntax only.
    Strict,
}

/// Engine entry point. All `Uri::parse*` methods funnel through here.
pub(super) fn parse(bytes: Bytes, mode: ParserMode) -> Result<Uri, ParseError> {
    if bytes.is_empty() {
        return Err(ParseError::Empty);
    }
    if bytes.len() > MAX_URI_LEN {
        return Err(ParseError::TooLong { len: bytes.len() });
    }

    // Asterisk-form: the whole input is the single byte `*`. HTTP-specific
    // (RFC 9112 §3.2.4); harmless for other protocols since it's just one
    // variant.
    if bytes.as_ref() == b"*" {
        return Ok(Uri::from_asterisk());
    }

    // Origin-form: starts with `/`. No scheme, no authority.
    if bytes[0] == b'/' {
        let scan = path::scan_path_query_fragment(&bytes, 0, mode)?;
        // SAFETY: `ByteStr::from_utf8_unchecked` requires valid UTF-8.
        // `scan_path_query_fragment` returned `Ok` for `bytes[0..]`, which its
        // safety-usable invariant makes valid UTF-8.
        let bytes = unsafe { ByteStr::from_utf8_unchecked(bytes) };
        return Ok(Uri::from_lazy(LazyUriRef {
            scheme: None,
            authority: None,
            path: (0, scan.path_end),
            query: scan.query,
            fragment: scan.fragment,
            bytes,
        }));
    }

    // Absolute-form: `scheme ":" hier-part [ "?" query ] [ "#" fragment ]`
    // (RFC 3986 §3). hier-part is either `//authority path-abempty` or an
    // opaque path-absolute / path-rootless (e.g. `urn:isbn:0`, `mailto:a@b`).
    if let Some(uri) = try_parse_absolute(&bytes, mode)? {
        return Ok(uri);
    }

    // Anything else (relative refs with path-noscheme, the HTTP CONNECT
    // authority-form `host:port`, etc.) is not accepted by [`parse`].
    // Use [`parse_uri_reference`] for relative refs or
    // [`parse_authority_form`] for HTTP CONNECT targets.
    Err(ParseError::InvalidComponent(Component::Scheme))
}

/// Origin-form `path [ "?" query ]` with the scheme and authority carried
/// beside it, built straight into the owned form. A fragment is dropped.
pub(super) fn parse_origin_form_parts(
    bytes: &[u8],
    scheme: Option<crate::Protocol>,
    authority: Option<crate::address::Authority>,
) -> Result<Uri, ParseError> {
    if bytes.is_empty() {
        return Err(ParseError::Empty);
    }
    if bytes.len() > MAX_URI_LEN {
        return Err(ParseError::TooLong { len: bytes.len() });
    }
    if bytes[0] != b'/' {
        return Err(ParseError::InvalidComponent(Component::Path));
    }
    let scan = path::scan_path_query_fragment(bytes, 0, ParserMode::Graceful)?;
    let slice = |(start, end): (u16, u16)| &bytes[usize::from(start)..usize::from(end)];
    Ok(Uri::from_owned(OwnedUriRef {
        scheme,
        authority,
        path: BytesMut::from(slice((0, scan.path_end))),
        query: scan.query.map(|range| Query {
            bytes: BytesMut::from(slice(range)),
        }),
        fragment: None,
    }))
}

/// Try the absolute-form (scheme-bearing) branch of RFC 3986 §3.
///
/// - `Ok(Some(uri))` when `bytes` starts with a valid scheme and the
///   rest parses.
/// - `Ok(None)` when no scheme is present (caller decides whether to
///   continue with origin-form / relative-ref handling).
/// - `Err(_)` when a scheme is present but invalid (unknown
///   [`crate::Protocol`]), or the body fails the per-component checks.
///
/// Shared by [`parse`] and [`parse_uri_reference`] so the scheme +
/// hier-part walk has a single definition.
fn try_parse_absolute(bytes: &Bytes, mode: ParserMode) -> Result<Option<Uri>, ParseError> {
    let Some(scheme_str) = scheme::find_scheme(bytes) else {
        return Ok(None);
    };
    let Ok(scheme) = crate::Protocol::try_from(scheme_str) else {
        return Err(ParseError::InvalidComponent(Component::Scheme));
    };
    let after_colon = scheme_str.len() + 1;
    let auth_scan = authority::parse_optional_authority(bytes, after_colon, mode)?;
    let path_start = auth_scan.path_start;
    let path_scan = path::scan_path_query_fragment(bytes, path_start, mode)?;
    // SAFETY: `build_uri` requires `bytes` to be valid UTF-8. It is the
    // concatenation of `bytes[..after_colon]` (`scheme_str`, a `str`, then
    // the ASCII `:` that `find_scheme` stopped at), `bytes[after_colon..path_start]`
    // (valid UTF-8 by `parse_optional_authority`'s safety-usable invariant)
    // and `bytes[path_start..]` (valid UTF-8 by `scan_path_query_fragment`'s).
    Ok(Some(unsafe {
        build_uri(
            Some(scheme),
            auth_scan.authority,
            (path_start as u16, path_scan.path_end),
            path_scan.query,
            path_scan.fragment,
            // `Bytes::clone` is one atomic refcount bump — only paid on
            // the commit path; no clone if we return None earlier.
            bytes.clone(),
        )
    }))
}

/// Locate the authority of an absolute URI before escaping its components.
///
/// Returns the byte range after `scheme://` up to the path, query or fragment.
/// Only the scheme grammar and delimiters are checked. The authority may be
/// empty or invalid. Parse the resulting URI before using it as a target.
#[must_use]
pub fn absolute_authority_range(input: &str) -> Option<core::ops::Range<usize>> {
    let bytes = input.as_bytes();
    let after_colon = scheme::find_scheme_end(bytes)? + 1;
    let (start, end) = authority::find_optional_authority(bytes, after_colon)?;
    Some(start..end)
}

/// Parse an absolute URI directly from borrowed bytes.
///
/// This is the non-retaining counterpart to [`try_parse_absolute`].
pub(super) fn parse_absolute_ref(
    bytes: &[u8],
    mode: ParserMode,
) -> Result<AbsoluteUriRef<'_>, ParseError> {
    if bytes.is_empty() {
        return Err(ParseError::Empty);
    }
    if bytes.len() > MAX_URI_LEN {
        return Err(ParseError::TooLong { len: bytes.len() });
    }

    let scheme_end = scheme::find_scheme_end(bytes)
        .filter(|&end| end <= crate::proto::MAX_SCHEME_LEN)
        .ok_or(ParseError::InvalidComponent(Component::Scheme))?;
    let after_colon = scheme_end + 1;
    let (authority_range, userinfo_range, host, port, path_start) =
        if let Some((authority_start, authority_end)) =
            authority::find_optional_authority(bytes, after_colon)
        {
            let authority = authority::scan_authority(bytes, authority_start, authority_end, mode)?;
            (
                Some((authority_start as u16, authority_end as u16)),
                authority.userinfo_range,
                authority.absolute_host(),
                authority.port,
                authority_end,
            )
        } else {
            (
                None,
                None,
                super::AbsoluteHost::None,
                crate::address::OptPort::Unset,
                after_colon,
            )
        };
    let path = path::scan_path_query_fragment(bytes, path_start, mode)?;
    let source = core::str::from_utf8(bytes).map_err(|_utf8_error| ParseError::StrictViolation)?;
    Ok(AbsoluteUriRef {
        source,
        scheme_end: scheme_end as u16,
        authority: authority_range,
        userinfo: userinfo_range,
        host,
        port,
        path: (path_start as u16, path.path_end),
        query: path.query,
        fragment: path.fragment,
    })
}

/// Parse an HTTP authority-form request-target. Used for the CONNECT
/// method (RFC 9112 §3.2.3).
///
/// Distinct entry point because [`parse`] cannot disambiguate authority-
/// form from `scheme:opaque-path` — `example.com:443` is grammatically
/// valid as both, and RFC 3986 prefers the scheme reading.
///
/// # Grammar by mode
///
/// - **Graceful** ([`Uri::parse_authority_form`](crate::uri::Uri::parse_authority_form)):
///   `[userinfo@]host[:port]`. Userinfo and bare-host (no port) are
///   accepted — the latter so callers without a port handy (e.g. HTTP
///   tooling that derives the port from the scheme) can still go
///   through this entry point. The wire writer ([`crate::uri::wire`])
///   strips userinfo before serializing, so wire RFC 9112 compliance
///   is preserved regardless.
/// - **Strict** ([`Uri::parse_authority_form_strict`](crate::uri::Uri::parse_authority_form_strict)):
///   exactly `host:port`. Userinfo and bare-host are
///   [`ParseError::StrictViolation`] — RFC 9112 §3.2.3 says
///   "The request-target consists of the host and port number of the
///   tunnel destination", no optional parts.
pub(super) fn parse_authority_form(bytes: Bytes, mode: ParserMode) -> Result<Uri, ParseError> {
    if bytes.is_empty() {
        return Err(ParseError::Empty);
    }
    if bytes.len() > MAX_URI_LEN {
        return Err(ParseError::TooLong { len: bytes.len() });
    }

    // Reject anything that obviously isn't pure authority bytes — any
    // path/query/fragment delimiter means the caller handed us the
    // wrong shape and should have used [`parse`] instead.
    if let Some(at) = bytes.iter().position(|&b| matches!(b, b'/' | b'?' | b'#')) {
        let _ = at;
        return Err(ParseError::InvalidComponent(Component::Authority));
    }

    let len = bytes.len();
    let auth = authority::parse_authority(&bytes, 0, len, mode)?;

    // RFC 9112 §3.2.3 in strict mode: CONNECT authority-form is exactly
    // `host:port`. Userinfo and bare-host (port-less) are documented as
    // graceful-only conveniences, so reject them here.
    if matches!(mode, ParserMode::Strict) {
        if auth.userinfo_range.is_some() {
            return Err(ParseError::StrictViolation);
        }
        // RFC 9112 §3.2.3 requires `host ":" port` — `Empty` and `Unset`
        // both fail the explicit-port requirement.
        if !matches!(auth.port, crate::address::OptPort::Set(_)) {
            return Err(ParseError::StrictViolation);
        }
    }

    // SAFETY: `build_uri` requires `bytes` to be valid UTF-8. `parse_authority`
    // returned `Ok` for `bytes[0..len]`, which its safety-usable invariant
    // makes valid UTF-8.
    Ok(unsafe {
        build_uri(
            None,
            Some(auth),
            // Path is empty by construction — authority-form has no path.
            (len as u16, len as u16),
            None,
            None,
            bytes,
        )
    })
}

/// Validate an HTTP request-target directly from borrowed wire bytes.
///
/// Unlike the URI constructors this function retains no component values and
/// therefore performs no allocation or reference-counted buffer cloning. The
/// accepted forms use the strict RFC 3986 grammar plus the HTTP constraints
/// that fragments and absolute-form userinfo are rejected, and CONNECT uses
/// exactly `host:port`.
#[cfg(feature = "std")]
pub(crate) fn validate_http_request_target(
    bytes: &[u8],
    authority_form: bool,
) -> Result<(), ParseError> {
    validate_http_request_target_with_mode(bytes, authority_form, ParserMode::Strict)
}

/// Validate enough request-target syntax for protocol detection.
///
/// Peeking deliberately retains Rama's graceful URI acceptance envelope so a
/// syntactically recoverable request is still routed to the HTTP parser, which
/// can then apply its configured policy and produce the protocol error.
#[cfg(feature = "std")]
pub(crate) fn validate_http_request_target_for_peek(
    bytes: &[u8],
    authority_form: bool,
) -> Result<(), ParseError> {
    validate_http_request_target_with_mode(bytes, authority_form, ParserMode::Graceful)
}

#[cfg(feature = "std")]
fn validate_http_request_target_with_mode(
    bytes: &[u8],
    authority_form: bool,
    mode: ParserMode,
) -> Result<(), ParseError> {
    if bytes.is_empty() {
        return Err(ParseError::Empty);
    }
    if bytes.len() > MAX_URI_LEN {
        return Err(ParseError::TooLong { len: bytes.len() });
    }

    if authority_form {
        if bytes.iter().any(|&b| matches!(b, b'/' | b'?' | b'#')) {
            return Err(ParseError::InvalidComponent(Component::Authority));
        }
        let authority = authority::scan_authority(bytes, 0, bytes.len(), mode)?;
        if mode == ParserMode::Strict
            && (authority.userinfo_range.is_some()
                || !matches!(authority.port, crate::address::OptPort::Set(_)))
        {
            return Err(ParseError::StrictViolation);
        }
        return Ok(());
    }

    if bytes == b"*" {
        return Ok(());
    }

    if bytes[0] == b'/' {
        let scan = path::scan_path_query_fragment(bytes, 0, mode)?;
        return if scan.fragment.is_some() {
            Err(ParseError::InvalidComponent(Component::Fragment))
        } else {
            Ok(())
        };
    }

    let scheme_end = scheme::find_scheme_end(bytes)
        .filter(|&end| end <= crate::proto::MAX_SCHEME_LEN)
        .ok_or(ParseError::InvalidComponent(Component::Scheme))?;
    let after_colon = scheme_end + 1;
    let path_start = if let Some((authority_start, authority_end)) =
        authority::find_optional_authority(bytes, after_colon)
    {
        let authority = authority::scan_authority(bytes, authority_start, authority_end, mode)?;
        if mode == ParserMode::Strict && authority.userinfo_range.is_some() {
            return Err(ParseError::StrictViolation);
        }
        authority_end
    } else {
        after_colon
    };
    let scan = path::scan_path_query_fragment(bytes, path_start, mode)?;
    if scan.fragment.is_some() {
        Err(ParseError::InvalidComponent(Component::Fragment))
    } else {
        Ok(())
    }
}

/// Parse any RFC 3986 URI-reference — absolute URI or relative-ref.
///
/// Accepts everything [`parse`] accepts, plus the relative-ref grammar
/// from §4.2: empty input (same-document), `//host/...` (network-path),
/// `g/h` (path-noscheme), `?query` (query-only), `#frag` (fragment-only).
///
/// Used by [`super::Uri::resolve`] to materialise the reference operand.
pub(super) fn parse_uri_reference(bytes: Bytes, mode: ParserMode) -> Result<Uri, ParseError> {
    if bytes.len() > MAX_URI_LEN {
        return Err(ParseError::TooLong { len: bytes.len() });
    }

    // Empty input → empty same-document reference. No host means no IDN
    // possible — Lazy is always correct.
    if bytes.is_empty() {
        return Ok(Uri::from_lazy(LazyUriRef {
            scheme: None,
            authority: None,
            path: (0, 0),
            query: None,
            fragment: None,
            bytes: ByteStr::new(),
        }));
    }

    // Asterisk-form.
    if bytes.as_ref() == b"*" {
        return Ok(Uri::from_asterisk());
    }

    // Absolute-form (scheme present). Falls through to the relative-ref
    // grammar below when there's no scheme.
    if let Some(uri) = try_parse_absolute(&bytes, mode)? {
        return Ok(uri);
    }

    // Relative-ref. Per RFC 3986 §4.2, the disambiguation is:
    //   relative-part = "//" authority path-abempty
    //                 / path-absolute   (starts with `/` but not `//`)
    //                 / path-noscheme   (no `/`, no `:` in first segment)
    //                 / path-empty      (path starts with `?` / `#` / EOF)
    let auth_scan = authority::parse_optional_authority(&bytes, 0, mode)?;
    let path_start = auth_scan.path_start;
    let path_scan = path::scan_path_query_fragment(&bytes, path_start, mode)?;

    // RFC 3986 §3.3 `segment-nz-nc`: a path-noscheme reference can't have
    // `:` in its first segment — otherwise the input would parse as a
    // scheme reading. Strict mode enforces; graceful continues to accept
    // (curl/browsers do).
    if matches!(mode, ParserMode::Strict)
        && auth_scan.authority.is_none()
        && path_scan.path_end as usize > path_start
        && !bytes[path_start..].starts_with(b"/")
    {
        let first_seg_end = bytes[path_start..path_scan.path_end as usize]
            .iter()
            .position(|&b| matches!(b, b'/' | b'?' | b'#'))
            .map(|i| path_start + i)
            .unwrap_or(path_scan.path_end as usize);
        if bytes[path_start..first_seg_end].contains(&b':') {
            return Err(ParseError::StrictViolation);
        }
    }

    // SAFETY: `build_uri` requires `bytes` to be valid UTF-8. It is
    // `bytes[..path_start]` (valid UTF-8 by `parse_optional_authority`'s
    // safety-usable invariant, started at 0) followed by `bytes[path_start..]`
    // (valid UTF-8 by `scan_path_query_fragment`'s).
    Ok(unsafe {
        build_uri(
            None,
            auth_scan.authority,
            (path_start as u16, path_scan.path_end),
            path_scan.query,
            path_scan.fragment,
            bytes,
        )
    })
}

/// Assemble parsed parts into a [`Uri`]. Always emits the `Lazy` shape —
/// without parser-time canonicalization (M7 reversed: pct-encoded /
/// IDN host bytes are now preserved verbatim via
/// [`Host::Uninterpreted`](crate::address::Host::Uninterpreted)), the
/// typed view never diverges from the source buffer.
///
/// # Safety
///
/// The caller must ensure that `bytes` is valid UTF-8.
unsafe fn build_uri(
    scheme: Option<crate::Protocol>,
    authority: Option<LazyAuthority>,
    path: (u16, u16),
    query: Option<(u16, u16)>,
    fragment: Option<(u16, u16)>,
    bytes: Bytes,
) -> Uri {
    // SAFETY: `ByteStr::from_utf8_unchecked` requires valid UTF-8, which
    // `bytes` is by this fn's `# Safety` contract.
    let bytes = unsafe { ByteStr::from_utf8_unchecked(bytes) };
    Uri::from_lazy(LazyUriRef {
        scheme,
        authority,
        path,
        query,
        fragment,
        bytes,
    })
}

// --- Small shared helpers used by sibling modules --------------------------

/// Validate the UTF-8 sequence starting at `bytes[i]`. Caller has verified
/// `bytes[i] >= 0x80`; anything else is single-byte ASCII and bypasses
/// this function. Returns the sequence length on success (2, 3, or 4) or
/// the offset of the first invalid byte on failure.
///
/// Full well-formed-UTF-8 validation (RFC 3629 §4, Unicode 13 Table 3-7):
/// rejects overlong encodings, surrogate code points (U+D800..=U+DFFF),
/// and code points beyond U+10FFFF. The four lead bytes with a *tighter*
/// first-continuation-byte range — `E0` (overlong 3), `ED` (surrogates),
/// `F0` (overlong 4), `F4` (>U+10FFFF) — are special-cased; the rest use
/// the canonical `0x80..=0xBF` continuation range.
///
/// Perf notes:
/// - `#[inline]` so the per-byte branch in the caller's loop folds in.
/// - Slice the sequence once via `bytes.get(i..i+len)` so the inner
///   continuation walk skips per-byte bounds checks.
/// - Continuation-byte test is the bit-mask form `(b & 0xC0) == 0x80`,
///   one op instead of two range compares.
/// - All-ASCII inputs never enter this function — that fast path pays
///   nothing.
///
/// # Safety-usable invariant
///
/// On `Ok(len)`, `bytes[i..i + len]` is in bounds and is one well-formed
/// UTF-8 sequence.
#[inline]
pub(super) fn check_utf8_sequence(bytes: &[u8], i: usize) -> Result<usize, ParseError> {
    let b1 = bytes[i];
    let len: usize = match b1 {
        0xC2..=0xDF => 2,
        0xE0..=0xEF => 3,
        0xF0..=0xF4 => 4,
        _ => return Err(ParseError::NonUtf8 { at: i }),
    };
    let Some(seq) = bytes.get(i..i + len) else {
        return Err(ParseError::NonUtf8 { at: i });
    };
    // First continuation byte: tighter range for the four edge-case
    // leads, canonical bit-mask for the rest.
    let b2 = seq[1];
    let b2_ok = match b1 {
        0xE0 => (0xA0..=0xBF).contains(&b2),
        0xED => (0x80..=0x9F).contains(&b2),
        0xF0 => (0x90..=0xBF).contains(&b2),
        0xF4 => (0x80..=0x8F).contains(&b2),
        _ => (b2 & 0xC0) == 0x80,
    };
    if !b2_ok {
        return Err(ParseError::NonUtf8 { at: i + 1 });
    }
    // Remaining continuation bytes — slice-iter so LLVM doesn't emit
    // per-iteration bounds checks (the slice length is known).
    for (k, &b) in seq[2..].iter().enumerate() {
        if (b & 0xC0) != 0x80 {
            return Err(ParseError::NonUtf8 { at: i + 2 + k });
        }
    }
    Ok(len)
}

/// Verifies a `%XX` percent-escape at `i`. Caller has confirmed
/// `bytes[i] == b'%'`.
pub(super) fn check_pct_encoded(bytes: &[u8], i: usize) -> Result<(), ParseError> {
    let h1 = bytes.get(i + 1).copied();
    let h2 = bytes.get(i + 2).copied();
    match (h1, h2) {
        (Some(a), Some(b)) if a.is_ascii_hexdigit() && b.is_ascii_hexdigit() => Ok(()),
        _ => Err(ParseError::InvalidPercentEncoding { at: i }),
    }
}
