use core::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use rama_core::error::BoxErrorExt as _;
use rama_core::error::{BoxError, ErrorContext};

pub(crate) fn split_port_from_str(s: &str) -> Result<(&str, u16), BoxError> {
    let (host, port) = s
        .rsplit_once(':')
        .ok_or_else(|| BoxError::from_static_str("missing port"))?;
    let port = parse_port_bytes(port.as_bytes())
        .ok_or_else(|| BoxError::from_static_str("parse port as u16"))?;
    Ok((host, port))
}

/// An [`Ipv4Addr`] from its dotted-decimal text, in one pass: accepts exactly
/// what its `FromStr` accepts (four octets, at most three digits each and no
/// leading zero).
pub(crate) fn parse_ipv4_bytes(bytes: &[u8]) -> Option<Ipv4Addr> {
    let mut octets = [0u8; 4];
    let mut i = 0;
    for (n, octet) in octets.iter_mut().enumerate() {
        if n > 0 {
            if bytes.get(i) != Some(&b'.') {
                return None;
            }
            i += 1;
        }
        let start = i;
        let mut value = 0u16;
        while i - start < 3
            && let Some(&b) = bytes.get(i)
            && b.is_ascii_digit()
        {
            value = value * 10 + u16::from(b - b'0');
            i += 1;
        }
        let digits = i - start;
        if digits == 0 || (digits > 1 && bytes[start] == b'0') {
            return None;
        }
        *octet = u8::try_from(value).ok()?;
    }
    (i == bytes.len()).then_some(Ipv4Addr::from(octets))
}

pub(crate) fn try_to_parse_str_to_ip(value: &str) -> Option<IpAddr> {
    if value.starts_with('[') || value.ends_with(']') {
        let value = value
            .strip_prefix('[')
            .and_then(|value| value.strip_suffix(']'))?;
        // Reject zone identifiers (RFC 6874) — `Ipv6Addr::parse` will fail
        // on `%25en0`-style content anyway, but `ipv6_bracket_has_zone`
        // makes the rejection explicit and consistent with the URI
        // parser's typed error.
        if ipv6_bracket_has_zone(value.as_bytes()) {
            return None;
        }
        Some(IpAddr::V6(value.parse::<Ipv6Addr>().ok()?))
    } else {
        value.parse::<IpAddr>().ok()
    }
}

// --- Shared byte-scanning helpers ----------------------------------------
//
// Used by both `Authority::try_from` (eager, BoxError-typed) and
// `uri::parser` (lazy, typed `ParseError`). Each helper does only byte
// inspection — no allocation, no opinions about error type. Callers
// translate result to their preferred error.

/// Returns the byte index of the **last** `@` in `bytes`, treating it as
/// the userinfo / host boundary. The "last `@`" convention matches curl,
/// browsers, and the Rust `url` crate — `user@name:pass@host:80` parses
/// as userinfo=`user@name:pass`, host=`host`, port=80.
///
/// (Strict RFC 3986 §3.2.1 disallows raw `@` inside userinfo, so a
/// strict-mode validator should additionally reject inputs where the
/// userinfo byte slice still contains `@` after the split. The grammar
/// requires it to be percent-encoded as `%40`.)
#[inline]
pub(crate) fn find_userinfo_split(bytes: &[u8]) -> Option<usize> {
    bytes.iter().rposition(|&b| b == b'@')
}

/// Returns `true` if the bytes between IPv6 brackets contain a `%`,
/// which indicates a zone identifier (RFC 6874 `%25en0` wire encoding).
/// We don't currently support zone IDs in either parser — `core::net::Ipv6Addr`
/// has no field for them.
#[inline]
pub(crate) fn ipv6_bracket_has_zone(inside_brackets: &[u8]) -> bool {
    inside_brackets.contains(&b'%')
}

/// Parse `bytes` as a decimal `u16` (port). Returns `None` if `bytes` is
/// empty, contains non-ASCII, isn't all digits, or overflows. Callers
/// map `None` to their preferred error type.
#[inline]
pub(crate) fn parse_port_bytes(bytes: &[u8]) -> Option<u16> {
    if bytes.is_empty() {
        return None;
    }
    bytes.iter().try_fold(0_u16, |port, &byte| {
        let digit = byte.wrapping_sub(b'0');
        if digit > 9 {
            return None;
        }
        port.checked_mul(10)?.checked_add(u16::from(digit))
    })
}

/// Parse an IPv6 host that may be bracketed and may have a trailing port,
/// out of `s`, where `last_colon` is the byte index of the rightmost `:` in
/// `s`. The caller is expected to have already verified that the substring
/// `s[..last_colon]` contains at least one `:` (so this looks IPv6-shaped).
///
/// Returns `(addr, Set(port))` for `[ipv6]:port`, `(addr, Empty)` for
/// `[ipv6]:` (RFC 3986 §3.2.3 empty port), or `(addr, Unset)` when the
/// input is a bare bracket-less `ipv6` whose final colon was actually
/// part of the address.
///
/// # Errors
///
/// Returns a contextual error when the bracket-form is partial (only `[`
/// or only `]`), when the address itself fails to parse, or when the
/// port substring is non-empty but not a valid `u16`.
pub(crate) fn parse_bracketed_ipv6_with_port(
    s: &str,
    last_colon: usize,
) -> Result<(Ipv6Addr, crate::address::OptPort), BoxError> {
    use crate::address::OptPort;

    let first_part = &s[..last_colon];
    debug_assert!(
        first_part.contains(':'),
        "parse_bracketed_ipv6_with_port: caller must check ':' in s[..last_colon]"
    );

    if first_part.starts_with('[') || first_part.ends_with(']') {
        // [ipv6]:port — strip brackets, parse, then parse port.
        let value = first_part
            .strip_prefix('[')
            .and_then(|value| value.strip_suffix(']'))
            .context("strip brackets from ipv6 host w/ trailing port")?;
        // RFC 6874 zone identifiers (wire-encoded as `%25en0`) are not
        // currently supported — they require an `Ipv6+zone` host shape
        // we haven't built. Reject with a clear message rather than
        // letting `Ipv6Addr::parse` fail opaquely on the `%`.
        if ipv6_bracket_has_zone(value.as_bytes()) {
            return Err(BoxError::from_static_str(
                "ipv6 zone identifiers (RFC 6874) are not supported",
            ));
        }
        let addr = value
            .parse::<Ipv6Addr>()
            .context("parse ipv6 host inside brackets")?;
        let port_bytes = &s.as_bytes()[last_colon + 1..];
        let port = if port_bytes.is_empty() {
            OptPort::Empty
        } else {
            OptPort::Set(parse_port_bytes(port_bytes).context("parse port string as u16")?)
        };
        Ok((addr, port))
    } else {
        // No brackets — the whole `s` is a bare ipv6; `last_colon` was part of
        // the address itself, not a port separator.
        let addr = s
            .parse::<Ipv6Addr>()
            .context("parse bare ipv6 host w/o trailing port")?;
        Ok((addr, OptPort::Unset))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ipv4_parser_accepts_exactly_what_std_accepts() {
        fn check(text: &[u8]) {
            let std = core::str::from_utf8(text)
                .ok()
                .and_then(|text| text.parse::<Ipv4Addr>().ok());
            assert_eq!(
                parse_ipv4_bytes(text),
                std,
                "{:?}",
                String::from_utf8_lossy(text)
            );
        }

        // every string up to six bytes over digits, dots and a stray byte
        const ALPHABET: &[u8] = b"0125.9a";
        let mut text = Vec::new();
        for len in 0..=6u32 {
            for mut n in 0..ALPHABET.len().pow(len) {
                text.clear();
                for _ in 0..len {
                    text.push(ALPHABET[n % ALPHABET.len()]);
                    n /= ALPHABET.len();
                }
                check(&text);
            }
        }
        for text in [
            "0.0.0.0",
            "127.0.0.1",
            "255.255.255.255",
            "256.0.0.0",
            "1.2.3.256",
            "01.2.3.4",
            "1.2.3.04",
            "1.2.3.00",
            "1234.1.1.1",
            "1.2.3.4.",
            ".1.2.3.4",
            "1.2.3.4.5",
            "1..2.3",
            " 1.2.3.4",
            "1.2.3.4 ",
            "+1.2.3.4",
            "1.2.3.4:80",
            "999.999.999.999",
            "1.2.3.4\u{0}",
            "١.٢.٣.٤",
        ] {
            check(text.as_bytes());
        }
    }

    #[test]
    fn port_parser_accepts_only_ascii_decimal_digits() {
        assert_eq!(parse_port_bytes(b"0"), Some(0));
        assert_eq!(parse_port_bytes(b"65535"), Some(u16::MAX));
        for invalid in [
            b"".as_slice(),
            b"+1".as_slice(),
            b"-1".as_slice(),
            b" 1".as_slice(),
            b"65536".as_slice(),
            b"\xff".as_slice(),
        ] {
            assert_eq!(parse_port_bytes(invalid), None);
        }
    }

    #[test]
    fn parse_bracketed_v6_with_port() {
        use crate::address::OptPort;

        let s = "[2001:db8::1]:443";
        let last_colon = s.rfind(':').unwrap();
        let (addr, port) = parse_bracketed_ipv6_with_port(s, last_colon).unwrap();
        assert_eq!(addr, "2001:db8::1".parse::<Ipv6Addr>().unwrap());
        assert_eq!(port, OptPort::Set(443));
    }

    #[test]
    fn parse_bracketed_v6_empty_port() {
        use crate::address::OptPort;

        let s = "[2001:db8::1]:";
        let last_colon = s.rfind(':').unwrap();
        let (addr, port) = parse_bracketed_ipv6_with_port(s, last_colon).unwrap();
        assert_eq!(addr, "2001:db8::1".parse::<Ipv6Addr>().unwrap());
        assert_eq!(port, OptPort::Empty);
    }

    #[test]
    fn parse_bare_v6_no_port() {
        use crate::address::OptPort;

        let s = "2001:db8::1";
        let last_colon = s.rfind(':').unwrap();
        let (addr, port) = parse_bracketed_ipv6_with_port(s, last_colon).unwrap();
        assert_eq!(addr, "2001:db8::1".parse::<Ipv6Addr>().unwrap());
        assert_eq!(port, OptPort::Unset);
    }

    #[test]
    fn parse_bare_v6_loopback() {
        use crate::address::OptPort;

        let s = "::1";
        let last_colon = s.rfind(':').unwrap();
        let (addr, port) = parse_bracketed_ipv6_with_port(s, last_colon).unwrap();
        assert_eq!(addr, Ipv6Addr::LOCALHOST);
        assert_eq!(port, OptPort::Unset);
    }

    #[test]
    fn rejects_half_bracket() {
        let s = "[2001:db8::1:443";
        let last_colon = s.rfind(':').unwrap();
        parse_bracketed_ipv6_with_port(s, last_colon).unwrap_err();

        let s = "2001:db8::1]:443";
        let last_colon = s.rfind(':').unwrap();
        parse_bracketed_ipv6_with_port(s, last_colon).unwrap_err();
    }

    #[test]
    fn rejects_bad_port() {
        let s = "[::1]:notaport";
        let last_colon = s.rfind(':').unwrap();
        parse_bracketed_ipv6_with_port(s, last_colon).unwrap_err();
    }

    #[test]
    fn rejects_bad_address_inside_brackets() {
        let s = "[zz::1]:443";
        let last_colon = s.rfind(':').unwrap();
        parse_bracketed_ipv6_with_port(s, last_colon).unwrap_err();
    }
}
