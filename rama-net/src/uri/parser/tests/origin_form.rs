//! Origin-form `/path?query#fragment` — HTTP request-target with no scheme
//! / authority. Also covers the asterisk-form `*` since it's adjacent.

use super::{assert_origin_form, parse_graceful, parse_strict};
use crate::uri::{Component, ParseError, UriInner};
use std::assert_matches;

// ----------------------------------------------------------------------
// Asterisk-form (HTTP-only, RFC 9112 §3.2.4)
// ----------------------------------------------------------------------

#[test]
fn asterisk_only_graceful() {
    let u = parse_graceful("*").unwrap();
    assert_matches!(u.inner, UriInner::Asterisk);
}

#[test]
fn asterisk_only_strict() {
    let u = parse_strict("*").unwrap();
    assert_matches!(u.inner, UriInner::Asterisk);
}

#[test]
fn asterisk_only_matches_exactly() {
    // `*foo` is NOT asterisk-form — should NOT match.
    let r = parse_graceful("*foo");
    assert_matches!(r, Err(ParseError::InvalidComponent(Component::Scheme)));
}

// ----------------------------------------------------------------------
// Origin-form: exact-content assertions
// ----------------------------------------------------------------------

#[test]
fn path_only() {
    let u = parse_graceful("/foo").unwrap();
    assert_origin_form(&u, "/foo", None, None);
}

#[test]
fn root_only() {
    let u = parse_graceful("/").unwrap();
    assert_origin_form(&u, "/", None, None);
}

#[test]
fn multi_segment_path() {
    let u = parse_graceful("/a/b/c").unwrap();
    assert_origin_form(&u, "/a/b/c", None, None);
}

#[test]
fn path_with_query() {
    let u = parse_graceful("/foo?bar=baz").unwrap();
    assert_origin_form(&u, "/foo", Some("bar=baz"), None);
}

#[test]
fn path_with_fragment() {
    let u = parse_graceful("/foo#section").unwrap();
    assert_origin_form(&u, "/foo", None, Some("section"));
}

#[test]
fn path_with_query_and_fragment() {
    let u = parse_graceful("/foo?bar=baz#frag").unwrap();
    assert_origin_form(&u, "/foo", Some("bar=baz"), Some("frag"));
}

#[test]
fn empty_query_distinct_from_none() {
    // `/foo?` is distinct from `/foo` — Some("") vs None.
    let with = parse_graceful("/foo?").unwrap();
    assert_origin_form(&with, "/foo", Some(""), None);

    let without = parse_graceful("/foo").unwrap();
    assert_origin_form(&without, "/foo", None, None);
}

#[test]
fn empty_fragment_distinct_from_none() {
    let with = parse_graceful("/foo#").unwrap();
    assert_origin_form(&with, "/foo", None, Some(""));

    let without = parse_graceful("/foo").unwrap();
    assert_origin_form(&without, "/foo", None, None);
}

#[test]
fn empty_query_and_empty_fragment() {
    let u = parse_graceful("/foo?#").unwrap();
    assert_origin_form(&u, "/foo", Some(""), Some(""));
}

#[test]
fn only_first_question_mark_ends_path() {
    // RFC 3986 §3.4: only the first `?` ends the path; subsequent `?` are
    // valid query bytes.
    let u = parse_graceful("/foo?a=b?c=d").unwrap();
    assert_origin_form(&u, "/foo", Some("a=b?c=d"), None);
}

#[test]
fn fragment_containing_question_mark() {
    // `?` is a valid fragment byte.
    let u = parse_graceful("/foo#frag?x").unwrap();
    assert_origin_form(&u, "/foo", None, Some("frag?x"));
}

#[test]
fn hash_inside_query_starts_fragment() {
    let u = parse_graceful("/p?q#f").unwrap();
    assert_origin_form(&u, "/p", Some("q"), Some("f"));
}

// ----------------------------------------------------------------------
// Path content preserved literally (no normalization)
// ----------------------------------------------------------------------

#[test]
fn dot_segments_preserved_literally() {
    // `/.`, `/..`, `/a/./b`, `/a/../b` etc. are *bytes*, not directives.
    // Normalization is a separate opt-in op (lands M5/M6); the parser
    // must preserve the wire bytes verbatim.
    for s in ["/.", "/..", "/a/./b", "/a/../b", "/./", "/../"] {
        let u = parse_graceful(s).unwrap();
        assert_origin_form(&u, s, None, None);
    }
}

#[test]
fn empty_segments_preserved() {
    // `/foo//bar` — empty segment between `foo` and `bar`. RFC 3986 path
    // grammar allows empty segments. Parser must not collapse them.
    let u = parse_graceful("/foo//bar").unwrap();
    assert_origin_form(&u, "/foo//bar", None, None);
}

#[test]
fn trailing_slash_preserved() {
    let u = parse_graceful("/foo/").unwrap();
    assert_origin_form(&u, "/foo/", None, None);
}

#[test]
fn delimiters_split_the_same_with_and_without_non_ascii_bytes() {
    for (path, query, fragment) in [
        ("/a", None, None),
        ("/a", Some(""), None),
        ("/a", None, Some("")),
        ("/a", Some("b=c"), Some("d")),
        ("/a", Some("b?c"), Some("d?e#f")),
        ("/a", None, Some("b?c")),
        ("/", Some("?"), Some("#")),
    ] {
        for extra in ["", "é"] {
            let path = format!("{path}{extra}");
            let query = query.map(|q| format!("{q}{extra}"));
            let fragment = fragment.map(|f| format!("{f}{extra}"));
            let mut input = path.clone();
            if let Some(q) = &query {
                input.push('?');
                input.push_str(q);
            }
            if let Some(f) = &fragment {
                input.push('#');
                input.push_str(f);
            }
            let u = parse_graceful(&input).unwrap();
            assert_origin_form(&u, &path, query.as_deref(), fragment.as_deref());
        }
    }
}

#[test]
fn control_bytes_are_reported_where_they_are() {
    for at in 1..8 {
        let mut input = *b"/ab?c#de";
        input[at] = 0x7F;
        assert_matches!(
            super::parse_graceful_bytes(&input),
            Err(ParseError::ControlCharInUri { at: found, byte: 0x7F }) if found == at,
        );
    }
}

// ----------------------------------------------------------------------
// Origin-form parts (HTTP/2 and HTTP/3 pseudo-headers)
// ----------------------------------------------------------------------

fn example_authority() -> crate::address::Authority {
    crate::address::Authority::try_from("example.com:8443").unwrap()
}

#[test]
fn origin_form_parts_match_parse_then_graft() {
    for target in ["/", "/a/b?x=1&y", "/a?", "/caf%C3%A9/é?q=ü"] {
        let built = crate::uri::Uri::from_origin_form_parts(
            target,
            Some(crate::Protocol::HTTPS),
            Some(example_authority()),
        )
        .unwrap();
        let grafted = parse_graceful(target)
            .unwrap()
            .with_authority(example_authority())
            .with_scheme(crate::Protocol::HTTPS);
        assert_eq!(built, grafted, "{target}");
        assert_eq!(built.to_string(), grafted.to_string(), "{target}");
    }
}

#[test]
fn origin_form_parts_drop_the_fragment_and_keep_an_empty_query() {
    let uri = crate::uri::Uri::from_origin_form_parts("/p?#frag", None, None).unwrap();
    assert_eq!(uri.to_string(), "/p?");
    assert!(uri.fragment().is_none());
}

#[test]
fn origin_form_parts_refuse_other_forms() {
    for target in ["", "https://evil/x", "*", "x/y", "example.com:443"] {
        assert!(
            crate::uri::Uri::from_origin_form_parts(target, None, None).is_err(),
            "{target:?}"
        );
    }
    assert_matches!(
        crate::uri::Uri::from_origin_form_parts("/a\u{1}", None, None),
        Err(ParseError::ControlCharInUri { .. })
    );
}

#[test]
fn origin_form_parts_keep_a_network_path_as_path() {
    // `//host/x` in `:path` is a path, never an authority.
    let uri = crate::uri::Uri::from_origin_form_parts("//evil/x", None, None).unwrap();
    assert!(uri.authority().is_none());
    assert_eq!(uri.path_or_root(), "//evil/x");
}

#[test]
fn default_is_the_root_path() {
    let uri = crate::uri::Uri::default();
    assert_eq!(uri, parse_graceful("/").unwrap());
    assert_eq!(uri.to_string(), "/");
    let mut changed = uri.clone();
    changed.set_path("/x");
    assert_eq!(changed.to_string(), "/x");
    assert_eq!(uri.to_string(), "/");
}
