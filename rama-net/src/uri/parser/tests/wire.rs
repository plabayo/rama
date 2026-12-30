//! HTTP wire-form writers on [`Uri`].

use super::parse_graceful;
use crate::{
    Protocol,
    address::OptPort,
    uri::{PathRef, QueryRef, Uri, WireError},
};

fn buf() -> Vec<u8> {
    Vec::new()
}

fn write_origin(uri: &Uri) -> Result<String, WireError> {
    let mut b = buf();
    uri.write_http_origin_form(&mut b)?;
    Ok(String::from_utf8(b).unwrap())
}

fn write_absolute(uri: &Uri) -> Result<String, WireError> {
    let mut b = buf();
    uri.write_http_absolute_form(&mut b)?;
    Ok(String::from_utf8(b).unwrap())
}

fn write_absolute_with_overrides(
    uri: &Uri,
    scheme: &Protocol,
    port: OptPort,
) -> Result<String, WireError> {
    let mut output = String::new();
    uri.write_absolute_form_with_overrides(scheme, port, &mut output)?;
    Ok(output)
}

fn write_authority(uri: &Uri) -> Result<String, WireError> {
    let mut b = buf();
    uri.write_http_authority_form(&mut b)?;
    Ok(String::from_utf8(b).unwrap())
}

fn write_h2_path(uri: &Uri) -> String {
    let mut b = buf();
    uri.write_h2_path(&mut b);
    String::from_utf8(b).unwrap()
}

fn write_h2_authority(uri: &Uri) -> Result<String, WireError> {
    let mut b = buf();
    uri.write_h2_authority(&mut b)?;
    Ok(String::from_utf8(b).unwrap())
}

fn write_h2_scheme(uri: &Uri) -> Result<String, WireError> {
    let mut b = buf();
    uri.write_h2_scheme(&mut b)?;
    Ok(String::from_utf8(b).unwrap())
}

// ----------------------------------------------------------------------
// write_http_origin_form
// ----------------------------------------------------------------------

#[test]
fn origin_form_origin_uri() {
    let uri: Uri = parse_graceful("/foo?bar=1").unwrap();
    assert_eq!(write_origin(&uri).unwrap(), "/foo?bar=1");
}

#[test]
fn origin_form_strips_scheme_authority_and_fragment() {
    let uri: Uri = parse_graceful("https://user:pw@example.com:8080/p?q=1#frag").unwrap();
    assert_eq!(write_origin(&uri).unwrap(), "/p?q=1");
}

#[test]
fn origin_form_empty_path_normalises_to_slash() {
    let uri: Uri = parse_graceful("https://example.com").unwrap();
    assert_eq!(write_origin(&uri).unwrap(), "/");
}

#[test]
fn origin_form_no_query_no_question_mark() {
    let uri: Uri = parse_graceful("/foo").unwrap();
    assert_eq!(write_origin(&uri).unwrap(), "/foo");
}

#[test]
fn origin_form_asterisk_errors() {
    let uri: Uri = parse_graceful("*").unwrap();
    assert_eq!(write_origin(&uri), Err(WireError::AsteriskMismatch));
}

#[test]
fn origin_form_encodes_owned_raw_query_component_text() {
    let mut uri: Uri = parse_graceful("/p").unwrap();
    uri.set_query(QueryRef::from_raw_str("a=1\r\nInjected: yes #frag").into_owned());

    assert_eq!(
        write_origin(&uri).unwrap(),
        "/p?a=1%0D%0AInjected:%20yes%20%23frag",
    );
}

#[test]
fn origin_form_direct_writers_preserve_valid_pct_and_escape_raw_text() {
    let mut uri: Uri = parse_graceful("/old").unwrap();
    uri.set_path(PathRef::from_raw_str("/raw space/%2F/%zz/%A"));
    uri.set_query(QueryRef::from_raw_str("q=%2F&bad=%zz&tail=%A").into_owned());

    assert_eq!(
        write_origin(&uri).unwrap(),
        "/raw%20space/%2F/%25zz/%25A?q=%2F&bad=%25zz&tail=%25A",
    );
}

// ----------------------------------------------------------------------
// write_http_absolute_form
// ----------------------------------------------------------------------

#[test]
fn wire_userinfo_encodes_only_invalid_bytes() {
    for (raw, encoded) in [
        ("john doe", "john%20doe"),
        ("jöhn:pä ss", "j%C3%B6hn:p%C3%A4%20ss"),
        ("user@company", "user%40company"),
        ("a%20b%2f+tag", "a%20b%2f+tag"),
        ("100%", "100%25"),
        ("%2", "%252"),
        ("%ZZ", "%25ZZ"),
        ("", ""),
    ] {
        let input = format!("ftp://{raw}@[::1]:2121/f?q=1#frag");
        let uri = Uri::parse(input.as_str()).unwrap();
        let authority = format!("{encoded}@[::1]:2121");
        let expected = format!("ftp://{authority}/f?q=1");
        let absolute = write_absolute(&uri).unwrap();
        assert_eq!(absolute, expected);
        let strict = Uri::parse_strict(absolute.as_str()).unwrap();
        assert_eq!(write_absolute(&strict).unwrap(), absolute);
        assert_eq!(write_h2_authority(&uri).unwrap(), authority);
        let mut target = buf();
        uri.write_http_absolute_form_with_default_scheme(&Protocol::HTTP, &mut target)
            .unwrap();
        assert_eq!(target, expected.as_bytes());
        assert_eq!(
            write_absolute_with_overrides(&uri, &Protocol::ICAP, OptPort::Unset).unwrap(),
            format!("icap://{encoded}@[::1]/f?q=1"),
        );
        assert_eq!(uri.to_string(), input);
    }
}

#[test]
fn wire_userinfo_tracks_the_current_authority() {
    let valid = Uri::parse_strict("ftp://a%2fb@example.com/f").unwrap();
    let raw = Uri::parse("ftp://a b@example.com/f").unwrap();
    let check = |uri: &Uri, expected: &str| {
        assert_eq!(write_h2_authority(uri).unwrap(), expected);
        assert_eq!(write_absolute(uri).unwrap(), format!("ftp://{expected}/f"));
        assert_eq!(
            write_absolute_with_overrides(uri, &Protocol::ICAP, OptPort::Unset).unwrap(),
            format!("icap://{expected}/f"),
        );
    };
    let mut uri = valid.clone();
    uri.set_user_info(raw.userinfo().unwrap().into_owned());
    check(&uri, "a%20b@example.com");
    uri.set_user_info(valid.userinfo().unwrap().into_owned());
    check(&uri, "a%2fb@example.com");
    uri.set_authority(raw.authority().unwrap().into_owned());
    check(&uri, "a%20b@example.com");
    uri.set_authority(valid.authority().unwrap().into_owned());
    check(&uri, "a%2fb@example.com");

    for (source, expected) in [(valid, "a%2fb@example.com"), (raw, "a%20b@example.com")] {
        check(&source, expected);
        let mut edited = source.clone();
        edited.set_path("f");
        check(&edited, expected);
        let resolved = source
            .resolve(&Uri::parse_reference("/f").unwrap())
            .unwrap();
        check(&resolved, expected);
        let mut rebuilt = Uri::from_authority(
            Protocol::from_static("ftp"),
            source.authority().unwrap().into_owned(),
        );
        rebuilt.set_path("f");
        check(&rebuilt, expected);
    }
}

#[test]
fn default_scheme_controls_userinfo_emission() {
    let uri = Uri::parse_reference("//a b@example.com/f").unwrap();
    for (scheme, expected) in [
        (Protocol::HTTP, "http://example.com/f"),
        (Protocol::from_static("ftp"), "ftp://a%20b@example.com/f"),
    ] {
        let mut target = buf();
        uri.write_http_absolute_form_with_default_scheme(&scheme, &mut target)
            .unwrap();
        assert_eq!(target, expected.as_bytes());
    }
}

#[test]
fn absolute_form_strips_userinfo_and_fragment() {
    let uri: Uri = parse_graceful("https://user:pw@example.com:8080/p?q=1#frag").unwrap();
    assert_eq!(
        write_absolute(&uri).unwrap(),
        "https://example.com:8080/p?q=1",
    );
}

#[test]
fn absolute_form_keeps_userinfo_outside_the_http_family() {
    for (uri, expected) in [
        ("ws://user@example.com/chat", "ws://example.com/chat"),
        ("ftp://user:pw@example.com/f", "ftp://user:pw@example.com/f"),
    ] {
        let uri: Uri = parse_graceful(uri).unwrap();
        assert_eq!(write_absolute(&uri).unwrap(), expected, "{uri}");
    }
}

#[test]
fn absolute_form_no_authority_keeps_scheme_path() {
    // Opaque URI: scheme + path, no authority.
    let uri: Uri = parse_graceful("urn:isbn:0451450523").unwrap();
    assert_eq!(write_absolute(&uri).unwrap(), "urn:isbn:0451450523");
}

#[test]
fn origin_form_and_h2_path_root_a_rootless_path() {
    for (uri, target) in [
        (
            parse_graceful("urn:isbn:0451450523").unwrap(),
            "/isbn:0451450523",
        ),
        (Uri::parse_reference("rel/path?q").unwrap(), "/rel/path?q"),
        (Uri::parse_reference("rel").unwrap(), "/rel"),
        (Uri::parse_reference("/rooted").unwrap(), "/rooted"),
    ] {
        assert_eq!(write_origin(&uri).unwrap(), target, "{uri}");
        assert_eq!(write_h2_path(&uri), target, "{uri}");
    }
}

#[test]
fn a_rootless_path_after_an_authority_is_rooted_in_every_form() {
    let uri = parse_graceful("http://example.com").unwrap().with_path("p");
    assert_eq!(write_origin(&uri).unwrap(), "/p");
    assert_eq!(write_h2_path(&uri), "/p");
    assert_eq!(write_absolute(&uri).unwrap(), "http://example.com/p");
    assert_eq!(
        write_absolute_with_overrides(&uri, &Protocol::HTTPS, OptPort::Unset).unwrap(),
        "https://example.com/p"
    );
    assert_eq!(uri.to_string(), "http://example.com/p");
    assert_eq!(uri.path_or_root(), "/p");
    assert_eq!(uri.request_target(), "/p");
    let with_query = parse_graceful("http://example.com/?q=1")
        .unwrap()
        .with_path("p");
    assert_eq!(with_query.request_target(), "/p?q=1");
    assert_eq!(Uri::parse_reference("rel").unwrap().path_or_root(), "/rel");

    let reference = Uri::parse_reference("//example.com")
        .unwrap()
        .with_path("p");
    let mut b = buf();
    reference
        .write_http_absolute_form_with_default_scheme(&Protocol::HTTP, &mut b)
        .unwrap();
    assert_eq!(String::from_utf8(b).unwrap(), "http://example.com/p");
}

#[test]
fn a_double_slash_path_without_an_authority_never_reads_as_one() {
    let uri = parse_graceful("http://good.example//evil.example/p")
        .unwrap()
        .without_authority();
    assert_eq!(write_absolute(&uri).unwrap(), "http:/.//evil.example/p");
    assert_eq!(
        write_absolute_with_overrides(&uri, &Protocol::HTTPS, OptPort::Unset).unwrap(),
        "https:/.//evil.example/p"
    );
    let shown = uri.to_string();
    assert_eq!(shown, "http:/.//evil.example/p");
    assert!(parse_graceful(&shown).unwrap().authority().is_none());
    // Origin-form and `:path` are absolute paths, which may start with `//`.
    assert_eq!(write_origin(&uri).unwrap(), "//evil.example/p");
    assert_eq!(write_h2_path(&uri), "//evil.example/p");

    let reference = Uri::parse_reference("/p")
        .unwrap()
        .with_path("//evil.example/p");
    let shown = reference.to_string();
    assert_eq!(shown, "/.//evil.example/p");
    assert!(
        Uri::parse_reference(shown.as_str())
            .unwrap()
            .authority()
            .is_none()
    );
}

#[test]
fn writers_write_nothing_on_error() {
    let asterisk = Uri::parse_http_request_target("*", false).unwrap();
    let no_scheme = Uri::parse_reference("/p").unwrap();
    let mut b = b"x".to_vec();
    for uri in [&asterisk, &no_scheme] {
        if !uri.is_asterisk() {
            assert!(uri.write_http_absolute_form(&mut b).is_err());
        } else {
            assert!(uri.write_http_origin_form(&mut b).is_err());
            assert!(uri.write_http_absolute_form(&mut b).is_err());
        }
        assert!(uri.write_http_authority_form(&mut b).is_err());
        assert!(uri.write_h2_authority(&mut b).is_err());
        assert!(uri.write_h2_scheme(&mut b).is_err());
        assert!(
            uri.write_http_absolute_form_with_default_scheme(&Protocol::HTTP, &mut b)
                .is_err()
        );
    }
    assert_eq!(b, b"x");
}

#[test]
fn absolute_form_with_default_scheme() {
    let write = |uri: &str| {
        let mut b = buf();
        Uri::parse_reference(uri)
            .unwrap()
            .write_http_absolute_form_with_default_scheme(&Protocol::HTTP, &mut b)
            .map(|()| String::from_utf8(b).unwrap())
    };
    // The URI's own scheme wins.
    assert_eq!(
        write("ws://example.com/chat").unwrap(),
        "ws://example.com/chat"
    );
    // A network-path reference takes the default scheme.
    assert_eq!(
        write("//user@example.com:8080/p?q#f").unwrap(),
        "http://example.com:8080/p?q"
    );
    assert_eq!(write("//example.com").unwrap(), "http://example.com/");
    // Without an authority absolute-form cannot name the origin.
    assert_eq!(write("/p").unwrap_err(), WireError::NoAuthority);
    assert_eq!(write("").unwrap_err(), WireError::NoAuthority);
}

#[test]
fn absolute_form_empty_path_normalises_to_slash() {
    let uri: Uri = parse_graceful("https://example.com").unwrap();
    assert_eq!(write_absolute(&uri).unwrap(), "https://example.com/");
}

#[test]
fn absolute_form_origin_uri_errors_no_scheme() {
    let uri: Uri = parse_graceful("/foo").unwrap();
    assert_eq!(write_absolute(&uri), Err(WireError::NoScheme));
}

#[test]
fn absolute_form_asterisk_errors() {
    let uri: Uri = parse_graceful("*").unwrap();
    assert_eq!(write_absolute(&uri), Err(WireError::AsteriskMismatch));
}

#[test]
fn absolute_form_encodes_owned_raw_query_component_text() {
    let mut uri: Uri = parse_graceful("https://example.com/p").unwrap();
    uri.set_query(QueryRef::from_raw_str("a=1\r\nInjected: yes #frag").into_owned());

    assert_eq!(
        write_absolute(&uri).unwrap(),
        "https://example.com/p?a=1%0D%0AInjected:%20yes%20%23frag",
    );
}

#[test]
fn absolute_form_overrides_scheme_and_port_without_rebuilding_uri() {
    let uri: Uri = parse_graceful("icaps://user:pw@example.com/service?q=1#fragment").unwrap();

    assert_eq!(
        write_absolute_with_overrides(
            &uri,
            &Protocol::ICAP,
            OptPort::Set(Protocol::ICAPS_DEFAULT_PORT),
        )
        .unwrap(),
        "icap://user:pw@example.com:11344/service?q=1",
    );
}

#[test]
fn absolute_form_overrides_preserve_empty_paths_and_port_markers() {
    let scheme = Protocol::from_static("bar");
    for (input, port, expected) in [
        ("foo:", OptPort::Unset, "bar:"),
        ("foo:?q", OptPort::Unset, "bar:?q"),
        ("foo://example.com", OptPort::Unset, "bar://example.com"),
        ("foo://example.com", OptPort::Empty, "bar://example.com:"),
    ] {
        let uri: Uri = parse_graceful(input).unwrap();
        assert_eq!(
            write_absolute_with_overrides(&uri, &scheme, port).unwrap(),
            expected,
        );
    }
}

#[test]
fn absolute_form_override_reports_userinfo_writer_failure() {
    struct RejectOutput;

    impl core::fmt::Write for RejectOutput {
        fn write_str(&mut self, value: &str) -> core::fmt::Result {
            if value.contains('%') {
                Err(core::fmt::Error)
            } else {
                Ok(())
            }
        }
    }

    let uri: Uri = parse_graceful("icaps://a b@example.com/service").unwrap();
    assert_eq!(
        uri.write_absolute_form_with_overrides(
            &Protocol::ICAP,
            OptPort::Set(Protocol::ICAPS_DEFAULT_PORT),
            &mut RejectOutput,
        ),
        Err(WireError::Output),
    );
}

// ----------------------------------------------------------------------
// write_http_authority_form
// ----------------------------------------------------------------------

#[test]
fn authority_form_host_only() {
    let uri: Uri = parse_graceful("https://example.com/path?q=1#frag").unwrap();
    assert_eq!(write_authority(&uri).unwrap(), "example.com");
}

#[test]
fn authority_form_host_port() {
    let uri: Uri = parse_graceful("https://example.com:8080/").unwrap();
    assert_eq!(write_authority(&uri).unwrap(), "example.com:8080");
}

#[test]
fn authority_form_strips_userinfo() {
    let uri: Uri = parse_graceful("https://user:pw@example.com:443/").unwrap();
    assert_eq!(write_authority(&uri).unwrap(), "example.com:443");
}

#[test]
fn authority_form_brackets_ipv6() {
    let uri: Uri = parse_graceful("https://[::1]:8443/").unwrap();
    assert_eq!(write_authority(&uri).unwrap(), "[::1]:8443");
}

#[test]
fn authority_form_brackets_ipv6_no_port() {
    let uri: Uri = parse_graceful("https://[2001:db8::1]/").unwrap();
    assert_eq!(write_authority(&uri).unwrap(), "[2001:db8::1]");
}

#[test]
fn authority_form_no_authority_errors() {
    let uri: Uri = parse_graceful("/foo").unwrap();
    assert_eq!(write_authority(&uri), Err(WireError::NoAuthority));
}

#[test]
fn authority_form_opaque_uri_errors() {
    // mailto: has no authority — scheme + opaque-path.
    let uri: Uri = parse_graceful("mailto:user@example.com").unwrap();
    assert_eq!(write_authority(&uri), Err(WireError::NoAuthority));
}

#[test]
fn authority_form_asterisk_errors() {
    let uri: Uri = parse_graceful("*").unwrap();
    assert_eq!(write_authority(&uri), Err(WireError::AsteriskMismatch));
}

// ----------------------------------------------------------------------
// write_h2_path
// ----------------------------------------------------------------------

#[test]
fn h2_path_origin_uri() {
    let uri: Uri = parse_graceful("/foo?q=1").unwrap();
    assert_eq!(write_h2_path(&uri), "/foo?q=1");
}

#[test]
fn h2_path_absolute_uri_strips_scheme_authority_fragment() {
    let uri: Uri = parse_graceful("https://example.com/p?q=1#frag").unwrap();
    assert_eq!(write_h2_path(&uri), "/p?q=1");
}

#[test]
fn h2_path_empty_path_normalises_to_slash() {
    let uri: Uri = parse_graceful("https://example.com").unwrap();
    assert_eq!(write_h2_path(&uri), "/");
}

#[test]
fn h2_path_asterisk_writes_star() {
    // RFC 9113 §8.3.1: asterisk-form requests carry `*` in :path.
    let uri: Uri = parse_graceful("*").unwrap();
    assert_eq!(write_h2_path(&uri), "*");
}

#[test]
fn h2_path_encodes_owned_raw_query_component_text() {
    let mut uri: Uri = parse_graceful("/p").unwrap();
    uri.set_query(QueryRef::from_raw_str("a=1\r\nInjected: yes #frag").into_owned());

    assert_eq!(write_h2_path(&uri), "/p?a=1%0D%0AInjected:%20yes%20%23frag",);
}

// ----------------------------------------------------------------------
// write_h2_authority
// ----------------------------------------------------------------------

#[test]
fn h2_authority_host_port() {
    let uri: Uri = parse_graceful("https://example.com:8080/path").unwrap();
    assert_eq!(write_h2_authority(&uri).unwrap(), "example.com:8080");
}

#[test]
fn h2_authority_strips_userinfo() {
    let uri: Uri = parse_graceful("https://user:pw@example.com/").unwrap();
    assert_eq!(write_h2_authority(&uri).unwrap(), "example.com");
}

#[test]
fn h2_authority_keeps_userinfo_outside_the_http_family() {
    for (uri, expected) in [
        ("wss://user@example.com/", "example.com"),
        ("custom://user:pw@example.com/", "user:pw@example.com"),
        ("custom://@example.com/", "@example.com"),
    ] {
        let uri: Uri = parse_graceful(uri).unwrap();
        assert_eq!(write_h2_authority(&uri).unwrap(), expected, "{uri}");
    }
}

#[test]
fn h2_authority_brackets_ipv6() {
    let uri: Uri = parse_graceful("https://[::1]:8443/").unwrap();
    assert_eq!(write_h2_authority(&uri).unwrap(), "[::1]:8443");
}

#[test]
fn h2_authority_no_authority_errors() {
    let uri: Uri = parse_graceful("/foo").unwrap();
    assert_eq!(write_h2_authority(&uri), Err(WireError::NoAuthority));
}

#[test]
fn h2_authority_asterisk_errors() {
    let uri: Uri = parse_graceful("*").unwrap();
    assert_eq!(write_h2_authority(&uri), Err(WireError::AsteriskMismatch));
}

// ----------------------------------------------------------------------
// write_h2_scheme
// ----------------------------------------------------------------------

#[test]
fn h2_scheme_https() {
    let uri: Uri = parse_graceful("https://example.com/").unwrap();
    assert_eq!(write_h2_scheme(&uri).unwrap(), "https");
}

#[test]
fn h2_scheme_http() {
    let uri: Uri = parse_graceful("http://example.com/").unwrap();
    assert_eq!(write_h2_scheme(&uri).unwrap(), "http");
}

#[test]
fn h2_scheme_custom() {
    let uri: Uri = parse_graceful("ws://example.com/").unwrap();
    assert_eq!(write_h2_scheme(&uri).unwrap(), "ws");
}

#[test]
fn h2_scheme_no_scheme_errors() {
    let uri: Uri = parse_graceful("/foo").unwrap();
    assert_eq!(write_h2_scheme(&uri), Err(WireError::NoScheme));
}

#[test]
fn h2_scheme_asterisk_errors() {
    let uri: Uri = parse_graceful("*").unwrap();
    assert_eq!(write_h2_scheme(&uri), Err(WireError::AsteriskMismatch));
}

// ----------------------------------------------------------------------
// Buffer reuse — writers append, callers can build batches.
// ----------------------------------------------------------------------

#[test]
fn writers_append_not_overwrite() {
    let uri: Uri = parse_graceful("https://example.com/p").unwrap();
    let mut b = b"prefix:".to_vec();
    uri.write_http_origin_form(&mut b).unwrap();
    assert_eq!(&b[..], b"prefix:/p");
}

// ----------------------------------------------------------------------
// Host::Uninterpreted wire round-trip
//
// Bracketed IPvFuture and sub-delim reg-name hosts stay `Uninterpreted`
// through canonicalize and must round-trip through the wire writers
// byte-for-byte: the writer emits the preserved body and re-adds the
// `[...]` brackets for IP-literals.
// ----------------------------------------------------------------------

#[test]
fn authority_form_preserves_ipvfuture_brackets() {
    let uri: Uri = parse_graceful("https://[v1.fe80::a]:443/p").unwrap();
    assert_eq!(write_authority(&uri).unwrap(), "[v1.fe80::a]:443");
}

#[test]
fn authority_form_preserves_sub_delim_reg_name() {
    let uri: Uri = parse_graceful("https://tag,with,commas:8080/p").unwrap();
    assert_eq!(write_authority(&uri).unwrap(), "tag,with,commas:8080");
}

#[test]
fn h2_authority_preserves_ipvfuture_brackets() {
    let uri: Uri = parse_graceful("https://[v1.fe80::a]:443/p").unwrap();
    assert_eq!(write_h2_authority(&uri).unwrap(), "[v1.fe80::a]:443");
}

#[test]
fn h2_authority_preserves_sub_delim_reg_name() {
    let uri: Uri = parse_graceful("https://tag,with,commas:8080/p").unwrap();
    assert_eq!(write_h2_authority(&uri).unwrap(), "tag,with,commas:8080");
}

#[test]
fn h2_authority_brackets_ipv6_no_port() {
    // Sibling to `authority_form_brackets_ipv6_no_port` covering the
    // HTTP/2 :authority pseudo-header path.
    let uri: Uri = parse_graceful("https://[2001:db8::1]/").unwrap();
    assert_eq!(write_h2_authority(&uri).unwrap(), "[2001:db8::1]");
}

#[test]
fn http_authority_form_preserves_empty_port_marker() {
    // Wire fidelity: `host:` (OptPort::Empty) round-trips through the
    // HTTP/1.1 authority-form writer. Call `canonicalize()` first if
    // you want the empty marker normalized away.
    let uri: Uri = parse_graceful("https://example.com:/p").unwrap();
    assert_eq!(write_authority(&uri).unwrap(), "example.com:");
}

#[test]
fn h2_authority_preserves_empty_port_marker() {
    let uri: Uri = parse_graceful("https://example.com:/p").unwrap();
    assert_eq!(write_h2_authority(&uri).unwrap(), "example.com:");
}

#[test]
fn http_authority_form_canonicalize_drops_empty_port() {
    let uri: Uri = parse_graceful("https://example.com:/p").unwrap();
    let canonical = uri.canonicalize();
    assert_eq!(write_authority(&canonical).unwrap(), "example.com");
}

#[test]
fn absolute_form_can_preserve_a_missing_path_without_editing_the_output() {
    for (input, expected) in [
        ("http://user:pass@[::1]:8080#ignored", "http://[::1]:8080"),
        ("https://example.com/", "https://example.com/"),
        ("https://example.com?", "https://example.com/?"),
        ("https://example.com/a%2Fb?x", "https://example.com/a%2Fb?x"),
    ] {
        let uri = parse_graceful(input).unwrap();
        let mut out = b"OPTIONS ".to_vec();
        uri.write_http_absolute_form_preserving_empty_path(Some(&Protocol::HTTP), &mut out)
            .unwrap();
        assert_eq!(out, format!("OPTIONS {expected}").as_bytes());
    }
    let uri = Uri::parse_authority_form("example.com:81").unwrap();
    let mut out = buf();
    uri.write_http_absolute_form_preserving_empty_path(Some(&Protocol::HTTP), &mut out)
        .unwrap();
    assert_eq!(out, b"http://example.com:81");
}

#[test]
fn authority_boundaries_before_escaping_a_target() {
    for (input, expected) in [
        ("x+1.2-a://[::1]:80/a b", Some("[::1]:80")),
        ("http://example.test?list[]", Some("example.test")),
        ("http://name here#fragment", Some("name here")),
        ("file:///tmp", Some("")),
        ("//example.test/path", None),
        ("/next?url=https://example.test", None),
        ("1x://example.test", None),
    ] {
        let range = crate::uri::util::absolute_authority_range(input);
        assert_eq!(range.map(|range| &input[range]), expected);
    }
}
