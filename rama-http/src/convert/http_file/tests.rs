use super::*;
use crate::{Request, header};
use quickcheck_macros::quickcheck;

#[test]
fn borrowed_collection() {
    let source = concat!(
        "\u{feff}@base = https://example.org\r\n### Get it\r\n",
        "// @name first\r\n# @custom foo\r\n{{base}}\r\n /a\r\n?x=1\r\n&y=2\r\n",
        "X-A: one\r\nX-A: two\r\n#### Upload\r\nPOST {{base}} HTTP/2\r\n\r\n# body\r\nnext\r\n",
    );

    let file = HttpFile::parse(source).unwrap();
    assert_eq!(file.source(), Some(source));
    let get = file.named("first").unwrap();
    assert_eq!(get.line, 5);
    assert_eq!(get.title, Some("Get it"));
    assert!(get.has_directive("custom"));
    assert_eq!(get.method, "GET");
    let r = file.resolve(get, |_| None).unwrap();
    assert_eq!(r.uri().as_str(), "https://example.org/a?x=1&y=2");
    assert_eq!(r.headers().ordered_iter().count(), 2);
    let post = file.named("Upload").unwrap();
    assert_eq!(post.version, Some(Version::HTTP_2));
    assert!(matches!(post.target, Cow::Borrowed(_)));
    assert!(matches!(
        file.resolve(post, |_| None).unwrap().body(),
        Payload::Inline(Cow::Borrowed("# body\r\nnext"))
    ));
}

#[test]
fn resolution() {
    let file = HttpFile::parse(concat!(
        "@domain = example.org\n@base=https://{{domain}}\nPOST {{base}} HTTP/1.1\n",
        "X: {{key}}\nContent-Length: 42\n\n< ./{{key}}"
    ))
    .unwrap();

    let req = &file.requests()[0];
    file.resolve(req, |_| None).unwrap_err();
    let resolved = file
        .resolve(req, |k| match k {
            "key" => Some("hello".into()),
            "domain" => Some("example.com".into()),
            _ => None,
        })
        .unwrap();
    assert_eq!(
        resolved.body(),
        &Payload::External(Cow::Borrowed("./hello"))
    );
    assert!(!resolved.headers().contains_key(header::CONTENT_LENGTH));
    assert!(resolved.uri().as_str().starts_with("https://example.com"));
    file.resolve(req, |k| (k == "key").then(|| "x\r\ninjected: yes".into()))
        .unwrap_err();
}

#[test]
fn limits_and_diagnostics() {
    for s in [
        "@x={{x}}\nGET https://x/{{x}}",
        "GET https://x/{{",
        "GET https://x/{{}}",
        "GET https://x\n\n< a\n< b",
    ] {
        let f = HttpFile::parse(s).unwrap();
        f.resolve(&f.requests()[0], |_| None).unwrap_err();
    }

    for s in [
        "@invalid",
        "< {%\n x",
        "/* broken",
        "GET https://x HTTP/4",
        "GET https://x\nBad header: x",
        "> invalid",
    ] {
        HttpFile::parse(s).unwrap_err();
    }
    assert_eq!(HttpFile::parse("\nGET https://x\nbad").unwrap_err().line, 3);
    let l = Limits {
        requests: 1,
        headers: 1,
        variables: 1,
        bytes: 64,
        substitutions: 1,
        expanded_bytes: 4,
    };

    for s in [
        "GET https://x\n###\nGET https://x",
        "GET https://x\nA: 1\nB: 2",
        "@a=1\n@b=2",
        &"a".repeat(65),
    ] {
        HttpFile::parse_with_limits(s, l).unwrap_err();
    }

    for s in ["GET https://x\n\n{{a}}{{a}}", "GET https://x\n\n{{a}}....."] {
        let f = HttpFile::parse_with_limits(s, l).unwrap();
        f.resolve(&f.requests()[0], |_| Some("a".into()))
            .unwrap_err();
    }
    HttpFile::parse("### a\nGET https://x\n### a\nGET https://x")
        .unwrap()
        .named("a")
        .unwrap_err();
}

#[test]
fn generated_values() {
    for key in ["$uuid", "$guid", "$random.uuid"] {
        uuid::Uuid::parse_str(&dynamic_variable(key).unwrap()).unwrap();
    }
    dynamic_variable("$datetime")
        .unwrap()
        .parse::<jiff::Timestamp>()
        .unwrap();
    dynamic_variable("$timestamp")
        .unwrap()
        .parse::<u64>()
        .unwrap();
    assert_eq!(dynamic_variable("$randomInt 1 2").as_deref(), Some("1"));

    for key in ["$randomInt 2 2", "$randomInt 1 2 3", "$processEnv HOME"] {
        assert!(dynamic_variable(key).is_none())
    }
}

#[test]
fn export_policy() {
    let (parts, _) = Request::builder()
        .uri("https://example.org/")
        .header("Authorization", "secret")
        .header("Cookie", "secret")
        .header("Content-Length", "99")
        .header("Proxy-Authorization", "proxy-secret")
        .body(())
        .unwrap()
        .into_parts();
    let mut enc = Encoder::new(Vec::new());

    for bytes in [
        &b"\xff"[..],
        b"###\nGET https://example.org",
        b"{{x}}",
        b"< ./file",
        b"body\n",
        b"> {%",
        b"x\0",
    ] {
        enc.write_request(&parts, bytes).unwrap_err();
    }
    enc.write_external(&parts, "a\n###").unwrap_err();
    enc.write_request(&parts, b"hello").unwrap();
    enc.write_external(&parts, "./payloads/01.bin").unwrap();
    let s = String::from_utf8(enc.into_inner()).unwrap();
    assert!(!s.contains("secret") && !s.contains("99"));
    let f = HttpFile::parse(&s).unwrap();
    assert_eq!(f.requests()[0].body, "hello");
    assert_eq!(f.requests()[1].body, "< ./payloads/01.bin");
    let mut enc = Encoder::new(Vec::new()).with_sensitive_headers(true);
    enc.write_request(&parts, b"").unwrap();
    let s = String::from_utf8(enc.into_inner()).unwrap();
    assert!(s.contains("secret") && !s.contains("proxy-secret"));
}

#[quickcheck]
fn literal_round_trip(s: String) -> bool {
    literal_round_trip_inner(s)
}

fn literal_round_trip_inner(input: impl AsRef<str>) -> bool {
    let s = input.as_ref();
    _ = HttpFile::parse(s);

    if !inline_safe(s.as_bytes()) {
        return true;
    }
    let (parts, _) = Request::builder()
        .method("POST")
        .uri("https://example.org/")
        .body(())
        .unwrap()
        .into_parts();
    let mut enc = Encoder::new(Vec::new());
    enc.write_request(&parts, s.as_bytes()).unwrap();
    let output = String::from_utf8(enc.into_inner()).unwrap();
    let f = HttpFile::parse(&output).unwrap();
    f.requests().len() == 1 && f.requests()[0].body == s
}

#[test]
fn layout_and_response_sections() {
    for newline in ["\n", "\r\n"] {
        for tail in ["", "\n", "\n\n###\nGET https://x"] {
            let s = format!("POST https://x\n\n\n<\t./data.json\n{tail}").replace('\n', newline);
            let f = HttpFile::parse(&s).unwrap();
            assert_eq!(
                f.resolve(&f.requests()[0], |_| None).unwrap().body(),
                &Payload::External(Cow::Borrowed("./data.json"))
            );
        }
    }

    for handler in ["> {% script %}", "> test.js", ">>! out", "<> expected"] {
        let s = format!("POST https://x\n\n<a\n x=\"b\"\n>\n</a>\n\n{handler}\n###");
        let f = HttpFile::parse(&s).unwrap();
        let r = &f.requests()[0];
        assert_eq!(r.response.unwrap().trim(), handler);
        f.resolve(r, |_| None).unwrap_err();
        assert_eq!(r.body, "<a\n x=\"b\"\n>\n</a>");
        assert!(inline_safe(r.body.as_bytes()));
        assert!(!inline_safe(handler.as_bytes()));
    }
}

#[test]
fn unsupported_regions_and_paths() {
    for block in [
        "GRPC https://x",
        "WEBSOCKET https://x",
        "import ./file",
        "< {% script %}\nGET https://x",
        "@a:=1\nGET https://x",
        "GET https://x\nH: a\n b",
    ] {
        let s = format!("### one\nGET https://x\n### two\n{block}\n### three\nGET https://x");
        let f = HttpFile::parse(&s).unwrap();

        for name in ["one", "three"] {
            f.resolve(f.named(name).unwrap(), |_| None).unwrap();
        }
        f.resolve(f.named("two").unwrap(), |_| None).unwrap_err();
    }
    let f = HttpFile::parse("POST https://x\n\n< {{path}}").unwrap();
    f.resolve(&f.requests()[0], |_| Some("file\n< other".into()))
        .unwrap_err();
}

#[test]
fn encode_once_and_keep_header_order() {
    let f = HttpFile::parse("GET https://x/a b/%2F?q={{q}}\nX-a: a\nX-b: b\nX-a: c").unwrap();
    let r = f.resolve(&f.requests()[0], |_| Some("é".into())).unwrap();
    assert_eq!(r.uri().as_str(), "https://x/a%20b/%2F?q=%C3%A9");
    let mut enc = Encoder::new(Vec::new());
    enc.write_request(&r, b"").unwrap();
    let s = String::from_utf8(enc.into_inner()).unwrap();
    assert_eq!(
        HttpFile::parse(&s).unwrap().requests()[0].headers(),
        f.requests()[0].headers()
    );
}

#[test]
fn no_partial_head_on_validation_error() {
    let r = Request::builder()
        .uri("https://x")
        .header("A", "ok")
        .header("B", "{{literal}}")
        .body(())
        .unwrap();
    let mut enc = Encoder::new(Vec::new());
    enc.write_request(&r, b"").unwrap_err();
    assert!(enc.into_inner().is_empty());
}

#[quickcheck]
fn guarded_round_trip(input: Vec<u8>) -> bool {
    let fragments = [
        "abc", "###", "{{", "}}", "\r\n", "\n", "< ", "> ", "//", "#", "<>", "<@", "a", " ", ">",
    ];
    literal_round_trip_inner(
        input
            .into_iter()
            .map(|i| fragments[i as usize % fragments.len()])
            .collect::<String>(),
    )
}

#[test]
fn auth_helpers() {
    for scheme in [
        "Basic user pass",
        "Basic user:pass",
        "Basic dXNlcjpwYXNz",
        "Digest user pass",
        "AWS key secret",
        "COGNITO user pass",
        "openid token",
    ] {
        let text = format!("GET https://example.test\nAuthorization: {scheme}");

        let file = HttpFile::parse(&text).unwrap();
        let result = file.resolve(&file.requests()[0], |_| None);

        if scheme.starts_with("Basic") {
            assert_eq!(
                result.unwrap().headers()[header::AUTHORIZATION],
                "Basic dXNlcjpwYXNz"
            );
        } else {
            result.unwrap_err();
        }
    }
}

#[test]
fn recover_only_at_separator() {
    for bad in [
        "GET https://x\n{{h}}: v",
        "GET https://x HTTP/4",
        "< {%\n x",
        "/* broken",
        "@invalid",
        "GET https://x\ninvalid",
        ">x\nGET https://x",
    ] {
        let text = format!("### a\nGET https://a\n### broken\n{bad}\n### c\nGET https://c");
        HttpFile::parse(&text).unwrap_err();

        let doc = HttpFile::parse_recovering(&text, Limits::default()).unwrap();
        assert_eq!(doc.requests().len(), 3);
        let invalid = doc.named("broken").unwrap();
        assert!(invalid.diagnostic.is_some());
        assert_eq!(
            doc.resolve(invalid, |_| None).unwrap_err(),
            *invalid.diagnostic.clone().unwrap()
        );
        doc.resolve(doc.named("c").unwrap(), |_| None).unwrap();

        HttpFile::parse_recovering(&text, Limits::default().with_requests(2)).unwrap_err();
    }
}

#[test]
fn preambles_preserve_actual_request() {
    for preamble in ["@a := 1", "< {%\n x\n%}"] {
        let input = format!("{preamble}\nPATCH https://example.org/items");

        let file = HttpFile::parse(&input).unwrap();
        let def = &file.requests()[0];
        assert_eq!(def.method, "PATCH");
        assert_eq!(def.target, "https://example.org/items");
        assert!(def.unsupported.is_some());
    }

    let doc = HttpFile::parse("@u = https://x.org/?a:=b\nGET {{u}}").unwrap();
    doc.resolve(&doc.requests()[0], |_| None).unwrap();

    for target in ["https://x y.org/", "https://x.org/%zz"] {
        let doc = HttpFile::parse(target).unwrap();
        doc.resolve(&doc.requests()[0], |_| None).unwrap_err();
    }
}

#[test]
fn diagnostic_and_custom_filter() {
    let doc = HttpFile::parse("GET https://x\nX-Id: {{id}}").unwrap();
    let def = &doc.requests()[0];
    let error = doc.resolve(def, |_| None).unwrap_err();
    assert_eq!(error.variable.as_deref(), Some("id"));

    let request = doc.resolve(def, |_| Some("secret".into())).unwrap();
    let private = String::from("x-id");
    let mut enc = Encoder::new(Vec::new())
        .with_header_filter(|key, _| !key.as_str().eq_ignore_ascii_case(&private));
    enc.write_request(&request, b"").unwrap();
    assert!(
        !String::from_utf8(enc.into_inner())
            .unwrap()
            .contains("secret")
    );
}

#[test]
fn bracketed_keys_and_ipv6() {
    for host in ["example.org", "[::1]:8080"] {
        let s = format!("GET http://{host}/a?ids[]=1&filter[status]=open");
        let file = HttpFile::parse(&s).unwrap();
        let request = file.resolve(&file.requests()[0], |_| None).unwrap();
        assert_eq!(
            request.uri().as_str(),
            format!("http://{host}/a?ids%5B%5D=1&filter%5Bstatus%5D=open")
        );
    }
}

#[test]
fn recovered_preambles_and_explicit_handler_removal() {
    let invalid =
        HttpFile::parse_recovering("GET https://x HTTP/4\nA: b", Limits::default()).unwrap();
    let placeholder = &invalid.requests()[0];
    assert!(placeholder.method.is_empty());
    assert_eq!(placeholder.target, "GET https://x HTTP/4");
    assert_eq!(placeholder.diagnostic.as_ref().unwrap().line, 1);

    let file = HttpFile::parse_recovering(
        "@invalid\n# @name broken\nPATCH https://x",
        Limits::default(),
    )
    .unwrap();
    let def = file.named("broken").unwrap();
    assert_eq!(def.method, "PATCH");
    assert_eq!(def.diagnostic.as_ref().unwrap().line, 1);

    let file = HttpFile::parse("/* comment */\nGET https://x\n> test.js").unwrap();
    let mut def = file.requests()[0].clone();
    def.response = None;
    file.resolve(&def, |_| None).unwrap();

    let file = HttpFile::parse("GET https://x\nAuthorization: Basic a:b pass").unwrap();
    file.resolve(&file.requests()[0], |_| None).unwrap_err();
}

#[test]
fn headers_and_layout_borrow_across_inline_capacity() {
    for count in [0, 1, 2, 3, 8, 256] {
        let input = format!(
            "@n = sample\nPOST https://x\n{}\n \r\n  body  \r\n\t\n",
            "X-Test: value\r\n".repeat(count)
        );
        let doc = HttpFile::parse(&input).unwrap();
        assert_eq!(doc.variable("n"), Some("sample"));
        assert_eq!(doc.variables().len(), 1);
        let req = &doc.requests()[0];
        let range = input.as_bytes().as_ptr_range();
        assert_eq!(req.headers().len(), count);
        for &(name, value) in req.headers() {
            assert!(range.contains(&name.as_ptr()) && range.contains(&value.as_ptr()));
        }
        assert_eq!(req.body, "  body  ");
        assert!(range.contains(&req.body.as_ptr()));
    }
}

#[test]
fn comments_borrow_before_and_after_the_request_line() {
    for count in [0, 1, 2, 3, 8, 256] {
        let before = count.min(1);
        let source = format!(
            "{}GET https://x\n{}",
            "# @name read\n".repeat(before),
            "// note\n".repeat(count - before)
        );
        let doc = HttpFile::parse(&source).unwrap();
        let request = &doc.requests()[0];
        let comments = request.comments();
        assert_eq!(comments.len(), count);
        assert_eq!(request.name(), (count > 0).then_some("read"));
        assert!(comments[before..].iter().all(|text| *text == "note"));
        assert!(
            comments
                .iter()
                .all(|text| source.as_bytes().as_ptr_range().contains(&text.as_ptr()))
        );
        assert_eq!(request.comments.spilled(), count > 2);
    }

    HttpFile::parse_with_limits(
        "# before\nGET https://x\n// after",
        Limits::default().with_headers(1),
    )
    .unwrap_err();
}

#[test]
fn extension_methods_and_literal_version_text() {
    let source = "A-LONG-CUSTOM-METHOD https://example.test/HTTP/4 HTTP/1.1";
    let doc = HttpFile::parse(source).unwrap();
    let def = &doc.requests()[0];
    assert_eq!(def.method.as_ptr(), source.as_ptr());
    let resolved = doc.resolve(def, |_| None).unwrap();
    assert_eq!(resolved.method().as_str(), "A-LONG-CUSTOM-METHOD");
    assert_eq!(resolved.version(), Version::HTTP_11);
    assert_eq!(resolved.uri().as_str(), "https://example.test/HTTP/4");

    let doc = HttpFile::parse("GET https://example.test/HTTP/2").unwrap();
    assert_eq!(doc.requests()[0].version, None);
    assert_eq!(doc.requests()[0].target, "https://example.test/HTTP/2");
}

#[test]
fn write_collection_resolves_defaults_and_preserves_references() {
    let source = "@host = example.test\nGET https://{{host}}/\n###\nPOST https://{{host}}/upload\n\n< payload.bin";
    let file = HttpFile::parse(source).unwrap();
    let mut encoder = Encoder::new(Vec::new());
    file.write_to(&mut encoder).unwrap();
    let text = String::from_utf8(encoder.into_inner()).unwrap();
    let result = HttpFile::parse(&text).unwrap();
    assert_eq!(result.requests()[0].target, "https://example.test/");
    assert_eq!(result.requests()[1].body, "< payload.bin");
}
