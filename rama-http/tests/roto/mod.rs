#![cfg(feature = "roto")]
#![allow(
    clippy::unwrap_used,
    clippy::allow_attributes,
    reason = "a fixture load failure must fail the integration test"
)]
use rama_core::{Layer, Service};
use rama_http::{Body, BodyExtractExt, Request, StatusCode, roto};
use rama_roto::{Library, Program};

mod layers;

fn load(file: &str) -> Program {
    let mut lib = Library::default();
    roto::register_handlers(&mut lib).unwrap();
    lib.compile(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/roto")
            .join(file),
    )
    .unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_calls_keep_request_metadata_private() {
    let endpoint = roto::endpoint(&mut load("endpoint.roto")).unwrap();
    let mut tasks = tokio::task::JoinSet::new();

    for id in 0..64 {
        let endpoint = endpoint.clone();
        tasks.spawn(async move {
            let req = Request::builder()
                .uri(format!("/orders/{id}"))
                .header("x-gateway", id.to_string())
                .body(Body::empty())
                .unwrap();
            let res = endpoint.serve(req).await.unwrap();
            assert_eq!(
                res.try_into_string().await.unwrap(),
                format!("Hello from {id}!")
            );

            tokio::task::yield_now().await;

            let res = endpoint.serve(Request::default()).await.unwrap();
            assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
        });
    }

    tasks.join_all().await;
}

#[tokio::test]
async fn standalone_services_survive_compiler_drop() {
    let endpoint = roto::endpoint(&mut load("endpoint.roto")).unwrap();
    let request = |path: &str| {
        Request::builder()
            .uri(path.to_owned())
            .body(Body::empty())
            .unwrap()
    };
    assert_eq!(
        endpoint.serve(request("/")).await.unwrap().status(),
        StatusCode::UNAUTHORIZED
    );
    let layer = roto::RotoLayer::from_program(&mut load("middleware.roto")).unwrap();
    let service = layer.into_layer(endpoint);
    let res = service.serve(request("/internal/data")).await.unwrap();
    assert_eq!(res.status(), StatusCode::FORBIDDEN);
    assert!(!res.headers().contains_key("x-origin"));
    let res = service.serve(request("/")).await.unwrap();
    assert_eq!(res.headers()["x-origin"], "edge");
    assert_eq!(res.try_into_string().await.unwrap(), "Hello from rama!");
}

#[tokio::test]
async fn response_hooks_preserve_or_replace_a_stream() {
    use rama_core::{futures::stream, service::service_fn};
    use rama_http::Response;
    use std::convert::Infallible;
    let mut program = load("middleware.roto");
    for (name, status, expected) in [
        ("handle_response", StatusCode::OK, "one two"),
        ("replace_response", StatusCode::SERVICE_UNAVAILABLE, ""),
        ("invalid_header", StatusCode::INTERNAL_SERVER_ERROR, ""),
    ] {
        let layer =
            roto::RotoLayer::from_named_hooks(&mut program, "handle_request", name).unwrap();
        let service = layer.into_layer(service_fn(async |_: Request| {
            let body = Body::from_stream(stream::iter([Ok::<_, Infallible>("one "), Ok("two")]));
            let mut response = Response::new(body);
            response
                .headers_mut()
                .insert("x-upstream", "original".parse().unwrap());
            Ok::<_, Infallible>(response)
        }));
        let response = service.serve(Request::new(Body::empty())).await.unwrap();
        assert_eq!(response.status(), status);
        assert_eq!(
            response.headers().contains_key("x-upstream"),
            status.is_success()
        );
        assert_eq!(response.try_into_string().await.unwrap(), expected);
    }
}

#[tokio::test]
async fn hooks_keep_uri_headers_and_body() {
    use rama_core::service::service_fn;
    use rama_http::{HeaderValue, Response};
    use std::convert::Infallible;

    let layer = roto::RotoLayer::from_program(&mut load("middleware.roto")).unwrap();

    let mut request = Request::builder()
        .uri("/items?sort=date")
        .body(Body::from("input"))
        .unwrap();
    request.headers_mut().reserve(32);
    request
        .headers_mut()
        .insert("x-original", HeaderValue::from_static("keep"));
    let original = std::ptr::from_ref(&request.headers()["x-original"]).addr();

    let service = layer.into_layer(service_fn(move |request: Request| async move {
        assert_eq!(request.uri().to_string(), "/items?sort=date");
        assert_eq!(request.headers()["x-gateway"], "rama");
        assert_eq!(
            std::ptr::from_ref(&request.headers()["x-original"]).addr(),
            original
        );
        let mut response = Response::new(request.into_body());
        response
            .headers_mut()
            .append("set-cookie", HeaderValue::from_static("a=1"));
        response
            .headers_mut()
            .append("set-cookie", HeaderValue::from_static("b=2"));
        Ok::<_, Infallible>(response)
    }));

    let response = service.serve(request).await.unwrap();
    assert_eq!(response.headers().get_all("set-cookie").iter().count(), 2);
    assert_eq!(response.headers()["x-origin"], "edge");
    assert_eq!(response.try_into_string().await.unwrap(), "input");
}

#[tokio::test]
async fn read_pending_header_edits_in_order() {
    let mut program = load("endpoint.roto");
    let request = || {
        Request::builder()
            .header("x-name", "original")
            .body(Body::empty())
            .unwrap()
    };

    let handler = roto::endpoint_named(&mut program, "edit_and_read").unwrap();
    let response = handler.serve(request()).await.unwrap();
    assert_eq!(
        response.headers()["content-type"],
        "text/plain; charset=utf-8"
    );
    assert_eq!(response.headers()["content-length"], "5");
    assert_eq!(response.try_into_string().await.unwrap(), "Grace");

    let handler = roto::endpoint_named(&mut program, "remove_and_read").unwrap();
    let response = handler.serve(request()).await.unwrap();
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn rich_uri_and_prepared_headers() {
    let mut program = load("inspect.roto");
    for (name, uri, host, status, expected) in [
        ("inspect", "/a/b%2Fc/?q=1", "", 200, "3 /a/b%2Fc/ b/c"),
        ("inspect", "/", "", 200, "/"),
        ("host", "/", "a.example.org:80", 200, "a.example.org"),
        ("host", "/", "example.org", 200, "example.org"),
        ("host", "/", "badexample.org", 403, ""),
        ("host", "/", "[::1]:80", 200, "::1"),
        ("host", "/", "127.0.0.1", 200, "127.0.0.1"),
        ("host", "/", "", 400, ""),
        (
            "host",
            "http://example.org/",
            "other.test",
            200,
            "example.org",
        ),
        ("target", "/", "example.org", 400, ""),
        ("target", "http://example.org/", "", 200, "example.org"),
        ("branch", "/", "", 200, "app"),
        ("invalid", "/", "", 500, ""),
    ] {
        let handler = roto::endpoint_named(&mut program, name).unwrap();
        let mut req = Request::builder().uri(uri);
        if !host.is_empty() {
            req = req.header("host", host);
        }
        let res = handler
            .serve(req.body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(res.status(), status, "{name} {uri} {host}");
        if name == "branch" {
            assert_eq!(res.headers()["x-origin"], "edge");
        }
        if status == 200 {
            assert_eq!(
                res.try_into_string().await.unwrap(),
                expected,
                "{name} {uri} {host}"
            );
        }
    }
}

#[cfg(feature = "tls")]
#[tokio::test]
async fn fingerprint_requires_a_handshake() {
    let handler = roto::endpoint_named(&mut load("ja4.roto"), "fingerprint").unwrap();
    let req = Request::builder()
        .header("x-ja4", "untrusted")
        .body(Body::empty())
        .unwrap();
    let res = handler.serve(req).await.unwrap();
    assert_eq!(res.status(), StatusCode::NO_CONTENT);
}

#[tokio::test]
async fn http_fingerprints_precede_edits_and_ignore_untrusted_headers() {
    let handler = roto::endpoint_named(&mut load("http_fingerprints.roto"), "inspect").unwrap();
    let req = Request::builder()
        .header("x-akamai", "untrusted")
        .header("accept-language", "fr")
        .body(Body::empty())
        .unwrap();
    let expected = rama_http::fingerprint::Ja4H::compute(&req)
        .unwrap()
        .to_string();
    let res = handler.serve(req).await.unwrap();
    assert_eq!(res.try_into_string().await.unwrap(), expected);
}

#[cfg(feature = "tls")]
#[tokio::test]
async fn upstream_fingerprints_use_the_server_hello_only() {
    use rama_core::{extensions::ExtensionsRef as _, service::service_fn};
    use rama_http::Response;
    use rama_tls::{
        ProtocolVersion,
        client::NegotiatedTlsParameters,
        fingerprint::{Ja3S, Ja4S},
        server::ServerHello,
    };

    let mut bytes = vec![2, 0, 0, 46, 3, 3];
    bytes.extend([0; 32]);
    bytes.extend([0, 0x13, 1, 0, 0, 6, 0, 43, 0, 2, 3, 4]);
    let hello = ServerHello::parse_handshake(&bytes).unwrap();
    let ja3s = Ja3S::compute_from_server_hello(&hello).hash();
    let ja4s = Ja4S::compute_from_server_hello(&hello).unwrap().to_string();
    let layer =
        roto::RotoLayer::from_named_hooks(&mut load("ja4.roto"), "passthrough", "server").unwrap();
    let svc = layer.into_layer(service_fn(move |req: Request| {
        let res = Response::new(Body::empty());
        res.extensions().insert(NegotiatedTlsParameters {
            protocol_version: ProtocolVersion::TLSv1_3,
            application_layer_protocol: None,
            peer_certificate_chain: None,
            server_name: None,
            resumed: None,
            algorithms: Default::default(),
            server_hello: req.headers().contains_key("test").then(|| hello.clone()),
        });
        std::future::ready(Ok::<_, std::convert::Infallible>(res))
    }));
    let absent = svc.serve(Request::new(Body::empty())).await.unwrap();
    assert!(!absent.headers().contains_key("x-ja3s"));
    let res = svc
        .serve(
            Request::builder()
                .header("test", "1")
                .uri("/test")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.headers()["x-ja3s"], ja3s);
    assert_eq!(res.headers()["x-ja4s"], ja4s);
}

#[tokio::test]
async fn hooks_keep_untouched_lines_in_wire_order() {
    use rama_core::service::service_fn;
    use rama_http::{HeaderMap, HeaderName, HeaderValue, Response};
    use std::convert::Infallible;

    fn lines(headers: &HeaderMap) -> Vec<(String, Vec<u8>)> {
        headers
            .ordered_iter()
            .map(|(name, value)| (name.to_string(), value.as_bytes().to_vec()))
            .collect()
    }

    let mut program = load("middleware.roto");
    for (before, after, edited) in [
        ("passthrough", "unchanged", false),
        ("edit_request", "edit_response", true),
    ] {
        let layer = roto::RotoLayer::from_named_hooks(&mut program, before, after).unwrap();
        let mut original = HeaderMap::new();
        let mut expected = Vec::new();
        for (name, value) in [
            ("X-First", &b"one"[..]),
            ("X-Remove", b"a"),
            ("Set-Cookie", b"a=1"),
            ("x-CHanged", b"old"),
            ("x-FiRsT", b"\x80\xff"),
            ("x-remove", b"b"),
            ("sEt-CoOkie", b"b=2"),
            ("x-CHANGED", b"older"),
        ] {
            original.append(
                name.parse::<HeaderName>().unwrap(),
                HeaderValue::from_bytes(value).unwrap(),
            );
            if edited && name == "x-CHanged" {
                expected.push(("X-Changed".to_owned(), b"new".to_vec()));
            } else if !edited || !matches!(name, "x-CHANGED" | "X-Remove" | "x-remove") {
                expected.push((name.to_owned(), value.to_vec()));
            }
        }

        let check = move |headers: &HeaderMap| {
            let actual = lines(headers);
            if edited {
                assert!(!headers.contains_key("x-remove"));
                assert_eq!(headers.get_all("x-changed").iter().count(), 1);
                assert_eq!(headers["x-changed"], "new");
            }
            assert_eq!(actual, expected);
        };
        let mut request = Request::new(Body::empty());
        *request.headers_mut() = original.clone();
        let check_request = check.clone();
        let service = layer.into_layer(service_fn(move |req: Request| {
            check_request(req.headers());
            let mut response = Response::new(Body::empty());
            *response.headers_mut() = original.clone();
            std::future::ready(Ok::<_, Infallible>(response))
        }));
        let response = service.serve(request).await.unwrap();
        check(response.headers());
        if edited {
            let trace = Request::builder()
                .method("TRACE")
                .body(Body::empty())
                .unwrap();
            assert_eq!(
                service.serve(trace).await.unwrap().status(),
                StatusCode::FORBIDDEN
            );
        }
    }
}

#[tokio::test]
async fn headers_read_the_first_surviving_value_and_fail_on_invalid_edits() {
    use rama_core::service::service_fn;
    use rama_http::Response;

    let mut program = load("middleware.roto");
    for (before, after, status) in [
        (
            "invalid_remove",
            "unchanged",
            StatusCode::INTERNAL_SERVER_ERROR,
        ),
        (
            "append_and_read",
            "invalid_append",
            StatusCode::INTERNAL_SERVER_ERROR,
        ),
        ("append_and_read", "unchanged", StatusCode::OK),
    ] {
        let hooks = roto::RotoLayer::from_named_hooks(&mut program, before, after).unwrap();
        let service = hooks.into_layer(service_fn(async |req: Request| {
            let names: Vec<_> = req
                .headers()
                .get_all("X-Name")
                .iter()
                .map(|value| value.to_str().unwrap())
                .collect();
            assert_eq!(names, ["third", "fourth"]);
            Ok::<_, std::convert::Infallible>(Response::new(Body::empty()))
        }));
        let req = Request::builder()
            .header("X-Name", "first")
            .body(Body::empty())
            .unwrap();
        assert_eq!(service.serve(req).await.unwrap().status(), status);
    }
}

#[tokio::test]
async fn named_layers_only_run_the_selected_hook() {
    let mut program = load("middleware.roto");
    let endpoint = || roto::endpoint(&mut load("endpoint.roto")).unwrap();

    let request = roto::RotoLayer::from_request_hook(&mut program, "handle_request").unwrap();
    let reply = roto::RotoService::new(endpoint(), request)
        .serve(Request::default())
        .await
        .unwrap();
    assert!(!reply.headers().contains_key("x-origin"));
    assert_eq!(reply.try_into_string().await.unwrap(), "Hello from rama!");

    let response = roto::RotoLayer::from_response_hook(&mut program, "handle_response").unwrap();
    let reply = response
        .into_layer(endpoint())
        .serve(Request::default())
        .await
        .unwrap();
    assert_eq!(reply.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(reply.headers()["x-origin"], "edge");

    for name in ["missing", "handle_response"] {
        assert!(roto::RotoLayer::from_request_hook(&mut program, name).is_err());
    }
    for name in ["missing", "handle_request"] {
        assert!(roto::RotoLayer::from_response_hook(&mut program, name).is_err());
    }
}

#[tokio::test]
async fn conventional_hooks_are_independently_optional() {
    fn program(source: &str) -> Program {
        let mut library = Library::default();
        roto::register_handlers(&mut library).unwrap();
        library.compile_str("hooks.roto", source).unwrap()
    }

    let endpoint = || roto::endpoint(&mut load("endpoint.roto")).unwrap();
    let mut request = program(
        r#"filtermap handle_request(req: Request) {
        accept req.header("x-gateway", "rama")
    }"#,
    );
    let response = roto::RotoLayer::from_program(&mut request)
        .unwrap()
        .into_layer(endpoint())
        .serve(Request::new(Body::empty()))
        .await
        .unwrap();
    assert_eq!(
        response.try_into_string().await.unwrap(),
        "Hello from rama!"
    );

    let mut response = program(
        r#"fn handle_response(res: Response) -> Response {
        res.header("x-origin", "edge")
    }"#,
    );
    let reply = roto::RotoLayer::from_program(&mut response)
        .unwrap()
        .into_layer(endpoint())
        .serve(Request::new(Body::empty()))
        .await
        .unwrap();
    assert_eq!(reply.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(reply.headers()["x-origin"], "edge");

    for (verdict, expected) in [
        ("reject http.response(503)", StatusCode::SERVICE_UNAVAILABLE),
        ("reject", StatusCode::FORBIDDEN),
    ] {
        let source = format!(
            "filtermap handle_request(req: Request) {{ {verdict} }} fn handle_response(r: Response) -> Response {{ r }}"
        );
        let layer = roto::RotoLayer::from_program(&mut program(&source)).unwrap();
        let reply = layer
            .into_layer(endpoint())
            .serve(Request::new(Body::empty()))
            .await
            .unwrap();
        assert_eq!(reply.status(), expected);
        let typo = source.replace("handle_request", "handle_requst");
        assert!(roto::RotoLayer::from_program(&mut program(&typo)).is_err());
    }

    assert!(roto::RotoLayer::from_program(&mut load("endpoint.roto")).is_err());
    assert!(roto::RotoLayer::from_named_hooks(&mut request, "handle_request", "typo").is_err());
    for src in [
        "filtermap handle_requst(req: Request) { accept req } fn handle_response(r: Response) -> Response { r }",
        "filtermap handle_request(req: Request) { accept req } fn handle_respnse(r: Response) -> Response { r }",
        "fn handle_request(req: Request) -> Response { http.response(200) } fn handle_response(r: Response) -> Response { r }",
        "filtermap handle_request(req: Request) { accept req } fn handle_response() -> Response { http.response(200) }",
    ] {
        assert!(roto::RotoLayer::from_program(&mut program(src)).is_err());
    }
}
