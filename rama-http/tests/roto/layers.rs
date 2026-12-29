use super::*;
use rama_core::service::service_fn;
use rama_http::Response;
use rama_roto::Object;
use std::convert::Infallible;

// Echo the request headers and URI so the assertions see changes on both
// sides of a real native service without a transport adding its own headers.
fn echo() -> Object<roto::HttpService> {
    roto::HttpService::native(service_fn(async |req: Request| {
        let mut res = Response::new(Body::from(req.uri().to_string()));
        *res.headers_mut() = req.headers().clone();
        if let Some(te) = req.headers().get("te") {
            res.headers_mut().insert("x-seen-te", te.clone());
        }
        if req.uri().as_str() == "/switch" {
            *res.status_mut() = StatusCode::SWITCHING_PROTOCOLS;
            res.headers_mut()
                .insert("connection", "Upgrade".parse().unwrap());
            res.headers_mut()
                .insert("upgrade", "websocket".parse().unwrap());
        }
        Ok::<_, Infallible>(res)
    }))
}

fn service(layers: &str) -> roto::Endpoint {
    let mut lib = Library::default();
    rama_net::roto::register_snapshot(&mut lib, Default::default()).unwrap();
    roto::register(&mut lib, Default::default(), |_, _| {}).unwrap();
    lib.module("fixture", "Test service", |m| {
        m.function("echo()", "Echo request metadata", echo)
    })
    .unwrap();
    let source = format!("fn app() -> HttpService {{ fixture.echo().layers([{layers}]) }}");
    let mut program = lib.compile_str("layers.roto", source).unwrap();
    program
        .call::<Object<roto::HttpService>>("app")
        .unwrap()
        .resolve(&mut program)
        .unwrap()
}

#[tokio::test]
async fn fixed_header_edits_follow_layer_order() {
    let app = service(
        r#"
        http.set_request_header("X-List", "first"),
        http.append_request_header("x-list", "second"),
        http.default_request_header("x-list", "ignored"),
        http.default_request_header("x-missing", "added"),
        http.remove_request_header("X-Debug"),
        http.remove_request_headers_with_prefix("X-INTERNAL-"),
        http.default_response_header("x-other", "added"),
        http.default_response_header("x-result", "ignored"),
        http.append_response_header("x-result", "second"),
        http.set_response_header("x-result", "first"),
        http.remove_response_header("x-hide"),
        http.remove_response_headers_with_prefix("X-Private-")
    "#,
    );
    let req = Request::builder()
        .header("x-list", "old")
        .header("x-list", "older")
        .header("x-result", "old")
        .header("x-result", "older")
        .header("x-debug", "one")
        .header("x-debug", "two")
        .header("x-internal-id", "id")
        .header("x-internal-user", "user")
        .header("x-hide", "one")
        .header("x-hide", "two")
        .header("x-private-a", "one")
        .header("x-private-b", "two")
        .header("x-private", "keep")
        .body(Body::empty())
        .unwrap();
    let res = app.serve(req).await.unwrap();
    let headers = res.headers();
    for key in ["x-list", "x-result"] {
        let values: Vec<_> = headers
            .get_all(key)
            .iter()
            .map(|v| v.to_str().unwrap())
            .collect();
        assert_eq!(values, ["first", "second"]);
    }
    assert_eq!(headers["x-missing"], "added");
    assert_eq!(headers["x-other"], "added");
    assert_eq!(headers["x-private"], "keep");
    assert_eq!(headers.len(), 7, "{headers:?}");
}

#[tokio::test]
async fn remove_categories_independently() {
    for (layer, removed, kept) in [
        (
            "remove_forwarding_metadata",
            &["forwarded", "via", "x-forwarded-host", "x-real-ip"][..],
            "cookie",
        ),
        (
            "remove_sensitive_request_headers",
            &["authorization", "proxy-authorization", "cookie"],
            "set-cookie",
        ),
        (
            "remove_sensitive_response_headers",
            &["set-cookie"],
            "cookie",
        ),
        (
            "remove_proxy_auth_headers",
            &[
                "proxy-authorization",
                "proxy-authenticate",
                "proxy-authentication-info",
            ],
            "authorization",
        ),
    ] {
        let mut req = Request::builder().header(kept, "keep");
        for &name in removed {
            req = req.header(name, "a").header(name, "b");
        }
        let res = service(&format!("http.{layer}()"))
            .serve(req.body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(res.headers()[kept], "keep");
        assert_eq!(res.headers().len(), 1, "{layer}: {:?}", res.headers());
    }
}

#[tokio::test]
async fn hop_by_hop_removal_respects_upgrade_policy() {
    for (layer, trailers) in [
        ("remove_hop_by_hop_headers", true),
        ("remove_hop_by_hop_headers_strict", false),
    ] {
        let app = service(&format!("http.{layer}()"));
        let req = Request::builder()
            .header("connection", "x-hop, te")
            .header("x-hop", "local")
            .header("te", "trailers")
            .header("x-end", "keep")
            .body(Body::empty())
            .unwrap();
        let res = app.serve(req).await.unwrap();
        assert!(!res.headers().contains_key("x-hop"));
        assert_eq!(res.headers()["x-end"], "keep");
        // TE belongs on the forwarded request only.
        assert_eq!(res.headers().contains_key("x-seen-te"), trailers);
        assert!(!res.headers().contains_key("te"));
    }

    let proxy = service("http.remove_hop_by_hop_headers()");
    for (upgrade, status) in [
        (true, StatusCode::SWITCHING_PROTOCOLS),
        (false, StatusCode::BAD_GATEWAY),
    ] {
        let mut req = Request::builder().uri("/switch");
        if upgrade {
            req = req
                .header("connection", "Upgrade")
                .header("upgrade", "websocket");
        }
        let res = proxy.serve(req.body(Body::empty()).unwrap()).await.unwrap();
        assert_eq!(res.status(), status);
        assert_eq!(res.headers().contains_key("upgrade"), upgrade);
    }
}

#[tokio::test]
async fn request_id_respects_inner_response_and_order() {
    for (layers, expected) in [
        (
            r#"http.request_id(), http.set_response_header("x-request-id", "inner")"#,
            Some("inner"),
        ),
        (
            r#"http.remove_request_header("x-request-id"), http.request_id()"#,
            None,
        ),
    ] {
        let req = Request::builder()
            .header("x-request-id", "untrusted")
            .body(Body::empty())
            .unwrap();
        let reply = service(layers).serve(req).await.unwrap();
        let id = reply.headers()["x-request-id"].to_str().unwrap();
        if let Some(inner) = expected {
            assert_eq!(id, inner);
        } else {
            assert_eq!(uuid::Uuid::parse_str(id).unwrap().get_version_num(), 4);
        }
    }
}

#[tokio::test]
async fn required_headers_only_fill_gaps() {
    let app = service("http.add_required_request_headers(), http.add_required_response_headers()");
    let req = Request::builder()
        .uri("https://example.com:8443/path")
        .body(Body::empty())
        .unwrap();
    let res = app.serve(req).await.unwrap();
    assert_eq!(res.headers()["host"], "example.com:8443");
    for name in ["user-agent", "date", "server"] {
        assert!(!res.headers()[name].is_empty());
    }
    let req = Request::builder()
        .header("host", "existing.test")
        .header("user-agent", "agent")
        .header("server", "original")
        .header("date", "existing")
        .body(Body::empty())
        .unwrap();
    let res = app.serve(req).await.unwrap();
    assert_eq!(res.headers()["host"], "existing.test");
    assert_eq!(res.headers()["user-agent"], "agent");
    assert_eq!(res.headers()["server"], "original");
    assert_eq!(res.headers()["date"], "existing");
    let res = app.serve(Request::new(Body::empty())).await.unwrap();
    assert_eq!(res.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn normalize_path_before_routing() {
    for (layer, input, expected) in [
        ("trim_trailing_slash", "/a///?q=/", "/a?q=/"),
        ("append_trailing_slash", "/a?q=/", "/a/?q=/"),
    ] {
        let app = service(&format!("http.{layer}()"));
        for (path, normalized) in [(input, expected), (expected, expected), ("/", "/")] {
            let req = Request::builder().uri(path).body(Body::empty()).unwrap();
            let res = app.serve(req).await.unwrap();
            assert_eq!(res.try_into_string().await.unwrap(), normalized);
        }
    }
}
