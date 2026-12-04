use std::{
    convert::Infallible,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
};

use rama_core::{Layer as _, Service as _, matcher::match_fn, service::service_fn};

use super::*;
use crate::{HeaderValue, Version, layer::validate_request::ValidateRequestHeaderLayer};

#[tokio::test]
async fn every_http_version_rechecks_authority_and_policy_before_upstream() {
    for version in [Version::HTTP_11, Version::HTTP_2, Version::HTTP_3] {
        let allowed = Arc::new(AtomicBool::new(true));
        let count = Arc::new(AtomicUsize::new(0));
        let policy_allowed = allowed.clone();
        let policy = match_fn(move |_: &Request| policy_allowed.load(Ordering::SeqCst));
        let upstream_count = count.clone();
        let upstream = service_fn(move |_: Request| {
            upstream_count.fetch_add(1, Ordering::SeqCst);
            async { Ok::<_, Infallible>(Response::new(Body::empty())) }
        });
        let service = ValidateRequestHeaderLayer::custom(BoundAuthority::https(
            "example.com:443".parse().unwrap(),
            policy,
        ))
        .into_layer(upstream);
        for (uri, host, status) in [
            ("https://example.com/", "example.com", StatusCode::OK),
            (
                "https://elsewhere.example/",
                "example.com",
                StatusCode::MISDIRECTED_REQUEST,
            ),
            (
                "https://example.com/",
                "elsewhere.example",
                StatusCode::MISDIRECTED_REQUEST,
            ),
            (
                "https://example.com:444/",
                "example.com",
                StatusCode::MISDIRECTED_REQUEST,
            ),
            (
                "https://example.com/",
                "example.com:444",
                StatusCode::MISDIRECTED_REQUEST,
            ),
            (
                "http://example.com/",
                "example.com",
                StatusCode::MISDIRECTED_REQUEST,
            ),
            (
                "https://example.com/",
                "name@example.com",
                StatusCode::MISDIRECTED_REQUEST,
            ),
            (
                "https://example.com/",
                "example.com/path",
                StatusCode::MISDIRECTED_REQUEST,
            ),
            (
                "https://EXAMPLE.com:443/",
                "EXAMPLE.com:443",
                StatusCode::OK,
            ),
        ] {
            let req = Request::builder()
                .version(version)
                .uri(uri)
                .header(HOST, host)
                .body(Body::empty())
                .unwrap();
            let response = service.serve(req).await.unwrap();
            assert_eq!(response.status(), status, "{version:?} {uri} {host}");
            if status == StatusCode::MISDIRECTED_REQUEST {
                assert_eq!(response.version(), version);
            }
        }
        assert_eq!(count.load(Ordering::SeqCst), 2);

        // The same connection can outlive its policy decision.
        allowed.store(false, Ordering::SeqCst);
        let req = Request::builder()
            .version(version)
            .uri("https://example.com/")
            .body(Body::empty())
            .unwrap();
        assert_eq!(
            service.serve(req).await.unwrap().status(),
            StatusCode::MISDIRECTED_REQUEST
        );
        assert_eq!(count.load(Ordering::SeqCst), 2);
    }
}

#[tokio::test]
async fn bound_authority_handles_origin_form_ipv6_and_duplicate_host() {
    let validator = BoundAuthority::https("[::1]:8443".parse().unwrap(), true);
    let req = Request::builder()
        .uri("/")
        .header(HOST, "[::1]:8443")
        .body(())
        .unwrap();
    validator.validate(req).await.unwrap();
    let req = Request::builder()
        .uri("/")
        .header(HOST, "[::1]")
        .body(())
        .unwrap();
    assert_eq!(
        validator.validate(req).await.unwrap_err().status(),
        StatusCode::MISDIRECTED_REQUEST
    );
    let req = Request::builder().uri("/").body(()).unwrap();
    assert_eq!(
        validator.validate(req).await.unwrap_err().status(),
        StatusCode::MISDIRECTED_REQUEST
    );
    let mut req = Request::builder()
        .uri("https://[::1]:8443/")
        .header(HOST, "[::1]:8443")
        .body(())
        .unwrap();
    req.headers_mut()
        .append(HOST, HeaderValue::from_static("[::1]:8443"));
    assert_eq!(
        validator.validate(req).await.unwrap_err().status(),
        StatusCode::MISDIRECTED_REQUEST
    );
    let validator = BoundAuthority::http("example.com:80".parse().unwrap(), true);
    let req = Request::builder()
        .uri("/")
        .header(HOST, "example.com")
        .body(())
        .unwrap();
    validator.validate(req).await.unwrap();
}

#[tokio::test]
async fn established_https_host_validates_ports_without_selecting_a_route() {
    let bound = BoundAuthority::https_host("example.com".parse().unwrap(), true);
    for version in [Version::HTTP_11, Version::HTTP_2, Version::HTTP_3] {
        for (uri, host, accepted) in [
            ("https://EXAMPLE.com:8443/", Some("example.com:8443"), true),
            ("https://example.com/", Some("EXAMPLE.COM:443"), true),
            ("/", Some("example.com:8443"), true),
            ("https://example.com:9443/", None, true),
            ("https://example.com:8443/", Some("example.com"), false),
            ("https://example.com/", Some("example.com:8443"), false),
            ("https://example.com/", Some("user@example.com"), false),
            ("https://example.com/", Some("other.example"), false),
            ("https://other.example/", Some("example.com"), false),
            ("/", Some("example.com:"), false),
            ("/", Some("example.com:0"), false),
            ("/", None, false),
            ("http://example.com/", None, false),
        ] {
            let mut request = Request::builder().version(version).uri(uri);
            if let Some(host) = host {
                request = request.header(HOST, host);
            }
            assert_eq!(
                bound.validate(request.body(()).unwrap()).await.is_ok(),
                accepted,
                "{version:?} {uri} {host:?}"
            );
        }
    }
}

#[tokio::test]
async fn bound_authority_keeps_canonical_host_matching() {
    for (bound, uri_host, host, accepted) in [
        ("example.test:443", "EXAMPLE.test", "example.test.", true),
        ("example.test:443", "exa%6dple.test", "exa%6Dple.test", true),
        ("192.0.2.1:443", "%31%39%32.0.2.1", "192.0.2.1", true),
        ("192.0.2.1:443", "[::ffff:192.0.2.1]", "192.0.2.1", false),
    ] {
        let validator = BoundAuthority::https(bound.parse().unwrap(), true);
        let request = Request::builder()
            .uri(format!("https://{uri_host}/"))
            .header(HOST, host)
            .body(())
            .unwrap();
        assert_eq!(
            validator.validate(request).await.is_ok(),
            accepted,
            "{uri_host}"
        );
    }
}

fn tunnel_request(version: Version, target: &str) -> Request<()> {
    Request::builder()
        .method(crate::Method::CONNECT)
        .version(version)
        .uri(rama_net::uri::Uri::parse_authority_form(target).unwrap())
        .body(())
        .unwrap()
}

#[tokio::test]
async fn forward_proxy_connect_admits_only_the_declared_destination() {
    let strict = BoundAuthority::https("proxy.example:443".parse().unwrap(), true);
    let proxy = strict.clone().with_proxy_connect();
    let forward = proxy.clone().for_forwarding();
    for version in [Version::HTTP_11, Version::HTTP_2, Version::HTTP_3] {
        assert_eq!(
            strict
                .validate(tunnel_request(version, "target.example:443"))
                .await
                .unwrap_err()
                .status(),
            StatusCode::MISDIRECTED_REQUEST
        );
        assert_eq!(
            forward
                .validate(tunnel_request(version, "target.example:443"))
                .await
                .unwrap_err()
                .status(),
            StatusCode::MISDIRECTED_REQUEST
        );

        for (target, host) in [
            ("TARGET.example:443", "target.example:443"),
            ("[::1]:8443", "[::1]:8443"),
        ] {
            let mut request = tunnel_request(version, target);
            request.headers_mut().insert(HOST, host.parse().unwrap());
            let request = proxy.validate(request).await.unwrap();
            assert_eq!(
                request
                    .extensions()
                    .get_ref::<AdmittedRequestAuthority>()
                    .unwrap()
                    .connect_target()
                    .cloned(),
                Some(host.parse().unwrap())
            );
            forward.validate(request).await.unwrap();
        }

        for (target, host) in [
            ("target.example", None),
            ("target.example:0", None),
            ("user@target.example:443", None),
            ("target.example:443", Some("target.example")),
            ("target.example:443", Some("target.example:444")),
            ("target.example:443", Some("other.example:443")),
            ("target.example:443", Some("user@target.example:443")),
        ] {
            let mut request = tunnel_request(version, target);
            if let Some(host) = host {
                request.headers_mut().insert(HOST, host.parse().unwrap());
            }
            assert_eq!(
                proxy.validate(request).await.unwrap_err().status(),
                StatusCode::MISDIRECTED_REQUEST,
                "{version:?} {target} {host:?}"
            );
        }
        let mut duplicate = tunnel_request(version, "target.example:443");
        for _ in 0..2 {
            duplicate
                .headers_mut()
                .append(HOST, "target.example:443".parse().unwrap());
        }
        assert_eq!(
            proxy.validate(duplicate).await.unwrap_err().status(),
            StatusCode::MISDIRECTED_REQUEST
        );
    }
}

#[tokio::test]
async fn proxy_connect_rechecks_policy_destination_and_request_kind() {
    let allowed = Arc::new(AtomicBool::new(true));
    let flag = allowed.clone();
    let validator = BoundAuthority::https_host(
        "proxy.example".parse().unwrap(),
        match_fn(move |_: &Request<()>| flag.load(Ordering::SeqCst)),
    )
    .with_proxy_connect();
    let forward = validator.clone().for_forwarding();
    let tunnel = || tunnel_request(Version::HTTP_3, "target.example:443");
    let origin = || {
        Request::builder()
            .version(Version::HTTP_3)
            .uri("https://proxy.example/")
            .body(())
            .unwrap()
    };

    let request = validator.validate(origin()).await.unwrap();
    let admission = request
        .extensions()
        .get_ref::<AdmittedRequestAuthority>()
        .unwrap();
    assert!(admission.connect_target().is_none());
    assert_eq!(
        forward.validate(origin()).await.unwrap_err().status(),
        StatusCode::MISDIRECTED_REQUEST
    );

    let mut request = validator.validate(tunnel()).await.unwrap();
    *request.uri_mut() = rama_net::uri::Uri::parse_authority_form("other.example:443").unwrap();
    assert_eq!(
        forward.validate(request).await.unwrap_err().status(),
        StatusCode::MISDIRECTED_REQUEST
    );

    let mut request = validator.validate(tunnel()).await.unwrap();
    *request.method_mut() = crate::Method::GET;
    *request.uri_mut() = origin().uri().clone();
    assert_eq!(
        forward.validate(request).await.unwrap_err().status(),
        StatusCode::MISDIRECTED_REQUEST
    );

    let mut request = validator.validate(origin()).await.unwrap();
    *request.method_mut() = crate::Method::CONNECT;
    *request.uri_mut() = tunnel().uri().clone();
    assert_eq!(
        forward.validate(request).await.unwrap_err().status(),
        StatusCode::MISDIRECTED_REQUEST
    );

    let request = validator.validate(tunnel()).await.unwrap();
    allowed.store(false, Ordering::SeqCst);
    assert_eq!(
        forward.validate(request).await.unwrap_err().status(),
        StatusCode::MISDIRECTED_REQUEST
    );
    assert_eq!(
        validator.validate(tunnel()).await.unwrap_err().status(),
        StatusCode::MISDIRECTED_REQUEST
    );
}

#[tokio::test]
async fn proxy_connect_requires_authority_form_and_binds_extended_connect_to_proxy() {
    let validator =
        BoundAuthority::https("proxy.example:443".parse().unwrap(), true).with_proxy_connect();
    for uri in [
        "/",
        "https://proxy.example/",
        "https://target.example:443/path?x=1",
    ] {
        let request = Request::builder()
            .method(crate::Method::CONNECT)
            .version(Version::HTTP_3)
            .uri(uri)
            .body(())
            .unwrap();
        assert_eq!(
            validator.validate(request).await.unwrap_err().status(),
            StatusCode::MISDIRECTED_REQUEST
        );
    }
    // Change one component at a time on an otherwise valid CONNECT target.
    let target = rama_net::uri::Uri::parse_authority_form("target.example:443").unwrap();
    for uri in [
        rama_net::uri::Uri::from_authority(
            Protocol::HTTPS,
            "target.example:443".parse::<HostWithPort>().unwrap(),
        ),
        target.clone().with_path("/relay"),
        target.clone().with_query_from_bytes(""),
        target.with_fragment(""),
    ] {
        let request = Request::builder()
            .method(crate::Method::CONNECT)
            .version(Version::HTTP_3)
            .uri(uri)
            .body(())
            .unwrap();
        assert_eq!(
            validator.validate(request).await.unwrap_err().status(),
            StatusCode::MISDIRECTED_REQUEST
        );
    }

    for version in [Version::HTTP_2, Version::HTTP_3] {
        for (uri, accepted) in [
            ("https://proxy.example/websocket", true),
            ("https://target.example/websocket", false),
        ] {
            let request = Request::builder()
                .version(version)
                .method(crate::Method::CONNECT)
                .uri(uri)
                .body(())
                .unwrap();
            request
                .extensions()
                .insert(crate::proto::ext::Protocol::from_static("websocket"));
            assert_eq!(validator.validate(request).await.is_ok(), accepted);
        }
    }
}

#[tokio::test]
async fn request_attempts_keep_the_admission_and_child_connections_start_fresh() {
    use rama_core::extensions::NoExtensionsTransfer;
    let proxy =
        BoundAuthority::https("proxy.example:443".parse().unwrap(), true).with_proxy_connect();
    let forward = proxy.clone().for_forwarding();
    let target = "target.example:443";
    let mut request = proxy
        .validate(tunnel_request(Version::HTTP_3, target))
        .await
        .unwrap();
    let _parent = request.fork_extensions_in_place();
    let request = forward.validate(request).await.unwrap();
    assert_eq!(
        request
            .extensions()
            .get_ref::<AdmittedRequestAuthority>()
            .unwrap()
            .connect_target()
            .cloned(),
        Some(target.parse().unwrap())
    );

    let child = Request::builder_with_extensions(
        request
            .extensions()
            .fork_connection(&NoExtensionsTransfer::default()),
    )
    .method(crate::Method::CONNECT)
    .version(Version::HTTP_3)
    .uri(request.uri().clone())
    .body(())
    .unwrap();
    assert!(!child.extensions().contains::<AdmittedRequestAuthority>());
    assert_eq!(
        forward.validate(child).await.unwrap_err().status(),
        StatusCode::MISDIRECTED_REQUEST
    );
}
