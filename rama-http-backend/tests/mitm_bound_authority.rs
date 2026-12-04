//! Trusted interception origins are checked before and after HTTP middleware.

#![expect(clippy::unwrap_used, reason = "invalid fixtures fail the regression")]

use rama_core::{
    Service,
    extensions::{Extensions, ExtensionsRef},
    graceful::{Scope, WeakScope},
    io::Bridge,
    layer::{ArcLayer, MapInputLayer},
    matcher::match_fn,
    service::service_fn,
};
use rama_http::{
    Body, HeaderValue, Method, Request, Response, StatusCode, Version, conn::TargetHttpVersion,
    header::HOST, layer::validate_request::BoundAuthority,
};
use rama_http_backend::{client::http_connect, proxy::mitm::HttpMitmRelay, server::HttpServer};
use rama_net::{test_utils::client::MockSocket, uri::Uri};
use rama_utils::octets::kib;
use std::{
    convert::Infallible,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    time::Duration,
};
use tokio::time::timeout;
use tokio_util::sync::CancellationToken;

fn request(version: Version, authority: &str, action: &str) -> Request {
    Request::builder()
        .uri(format!("https://{authority}/resource"))
        .version(version)
        .header(HOST, authority)
        .header("x-test-action", action)
        .body(Body::empty())
        .unwrap()
}

async fn check_relay(version: Version, eager: bool) {
    timeout(Duration::from_secs(5), async {
        let (client, ingress) = tokio::io::duplex(kib(64));
        let (egress, upstream) = tokio::io::duplex(kib(64));
        let token = CancellationToken::new();
        let graceful = Scope::new().with_signal(token.clone().cancelled_owned());
        let cancel = token.drop_guard();
        let seen = Arc::new(AtomicUsize::new(0));
        let allowed = Arc::new(AtomicBool::new(true));

        let upstream_seen = seen.clone();
        let guard = graceful.clone();
        graceful.spawn_task(async move {
            HttpServer::auto(WeakScope::from(guard))
                .serve(
                    MockSocket::new(upstream),
                    service_fn(move |_: Request| {
                        upstream_seen.fetch_add(1, Ordering::SeqCst);
                        async { Ok::<_, Infallible>(Response::new(Body::empty())) }
                    }),
                )
                .await
                .unwrap();
        });

        let policy_allowed = allowed.clone();
        let middleware_allowed = allowed.clone();
        let guard = graceful.clone();
        graceful.spawn_task(async move {
            let egress = MockSocket::new(egress);
            if eager {
                egress
                    .extensions()
                    .insert(TargetHttpVersion(Version::HTTP_2));
            }
            HttpMitmRelay::new(WeakScope::from(guard))
                .with_bound_authority(BoundAuthority::https(
                    "origin.example:443".parse().unwrap(),
                    match_fn(move |_: &Request| policy_allowed.load(Ordering::SeqCst)),
                ))
                .with_http_middleware((
                    MapInputLayer::new(move |mut req: Request| {
                        match req
                            .headers()
                            .get("x-test-action")
                            .and_then(|v| v.to_str().ok())
                        {
                            Some("repair") => {
                                *req.uri_mut() = "https://origin.example/resource".parse().unwrap();
                                req.headers_mut()
                                    .insert(HOST, HeaderValue::from_static("origin.example"));
                            }
                            Some("rewrite") => {
                                *req.uri_mut() =
                                    "https://elsewhere.example/resource".parse().unwrap();
                                req.headers_mut()
                                    .insert(HOST, HeaderValue::from_static("elsewhere.example"));
                            }
                            Some("revoke") => {
                                middleware_allowed.store(false, Ordering::SeqCst);
                            }
                            _ => (),
                        }
                        req
                    }),
                    ArcLayer::new(),
                ))
                .serve(Bridge::io(MockSocket::new(ingress), egress))
                .await
                .unwrap();
        });
        let conn = http_connect(
            MockSocket::new(client),
            request(version, "origin.example", "none"),
            graceful.clone_weak(),
        )
        .await
        .unwrap()
        .conn;

        // A middleware rewrite cannot legitimise an original foreign authority.
        // Rejections on either side of middleware leave the upstream count intact.
        for (authority, action, permit, status, expected) in [
            (
                "elsewhere.example",
                "repair",
                true,
                StatusCode::MISDIRECTED_REQUEST,
                0,
            ),
            ("origin.example", "none", true, StatusCode::OK, 1),
            (
                "origin.example:444",
                "none",
                true,
                StatusCode::MISDIRECTED_REQUEST,
                1,
            ),
            (
                "origin.example",
                "rewrite",
                true,
                StatusCode::MISDIRECTED_REQUEST,
                1,
            ),
            (
                "origin.example",
                "revoke",
                true,
                StatusCode::MISDIRECTED_REQUEST,
                1,
            ),
            (
                "origin.example",
                "none",
                false,
                StatusCode::MISDIRECTED_REQUEST,
                1,
            ),
            ("origin.example", "none", true, StatusCode::OK, 2),
        ] {
            allowed.store(permit, Ordering::SeqCst);
            let response = conn
                .serve(request(version, authority, action))
                .await
                .unwrap();
            assert_eq!(
                response.status(),
                status,
                "{version:?} {authority} {action}"
            );
            assert_eq!(seen.load(Ordering::SeqCst), expected);
            drop(response);
        }
        drop(conn);
        cancel.disarm().cancel();
        graceful.join().await.unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test(start_paused = true)]
async fn http1_relay_checks_bound_authority_before_and_after_middleware() {
    check_relay(Version::HTTP_11, false).await;
}

#[tokio::test(start_paused = true)]
async fn http2_relay_checks_bound_authority_before_and_after_middleware() {
    check_relay(Version::HTTP_2, false).await;
    check_relay(Version::HTTP_2, true).await;
}

fn connect_request(version: Version, action: &str) -> Request {
    Request::builder()
        .method(Method::CONNECT)
        .uri(Uri::parse_authority_form("tunnel.example:443").unwrap())
        .version(version)
        .header("x-test-action", action)
        .body(Body::empty())
        .unwrap()
}

async fn check_proxy_connect_request(version: Version, eager: bool, action: &str) {
    timeout(Duration::from_secs(5), async {
        let (client, ingress) = tokio::io::duplex(kib(64));
        let (egress, upstream) = tokio::io::duplex(kib(64));
        let token = CancellationToken::new();
        let graceful = Scope::new().with_signal(token.clone().cancelled_owned());
        let cancel = token.drop_guard();
        let seen = Arc::new(AtomicUsize::new(0));

        let upstream_seen = seen.clone();
        let guard = graceful.clone();
        graceful.spawn_task(async move {
            HttpServer::auto(WeakScope::from(guard))
                .serve(
                    MockSocket::new(upstream),
                    service_fn(move |request: Request| {
                        assert_eq!(request.method(), Method::CONNECT);
                        assert_eq!(request.uri().to_string(), "tunnel.example:443");
                        assert_eq!(request.headers()["x-test-action"], "keep");
                        upstream_seen.fetch_add(1, Ordering::SeqCst);
                        async {
                            Ok::<_, Infallible>(
                                Response::builder()
                                    .status(StatusCode::PROXY_AUTHENTICATION_REQUIRED)
                                    .header("x-fixed-peer", "upstream")
                                    .body(Body::empty())
                                    .unwrap(),
                            )
                        }
                    }),
                )
                .await
                .unwrap();
        });

        let guard = graceful.clone();
        graceful.spawn_task(async move {
            let egress = MockSocket::new(egress);
            if eager {
                egress
                    .extensions()
                    .insert(TargetHttpVersion(Version::HTTP_2));
            }
            HttpMitmRelay::new(WeakScope::from(guard))
                .with_bound_authority(
                    BoundAuthority::https("origin.example:443".parse().unwrap(), true)
                        .with_proxy_connect(),
                )
                .with_http_middleware((
                    MapInputLayer::new(|mut request: Request| {
                        match request.headers()["x-test-action"].as_bytes() {
                            b"retarget" => {
                                *request.uri_mut() =
                                    Uri::parse_authority_form("other.example:443").unwrap();
                                request.headers_mut().remove(HOST);
                            }
                            b"to-web" => {
                                *request.method_mut() = Method::GET;
                                *request.uri_mut() =
                                    "https://origin.example/resource".parse().unwrap();
                                request.headers_mut().remove(HOST);
                            }
                            b"to-tunnel" => {
                                *request.method_mut() = Method::CONNECT;
                                *request.uri_mut() =
                                    Uri::parse_authority_form("tunnel.example:443").unwrap();
                                request.headers_mut().remove(HOST);
                            }
                            b"replace-extensions" => {
                                return request.with_extensions(Extensions::new());
                            }
                            _ => {}
                        }
                        request
                    }),
                    ArcLayer::new(),
                ))
                .serve(Bridge::io(MockSocket::new(ingress), egress))
                .await
                .unwrap();
        });

        let conn = http_connect(
            MockSocket::new(client),
            request(version, "origin.example", "keep"),
            graceful.clone_weak(),
        )
        .await
        .unwrap()
        .conn;
        let request = if action == "to-tunnel" {
            request(version, "origin.example", action)
        } else {
            connect_request(version, action)
        };
        let response = conn.serve(request).await.unwrap();
        if action == "keep" {
            assert_eq!(response.status(), StatusCode::PROXY_AUTHENTICATION_REQUIRED);
            assert_eq!(response.headers()["x-fixed-peer"], "upstream");
            assert_eq!(seen.load(Ordering::SeqCst), 1);
        } else {
            assert_eq!(
                response.status(),
                StatusCode::MISDIRECTED_REQUEST,
                "{version:?} {action:?} eager={eager}",
            );
            assert_eq!(seen.load(Ordering::SeqCst), 0);
        }
        drop(response);
        drop(conn);
        cancel.disarm().cancel();
        graceful.join().await.unwrap();
    })
    .await
    .unwrap();
}

async fn check_proxy_connect(version: Version, eager: bool) {
    // HTTP/1.1 may close a connection after a refused CONNECT.
    for action in [
        "retarget",
        "to-web",
        "to-tunnel",
        "replace-extensions",
        "keep",
    ] {
        check_proxy_connect_request(version, eager, action).await;
    }
}

#[tokio::test(start_paused = true)]
async fn http1_proxy_connect_preserves_the_admitted_target() {
    check_proxy_connect(Version::HTTP_11, false).await;
}

#[tokio::test(start_paused = true)]
async fn http2_proxy_connect_preserves_the_admitted_target() {
    check_proxy_connect(Version::HTTP_2, false).await;
    check_proxy_connect(Version::HTTP_2, true).await;
}
