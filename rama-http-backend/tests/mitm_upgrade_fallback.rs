//! Exercise the MITM fallback on real HTTP/1 and HTTP/2 upgrade streams.

#![expect(clippy::unwrap_used, reason = "invalid fixtures fail the regression")]

use std::{
    convert::Infallible,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

use rama_core::{
    Service,
    error::{BoxError, extra::OpaqueError},
    extensions::ExtensionsRef,
    graceful::{Cause, Scope, WeakScope},
    io::{Bridge, BridgeIo},
    layer::{ArcLayer, MapOutputLayer},
    matcher::service::MatcherServicePair,
    service::service_fn,
};
use rama_http::{
    Body, HeaderMap, Method, Request, Response, StatusCode, Version,
    body::util::BodyExt as _,
    header,
    io::upgrade::{OnUpgrade, Upgraded, handle_upgrade},
    layer::upgrade::mitm::HttpUpgradeMitmRelayLayer,
    proto::ext::Protocol,
};
use rama_http_backend::{
    client::{HttpClientService, http_connect},
    proxy::mitm::HttpMitmRelay,
    server::HttpServer,
};
use rama_net::{test_utils::client::MockSocket, uri::Uri};
use rama_utils::octets::kib;
use tokio::{
    io::{AsyncReadExt as _, AsyncWriteExt as _, DuplexStream},
    task::JoinHandle,
    time::timeout,
};

const LIMIT: Duration = Duration::from_secs(10);
const TOKEN: &str = "rama-test-echo";

#[derive(Clone, Copy, Debug)]
enum Form {
    Connect(Version),
    H1Upgrade,
    H2Extended,
}

impl Form {
    fn version(self) -> Version {
        match self {
            Self::Connect(version) => version,
            Self::H1Upgrade => Version::HTTP_11,
            Self::H2Extended => Version::HTTP_2,
        }
    }

    fn request(self) -> Request {
        let request = match self {
            Self::Connect(version) => Request::builder()
                .method(Method::CONNECT)
                .version(version)
                .uri(Uri::parse_authority_form("localhost:443").unwrap())
                .body(Body::empty())
                .unwrap(),
            Self::H1Upgrade => Request::builder()
                .method(Method::GET)
                .version(Version::HTTP_11)
                .uri("http://localhost/tunnel")
                .header(header::CONNECTION, "upgrade")
                .header(header::UPGRADE, TOKEN)
                .body(Body::empty())
                .unwrap(),
            Self::H2Extended => Request::builder()
                .method(Method::CONNECT)
                .version(Version::HTTP_2)
                .uri("https://localhost/tunnel")
                .body(Body::empty())
                .unwrap(),
        };
        if matches!(self, Self::H2Extended) {
            request.extensions().insert(Protocol::from_static(TOKEN));
        }
        request
    }

    fn status(self) -> StatusCode {
        match self {
            Self::H1Upgrade => StatusCode::SWITCHING_PROTOCOLS,
            _ => StatusCode::OK,
        }
    }
}

type RelayTask = JoinHandle<Result<(), BoxError>>;

fn wire(
    relay: impl Service<BridgeIo<MockSocket, MockSocket>, Output = (), Error = BoxError>,
) -> (DuplexStream, DuplexStream, RelayTask) {
    let (client, ingress) = tokio::io::duplex(kib(64));
    let (egress, upstream) = tokio::io::duplex(kib(64));
    let task = tokio::spawn(async move {
        relay
            .serve(Bridge::io(
                MockSocket::new(ingress),
                MockSocket::new(egress),
            ))
            .await
    });
    (client, upstream, task)
}

async fn connect(client: DuplexStream, form: Form) -> Result<HttpClientService<Body>, OpaqueError> {
    Ok(http_connect(
        MockSocket::new(client),
        form.request(),
        WeakScope::detached(),
    )
    .await?
    .conn)
}

async fn finish(relay: RelayTask, origin: RelayTask) {
    let (relay, origin) = tokio::join!(relay, origin);
    relay.unwrap().unwrap();
    origin.unwrap().unwrap();
}

fn origin(form: Form, upstream: DuplexStream) -> RelayTask {
    tokio::spawn(async move {
        let mut server = HttpServer::auto(WeakScope::detached());
        server.h2_mut().set_enable_connect_protocol();
        server
            .serve(
                MockSocket::new(upstream),
                service_fn(move |request: Request| async move {
                    if request.headers().contains_key("x-ordinary") {
                        return Ok::<_, Infallible>(ordinary_origin(request).await);
                    }
                    assert_eq!(request.method(), form.request().method());
                    assert_eq!(request.version(), form.version());
                    assert_eq!(
                        rama_http::utils::request_connect_protocol(&request),
                        rama_http::utils::request_connect_protocol(&form.request()),
                    );

                    let mut response = Response::new(Body::empty());
                    if request.headers().contains_key("x-refuse") {
                        *response.status_mut() = StatusCode::FORBIDDEN;
                        return Ok::<_, Infallible>(response);
                    }
                    if let Some(replacement) = request.headers().get("x-replace") {
                        response
                            .headers_mut()
                            .insert("x-replace", replacement.clone());
                    }
                    *response.status_mut() = form.status();
                    if matches!(form, Form::H1Upgrade) {
                        response
                            .headers_mut()
                            .insert(header::CONNECTION, "upgrade".parse().unwrap());
                        response
                            .headers_mut()
                            .insert(header::UPGRADE, TOKEN.parse().unwrap());
                    }
                    let upgrade = handle_upgrade(&request);
                    tokio::spawn(async move {
                        let mut stream = upgrade.await?;
                        let mut bytes = Vec::new();
                        stream.read_to_end(&mut bytes).await?;
                        stream.write_all(&bytes).await?;
                        stream.shutdown().await?;
                        Ok::<_, rama_core::error::BoxError>(())
                    });
                    Ok::<_, Infallible>(response)
                }),
            )
            .await
    })
}

async fn ordinary_origin(request: Request) -> Response {
    assert!(!request.extensions().self_contains::<OnUpgrade>());
    let trailers_supported = request.version() == Version::HTTP_2;
    if request.uri().path_or_root().as_ref() == "/empty" {
        return Response::builder()
            .status(StatusCode::NO_CONTENT)
            .body(Body::empty())
            .unwrap();
    }
    let body = request.into_body().collect().await.unwrap().to_bytes();
    let mut reply = Response::new(Body::from([&b"ordinary:"[..], body.as_ref()].concat()));
    if trailers_supported {
        let mut trailers = HeaderMap::new();
        trailers.insert("x-final", "done".parse().unwrap());
        reply
            .headers_mut()
            .insert(header::TRAILER, "x-final".parse().unwrap());
        reply = reply.map(|body| body.with_trailer_headers(trailers));
    }
    reply
}

async fn ordinary_exchanges(client: &HttpClientService<Body>, version: Version) {
    for (method, path, body, status) in [
        (Method::GET, "body", "", StatusCode::OK),
        (Method::POST, "body", "post bytes", StatusCode::OK),
        (Method::GET, "empty", "", StatusCode::NO_CONTENT),
    ] {
        let request = Request::builder()
            .method(method)
            .uri(format!("http://localhost/{path}"))
            .version(version)
            .header("x-ordinary", "yes")
            .header(header::TE, "trailers");
        let request = if version == Version::HTTP_11 {
            request.header(header::CONNECTION, "TE")
        } else {
            request
        };
        let request = request.body(Body::from(body)).unwrap();
        let response = client.serve(request).await.unwrap();
        assert_eq!(response.status(), status);
        assert!(!response.extensions().self_contains::<OnUpgrade>());
        let received = response.into_body().collect().await.unwrap();
        if status == StatusCode::OK {
            if version == Version::HTTP_2 {
                assert_eq!(received.trailers().unwrap()["x-final"], "done");
            }
            assert_eq!(received.to_bytes(), format!("ordinary:{body}"));
        } else {
            assert!(received.to_bytes().is_empty());
        }
    }
}

fn tag_forward(
    calls: Arc<AtomicUsize>,
    tag: &'static [u8],
) -> impl Service<BridgeIo<Upgraded, Upgraded>, Output = (), Error = std::io::Error> + Clone {
    service_fn(
        move |Bridge {
                  mut ingress,
                  mut egress,
              }: BridgeIo<Upgraded, Upgraded>| {
            calls.fetch_add(1, Ordering::Relaxed);
            async move {
                egress.write_all(tag).await?;
                tokio::io::copy_bidirectional(&mut ingress, &mut egress)
                    .await
                    .map(drop)
            }
        },
    )
}

async fn echo(
    conn: &impl Service<Request, Output = Response, Error: std::fmt::Debug>,
    form: Form,
    payload: &[u8],
    tag: &[u8],
) {
    let response = conn.serve(form.request()).await.unwrap();
    assert_eq!(response.status(), form.status(), "{form:?}");
    let mut tunnel = handle_upgrade(&response).await.unwrap();
    tunnel.write_all(payload).await.unwrap();
    tunnel.shutdown().await.unwrap();
    let mut echoed = Vec::new();
    tunnel.read_to_end(&mut echoed).await.unwrap();
    assert_eq!(echoed, [tag, payload].concat(), "{form:?}");
}

#[tokio::test]
async fn mitm_upgrade_fallbacks_preserve_streams_and_selection_order() {
    timeout(LIMIT, async {
        for form in [
            Form::Connect(Version::HTTP_10),
            Form::Connect(Version::HTTP_11),
            Form::H1Upgrade,
            Form::Connect(Version::HTTP_2),
            Form::H2Extended,
        ] {
            for (custom, explicit, expected) in [
                (false, false, &b""[..]),
                (true, false, &b"fallback:"[..]),
                (true, true, &b"selected:"[..]),
            ] {
                let fallback_calls = Arc::new(AtomicUsize::new(0));
                let selected_calls = Arc::new(AtomicUsize::new(0));
                let scope = WeakScope::detached();
                let relay = HttpMitmRelay::new(scope.clone()).with_http_middleware((
                    HttpUpgradeMitmRelayLayer::new(
                        scope,
                        MatcherServicePair::new(
                            explicit,
                            MatcherServicePair::new(
                                true,
                                tag_forward(selected_calls.clone(), b"selected:"),
                            ),
                        ),
                    ),
                    ArcLayer::new(),
                ));
                let relay = if custom {
                    relay.with_upgrade_fallback(tag_forward(fallback_calls.clone(), b"fallback:"))
                } else {
                    relay
                };
                let (client, upstream, relay) = wire(relay);
                let origin = origin(form, upstream);
                let client = connect(client, form).await.unwrap();
                if custom
                    && !explicit
                    && matches!(form, Form::Connect(Version::HTTP_11 | Version::HTTP_2))
                {
                    ordinary_exchanges(&client, form.version()).await;
                    assert_eq!(fallback_calls.load(Ordering::Relaxed), 0);
                }
                let requests = if form.version() == Version::HTTP_2 {
                    tokio::join!(
                        echo(&client, form, b"one", expected),
                        echo(&client, form, b"two", expected),
                    );
                    2
                } else {
                    echo(&client, form, b"one", expected).await;
                    1
                };
                assert_eq!(
                    fallback_calls.load(Ordering::Relaxed),
                    requests * usize::from(custom && !explicit),
                    "{form:?}",
                );
                assert_eq!(
                    selected_calls.load(Ordering::Relaxed),
                    requests * usize::from(explicit),
                    "{form:?}"
                );
                drop(client);
                finish(relay, origin).await;
            }
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn h2_fallback_only_runs_for_a_locally_accepted_upgrade() {
    timeout(LIMIT, async {
        let form = Form::H2Extended;
        let calls = Arc::new(AtomicUsize::new(0));
        let relay = HttpMitmRelay::<_, bool>::new(WeakScope::detached())
            .with_upgrade_fallback(tag_forward(calls.clone(), b"fallback:"))
            .with_http_middleware((
                MapOutputLayer::new(|response: Response| {
                    let Some(status) = response.headers().get("x-replace") else {
                        return response;
                    };
                    Response::builder()
                        .status(status.to_str().unwrap().parse::<u16>().unwrap())
                        .body(Body::empty())
                        .unwrap()
                        .with_extensions(response.extensions().fork())
                }),
                ArcLayer::new(),
            ));
        let (client, upstream, relay) = wire(relay);
        let origin = origin(form, upstream);
        let client = connect(client, form).await.unwrap();

        for (header, replacement, expected) in [
            ("x-refuse", "yes", StatusCode::FORBIDDEN),
            ("x-replace", "403", StatusCode::FORBIDDEN),
            ("x-replace", "200", StatusCode::OK),
        ] {
            let mut request = form.request();
            request
                .headers_mut()
                .insert(header, replacement.parse().unwrap());
            let response = client.serve(request).await.unwrap();
            assert_eq!(response.status(), expected);
            drop(response);
            assert_eq!(calls.load(Ordering::Relaxed), 0);
        }

        // A live stream on the same connection must still acquire its own upgrade.
        echo(&client, form, b"still open", b"fallback:").await;
        assert_eq!(calls.load(Ordering::Relaxed), 1);
        drop(client);
        finish(relay, origin).await;
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn http10_upgrade_header_does_not_open_a_tunnel() {
    timeout(LIMIT, async {
        for (request, response_status, response_body) in [
            (&b"GET /body HTTP/1.0\r\nHost: localhost\r\nConnection: Upgrade\r\nUpgrade: rama-test-echo\r\nx-ordinary: yes\r\n\r\n"[..], &b"HTTP/1.0 200"[..], &b"ordinary:"[..]),
            (&b"POST /body HTTP/1.0\r\nHost: localhost\r\nx-ordinary: yes\r\nContent-Length: 4\r\n\r\npost"[..], &b"HTTP/1.0 200"[..], &b"ordinary:post"[..]),
            (&b"GET /empty HTTP/1.0\r\nHost: localhost\r\nx-ordinary: yes\r\n\r\n"[..], &b"HTTP/1.0 204"[..], &b"\r\n\r\n"[..]),
        ] {
        let calls = Arc::new(AtomicUsize::new(0));
        let relay = HttpMitmRelay::<_, bool>::new(WeakScope::detached())
            .with_upgrade_fallback(tag_forward(calls.clone(), b"fallback:"));
        let (mut client, upstream, relay) = wire(relay);
        let origin = origin(Form::Connect(Version::HTTP_10), upstream);
        client.write_all(request).await.unwrap();
        let mut reply = Vec::new();
        client.read_to_end(&mut reply).await.unwrap();
        assert!(reply.starts_with(response_status));
        assert!(reply.ends_with(response_body));
        assert_eq!(calls.load(Ordering::Relaxed), 0);
        drop(client);
        finish(relay, origin).await;
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn losing_the_origin_during_setup_does_not_run_the_fallback() {
    timeout(LIMIT, async {
        for version in [Version::HTTP_11, Version::HTTP_2] {
            let form = Form::Connect(version);
            let calls = Arc::new(AtomicUsize::new(0));
            let relay = HttpMitmRelay::<_, bool>::new(WeakScope::detached())
                .with_upgrade_fallback(tag_forward(calls.clone(), b"fallback:"));
            let (client, upstream, relay) = wire(relay);
            drop(upstream);
            if let Ok(client) = connect(client, form).await
                && let Ok(response) = client.serve(form.request()).await
            {
                assert!(response.status().is_server_error(), "{form:?}");
            }
            _ = relay.await.unwrap();
            assert_eq!(calls.load(Ordering::Relaxed), 0);
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn active_fallback_drains_on_graceful_shutdown_and_drops_on_abort() {
    timeout(LIMIT, async {
        for version in [Version::HTTP_11, Version::HTTP_2] {
            for (hard, drop_relay) in [(false, false), (true, false), (true, true)] {
                let form = Form::Connect(version);
                let (events, mut observed) = tokio::sync::mpsc::unbounded_channel();
                let fallback = service_fn(
                    move |Bridge {
                              mut ingress,
                              mut egress,
                          }: BridgeIo<Upgraded, Upgraded>| {
                        let events = events.clone();
                        async move {
                            let _drop = rama_utils::guard::DropGuard::new(|| {
                                _ = events.send("dropped");
                            });
                            events.send("started").unwrap();
                            tokio::io::copy_bidirectional(&mut ingress, &mut egress)
                                .await
                                .map(drop)
                        }
                    },
                );
                let scope = Scope::new();
                let relay = HttpMitmRelay::<_, bool>::new(scope.clone_weak())
                    .with_upgrade_fallback(fallback);
                let (client, upstream, relay) = wire(relay);
                let origin = origin(form, upstream);
                let client = connect(client, form).await.unwrap();
                let response = client.serve(form.request()).await.unwrap();
                assert_eq!(response.status(), StatusCode::OK);
                let mut tunnel = handle_upgrade(&response).await.unwrap();
                assert_eq!(observed.recv().await, Some("started"));
                if hard {
                    if drop_relay {
                        relay.abort();
                    } else {
                        scope.abort(Cause::Reason("fixture abort"));
                    }
                    assert_eq!(observed.recv().await, Some("dropped"));
                } else {
                    scope.cancel(Cause::Reason("fixture drain"));
                    assert!(!relay.is_finished());
                    tunnel.write_all(b"after notice").await.unwrap();
                    tunnel.shutdown().await.unwrap();
                    let mut echoed = Vec::new();
                    tunnel.read_to_end(&mut echoed).await.unwrap();
                    assert_eq!(echoed, b"after notice");
                    assert_eq!(observed.recv().await, Some("dropped"));
                }
                drop(tunnel);
                drop(client);
                let (relay, origin) = tokio::join!(relay, origin);
                if drop_relay {
                    assert!(relay.unwrap_err().is_cancelled());
                } else if hard {
                    _ = relay.unwrap();
                } else {
                    relay.unwrap().unwrap();
                }
                origin.unwrap().unwrap();
            }
        }
    })
    .await
    .unwrap();
}
