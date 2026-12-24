//! Every ordered HTTP/1.1, HTTP/2 and HTTP/3 relay pair over memory transports.
//! Real wire engines exercise version adaptation, framing and streaming together.
#![cfg(feature = "quic")]
#![expect(clippy::expect_used, reason = "test assertions identify failed stages")]

use rama_core::{
    Layer, Service, ServiceInput, extensions::ExtensionsRef as _, futures::stream,
    graceful::WeakScope, rt::spawn, service::service_fn,
};
use rama_http::{
    Body, HeaderMap, HeaderValue, Method, Request, Response, StatusCode, Version,
    body::{CollectOptions, Frame, SizeHint, util::BodyExt as _},
    conn::{H2ClientContextParams, H2SettingsLimits},
    layer::{
        remove_header::RemoveResponseHeaderLayer,
        retry::{
            ManagedPolicy, Retry, RetryBody,
            managed::DoNotRetry,
            storage::{FsReplayStore, MemoryReplay, ReplayStore},
        },
        version_adapter::{ResponseVersionAdapter, adapt_request_version},
    },
    request::Parts,
};
use rama_http_backend::{
    client::{Http3Transport, HttpClientService, http_connect},
    server::HttpServer,
};
use rama_http_core::h3::{connection::Config, transport::BoxedConnection};
use rama_http_types::proto::h2::frame::Settings;
use rama_net::address::SocketAddress;
use rama_quic::{Connection, Endpoint, TransportConfig, tls::TlsOptions};
use rama_tls::{
    client::TlsClientConfig,
    server::{GeneratedServerAuthConfig, ServerAuthData, TlsServerConfig},
};
use rama_udp::test_utils::MemoryDatagramSocket;
use rama_utils::octets::{kib, kib_u32};
use std::{convert::Infallible, num::NonZeroUsize, sync::Arc, time::Duration};
use tokio::{sync::mpsc, time::timeout};

const LIMIT: Duration = Duration::from_secs(20);
const VERSIONS: [Version; 3] = [Version::HTTP_11, Version::HTTP_2, Version::HTTP_3];

/// A connected in-memory QUIC pair.
struct QuicPair {
    client_endpoint: Endpoint,
    server_endpoint: Endpoint,
    client: Connection,
    server: Connection,
}

impl QuicPair {
    async fn new() -> Self {
        let identity = ServerAuthData::new_generated(GeneratedServerAuthConfig::default())
            .expect("server identity");
        let alpn = || [b"h3".as_slice().into()].into_iter().collect();
        let server_tls = TlsServerConfig::new()
            .with_alpn(alpn())
            .with_server_auth(identity.clone());
        let client_tls = TlsClientConfig::new()
            .with_alpn(alpn())
            .try_with_server_trust_anchors([identity
                .cert_chain
                .last()
                .expect("certificate")
                .clone()])
            .expect("trust anchors");
        let transport = || {
            let mut transport = TransportConfig::default();
            Config::default()
                .configure_transport(&mut transport)
                .expect("transport config");
            Arc::new(transport)
        };
        let mut server_config =
            rama_quic::ServerConfig::try_from_rama_tls(&server_tls, TlsOptions::default())
                .expect("server config");
        server_config.set_transport_config(transport());
        let mut client_config =
            rama_quic::ClientConfig::try_from_rama_tls(&client_tls, TlsOptions::default())
                .expect("client config");
        client_config.set_transport_config(transport());
        let (server_socket, client_socket) = MemoryDatagramSocket::pair(
            SocketAddress::local_ipv4(443),
            SocketAddress::local_ipv4(444),
            NonZeroUsize::MIN,
        );
        let server_endpoint = Endpoint::build(WeakScope::detached())
            .with_server_config(server_config)
            .with_datagram_socket(server_socket)
            .expect("server endpoint");
        let client_endpoint = Endpoint::build(WeakScope::detached())
            .with_datagram_socket(client_socket)
            .expect("client endpoint");
        let accept = spawn({
            let endpoint = server_endpoint.clone();
            async move {
                endpoint
                    .accept()
                    .await
                    .expect("incoming")
                    .await
                    .expect("accepted")
            }
        });
        let client = client_endpoint
            .connect_with(
                client_config,
                server_endpoint.local_addr().expect("server address"),
                "localhost",
            )
            .expect("connect")
            .await
            .expect("connected");
        let server = accept.await.expect("accept task");
        Self {
            client_endpoint,
            server_endpoint,
            client,
            server,
        }
    }

    async fn close(self) {
        self.client.close(0u32, b"test complete");
        tokio::join!(
            self.client_endpoint.shutdown(),
            self.server_endpoint.shutdown()
        );
    }
}

fn handshake_request(version: Version) -> Request {
    Request::builder()
        .version(version)
        .uri("https://localhost/compat?x=1")
        .body(Body::empty())
        .expect("request")
}

/// One HTTP hop: `service` behind a real server engine on `version`, and a client of it.
struct Hop {
    client: Arc<HttpClientService<Body>>,
    quic: Option<QuicPair>,
}

impl Hop {
    async fn start<S>(version: Version, service: S) -> Self
    where
        S: Service<rama_http::Request, Output = Response, Error = Infallible> + Clone,
    {
        Self::start_with_h2_client_params(version, service, None).await
    }

    async fn start_with_h2_client_params<S>(
        version: Version,
        service: S,
        params: Option<H2ClientContextParams>,
    ) -> Self
    where
        S: Service<rama_http::Request, Output = Response, Error = Infallible> + Clone,
    {
        let scope = WeakScope::detached();
        if version == Version::HTTP_3 {
            let quic = QuicPair::new().await;
            let server = HttpServer::new_http3(scope.clone());
            let service = server.service(service);
            let connection = quic.server.clone();
            spawn(async move {
                _ = service.serve(connection).await;
            });
            let transport = Http3Transport {
                connection: BoxedConnection::new(quic.client.clone()),
                config: Arc::new(Config::default()),
            };
            let client = http_connect(transport, handshake_request(version), scope)
                .await
                .expect("HTTP/3 client")
                .conn;
            return Self {
                client: Arc::new(client),
                quic: Some(quic),
            };
        }
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        spawn({
            let scope = scope.clone();
            async move {
                if version == Version::HTTP_2 {
                    let server = HttpServer::new_h2(scope);
                    _ = server.serve(ServiceInput::new(server_io), service).await;
                } else {
                    _ = HttpServer::new_http1(scope)
                        .serve(ServiceInput::new(server_io), service)
                        .await;
                }
            }
        });
        let request = handshake_request(version);
        if let Some(params) = params {
            request.extensions().insert(params);
        }
        let client = http_connect(ServiceInput::new(client_io), request, scope)
            .await
            .expect("stream client")
            .conn;
        Self {
            client: Arc::new(client),
            quic: None,
        }
    }

    async fn close(self) {
        drop(self.client);
        if let Some(quic) = self.quic {
            quic.close().await;
        }
    }
}

/// Cross-version forwarding composes a server and client; HttpMitmRelay itself
/// preserves the protocol. Omitting a cap on the H2 wire must retain the chosen
/// local response budget through adaptation back to HTTP/1.
#[tokio::test]
async fn http1_to_http2_forwarding_preserves_configured_header_budget() {
    timeout(LIMIT, async {
        for cap in [kib_u32(16), H2SettingsLimits::default().header_list_size] {
            let origin = Hop::start_with_h2_client_params(
                Version::HTTP_2,
                service_fn(|_: Request| async {
                    Ok::<_, Infallible>(
                        Response::builder()
                            .header("x-large", "r".repeat(kib(20)))
                            .body(Body::from("accepted"))
                            .expect("origin response"),
                    )
                }),
                Some(H2ClientContextParams {
                    initial_settings: Some(Arc::new(
                        Settings::from_ordered_entries(Box::new([])).expect("empty SETTINGS"),
                    )),
                    max_header_list_size: Some(cap),
                    ..Default::default()
                }),
            )
            .await;
            let upstream = origin.client.clone();
            let forward = Arc::new(ResponseVersionAdapter::new(service_fn(
                move |mut req: Request| {
                    let upstream = upstream.clone();
                    async move {
                        adapt_request_version(&mut req, Version::HTTP_2).expect("adapt request");
                        let response = upstream.serve(req).await.unwrap_or_else(|_| {
                            Response::builder()
                                .status(StatusCode::BAD_GATEWAY)
                                .body(Body::empty())
                                .expect("error response")
                        });
                        Ok::<_, Infallible>(response)
                    }
                },
            )));
            let proxy =
                Hop::start(
                    Version::HTTP_11,
                    service_fn(move |req: Request| {
                        let forward = forward.clone();
                        async move {
                            Ok::<_, Infallible>(forward.serve(req).await.expect("adapt response"))
                        }
                    }),
                )
                .await;
            let response = proxy
                .client
                .serve(handshake_request(Version::HTTP_11))
                .await
                .expect("forwarded response");
            assert_eq!(response.version(), Version::HTTP_11);
            if cap == kib_u32(16) {
                assert_eq!(response.status(), StatusCode::BAD_GATEWAY);
            } else {
                assert_eq!(response.status(), StatusCode::OK);
                assert_eq!(response.headers()["x-large"].len(), kib(20));
                assert_eq!(
                    response
                        .into_body()
                        .collect()
                        .await
                        .expect("body")
                        .to_bytes(),
                    "accepted"
                );
            }
            proxy.close().await;
            origin.close().await;
        }
    })
    .await
    .expect("header budget forwarding timed out");
}

async fn matrix(ingress: Version, egress: Version) {
    let (upload_end, observed_end) = tokio::sync::oneshot::channel();
    let upload_end = Arc::new(parking_lot::Mutex::new(Some(upload_end)));
    let origin = Hop::start(
        egress,
        service_fn(move |req: Request| {
            let upload_end = upload_end.clone();
            async move {
                assert_eq!(req.version(), egress);
                assert_eq!(req.uri().path_or_root(), "/compat");
                assert_eq!(req.uri().query_or_empty(), "x=1");
                assert_eq!(req.headers()["x-compat"], "preserved");
                if egress >= Version::HTTP_2 {
                    assert!(!req.headers().contains_key("transfer-encoding"));
                    assert!(!req.headers().contains_key("connection"));
                    assert!(!req.headers().contains_key("x-client-hop"));
                }
                if req.headers().contains_key("x-cookie-check") {
                    assert_eq!(
                        req.headers()
                            .get_all("early-data")
                            .iter()
                            .map(HeaderValue::as_bytes)
                            .collect::<Vec<_>>(),
                        [b"invalid".as_slice(), b"0"]
                    );
                    let values: Vec<_> = req
                        .headers()
                        .get_all("cookie")
                        .iter()
                        .map(|value| value.to_str().expect("cookie text"))
                        .collect();
                    assert_eq!(values.join("; "), "a=1; b=2");
                    if egress == Version::HTTP_11 {
                        assert_eq!(values.len(), 1);
                    }
                }
                if let Some(expected) = req.headers().get("x-expected-length") {
                    assert_eq!(req.headers()["content-length"], expected);
                    assert!(!req.headers().contains_key("transfer-encoding"));
                }
                if req.headers().contains_key("x-unknown-length") {
                    assert!(!req.headers().contains_key("content-length"));
                    if egress == Version::HTTP_11 {
                        assert_eq!(req.headers()["transfer-encoding"], "chunked");
                    }
                }
                let method = req.method().clone();
                let status = req
                    .headers()
                    .get("x-status")
                    .map(|v| StatusCode::from_bytes(v.as_bytes()).expect("test status"));
                let observe = req.headers().contains_key("x-observe-upload");
                let mut body = req.into_body();
                if observe {
                    let sender = upload_end.lock().take();
                    body = Body::from_frame_stream(stream::unfold(
                        (body, sender),
                        |(mut body, mut sender)| async move {
                            let Some(frame) = body.frame().await else {
                                if let Some(sender) = sender {
                                    _ = sender.send(true);
                                }
                                return None;
                            };
                            if frame.is_err()
                                && let Some(sender) = sender.take()
                            {
                                _ = sender.send(false);
                            }
                            Some((frame, (body, sender)))
                        },
                    ));
                }
                let mut response = Response::new(body);
                response
                    .headers_mut()
                    .insert("early-data", HeaderValue::from_static("1"));
                if egress == Version::HTTP_11 {
                    response
                        .headers_mut()
                        .insert("connection", HeaderValue::from_static("x-origin-hop"));
                    response
                        .headers_mut()
                        .insert("x-origin-hop", HeaderValue::from_static("private"));
                }
                if method == Method::HEAD {
                    *response.body_mut() = Body::from("not sent for HEAD");
                    response
                        .headers_mut()
                        .insert("content-length", HeaderValue::from_static("17"));
                }
                if let Some(status) = status {
                    *response.status_mut() = status;
                    *response.body_mut() = Body::from("discard");
                    response
                        .headers_mut()
                        .insert("content-length", HeaderValue::from_static("7"));
                    response
                        .headers_mut()
                        .insert("content-type", HeaderValue::from_static("application/json"));
                }
                response
                    .headers_mut()
                    .insert("trailer", HeaderValue::from_static("x-checksum"));
                response
                    .headers_mut()
                    .insert("x-origin", HeaderValue::from_static("preserved"));
                Ok::<_, Infallible>(response)
            }
        }),
    )
    .await;
    let upstream = origin.client.clone();
    let relay = Arc::new(
        ResponseVersionAdapter::new(
            RemoveResponseHeaderLayer::hop_by_hop().into_layer(
                service_fn(move |mut req: Request| {
                    let upstream = upstream.clone();
                    async move {
                        adapt_request_version(&mut req, egress)?;
                        upstream.serve(req).await
                    }
                })
                .boxed(),
            ),
        )
        .boxed(),
    );
    let proxy = Hop::start(
        ingress,
        service_fn(move |req: Request| {
            let relay = relay.clone();
            async move { Ok::<_, Infallible>(relay.serve(req).await.expect("relay")) }
        }),
    )
    .await;
    for kind in 0..4 {
        let body = match kind {
            0 => Body::empty(),
            1 => Body::from("known length payload"),
            3 => Body::from(vec![b'x'; 256 * 1024]),
            _ => Body::from_frame_stream(stream::iter([
                Ok::<_, Infallible>(Frame::data("chunk one".into())),
                Ok(Frame::data(" and chunk two".into())),
            ])),
        };
        let mut req = handshake_request(ingress);
        *req.method_mut() = Method::POST;
        if ingress == Version::HTTP_11 {
            req.headers_mut().insert(
                "connection",
                HeaderValue::from_static("x-client-hop, EaRlY-DaTa"),
            );
            req.headers_mut()
                .insert("x-client-hop", HeaderValue::from_static("private"));
        }
        req.headers_mut()
            .insert("x-compat", HeaderValue::from_static("preserved"));
        if kind == 1 {
            req.headers_mut()
                .insert("content-length", HeaderValue::from_static("20"));
            req.headers_mut()
                .insert("x-expected-length", HeaderValue::from_static("20"));
            req.headers_mut()
                .insert("expect", HeaderValue::from_static("100-continue"));
        }
        if kind == 2 {
            req.headers_mut()
                .insert("x-unknown-length", HeaderValue::from_static("1"));
        }
        req.headers_mut()
            .append("cookie", HeaderValue::from_static("a=1"));
        req.headers_mut()
            .append("cookie", HeaderValue::from_static("b=2"));
        req.headers_mut()
            .insert("x-cookie-check", HeaderValue::from_static("1"));
        req.headers_mut()
            .append("early-data", HeaderValue::from_static("invalid"));
        req.headers_mut()
            .append("early-data", HeaderValue::from_static("0"));
        *req.body_mut() = body;
        let response = proxy.client.serve(req).await.expect("response");
        assert_eq!(response.version(), ingress);
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(response.headers()["x-origin"], "preserved");
        assert!(!response.headers().contains_key("x-origin-hop"));
        assert_eq!(response.headers()["early-data"], "1");
        if ingress >= Version::HTTP_2 {
            assert!(!response.headers().contains_key("connection"));
        }
        let bytes = response
            .into_body()
            .collect()
            .await
            .expect("body")
            .to_bytes();
        let expected = match kind {
            0 => vec![],
            1 => b"known length payload".to_vec(),
            2 => b"chunk one and chunk two".to_vec(),
            _ => vec![b'x'; 256 * 1024],
        };
        assert_eq!(bytes.as_ref(), expected.as_slice());
    }
    // Keep the producer open until the first echoed bytes reach the client.
    // Collecting either request or response in the proxy deadlocks this assertion.
    let (tx, rx) = mpsc::channel(1);
    let body = Body::from_frame_stream(stream::unfold(rx, |mut rx| async move {
        rx.recv()
            .await
            .map(|frame| (Ok::<_, Infallible>(frame), rx))
    }));
    let mut req = handshake_request(ingress);
    *req.method_mut() = Method::POST;
    req.headers_mut()
        .insert("x-compat", HeaderValue::from_static("preserved"));
    req.headers_mut()
        .insert("te", HeaderValue::from_static("trailers"));
    req.headers_mut()
        .insert("trailer", HeaderValue::from_static("x-checksum"));
    *req.body_mut() = body;
    tx.send(Frame::data("first".into()))
        .await
        .expect("first chunk");
    let mut response = proxy
        .client
        .serve(req)
        .await
        .expect("stream response")
        .into_body();
    let first = response
        .frame()
        .await
        .expect("first frame")
        .expect("first data");
    assert_eq!(first.data_ref().expect("data").as_ref(), b"first");
    tx.send(Frame::data("second".into()))
        .await
        .expect("second chunk");
    // Trailers are explicitly announced to HTTP/1 peers.
    let mut trailers = HeaderMap::new();
    trailers.insert("x-checksum", HeaderValue::from_static("done"));
    tx.send(Frame::trailers(trailers)).await.expect("trailers");
    drop(tx);
    let rest = response.collect().await.expect("stream rest");
    assert_eq!(
        rest.trailers().expect("preserved trailers")["x-checksum"],
        "done"
    );
    assert_eq!(rest.to_bytes().as_ref(), b"second");
    for (method, status, length) in [
        (Method::HEAD, StatusCode::OK, Some("17")),
        (Method::GET, StatusCode::NO_CONTENT, None),
        (Method::GET, StatusCode::RESET_CONTENT, Some("0")),
        (Method::GET, StatusCode::NOT_MODIFIED, Some("7")),
    ] {
        let mut req = handshake_request(ingress);
        *req.method_mut() = method.clone();
        req.headers_mut()
            .insert("x-compat", HeaderValue::from_static("preserved"));
        if method == Method::GET {
            req.headers_mut().insert(
                "x-status",
                HeaderValue::from_str(status.as_str()).expect("status"),
            );
        }
        let response = proxy.client.serve(req).await.expect("bodyless response");
        assert_eq!(response.status(), status);
        if method == Method::GET {
            assert_eq!(response.headers()["content-type"], "application/json");
        }
        assert_eq!(
            response
                .headers()
                .get("content-length")
                .map(|v| v.to_str().expect("length")),
            length,
            "{ingress:?} -> {egress:?} {status}"
        );
        assert!(
            response
                .into_body()
                .collect()
                .await
                .expect("bodyless payload")
                .to_bytes()
                .is_empty()
        );
    }
    // A failed streaming upload must not become a successful truncated echo.
    let (tx, rx) = mpsc::channel(1);
    let body = Body::from_frame_stream(stream::unfold(rx, |mut rx| async move {
        rx.recv().await.map(|frame| (frame, rx))
    }));
    let mut req = handshake_request(ingress);
    *req.method_mut() = Method::POST;
    req.headers_mut()
        .insert("x-compat", HeaderValue::from_static("preserved"));
    req.headers_mut()
        .insert("x-observe-upload", HeaderValue::from_static("1"));
    *req.body_mut() = body;
    tx.send(Ok(Frame::data("before failure".into())))
        .await
        .expect("initial data");
    let mut response = proxy
        .client
        .serve(req)
        .await
        .expect("failure response head")
        .into_body();
    assert!(
        response
            .frame()
            .await
            .expect("initial frame")
            .expect("initial bytes")
            .is_data()
    );
    tx.send(Err(std::io::Error::other("injected upload failure")))
        .await
        .expect("inject failure");
    drop(tx);
    assert!(
        response.collect().await.is_err(),
        "{ingress:?} -> {egress:?}: upload error was swallowed"
    );
    // Cancellation drops the observer sender. A clean origin EOS is forbidden,
    // even if the first-hop reset already made the client report an error.
    assert_ne!(
        observed_end.await,
        Ok(true),
        "{ingress:?} -> {egress:?}: origin saw clean EOF after upload failure"
    );
    proxy.close().await;
    origin.close().await;
}

#[tokio::test]
async fn all_http_version_pairs_stream_requests_and_responses() {
    for ingress in VERSIONS {
        for egress in VERSIONS {
            timeout(LIMIT, matrix(ingress, egress))
                .await
                .unwrap_or_else(|_| panic!("{ingress:?} -> {egress:?} stalled"));
        }
    }
}

/// Fresh connections isolate each failure from the previous stream's teardown.
#[tokio::test]
async fn all_http_version_pairs_reject_truncated_responses() {
    for ingress in VERSIONS {
        for egress in VERSIONS {
            for short_length in [false, true] {
                timeout(LIMIT, async {
                    let (tx, rx) = mpsc::channel(1);
                    let rx = Arc::new(parking_lot::Mutex::new(Some(rx)));
                    let origin = Hop::start(egress, service_fn(move |req: Request| {
                        assert_eq!(req.version(), egress);
                        let rx = rx.lock().take().expect("one request");
                        async move {
                            let body = Body::from_frame_stream(stream::unfold(rx, |mut rx| async move {
                                rx.recv().await.map(|frame| (frame, rx))
                            }));
                            let mut response = Response::new(body);
                            if short_length {
                                response.headers_mut().insert("content-length", HeaderValue::from_static("100"));
                            }
                            Ok::<_, Infallible>(response)
                        }
                    })).await;
                    let upstream = origin.client.clone();
                    let relay = ResponseVersionAdapter::new(service_fn(move |mut req: Request| {
                        let upstream = upstream.clone();
                        async move {
                            adapt_request_version(&mut req, egress).expect("adapt request");
                            let response = upstream.serve(req).await.unwrap_or_else(|_| {
                                let mut response = Response::new(Body::empty());
                                *response.status_mut() = StatusCode::BAD_GATEWAY;
                                response
                            });
                            Ok::<_, Infallible>(response)
                        }
                    }));
                    let relay = Arc::new(relay);
                    let proxy = Hop::start(ingress, service_fn(move |req| {
                        let relay = relay.clone();
                        async move { Ok::<_, Infallible>(relay.serve(req).await.expect("relay response")) }
                    })).await;
                    tx.send(Ok(Frame::data("first".into()))).await.expect("first chunk");
                    let response = proxy.client.serve(handshake_request(ingress)).await;
                    let response = response.expect("response headers must arrive before injecting failure");
                    assert_eq!(response.status(), StatusCode::OK);
                    let mut body = response.into_body();
                    let first = body.frame().await.expect("initial frame").expect("initial data");
                    assert_eq!(first.data_ref().expect("data").as_ref(), b"first");
                    if !short_length {
                        tx.send(Err(std::io::Error::other("injected origin failure"))).await.expect("inject error");
                    }
                    drop(tx);
                    assert!(body.collect().await.is_err(), "{ingress:?} -> {egress:?}, short length={short_length}: truncated response succeeded");
                    proxy.close().await;
                    origin.close().await;
                }).await.unwrap_or_else(|_| panic!("{ingress:?} -> {egress:?}, short length={short_length}: stalled"));
            }
        }
    }
}

#[tokio::test]
async fn one_shot_and_replayed_bodies_preserve_content_length_on_the_wire() {
    timeout(LIMIT, async {
        let parent = rama_utils::fs::TempDir::new()
            .await
            .expect("temp directory");
        let disk: Arc<dyn ReplayStore> = Arc::new(
            FsReplayStore::new(parent.path(), 0, 5, 5)
                .await
                .expect("disk store"),
        );
        let memory: Arc<dyn ReplayStore> = Arc::new(MemoryReplay::default());
        for version in VERSIONS {
            let origin = Hop::start(
                version,
                service_fn(move |req: Request| async move {
                    // H1/H2 infer this field from the hint. H3 does not synthesize it.
                    if version != Version::HTTP_3 {
                        assert_eq!(req.headers()["content-length"], "5");
                    }
                    assert!(!req.headers().contains_key("transfer-encoding"));
                    assert_eq!(
                        req.into_body()
                            .collect()
                            .await
                            .expect("request body")
                            .to_bytes(),
                        "hello"
                    );
                    Ok::<_, Infallible>(Response::new(Body::empty()))
                }),
            )
            .await;
            for (store, do_not_retry, cap, expected_attempts) in [
                (&memory, true, Some(5), 1),
                (&memory, false, None, 1),
                (&memory, false, Some(3), 1),
                (&memory, false, Some(5), 2),
                (&disk, false, Some(5), 2),
            ] {
                let attempts = Arc::new(std::sync::atomic::AtomicUsize::new(0));
                let service_attempts = attempts.clone();
                let client = origin.client.clone();
                let retry = Retry::new(
                    ManagedPolicy::default()
                        .with_replay_store(store.clone())
                        .with_prepare_body(move |_: &Parts, _: bool, _: &SizeHint| {
                            cap.map(|cap| CollectOptions::new().with_max_size(cap))
                        }),
                    service_fn(move |req: Request<RetryBody>| {
                        let client = client.clone();
                        let attempt =
                            service_attempts.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        async move {
                            let mut response = client.serve(req.map(Body::from)).await?;
                            if attempt == 0 {
                                *response.status_mut() = StatusCode::SERVICE_UNAVAILABLE;
                            }
                            Ok::<_, rama_core::error::BoxError>(response)
                        }
                    }),
                );
                let request = handshake_request(version).map(|_| Body::from("hello"));
                if do_not_retry {
                    request.extensions().insert(DoNotRetry::default());
                }
                let response = retry.serve(request).await.expect("response");
                assert_eq!(response.status().is_success(), expected_attempts == 2);
                assert_eq!(
                    attempts.load(std::sync::atomic::Ordering::Relaxed),
                    expected_attempts
                );
            }
            origin.close().await;
        }
    })
    .await
    .expect("retry framing timed out");
}
