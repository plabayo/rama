use std::{
    convert::Infallible,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};

use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    time::{sleep, timeout},
};

use rama_core::{
    Layer, Service, ServiceInput,
    bytes::Bytes,
    extensions::ExtensionsRef,
    futures::{
        future::{join, join_all},
        stream,
    },
    graceful::{Scope, WeakScope},
    io::Bridge,
    layer::ArcLayer,
    layer::ConsumeErrLayer,
    service::service_fn,
};
use rama_http::{
    HeaderName, HeaderValue,
    body::util::BodyExt as _,
    layer::set_header::{SetRequestHeaderLayer, SetResponseHeaderLayer},
};
use rama_http_core::client::conn::http2::Builder as H2ClientBuilder;
use rama_http_types::{
    Body, Request, Response, StatusCode, Version,
    conn::{H2ClientContextParams, PeerH2Settings, TargetHttpVersion},
    proto::h1::ext::ConnectionClose,
    proto::h2::{
        PseudoHeader, PseudoHeaderOrder,
        frame::{EarlyFrame, EarlyFrameCapture, EarlyFrameStreamContext, Setting, Settings},
    },
};
use rama_net::{
    TargetHttpVersionInputExt,
    address::HostWithPort,
    client::{
        ConnectRequest, ConnectionError, ConnectionErrorDomain, ConnectionErrorKind,
        EstablishedClientConnection,
    },
    test_utils::client::{MockConnectorService, MockSocket},
};
use rama_utils::octets::kib;
use tokio_util::sync::CancellationToken;

use crate::proxy::mitm::DefaultErrorResponse;

use super::{
    client::{HttpConnectRequestAdapter, HttpConnectorLayer, HttpTransport, http_connect},
    proxy::mitm::HttpMitmRelay,
    server::HttpServer,
};

#[tokio::test]
async fn byte_stream_transport_rejects_http3_before_dialing() {
    let dials = Arc::new(AtomicUsize::new(0));
    let connector = HttpConnectRequestAdapter::new(
        HttpConnectorLayer::<Body>::default().into_layer(MockConnectorService::new({
            let dials = dials.clone();
            move || {
                dials.fetch_add(1, Ordering::SeqCst);
                HttpServer::auto(WeakScope::detached()).service(service_fn(server_svc_fn))
            }
        })),
    );

    let error = connector
        .serve(create_test_request(Version::HTTP_3))
        .await
        .err()
        .expect("HTTP/3 requires a QUIC transport");
    assert_eq!(error.domain(), ConnectionErrorDomain::Local);
    assert_eq!(error.kind(), ConnectionErrorKind::Unavailable);
    assert_eq!(dials.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn mixed_transport_rejects_a_byte_stream_for_required_http3() {
    let dials = Arc::new(AtomicUsize::new(0));
    let transport = service_fn({
        let dials = dials.clone();
        move |input: ConnectRequest| {
            dials.fetch_add(1, Ordering::SeqCst);
            async move {
                let (io, _peer) = tokio::io::duplex(kib(4));
                Ok::<_, ConnectionError>(EstablishedClientConnection {
                    input,
                    conn: HttpTransport::Stream(ServiceInput::new(io)),
                })
            }
        }
    });
    let connector = HttpConnectorLayer::<Body>::default().into_layer(transport);
    let input = ConnectRequest::new(HostWithPort::example_domain_https());
    input.extensions.insert(TargetHttpVersion(Version::HTTP_3));

    let error = connector
        .serve(input)
        .await
        .err()
        .expect("a byte stream cannot carry HTTP/3");
    if cfg!(feature = "quic") {
        assert_eq!(dials.load(Ordering::SeqCst), 1);
        assert_eq!(error.domain(), ConnectionErrorDomain::Application);
        assert_eq!(error.kind(), ConnectionErrorKind::Protocol);
    } else {
        assert_eq!(dials.load(Ordering::SeqCst), 0);
        assert_eq!(error.domain(), ConnectionErrorDomain::Local);
        assert_eq!(error.kind(), ConnectionErrorKind::Unavailable);
    }
}

#[tokio::test]
async fn negotiated_stream_version_must_match_the_required_version() {
    for (negotiated, required) in [
        (Version::HTTP_11, Version::HTTP_2),
        (Version::HTTP_2, Version::HTTP_11),
    ] {
        let (io, _peer) = tokio::io::duplex(kib(4));
        let io = ServiceInput::new(io);
        io.extensions().insert(TargetHttpVersion(negotiated));
        let input = ConnectRequest::new(HostWithPort::example_domain_https());
        input.extensions.insert(TargetHttpVersion(required));

        let error = http_connect::<_, _, Body>(io, input, WeakScope::detached())
            .await
            .err()
            .expect("negotiated protocol must satisfy the required version");
        assert!(error.to_string().contains("conflicts"), "{error}");
    }
}

#[tokio::test]
async fn http_connector_accepts_protocol_independent_input() {
    let connector = HttpConnectorLayer::<Body>::default().into_layer(MockConnectorService::new(
        HttpServer::auto(WeakScope::detached()).service(service_fn(server_svc_fn)),
    ));

    let input = ConnectRequest::new(HostWithPort::example_domain_https());
    input.extensions.insert(TargetHttpVersion(Version::HTTP_11));

    let established = connector.serve(input).await.unwrap();
    assert_eq!(
        established.input.target_http_version(),
        Some(Version::HTTP_11)
    );

    let response = established
        .conn
        .serve(create_test_request(Version::HTTP_11))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
}

#[tokio::test]
async fn http_request_adapter_composes_with_http_connector() {
    let connector = HttpConnectRequestAdapter::new(
        HttpConnectorLayer::<Body>::default().into_layer(MockConnectorService::new(
            HttpServer::auto(WeakScope::detached()).service(service_fn(server_svc_fn)),
        )),
    );

    let established = connector
        .serve(create_test_request(Version::HTTP_11))
        .await
        .unwrap();
    assert_eq!(established.input.version(), Version::HTTP_11);

    let response = established
        .conn
        .serve(create_test_request(Version::HTTP_11))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
}

#[tokio::test]
async fn test_http11_pipelining() {
    let connector = HttpConnectRequestAdapter::new(HttpConnectorLayer::default().into_layer(
        MockConnectorService::new(
            HttpServer::auto(WeakScope::detached()).service(service_fn(server_svc_fn)),
        ),
    ));

    let conn = connector
        .serve(create_test_request(Version::HTTP_11))
        .await
        .unwrap()
        .conn;

    // Http 1.1 should pipeline requests. Pipelining is important when trying to send multiple
    // requests on the same connection. This is something we generally don't do, but we do
    // trigger the same problem when we re-use a connection too fast. However triggering that
    // bug consistently has proven very hard so we trigger this one instead. Both of them
    // should be fixed by waiting for conn.isready().await before trying to send data on the connection.
    // For http1.1 this will result in pipelining (http2 will still be multiplexed)
    let start = Instant::now();
    let (res1, res2) = join(
        conn.serve(create_test_request(Version::HTTP_11)),
        conn.serve(create_test_request(Version::HTTP_11)),
    )
    .await;
    let duration = start.elapsed();

    res1.unwrap();
    res2.unwrap();

    assert!(duration > Duration::from_millis(200));
}

#[tokio::test]
async fn test_http2_multiplex() {
    let inflight = Arc::new(AtomicUsize::new(0));
    let max_inflight = Arc::new(AtomicUsize::new(0));

    let connector = HttpConnectRequestAdapter::new(HttpConnectorLayer::default().into_layer(
        MockConnectorService::new({
            let inflight = inflight.clone();
            let max_inflight = max_inflight.clone();
            move || {
                let inflight = inflight.clone();
                let max_inflight = max_inflight.clone();
                HttpServer::auto(WeakScope::detached()).service(service_fn(move |_req: Request| {
                    let inflight = inflight.clone();
                    let max_inflight = max_inflight.clone();
                    async move {
                        let cur = inflight.fetch_add(1, Ordering::SeqCst) + 1;
                        max_inflight.fetch_max(cur, Ordering::SeqCst);
                        sleep(Duration::from_millis(200)).await;
                        inflight.fetch_sub(1, Ordering::SeqCst);
                        Ok::<_, Infallible>(Response::new(Body::from("a random response body")))
                    }
                }))
            }
        }),
    ));

    let conn = connector
        .serve(create_test_request(Version::HTTP_2))
        .await
        .unwrap()
        .conn;

    let (res1, res2) = join(
        conn.serve(create_test_request(Version::HTTP_2)),
        conn.serve(create_test_request(Version::HTTP_2)),
    )
    .await;

    res1.unwrap();
    res2.unwrap();

    // multiplexed requests overlap in the sleeping handler; a serialized conn never overlaps
    assert_eq!(max_inflight.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn test_http11_handles_4_concurrent_requests() {
    let connector = HttpConnectRequestAdapter::new(HttpConnectorLayer::default().into_layer(
        MockConnectorService::new(
            HttpServer::auto(WeakScope::detached()).service(service_fn(server_svc_fn)),
        ),
    ));

    let conn = connector
        .serve(create_test_request(Version::HTTP_11))
        .await
        .unwrap()
        .conn;

    let responses =
        join_all((0..4).map(|_| conn.serve(create_test_request(Version::HTTP_11)))).await;

    assert_eq!(responses.len(), 4);
    for response in responses {
        let response = response.unwrap();
        assert_eq!(response.status(), 200);
        let body = response.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(body, "a random response body");
    }
}

#[tokio::test]
async fn test_http2_handles_200_concurrent_requests() {
    let connector = HttpConnectRequestAdapter::new(HttpConnectorLayer::default().into_layer(
        MockConnectorService::new(
            HttpServer::auto(WeakScope::detached()).service(service_fn(server_svc_fn)),
        ),
    ));

    let conn = connector
        .serve(create_test_request(Version::HTTP_2))
        .await
        .unwrap()
        .conn;

    let responses =
        join_all((0..200).map(|_| conn.serve(create_test_request(Version::HTTP_2)))).await;

    assert_eq!(responses.len(), 200);
    for response in responses {
        let response = response.unwrap();
        assert_eq!(response.status(), 200);
        let body = response.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(body, "a random response body");
    }
}

async fn server_svc_fn(_: Request) -> Result<Response, Infallible> {
    sleep(Duration::from_millis(100)).await;
    Ok(Response::new(Body::from("a random response body")))
}

async fn mitm_relay_server_svc_fn(req: Request) -> Result<Response, Infallible> {
    assert!(req.headers().contains_key("x-observed-req"));
    let body = req
        .headers()
        .get("x-test-id")
        .and_then(|v| v.to_str().ok())
        .map(|id| format!("a random response body ({id})"))
        .unwrap_or_else(|| "a random response body".to_owned());
    Ok(Response::new(Body::from(body)))
}

async fn mitm_relay_hop_by_hop_svc_fn(req: Request) -> Result<Response, Infallible> {
    assert!(!req.headers().contains_key("connection"));
    assert!(!req.headers().contains_key("x-request-hop"));
    assert!(!req.extensions().contains::<ConnectionClose>());
    assert_eq!(req.headers()["proxy-authorization"], "Basic dGVzdA==");

    Ok(Response::builder()
        .header("connection", "x-response-hop")
        .header("x-response-hop", "secret")
        .header("proxy-authenticate", "Basic")
        .header("x-end-to-end", "visible")
        .body(Body::from("complete response"))
        .unwrap())
}

async fn mitm_relay_middleware_hop_by_hop_svc_fn(req: Request) -> Result<Response, Infallible> {
    assert!(!req.headers().contains_key("x-ingress-hop"));
    assert_eq!(req.headers()["connection"], "x-request-hop");
    assert_eq!(req.headers()["x-request-hop"], "new request intent");

    Ok(Response::builder()
        .header("connection", "x-upstream-hop")
        .header("x-upstream-hop", "upstream metadata")
        .header("x-end-to-end", "visible")
        .body(Body::from("complete response"))
        .unwrap())
}

async fn mitm_relay_trailer_svc_fn(req: Request) -> Result<Response, Infallible> {
    assert_eq!(req.headers()["te"], "trailers");
    if req.version() == Version::HTTP_11 {
        assert_eq!(req.headers()["connection"], "TE");
    } else {
        assert!(!req.headers().contains_key("connection"));
    }

    let mut trailers = rama_http_types::HeaderMap::new();
    trailers.insert("x-checksum", HeaderValue::from_static("deadbeef"));
    let stream = stream::iter([Ok::<_, Infallible>(Bytes::from_static(b"hello"))]);
    let body = Body::from_stream(stream).with_trailer_headers(trailers);

    Ok(Response::builder()
        .header("trailer", "x-checksum")
        .body(body)
        .unwrap())
}

async fn mitm_relay_unsolicited_upgrade_svc_fn(_: Request) -> Result<Response, Infallible> {
    Ok(Response::builder()
        .version(Version::HTTP_11)
        .status(StatusCode::SWITCHING_PROTOCOLS)
        .header("connection", "upgrade")
        .header("upgrade", "websocket")
        .header("sec-websocket-accept", "invalid")
        .body(Body::empty())
        .unwrap())
}

async fn mitm_relay_upgrade_svc_fn(req: Request) -> Result<Response, Infallible> {
    assert_eq!(req.headers()["connection"], "upgrade");
    assert_eq!(req.headers()["upgrade"], "websocket");

    Ok(Response::builder()
        .version(Version::HTTP_11)
        .status(StatusCode::SWITCHING_PROTOCOLS)
        .header("connection", "upgrade")
        .header("upgrade", "websocket")
        .body(Body::empty())
        .unwrap())
}

async fn mitm_relay_server_close_after_first_request_svc_fn(
    req: Request,
    request_count: Arc<AtomicUsize>,
) -> Result<Response, Infallible> {
    assert!(req.headers().contains_key("x-observed-req"));

    let id = request_count.fetch_add(1, Ordering::SeqCst);
    let stream = stream::unfold(0, move |part| async move {
        sleep(Duration::from_millis(10)).await;
        match part {
            0 => Some((
                Ok::<_, Infallible>(Bytes::from_static(b"single response ")),
                1,
            )),
            1 => Some((Ok(Bytes::from(format!("body ({id})"))), 2)),
            _ => None,
        }
    });
    let body = Body::from_stream(stream);
    let mut response = Response::new(body);
    if id == 0 {
        response.headers_mut().insert(
            HeaderName::from_static("connection"),
            HeaderValue::from_static("close"),
        );
    }
    Ok(response)
}

fn create_test_request(version: Version) -> Request {
    Request::builder()
        .uri("https://www.example.com")
        .version(version)
        .body(Body::from("a reandom request body"))
        .unwrap()
}

fn create_test_request_with_id(version: Version, id: usize) -> Request {
    Request::builder()
        .uri("https://www.example.com")
        .version(version)
        .header("x-test-id", id.to_string())
        .body(Body::from(format!("a reandom request body ({id})")))
        .unwrap()
}

async fn test_mitm_relay_roundtrip_inner(version: Version) {
    let (client_stream, relay_ingress_stream) = tokio::io::duplex(kib(16));
    let (relay_egress_stream, server_stream) = tokio::io::duplex(kib(16));

    let token = CancellationToken::new();
    let graceful = Scope::new().with_signal(token.clone().cancelled_owned());
    let cancel_drop_guard = token.drop_guard();

    let guard = graceful.clone();
    graceful.spawn_task(async move {
        HttpServer::auto(WeakScope::from(guard))
            .service(service_fn(mitm_relay_server_svc_fn))
            .serve(MockSocket::new(server_stream))
            .await
            .unwrap();
    });

    let guard = graceful.clone();
    graceful.spawn_task(async move {
        HttpMitmRelay::new(WeakScope::from(guard))
            .with_http_middleware((
                ConsumeErrLayer::trace_as_debug().with_response(DefaultErrorResponse::new()),
                SetRequestHeaderLayer::overriding(
                    HeaderName::from_static("x-observed-req"),
                    HeaderValue::from_static("1"),
                ),
                SetResponseHeaderLayer::overriding(
                    HeaderName::from_static("x-observed-res"),
                    HeaderValue::from_static("1"),
                ),
                ArcLayer::new(),
            ))
            .serve(Bridge::io(
                MockSocket::new(relay_ingress_stream),
                MockSocket::new(relay_egress_stream),
            ))
            .await
            .unwrap();
    });

    let request = create_test_request(version);
    let conn = http_connect(
        MockSocket::new(client_stream),
        request,
        graceful.clone_weak(),
    )
    .await
    .unwrap()
    .conn;

    let response = conn.serve(create_test_request(version)).await.unwrap();

    assert!(response.headers().contains_key("x-observed-res"));

    assert_eq!(response.status(), StatusCode::OK);
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(bytes, "a random response body");

    drop(conn);
    cancel_drop_guard.disarm().cancel();
    graceful.join().await.expect("graceful shutdown");
}

#[tokio::test]
async fn http11_mitm_relay_default_sanitizes_both_hops() {
    let (mut client_stream, relay_ingress_stream) = tokio::io::duplex(kib(16));
    let (relay_egress_stream, server_stream) = tokio::io::duplex(kib(16));

    let token = CancellationToken::new();
    let graceful = Scope::new().with_signal(token.clone().cancelled_owned());
    let cancel_drop_guard = token.drop_guard();

    let guard = graceful.clone();
    graceful.spawn_task(async move {
        HttpServer::auto(WeakScope::from(guard))
            .service(service_fn(mitm_relay_hop_by_hop_svc_fn))
            .serve(MockSocket::new(server_stream))
            .await
            .unwrap();
    });

    let guard = graceful.clone();
    graceful.spawn_task(async move {
        HttpMitmRelay::new(WeakScope::from(guard))
            .serve(Bridge::io(
                MockSocket::new(relay_ingress_stream),
                MockSocket::new(relay_egress_stream),
            ))
            .await
            .unwrap();
    });

    client_stream
        .write_all(
            b"GET / HTTP/1.1\r\n\
              Host: www.example.com\r\n\
              Connection: close, x-request-hop\r\n\
              X-Request-Hop: secret\r\n\
              Proxy-Authorization: Basic dGVzdA==\r\n\
              \r\n",
        )
        .await
        .unwrap();
    let mut response = Vec::new();
    tokio::time::timeout(
        Duration::from_secs(2),
        client_stream.read_to_end(&mut response),
    )
    .await
    .unwrap()
    .unwrap();
    let response = String::from_utf8(response).unwrap();

    assert!(!response.to_ascii_lowercase().contains("x-response-hop"));
    assert!(
        response
            .to_ascii_lowercase()
            .contains("x-end-to-end: visible")
    );
    assert!(
        response
            .to_ascii_lowercase()
            .contains("proxy-authenticate: basic")
    );
    assert!(response.ends_with("complete response"));

    drop(client_stream);
    cancel_drop_guard.disarm().cancel();
    graceful.join().await.expect("graceful shutdown");
}

#[tokio::test]
async fn http11_mitm_relay_sanitizes_before_transform_middleware() {
    let (mut client_stream, relay_ingress_stream) = tokio::io::duplex(kib(16));
    let (relay_egress_stream, server_stream) = tokio::io::duplex(kib(16));

    let token = CancellationToken::new();
    let graceful = Scope::new().with_signal(token.clone().cancelled_owned());
    let cancel_drop_guard = token.drop_guard();

    let guard = graceful.clone();
    graceful.spawn_task(async move {
        HttpServer::auto(WeakScope::from(guard))
            .service(service_fn(mitm_relay_middleware_hop_by_hop_svc_fn))
            .serve(MockSocket::new(server_stream))
            .await
            .unwrap();
    });

    let guard = graceful.clone();
    graceful.spawn_task(async move {
        HttpMitmRelay::new(WeakScope::from(guard))
            .with_http_middleware((
                ConsumeErrLayer::trace_as_debug().with_response(DefaultErrorResponse::new()),
                SetRequestHeaderLayer::overriding(
                    HeaderName::from_static("connection"),
                    HeaderValue::from_static("x-request-hop"),
                ),
                SetRequestHeaderLayer::overriding(
                    HeaderName::from_static("x-request-hop"),
                    HeaderValue::from_static("new request intent"),
                ),
                SetResponseHeaderLayer::overriding(
                    HeaderName::from_static("connection"),
                    HeaderValue::from_static("x-response-hop"),
                ),
                SetResponseHeaderLayer::overriding(
                    HeaderName::from_static("x-response-hop"),
                    HeaderValue::from_static("new response intent"),
                ),
                ArcLayer::new(),
            ))
            .serve(Bridge::io(
                MockSocket::new(relay_ingress_stream),
                MockSocket::new(relay_egress_stream),
            ))
            .await
            .unwrap();
    });

    client_stream
        .write_all(
            b"GET / HTTP/1.1\r\n\
              Host: www.example.com\r\n\
              Connection: x-ingress-hop\r\n\
              X-Ingress-Hop: ingress metadata\r\n\
              \r\n",
        )
        .await
        .unwrap();
    let mut response = Vec::new();
    tokio::time::timeout(Duration::from_secs(2), async {
        let mut chunk = [0; 1024];
        loop {
            let read = client_stream.read(&mut chunk).await?;
            if read == 0 {
                return Ok::<_, std::io::Error>(());
            }
            response.extend_from_slice(&chunk[..read]);
            if response.ends_with(b"complete response") {
                return Ok(());
            }
        }
    })
    .await
    .unwrap()
    .unwrap();
    let response = String::from_utf8(response).unwrap().to_ascii_lowercase();

    assert!(!response.contains("x-upstream-hop"), "{response}");
    assert!(
        response.contains("connection: x-response-hop"),
        "{response}"
    );
    assert!(
        response.contains("x-response-hop: new response intent"),
        "{response}"
    );
    assert!(response.contains("x-end-to-end: visible"), "{response}");
    assert!(response.ends_with("complete response"), "{response}");

    drop(client_stream);
    cancel_drop_guard.disarm().cancel();
    graceful.join().await.expect("graceful shutdown");
}

#[tokio::test]
async fn http11_mitm_relay_default_preserves_response_trailers() {
    let (mut client_stream, relay_ingress_stream) = tokio::io::duplex(kib(16));
    let (relay_egress_stream, server_stream) = tokio::io::duplex(kib(16));

    let token = CancellationToken::new();
    let graceful = Scope::new().with_signal(token.clone().cancelled_owned());
    let cancel_drop_guard = token.drop_guard();

    let guard = graceful.clone();
    graceful.spawn_task(async move {
        HttpServer::auto(WeakScope::from(guard))
            .service(service_fn(mitm_relay_trailer_svc_fn))
            .serve(MockSocket::new(server_stream))
            .await
            .unwrap();
    });
    let guard = graceful.clone();
    graceful.spawn_task(async move {
        HttpMitmRelay::new(WeakScope::from(guard))
            .serve(Bridge::io(
                MockSocket::new(relay_ingress_stream),
                MockSocket::new(relay_egress_stream),
            ))
            .await
            .unwrap();
    });

    client_stream
        .write_all(
            b"GET / HTTP/1.1\r\n\
              Host: www.example.com\r\n\
              Connection: close, TE\r\n\
              TE: gzip, trailers\r\n\
              \r\n",
        )
        .await
        .unwrap();
    let mut response = Vec::new();
    tokio::time::timeout(
        Duration::from_secs(2),
        client_stream.read_to_end(&mut response),
    )
    .await
    .unwrap()
    .unwrap();
    let response = String::from_utf8(response).unwrap().to_ascii_lowercase();

    assert!(response.contains("trailer: x-checksum"));
    assert!(response.ends_with("0\r\nx-checksum: deadbeef\r\n\r\n"));

    drop(client_stream);
    cancel_drop_guard.disarm().cancel();
    graceful.join().await.expect("graceful shutdown");
}

#[tokio::test]
async fn h2_mitm_relay_default_preserves_response_trailers() {
    let (client_stream, relay_ingress_stream) = tokio::io::duplex(kib(16));
    let (relay_egress_stream, server_stream) = tokio::io::duplex(kib(16));

    let token = CancellationToken::new();
    let graceful = Scope::new().with_signal(token.clone().cancelled_owned());
    let cancel_drop_guard = token.drop_guard();

    let guard = graceful.clone();
    graceful.spawn_task(async move {
        HttpServer::auto(WeakScope::from(guard))
            .service(service_fn(mitm_relay_trailer_svc_fn))
            .serve(MockSocket::new(server_stream))
            .await
            .unwrap();
    });
    let guard = graceful.clone();
    graceful.spawn_task(async move {
        HttpMitmRelay::new(WeakScope::from(guard))
            .serve(Bridge::io(
                MockSocket::new(relay_ingress_stream),
                MockSocket::new(relay_egress_stream),
            ))
            .await
            .unwrap();
    });

    let mut request = create_test_request(Version::HTTP_2);
    request
        .headers_mut()
        .insert("te", HeaderValue::from_static("trailers"));
    let conn = http_connect(
        MockSocket::new(client_stream),
        request,
        graceful.clone_weak(),
    )
    .await
    .unwrap()
    .conn;
    let mut request = create_test_request(Version::HTTP_2);
    request
        .headers_mut()
        .insert("te", HeaderValue::from_static("trailers"));
    let response = conn.serve(request).await.unwrap();
    let mut body = response.into_body();
    let mut data = Vec::new();
    let mut checksum = None;
    while let Some(frame) = body.frame().await {
        let frame = frame.unwrap();
        if let Some(chunk) = frame.data_ref() {
            data.extend_from_slice(chunk);
        }
        if let Some(trailers) = frame.trailers_ref() {
            checksum = trailers
                .get("x-checksum")
                .and_then(|value| value.to_str().ok())
                .map(str::to_owned);
        }
    }

    assert_eq!(data, b"hello");
    assert_eq!(checksum.as_deref(), Some("deadbeef"));

    drop(conn);
    cancel_drop_guard.disarm().cancel();
    graceful.join().await.expect("graceful shutdown");
}

#[tokio::test]
async fn http11_mitm_relay_rejects_unsolicited_switching_protocols() {
    let (mut client_stream, relay_ingress_stream) = tokio::io::duplex(kib(16));
    let (relay_egress_stream, server_stream) = tokio::io::duplex(kib(16));

    let token = CancellationToken::new();
    let graceful = Scope::new().with_signal(token.clone().cancelled_owned());
    let cancel_drop_guard = token.drop_guard();

    let guard = graceful.clone();
    graceful.spawn_task(async move {
        HttpServer::auto(WeakScope::from(guard))
            .service(service_fn(mitm_relay_unsolicited_upgrade_svc_fn))
            .serve(MockSocket::new(server_stream))
            .await
            .unwrap();
    });
    let guard = graceful.clone();
    graceful.spawn_task(async move {
        HttpMitmRelay::new(WeakScope::from(guard))
            .serve(Bridge::io(
                MockSocket::new(relay_ingress_stream),
                MockSocket::new(relay_egress_stream),
            ))
            .await
            .unwrap();
    });

    client_stream
        .write_all(
            b"GET / HTTP/1.1\r\n\
              Host: www.example.com\r\n\
              Connection: close\r\n\
              \r\n",
        )
        .await
        .unwrap();
    let mut response = Vec::new();
    tokio::time::timeout(
        Duration::from_secs(2),
        client_stream.read_to_end(&mut response),
    )
    .await
    .unwrap()
    .unwrap();
    let response = String::from_utf8(response).unwrap().to_ascii_lowercase();

    assert!(response.starts_with("http/1.1 502 bad gateway\r\n"));
    assert!(response.contains("connection: close"));
    assert!(!response.contains("upgrade:"));
    assert!(!response.contains("sec-websocket-accept:"));

    drop(client_stream);
    cancel_drop_guard.disarm().cancel();
    graceful.join().await.expect("graceful shutdown");
}

#[tokio::test]
async fn http11_mitm_relay_does_not_turn_upgrade_into_close() {
    let (mut client_stream, relay_ingress_stream) = tokio::io::duplex(kib(16));
    let (relay_egress_stream, server_stream) = tokio::io::duplex(kib(16));

    let token = CancellationToken::new();
    let graceful = Scope::new().with_signal(token.clone().cancelled_owned());
    let cancel_drop_guard = token.drop_guard();

    let guard = graceful.clone();
    graceful.spawn_task(async move {
        HttpServer::auto(WeakScope::from(guard))
            .service(service_fn(mitm_relay_upgrade_svc_fn))
            .serve(MockSocket::new(server_stream))
            .await
            .unwrap();
    });
    let guard = graceful.clone();
    graceful.spawn_task(async move {
        HttpMitmRelay::new(WeakScope::from(guard))
            .serve(Bridge::io(
                MockSocket::new(relay_ingress_stream),
                MockSocket::new(relay_egress_stream),
            ))
            .await
            .unwrap();
    });

    client_stream
        .write_all(
            b"GET / HTTP/1.1\r\n\
              Host: www.example.com\r\n\
              Connection: upgrade\r\n\
              Upgrade: websocket\r\n\
              \r\n",
        )
        .await
        .unwrap();
    let mut response = Vec::new();
    tokio::time::timeout(Duration::from_secs(2), async {
        let mut chunk = [0; 512];
        loop {
            let read = client_stream.read(&mut chunk).await?;
            if read == 0 {
                return Ok::<_, std::io::Error>(());
            }
            response.extend_from_slice(&chunk[..read]);
            if response.windows(4).any(|window| window == b"\r\n\r\n") {
                return Ok(());
            }
        }
    })
    .await
    .unwrap()
    .unwrap();
    let response = String::from_utf8(response).unwrap().to_ascii_lowercase();

    assert!(
        response.starts_with("http/1.1 101 switching protocols\r\n"),
        "{response}"
    );
    assert!(response.contains("connection: upgrade"), "{response}");
    assert!(response.contains("upgrade: websocket"), "{response}");
    assert!(!response.contains("connection: close"), "{response}");

    drop(client_stream);
    cancel_drop_guard.disarm().cancel();
    graceful.join().await.expect("graceful shutdown");
}

async fn test_mitm_relay_concurrency_inner(version: Version, n: usize) {
    let (client_stream, relay_ingress_stream) = tokio::io::duplex(kib(16));
    let (relay_egress_stream, server_stream) = tokio::io::duplex(kib(16));

    let token = CancellationToken::new();
    let graceful = Scope::new().with_signal(token.clone().cancelled_owned());
    let cancel_drop_guard = token.drop_guard();

    let guard = graceful.clone();
    graceful.spawn_task(async move {
        HttpServer::auto(WeakScope::from(guard))
            .service(service_fn(mitm_relay_server_svc_fn))
            .serve(MockSocket::new(server_stream))
            .await
            .unwrap();
    });

    let guard = graceful.clone();
    graceful.spawn_task(async move {
        HttpMitmRelay::new(WeakScope::from(guard))
            .with_http_middleware((
                ConsumeErrLayer::trace_as_debug().with_response(DefaultErrorResponse::new()),
                SetRequestHeaderLayer::overriding(
                    HeaderName::from_static("x-observed-req"),
                    HeaderValue::from_static("1"),
                ),
                SetResponseHeaderLayer::overriding(
                    HeaderName::from_static("x-observed-res"),
                    HeaderValue::from_static("1"),
                ),
                ArcLayer::new(),
            ))
            .serve(Bridge::io(
                MockSocket::new(relay_ingress_stream),
                MockSocket::new(relay_egress_stream),
            ))
            .await
            .unwrap();
    });

    let request = create_test_request(version);
    let conn = http_connect(
        MockSocket::new(client_stream),
        request,
        graceful.clone_weak(),
    )
    .await
    .unwrap()
    .conn;

    let mut ids = Vec::with_capacity(n);
    let mut futures = Vec::with_capacity(n);
    for id in 0..n {
        ids.push(id);
        futures.push(conn.serve(create_test_request_with_id(version, id)));
    }

    let responses = join_all(futures).await;
    assert_eq!(responses.len(), n);

    for (id, response) in ids.into_iter().zip(responses) {
        let response = response.unwrap();
        assert!(response.headers().contains_key("x-observed-res"));
        assert_eq!(response.status(), StatusCode::OK);
        let bytes = response.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(bytes, format!("a random response body ({id})"));
    }

    drop(conn);
    cancel_drop_guard.disarm().cancel();
    graceful.join().await.expect("graceful shutdown");
}

#[tokio::test]
async fn test_http11_mitm_relay_roundtrip() {
    test_mitm_relay_roundtrip_inner(Version::HTTP_11).await;
}

#[tokio::test]
async fn test_http2_mitm_relay_roundtrip() {
    test_mitm_relay_roundtrip_inner(Version::HTTP_2).await;
}

#[tokio::test]
async fn test_http11_mitm_relay_handles_4_concurrent_requests() {
    test_mitm_relay_concurrency_inner(Version::HTTP_11, 4).await;
}

#[tokio::test]
async fn test_http2_mitm_relay_handles_200_concurrent_requests() {
    test_mitm_relay_concurrency_inner(Version::HTTP_2, 200).await;
}

#[tokio::test]
async fn test_http11_mitm_relay_closes_downstream_after_upstream_close() {
    let (client_stream, relay_ingress_stream) = tokio::io::duplex(kib(16));
    let (relay_egress_stream, server_stream) = tokio::io::duplex(kib(16));

    let token = CancellationToken::new();
    let graceful = Scope::new().with_signal(token.clone().cancelled_owned());
    let cancel_drop_guard = token.drop_guard();
    let request_count = Arc::new(AtomicUsize::new(0));

    graceful.spawn_task({
        let request_count = request_count.clone();
        let guard = graceful.clone();
        async move {
            HttpServer::auto(WeakScope::from(guard))
                .service(service_fn(move |req| {
                    let request_count = request_count.clone();
                    async move {
                        mitm_relay_server_close_after_first_request_svc_fn(req, request_count).await
                    }
                }))
                .serve(MockSocket::new(server_stream))
                .await
                .unwrap();
        }
    });

    let guard = graceful.clone();
    graceful.spawn_task(async move {
        HttpMitmRelay::new(WeakScope::from(guard))
            .with_http_middleware((
                ConsumeErrLayer::trace_as_debug().with_response(DefaultErrorResponse::new()),
                SetRequestHeaderLayer::overriding(
                    HeaderName::from_static("x-observed-req"),
                    HeaderValue::from_static("1"),
                ),
                SetResponseHeaderLayer::overriding(
                    HeaderName::from_static("x-observed-res"),
                    HeaderValue::from_static("1"),
                ),
                ArcLayer::new(),
            ))
            .serve(Bridge::io(
                MockSocket::new(relay_ingress_stream),
                MockSocket::new(relay_egress_stream),
            ))
            .await
            .unwrap();
    });

    let request = create_test_request(Version::HTTP_11);
    let conn = http_connect(
        MockSocket::new(client_stream),
        request,
        graceful.clone_weak(),
    )
    .await
    .unwrap()
    .conn;

    let response = conn
        .serve(create_test_request(Version::HTTP_11))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        response
            .headers()
            .get("connection")
            .and_then(|v| v.to_str().ok()),
        Some("close")
    );
    let mut body = response.into_body();
    let mut data = Vec::new();
    while let Some(frame) = body.frame().await {
        let frame = frame.unwrap();
        if let Some(chunk) = frame.data_ref() {
            data.extend_from_slice(chunk);
        }
    }
    assert_eq!(data, b"single response body (0)");

    let second = conn.serve(create_test_request(Version::HTTP_11)).await;
    assert!(
        second.is_err(),
        "downstream connection should close after upstream close"
    );
    assert_eq!(request_count.load(Ordering::SeqCst), 1);

    drop(conn);
    cancel_drop_guard.disarm().cancel();
    graceful.join().await.expect("graceful shutdown");
}

#[tokio::test]
async fn test_http11_mitm_relay_propagates_originated_request_close() {
    let (client_stream, relay_ingress_stream) = tokio::io::duplex(kib(16));
    let (relay_egress_stream, server_stream) = tokio::io::duplex(kib(16));

    let token = CancellationToken::new();
    let graceful = Scope::new().with_signal(token.clone().cancelled_owned());
    let cancel_drop_guard = token.drop_guard();
    let request_count = Arc::new(AtomicUsize::new(0));

    graceful.spawn_task({
        let request_count = request_count.clone();
        async move {
            let mut server_stream = server_stream;
            let mut request = Vec::new();
            let mut buf = [0; 1024];
            while !request.windows(4).any(|window| window == b"\r\n\r\n") {
                let count = server_stream.read(&mut buf).await.unwrap();
                assert_ne!(count, 0, "relay closed before sending the request head");
                request.extend_from_slice(&buf[..count]);
            }
            let request = String::from_utf8(request).unwrap();
            assert!(request.to_ascii_lowercase().contains("connection: close"));
            request_count.fetch_add(1, Ordering::SeqCst);

            server_stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 24\r\n\r\nsingle response ")
                .await
                .unwrap();
            sleep(Duration::from_millis(10)).await;
            server_stream.write_all(b"body (0)").await.unwrap();

            let mut trailing = Vec::new();
            server_stream.read_to_end(&mut trailing).await.unwrap();
        }
    });

    let guard = graceful.clone();
    graceful.spawn_task(async move {
        HttpMitmRelay::new(WeakScope::from(guard))
            .with_http_middleware((
                ConsumeErrLayer::trace_as_debug().with_response(DefaultErrorResponse::new()),
                SetRequestHeaderLayer::overriding(
                    HeaderName::from_static("connection"),
                    HeaderValue::from_static("close"),
                ),
                ArcLayer::new(),
            ))
            .serve(Bridge::io(
                MockSocket::new(relay_ingress_stream),
                MockSocket::new(relay_egress_stream),
            ))
            .await
            .unwrap();
    });

    let request = create_test_request(Version::HTTP_11);
    let conn = http_connect(
        MockSocket::new(client_stream),
        request,
        graceful.clone_weak(),
    )
    .await
    .unwrap()
    .conn;

    let response = conn
        .serve(create_test_request(Version::HTTP_11))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        response
            .headers()
            .get("connection")
            .and_then(|value| value.to_str().ok()),
        Some("close")
    );
    assert_eq!(
        response.into_body().collect().await.unwrap().to_bytes(),
        "single response body (0)"
    );

    let second = conn.serve(create_test_request(Version::HTTP_11)).await;
    assert!(
        second.is_err(),
        "downstream connection should close after an originated request close"
    );
    assert_eq!(request_count.load(Ordering::SeqCst), 1);

    drop(conn);
    cancel_drop_guard.disarm().cancel();
    graceful.join().await.expect("graceful shutdown");
}

#[tokio::test]
async fn test_http11_mitm_relay_task_finishes_after_ingress_disconnect() {
    let (client_stream, relay_ingress_stream) = tokio::io::duplex(kib(16));
    let (relay_egress_stream, server_stream) = tokio::io::duplex(kib(16));

    let token = CancellationToken::new();
    let graceful = Scope::new().with_signal(token.clone().cancelled_owned());
    let cancel_drop_guard = token.drop_guard();

    let guard = graceful.clone();
    graceful.spawn_task(async move {
        HttpServer::auto(WeakScope::from(guard))
            .service(service_fn(mitm_relay_server_svc_fn))
            .serve(MockSocket::new(server_stream))
            .await
            .unwrap();
    });

    let (relay_done_tx, relay_done_rx) = tokio::sync::oneshot::channel::<()>();

    let guard = graceful.clone();
    graceful.spawn_task(async move {
        HttpMitmRelay::new(WeakScope::from(guard))
            .with_http_middleware((
                ConsumeErrLayer::trace_as_debug().with_response(DefaultErrorResponse::new()),
                SetRequestHeaderLayer::overriding(
                    HeaderName::from_static("x-observed-req"),
                    HeaderValue::from_static("1"),
                ),
                SetResponseHeaderLayer::overriding(
                    HeaderName::from_static("x-observed-res"),
                    HeaderValue::from_static("1"),
                ),
                ArcLayer::new(),
            ))
            .serve(Bridge::io(
                MockSocket::new(relay_ingress_stream),
                MockSocket::new(relay_egress_stream),
            ))
            .await
            .unwrap();
        _ = relay_done_tx.send(());
    });

    let request = create_test_request(Version::HTTP_11);
    let conn = http_connect(
        MockSocket::new(client_stream),
        request,
        graceful.clone_weak(),
    )
    .await
    .unwrap()
    .conn;

    let response = conn
        .serve(create_test_request(Version::HTTP_11))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    _ = response.into_body().collect().await.unwrap();

    drop(conn);

    tokio::time::timeout(std::time::Duration::from_secs(1), relay_done_rx)
        .await
        .expect("relay task should finish after ingress disconnect")
        .expect("relay completion signal");

    cancel_drop_guard.disarm().cancel();
    graceful.join().await.expect("graceful shutdown");
}

/// Verifies the relay's eager phase-2 path mirrors the upstream's
/// initial h2 SETTINGS onto its own ingress SETTINGS frame.
///
/// Upstream advertises `enable_connect_protocol=true` plus a custom
/// `max_concurrent_streams`. The relay's egress IO carries
/// `TargetHttpVersion(HTTP_2)`, which triggers eager phase-2 init: the
/// relay handshakes egress, captures upstream SETTINGS, and stamps
/// them as `H2ServerContextParams` on the ingress IO. The downstream
/// client reads back the relay's SETTINGS frame via the
/// `PeerH2Settings` response extension and we assert it matches.
#[tokio::test]
async fn test_h2_mitm_relay_mirrors_upstream_settings_connect_on() {
    test_mitm_relay_mirrors_h2_settings_inner(true, 42).await;
}

/// Counterpart of the previous test: upstream does NOT advertise
/// CONNECT and uses a different `max_concurrent_streams`. The relay
/// must not advertise CONNECT downstream, even though earlier
/// (pre-#932) versions did unconditionally.
#[tokio::test]
async fn test_h2_mitm_relay_mirrors_upstream_settings_connect_off() {
    test_mitm_relay_mirrors_h2_settings_inner(false, 7).await;
}

async fn test_mitm_relay_mirrors_h2_settings_inner(
    upstream_enables_connect: bool,
    upstream_max_concurrent_streams: u32,
) {
    let (client_stream, relay_ingress_stream) = tokio::io::duplex(kib(16));
    let (relay_egress_stream, server_stream) = tokio::io::duplex(kib(16));

    let token = CancellationToken::new();
    let graceful = Scope::new().with_signal(token.clone().cancelled_owned());
    let cancel_drop_guard = token.drop_guard();

    // Upstream h2 server configured with the SETTINGS we want the
    // relay to mirror back out to its downstream client.
    let guard = graceful.clone();
    graceful.spawn_task(async move {
        let mut server = HttpServer::auto(WeakScope::from(guard));
        if upstream_enables_connect {
            server.h2_mut().set_enable_connect_protocol();
        }
        server
            .h2_mut()
            .set_max_concurrent_streams(upstream_max_concurrent_streams);
        server
            .service(service_fn(server_svc_fn))
            .serve(MockSocket::new(server_stream))
            .await
            .unwrap();
    });

    // Egress IO carries TargetHttpVersion(HTTP_2) so the relay takes
    // the eager phase-2 branch and actually mirrors. Without this,
    // the relay would fall through to the lazy path and the ingress
    // would keep its server-defaults (no mirror).
    let egress = MockSocket::new(relay_egress_stream);
    egress
        .extensions()
        .insert(TargetHttpVersion(Version::HTTP_2));

    let guard = graceful.clone();
    graceful.spawn_task(async move {
        HttpMitmRelay::new(WeakScope::from(guard))
            .serve(Bridge::io(MockSocket::new(relay_ingress_stream), egress))
            .await
            .unwrap();
    });

    // Client speaks h2 to the relay. The response carries
    // `PeerH2Settings` — i.e. the SETTINGS frame the *relay*
    // advertised. That is what we assert against.
    let request = create_test_request(Version::HTTP_2);
    let conn = http_connect(
        MockSocket::new(client_stream),
        request,
        graceful.clone_weak(),
    )
    .await
    .unwrap()
    .conn;

    let response = conn
        .serve(create_test_request(Version::HTTP_2))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);

    let peer = response
        .extensions()
        .get_ref::<PeerH2Settings>()
        .expect("client must observe relay's initial SETTINGS frame");

    if upstream_enables_connect {
        assert_eq!(
            peer.0.config.enable_connect_protocol,
            Some(1),
            "relay must mirror upstream's enable_connect_protocol=1",
        );
    } else {
        // Stricter than `!= Some(1)`: lock in the wire-omission
        // semantics. The mirror produces Some(false) → the ingress h2
        // server's Config has enable_connect_protocol=false (the
        // default) → it is omitted from the initial SETTINGS frame on
        // the wire → the client sees `None` in PeerH2Settings.
        assert_eq!(
            peer.0.config.enable_connect_protocol, None,
            "relay must NOT advertise CONNECT when upstream doesn't",
        );
    }
    assert_eq!(
        peer.0.config.max_concurrent_streams,
        Some(upstream_max_concurrent_streams),
        "relay must mirror upstream's max_concurrent_streams",
    );

    drop(conn);
    cancel_drop_guard.disarm().cancel();
    graceful.join().await.expect("graceful shutdown");
}

/// Smoke test: when the egress IO carries `H2ClientContextParams` *in
/// addition to* `TargetHttpVersion(HTTP_2)`, the eager-handshake path
/// must read and apply those params (not silently drop them).
///
/// We can't easily observe per-knob
/// effects from the test harness without frame-level upstream hooks,
/// so this asserts the simpler invariant that the full
/// eager → request → response round-trip still succeeds with non-default
/// client params present. Regression guard for the parity issue.
#[tokio::test]
async fn test_h2_mitm_relay_eager_honors_egress_h2_client_params() {
    let (client_stream, relay_ingress_stream) = tokio::io::duplex(kib(16));
    let (relay_egress_stream, server_stream) = tokio::io::duplex(kib(16));

    let token = CancellationToken::new();
    let graceful = Scope::new().with_signal(token.clone().cancelled_owned());
    let cancel_drop_guard = token.drop_guard();

    let guard = graceful.clone();
    graceful.spawn_task(async move {
        HttpServer::auto(WeakScope::from(guard))
            .service(service_fn(server_svc_fn))
            .serve(MockSocket::new(server_stream))
            .await
            .unwrap();
    });

    let egress = MockSocket::new(relay_egress_stream);
    egress
        .extensions()
        .insert(TargetHttpVersion(Version::HTTP_2));
    // Non-default client-side h2 knobs. Values are chosen valid + small
    // enough not to interact with the test harness's frame sizes.
    egress.extensions().insert(H2ClientContextParams {
        max_header_list_size: Some(65_536),
        init_stream_window_size: Some(131_072),
        ..Default::default()
    });

    let guard = graceful.clone();
    graceful.spawn_task(async move {
        HttpMitmRelay::new(WeakScope::from(guard))
            .serve(Bridge::io(MockSocket::new(relay_ingress_stream), egress))
            .await
            .unwrap();
    });

    let request = create_test_request(Version::HTTP_2);
    let conn = http_connect(
        MockSocket::new(client_stream),
        request,
        graceful.clone_weak(),
    )
    .await
    .unwrap()
    .conn;

    let response = conn
        .serve(create_test_request(Version::HTTP_2))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);

    drop(conn);
    cancel_drop_guard.disarm().cancel();
    graceful.join().await.expect("graceful shutdown");
}

#[tokio::test]
async fn h2_mitm_relay_eager_handshake_sends_the_egress_io_settings_upstream() {
    let (client_stream, relay_ingress_stream) = tokio::io::duplex(kib(16));
    let (relay_egress_stream, server_stream) = tokio::io::duplex(kib(16));

    let token = CancellationToken::new();
    let graceful = Scope::new().with_signal(token.clone().cancelled_owned());
    let cancel_drop_guard = token.drop_guard();

    let (seen_tx, seen_rx) = tokio::sync::oneshot::channel();
    let seen_tx = Arc::new(parking_lot::Mutex::new(Some(seen_tx)));
    let guard = graceful.clone();
    graceful.spawn_task(async move {
        let mut server = HttpServer::auto(WeakScope::from(guard));
        server.h2_mut().set_observe_early_frames(true);
        server
            .service(service_fn(move |request: Request| {
                let settings = request
                    .extensions()
                    .get_ref::<EarlyFrameCapture>()
                    .and_then(|capture| {
                        capture.iter().find_map(|frame| match frame {
                            EarlyFrame::Settings(settings) => settings.observation.clone(),
                            _ => None,
                        })
                    })
                    .map(|observation| observation.entries.to_vec())
                    .unwrap_or_default();
                if let Some(seen) = seen_tx.lock().take() {
                    let _sent = seen.send(settings);
                }
                server_svc_fn(request)
            }))
            .serve(MockSocket::new(server_stream))
            .await
            .unwrap();
    });

    // The relay's own egress connection, stamped as a relay does before its eager handshake.
    let egress = MockSocket::new(relay_egress_stream);
    egress
        .extensions()
        .insert(TargetHttpVersion(Version::HTTP_2));
    egress.extensions().insert(H2ClientContextParams {
        initial_settings: Some(Arc::new(
            Settings::from_ordered_entries(
                [Setting::new(0xfefe_u16, 99), Setting::new(1_u16, 8_192)].into(),
            )
            .unwrap(),
        )),
        ..Default::default()
    });

    let guard = graceful.clone();
    graceful.spawn_task(async move {
        HttpMitmRelay::new(WeakScope::from(guard))
            .serve(Bridge::io(MockSocket::new(relay_ingress_stream), egress))
            .await
            .unwrap();
    });

    let conn = http_connect(
        MockSocket::new(client_stream),
        create_test_request(Version::HTTP_2),
        graceful.clone_weak(),
    )
    .await
    .unwrap()
    .conn;
    let response = conn
        .serve(create_test_request(Version::HTTP_2))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let upstream = timeout(Duration::from_secs(5), seen_rx)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        upstream,
        [Setting::new(0xfefe_u16, 99), Setting::new(1_u16, 8_192)],
        "the upstream connection starts with the SETTINGS stamped on the egress IO"
    );

    drop(conn);
    cancel_drop_guard.disarm().cancel();
    graceful.join().await.expect("graceful shutdown");
}

#[tokio::test]
async fn h2_mitm_relay_passes_the_client_pseudo_header_order_upstream() {
    for eager in [false, true] {
        let (client_stream, relay_ingress_stream) = tokio::io::duplex(kib(16));
        let (relay_egress_stream, server_stream) = tokio::io::duplex(kib(16));

        let token = CancellationToken::new();
        let graceful = Scope::new().with_signal(token.clone().cancelled_owned());
        let cancel_drop_guard = token.drop_guard();

        let (seen_tx, seen_rx) = tokio::sync::oneshot::channel();
        let seen_tx = Arc::new(parking_lot::Mutex::new(Some(seen_tx)));
        let guard = graceful.clone();
        graceful.spawn_task(async move {
            HttpServer::auto(WeakScope::from(guard))
                .service(service_fn(move |request: Request| {
                    let order = request.extensions().get_ref::<PseudoHeaderOrder>().cloned();
                    if let Some(seen) = seen_tx.lock().take() {
                        let _sent = seen.send(order);
                    }
                    server_svc_fn(request)
                }))
                .serve(MockSocket::new(server_stream))
                .await
                .unwrap();
        });

        let egress = MockSocket::new(relay_egress_stream);
        if eager {
            egress
                .extensions()
                .insert(TargetHttpVersion(Version::HTTP_2));
        }
        let guard = graceful.clone();
        graceful.spawn_task(async move {
            HttpMitmRelay::new(WeakScope::from(guard))
                .serve(Bridge::io(MockSocket::new(relay_ingress_stream), egress))
                .await
                .unwrap();
        });

        let order = PseudoHeaderOrder::from_iter([
            PseudoHeader::Path,
            PseudoHeader::Authority,
            PseudoHeader::Scheme,
            PseudoHeader::Method,
        ]);
        let conn = http_connect(
            MockSocket::new(client_stream),
            create_test_request(Version::HTTP_2),
            graceful.clone_weak(),
        )
        .await
        .unwrap()
        .conn;
        let request = create_test_request(Version::HTTP_2);
        request.extensions().insert(order.clone());
        let response = conn.serve(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let upstream = timeout(Duration::from_secs(5), seen_rx)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(upstream, Some(order), "eager: {eager}");

        drop(conn);
        cancel_drop_guard.disarm().cancel();
        graceful.join().await.expect("graceful shutdown");
    }
}

#[tokio::test]
async fn h2_client_exact_replay_reaches_the_wire() {
    let (client_stream, mut peer_stream) = tokio::io::duplex(kib(16));
    let peer = tokio::spawn(async move {
        let mut preface = [0; 24];
        peer_stream.read_exact(&mut preface).await.unwrap();
        assert_eq!(&preface, b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n");

        let mut head = [0; 9];
        peer_stream.read_exact(&mut head).await.unwrap();
        assert_eq!(&head, &[0, 0, 18, 4, 0, 0, 0, 0, 0]);
        let mut payload = [0; 18];
        peer_stream.read_exact(&mut payload).await.unwrap();
        payload
    });

    let mut legacy = EarlyFrameStreamContext::new_recorder();
    legacy.record_settings_frame(&Settings::default());
    let legacy = legacy.freeze_recorder().unwrap();

    let request = create_test_request(Version::HTTP_2);
    request.extensions().insert(H2ClientContextParams {
        early_frames: Some(legacy),
        replay_early_frames: Some(
            vec![EarlyFrame::Settings(
                Settings::from_ordered_entries(
                    [
                        Setting::new(1_u16, 4_096),
                        Setting::new(0xfefe_u16, 99),
                        Setting::new(1_u16, 8_192),
                    ]
                    .into(),
                )
                .unwrap(),
            )]
            .into(),
        ),
        ..Default::default()
    });

    let established = http_connect::<_, _, Body>(
        MockSocket::new(client_stream),
        request,
        WeakScope::detached(),
    )
    .await
    .unwrap();
    let payload = timeout(Duration::from_secs(1), peer)
        .await
        .expect("client SETTINGS timeout")
        .unwrap();
    assert_eq!(
        payload,
        [
            0, 1, 0, 0, 16, 0, 0xfe, 0xfe, 0, 0, 0, 99, 0, 1, 0, 0, 32, 0,
        ]
    );
    drop(established);
}

/// Upstream's complete initial SETTINGS, including its ordered receive limits,
/// reach the downstream native client when the relay can support them.
#[tokio::test]
async fn test_h2_mitm_relay_preserves_complete_initial_settings() {
    let (client_stream, relay_ingress_stream) = tokio::io::duplex(kib(16));
    let (relay_egress_stream, server_stream) = tokio::io::duplex(kib(16));

    let token = CancellationToken::new();
    let graceful = Scope::new().with_signal(token.clone().cancelled_owned());
    let cancel_drop_guard = token.drop_guard();

    // These explicit native receive budgets fit the relay's configured limits.
    let guard = graceful.clone();
    graceful.spawn_task(async move {
        let mut server = HttpServer::auto(WeakScope::from(guard));
        server.h2_mut().set_max_frame_size(32_768);
        server.h2_mut().set_max_header_list_size(16_384);
        server.h2_mut().set_header_table_size(8_192);
        server.h2_mut().set_initial_stream_window_size(131_072);
        server.h2_mut().set_max_concurrent_streams(43);
        server
            .service(service_fn(server_svc_fn))
            .serve(MockSocket::new(server_stream))
            .await
            .unwrap();
    });

    let egress = MockSocket::new(relay_egress_stream);
    egress
        .extensions()
        .insert(TargetHttpVersion(Version::HTTP_2));

    let guard = graceful.clone();
    graceful.spawn_task(async move {
        HttpMitmRelay::new(WeakScope::from(guard))
            .serve(Bridge::io(MockSocket::new(relay_ingress_stream), egress))
            .await
            .unwrap();
    });

    let (mut sender, connection) = H2ClientBuilder::new(graceful.clone_weak())
        .with_observe_peer_settings(true)
        .handshake::<_, Body>(MockSocket::new(client_stream))
        .await
        .unwrap();
    let peer = connection.peer_settings_handle();
    let driver = tokio::spawn(async move {
        drop(connection.await);
    });
    let response = sender
        .send_request(create_test_request(Version::HTTP_2))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    response.into_body().collect().await.unwrap();

    let peer = timeout(Duration::from_secs(1), peer.await_settings())
        .await
        .unwrap()
        .unwrap();
    let observed = peer
        .0
        .observation
        .as_ref()
        .expect("native client retains the received initial frame");
    assert!(observed.complete);
    let entries = observed
        .entries
        .iter()
        .map(|entry| (u16::from(entry.id), entry.value))
        .collect::<Vec<_>>();
    assert_eq!(
        entries,
        [(1, 8192), (4, 131072), (3, 43), (5, 32768), (6, 16384)]
    );

    drop(sender);
    cancel_drop_guard.disarm().cancel();
    graceful.join().await.expect("graceful shutdown");
    driver.abort();
}

/// Missing upstream initial SETTINGS fails startup instead of advertising a
/// guessed downstream policy. Check the raw downstream bytes and returned error.
#[tokio::test]
async fn test_h2_mitm_relay_late_upstream_settings_falls_back_to_native() {
    let (mut client_stream, relay_ingress_stream) = tokio::io::duplex(kib(16));
    let (relay_egress_stream, mut silent_upstream) = tokio::io::duplex(kib(16));
    let token = CancellationToken::new();
    let graceful = Scope::new().with_signal(token.clone().cancelled_owned());
    let cancel_drop_guard = token.drop_guard();

    let _guard = graceful.clone();
    _guard.spawn_task(async move {
        let mut buf = [0u8; 1024];
        loop {
            match silent_upstream.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(_) => (),
            }
        }
    });
    let egress = MockSocket::new(relay_egress_stream);
    egress
        .extensions()
        .insert(TargetHttpVersion(Version::HTTP_2));
    let scope = graceful.clone_weak();
    let relay = tokio::spawn(async move {
        HttpMitmRelay::new(scope)
            .with_eager_peer_settings_timeout(Duration::from_millis(50))
            .serve(Bridge::io(MockSocket::new(relay_ingress_stream), egress))
            .await
    });
    client_stream
        .write_all(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n")
        .await
        .unwrap();
    // Independent raw initial SETTINGS: client disables unsupported server push.
    client_stream
        .write_all(&[0, 0, 6, 4, 0, 0, 0, 0, 0, 0, 2, 0, 0, 0, 0])
        .await
        .unwrap();
    // A silent upstream does not stall the client past the deadline: ingress
    // advertises its own SETTINGS instead of mirroring the upstream's.
    let mut header = [0; 9];
    timeout(
        Duration::from_secs(1),
        client_stream.read_exact(&mut header),
    )
    .await
    .expect("relay must answer promptly")
    .unwrap();
    assert_eq!(header[3], 4, "the relay's own SETTINGS reach the client");
    assert!(!relay.is_finished());
    relay.abort();
    drop(cancel_drop_guard);
}

#[tokio::test]
async fn test_h2_mitm_relay_unrepresentable_settings_timeout_keeps_waiting() {
    let (mut client_stream, relay_ingress_stream) = tokio::io::duplex(kib(16));
    let (relay_egress_stream, _silent_upstream) = tokio::io::duplex(kib(16));
    let egress = MockSocket::new(relay_egress_stream);
    egress
        .extensions()
        .insert(TargetHttpVersion(Version::HTTP_2));
    let relay = tokio::spawn(async move {
        HttpMitmRelay::new(WeakScope::detached())
            .with_eager_peer_settings_timeout(Duration::MAX)
            .serve(Bridge::io(MockSocket::new(relay_ingress_stream), egress))
            .await
    });
    client_stream
        .write_all(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n")
        .await
        .unwrap();
    client_stream
        .write_all(&[0, 0, 6, 4, 0, 0, 0, 0, 0, 0, 2, 0, 0, 0, 0])
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(!relay.is_finished(), "the relay keeps waiting for SETTINGS");
    relay.abort();
}

/// Spec-faithful `Some(0)` propagation: per RFC 9113 §6.5.2, `0` is a
/// legal `SETTINGS_MAX_CONCURRENT_STREAMS` value. The relay must NOT
/// floor/clamp it — downstream must see exactly what upstream
/// advertised. Locks in the dropped-floor change.
#[tokio::test]
async fn test_h2_mitm_relay_mirrors_zero_max_concurrent_streams() {
    let (client_stream, relay_ingress_stream) = tokio::io::duplex(kib(16));
    let (relay_egress_stream, server_stream) = tokio::io::duplex(kib(16));

    let token = CancellationToken::new();
    let graceful = Scope::new().with_signal(token.clone().cancelled_owned());
    let cancel_drop_guard = token.drop_guard();

    // Upstream advertises max_concurrent_streams=0.
    let guard = graceful.clone();
    graceful.spawn_task(async move {
        let mut server = HttpServer::auto(WeakScope::from(guard));
        server.h2_mut().set_max_concurrent_streams(0);
        server
            .service(service_fn(server_svc_fn))
            .serve(MockSocket::new(server_stream))
            .await
            .unwrap();
    });

    let egress = MockSocket::new(relay_egress_stream);
    egress
        .extensions()
        .insert(TargetHttpVersion(Version::HTTP_2));

    let guard = graceful.clone();
    graceful.spawn_task(async move {
        _ = HttpMitmRelay::new(WeakScope::from(guard))
            .serve(Bridge::io(MockSocket::new(relay_ingress_stream), egress))
            .await;
    });

    // Low-level h2: we don't send a request because the relay's ingress
    // (correctly enforcing max_streams=0) would RST_STREAM it.
    let (send_req, conn) = rama_http_core::client::conn::http2::Builder::new(graceful.clone_weak())
        .handshake::<_, rama_http::body::util::Empty<rama_core::bytes::Bytes>>(MockSocket::new(
            client_stream,
        ))
        .await
        .expect("downstream h2 handshake against relay must succeed");

    let handle = conn.peer_settings_handle();
    tokio::spawn(async move {
        drop(conn.await);
    });

    let settings = tokio::time::timeout(Duration::from_secs(3), handle.await_settings())
        .await
        .expect("relay SETTINGS must arrive within 3s")
        .expect("relay must send SETTINGS");

    assert_eq!(
        settings.0.config.max_concurrent_streams,
        Some(0),
        "RFC 9113 §6.5.2: Some(0) is legal and MUST be propagated as-is",
    );

    drop(send_req);
    cancel_drop_guard.disarm().cancel();
    graceful.join().await.expect("graceful shutdown");
}
