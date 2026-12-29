use std::{convert::Infallible, net::SocketAddr, time::Duration};
use tokio::time::timeout;

use rama::{
    Layer, Service,
    bytes::Bytes,
    extensions::Extensions,
    futures::stream,
    graceful::WeakScope,
    http::{
        Body, Method, Request, Response, StatusCode, Version,
        body::util::BodyExt as _,
        client::HttpConnectorLayer,
        layer::error_handling::ErrorHandlerLayer,
        server::HttpServer,
        ws::{
            Message,
            handshake::{client::HttpClientWebSocketExt as _, server::WebSocketAcceptor},
        },
    },
    net::{client::EstablishedClientConnection, ip::io::memory::linked_pair},
    service::service_fn,
    tcp::userspace::{Connector, Driver, Handshake, Listener, Policy, Stack},
};

#[cfg(all(feature = "rustls", feature = "aws-lc"))]
use rama::tls::{
    client::{ServerVerifyMode, TlsClientConfig},
    rustls::{client::TlsConnector, server::TlsAcceptorLayer},
    server::TlsServerConfig,
};

#[cfg(feature = "ua-embed-profiles")]
use rama::extensions::{Egress, ExtensionsRef};
#[cfg(feature = "ua-embed-profiles")]
use rama::tcp::{fingerprint::TcpFingerprint, userspace::Role};
#[cfg(feature = "ua-embed-profiles")]
use rama::ua::{
    PlatformKind,
    layer::emulate::{ProfileEmulateHttpConnectModifier, ProfileEmulateHttpRequestModifierLayer},
    profile::{
        model::identity::{ConnectionContext, ConnectionIpFamily, FlowKey, Transport},
        replay::connection::transport::{TcpConnector, WithTransport},
        selection::database::transport::Selection,
        selection::{
            DrawKey, ProfileSeed,
            capabilities::CapabilitySet,
            database::UserAgentDatabase,
            variants::{ProfileSelector, SelectionRequest, VariantPins, VersionOffer},
        },
    },
};
#[cfg(feature = "ua-embed-profiles")]
use std::sync::Arc;

async fn over_tcp(
    local: SocketAddr,
    peer: SocketAddr,
    application: impl AsyncFnOnce(Connector, Listener),
) {
    let (a, b) = linked_pair(2.try_into().unwrap(), 1500.try_into().unwrap());
    let (client, client_driver) = Stack::new(a, Policy::default()).unwrap();
    let (server, server_driver) = Stack::new(b, Policy::default()).unwrap();
    let listener = server.listen(peer, None).unwrap();
    let connector = client.connector(local, None);

    let run = Driver::run_until([client_driver, server_driver], async {
        application(connector, listener).await;
        Ok(())
    });
    timeout(Duration::from_secs(10), Box::pin(run))
        .await
        .unwrap()
        .unwrap();
}

async fn echo(req: Request) -> Result<Response, Infallible> {
    assert_eq!(req.method(), Method::POST);
    let body = req.into_body().collect().await.unwrap().to_bytes();
    Ok(Response::new(Body::from(body)))
}

fn post(uri: &str, version: Version) -> (Request, Bytes) {
    // Cross both TCP segment and TLS record boundaries in each direction.
    let payload = Bytes::from((0..32_769).map(|i| (i % 251) as u8).collect::<Vec<_>>());
    let req = Request::builder()
        .method(Method::POST)
        .uri(uri)
        .version(version)
        .body(Body::from(payload.clone()))
        .unwrap();
    (req, payload)
}

#[cfg(feature = "ua-embed-profiles")]
#[tokio::test]
async fn correlated_transport_and_http_over_ipv4() {
    let browsers = UserAgentDatabase::try_from_compiled(include_bytes!(
        "../../rama-ua/tests/transport_profiles/profiles.bin"
    ))
    .unwrap();
    let seed = ProfileSeed([7; 32]);
    let draw = DrawKey([1; 32]);
    let context = ConnectionContext {
        ip_family: Some(ConnectionIpFamily::V4),
        ..Default::default()
    };
    let browser = browsers
        .select(
            &SelectionRequest {
                client: ProfileSelector {
                    platform: Some(PlatformKind::Linux),
                    ..Default::default()
                },
                required: CapabilitySet {
                    h1: true,
                    ..Default::default()
                },
                flow: FlowKey::Http {
                    version: Version::HTTP_11,
                    method: Method::GET,
                    initiator: None,
                    fetch: None,
                    connection: ConnectionContext {
                        transport: Some(Transport::Tcp),
                        ..context
                    },
                },
                pins: VariantPins::default(),
                offer: VersionOffer::Fixed,
            },
            seed,
            draw,
        )
        .unwrap();

    let connection = browser.connection(&context, seed, draw).unwrap();
    let choice = Selection::from_connection(&browser, &connection).unwrap();
    let expected = TcpFingerprint::from_profile(choice.tcp().unwrap(), Role::Active).unwrap();
    let key = choice.variant().key.clone();
    let (a, b) = linked_pair(4.try_into().unwrap(), 1500.try_into().unwrap());
    let (stack, cd) = Stack::new(a, Policy::default()).unwrap();
    let (server, sd) = Stack::new(b, Policy::default()).unwrap();
    let dst = "192.0.2.2:80".parse().unwrap();
    let mut listener = server.listen(dst, None).unwrap();
    let run = Driver::run_until([cd, sd], async move {
        let origin = async {
            let stream = listener.accept().await.unwrap();
            let syn = &Handshake::extract(&stream).unwrap().peer;
            assert_eq!(
                TcpFingerprint::compute_from_observation(syn).unwrap(),
                expected
            );
            assert_eq!(syn.header.window, 64240);
            assert_eq!(syn.options.offer().scale, Some(10));
            HttpServer::new_http1(WeakScope::detached())
                .service(service_fn(async |req: Request| {
                    assert_eq!(req.headers()["user-agent"], "Fixture/1.0 (Linux)");
                    Ok::<_, Infallible>(Response::new(Body::empty()))
                }))
                .serve(stream)
                .await
                .unwrap();
        };
        let request = async {
            let req = Request::builder()
                .uri(format!("http://{dst}/"))
                .body(Body::empty())
                .unwrap();
            Arc::new(browser)
                .emulation_context(seed, draw, draw)
                .publish(req.extensions());
            let tcp = TcpConnector::new(stack, "192.0.2.1:0".parse().unwrap(), 1500);
            let connector = ProfileEmulateHttpConnectModifier::new(tcp).with_connection_compiler(
                WithTransport {
                    inner: (),
                    transport: key,
                },
            );
            let EstablishedClientConnection { input, conn } = HttpConnectorLayer::<Body>::default()
                .into_layer(connector)
                .serve(req)
                .await
                .unwrap();
            input.extensions().insert(Egress(conn.extensions().clone()));
            let response = ProfileEmulateHttpRequestModifierLayer
                .layer(conn)
                .serve(input)
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::OK);
        };
        tokio::join!(origin, request);
        Ok(())
    });
    timeout(Duration::from_secs(10), Box::pin(run))
        .await
        .unwrap()
        .unwrap();
}

#[tokio::test]
async fn http1_over_ipv4() {
    let peer = ([192, 0, 2, 2], 80).into();
    over_tcp(
        ([192, 0, 2, 1], 0).into(),
        peer,
        async move |tcp, mut listener| {
            let origin = async {
                let stream = listener.accept().await.unwrap();
                assert!(Handshake::extract(&stream).is_some());
                HttpServer::new_http1(WeakScope::detached())
                    .service(service_fn(echo))
                    .serve(stream)
                    .await
                    .unwrap();
            };
            let request = async {
                let (req, payload) = post(&format!("http://{peer}/echo"), Version::HTTP_11);
                let EstablishedClientConnection { input, conn } =
                    HttpConnectorLayer::<Body>::default()
                        .into_layer(tcp)
                        .serve(req)
                        .await
                        .unwrap();
                let response = conn.serve(input).await.unwrap();
                assert_eq!(response.status(), StatusCode::OK);
                assert_eq!(response.version(), Version::HTTP_11);
                assert_eq!(
                    response.into_body().collect().await.unwrap().to_bytes(),
                    payload
                );
            };
            tokio::join!(origin, request);
        },
    )
    .await;
}

#[cfg(all(feature = "rustls", feature = "aws-lc"))]
#[tokio::test]
async fn http2_over_tls_ipv6() {
    let peer = "[2001:db8::2]:443".parse().unwrap();
    over_tcp(
        "[2001:db8::1]:0".parse().unwrap(),
        peer,
        async move |tcp, mut listener| {
            let origin = async {
                let stream = listener.accept().await.unwrap();
                let http = HttpServer::auto(WeakScope::detached()).service(service_fn(echo));
                TlsAcceptorLayer::new(TlsServerConfig::generated_http_auto().unwrap())
                    .into_layer(http)
                    .serve(stream)
                    .await
                    .unwrap();
            };
            let request = async {
                let (req, payload) = post(&format!("https://{peer}/echo"), Version::HTTP_2);
                let config = TlsClientConfig::new()
                    .with_alpn_http_auto()
                    .with_server_verify(ServerVerifyMode::Disable);
                let http = HttpConnectorLayer::<Body>::default()
                    .into_layer(TlsConnector::secure(tcp).with_base_config(config));
                let EstablishedClientConnection { input, conn } =
                    Box::pin(http.serve(req)).await.unwrap();
                let response = conn.serve(input).await.unwrap();
                assert_eq!(response.status(), StatusCode::OK);
                assert_eq!(response.version(), Version::HTTP_2);
                assert_eq!(
                    response.into_body().collect().await.unwrap().to_bytes(),
                    payload
                );
            };
            tokio::join!(origin, request);
        },
    )
    .await;
}

#[tokio::test]
async fn streaming_response_before_request_eof() {
    let peer = ([192, 0, 2, 2], 80).into();
    over_tcp(
        ([192, 0, 2, 1], 0).into(),
        peer,
        async move |tcp, mut listener| {
            let origin = async {
                let stream = listener.accept().await.unwrap();
                HttpServer::new_http1(WeakScope::detached())
                    .service(service_fn(async |req: Request| {
                        Ok::<_, Infallible>(Response::new(req.into_body()))
                    }))
                    .serve(stream)
                    .await
                    .unwrap();
            };
            let request = async {
                let (tx, rx) = tokio::sync::mpsc::channel(1);
                let body = Body::from_stream(stream::unfold(rx, |mut rx| async move {
                    rx.recv()
                        .await
                        .map(|chunk| (Ok::<Bytes, Infallible>(chunk), rx))
                }));
                let req = Request::builder()
                    .method(Method::POST)
                    .uri(format!("http://{peer}/stream"))
                    .body(body)
                    .unwrap();
                let EstablishedClientConnection { input, conn } =
                    HttpConnectorLayer::<Body>::default()
                        .into_layer(tcp)
                        .serve(req)
                        .await
                        .unwrap();
                tx.send(Bytes::from_static(b"first")).await.unwrap();
                let mut response = conn.serve(input).await.unwrap().into_body();
                // The second chunk is only available after the first has been echoed.
                let mut first = Vec::new();
                while first.len() < b"first".len() {
                    let frame = response.frame().await.unwrap().unwrap();
                    first.extend_from_slice(frame.data_ref().unwrap());
                }
                assert_eq!(first, b"first");
                tx.send(Bytes::from_static(b"last")).await.unwrap();
                drop(tx);
                assert_eq!(response.collect().await.unwrap().to_bytes(), "last");
            };
            tokio::join!(origin, request);
        },
    )
    .await;
}

#[tokio::test]
async fn websocket_upgrade_echo_and_close() {
    let peer = ([192, 0, 2, 2], 80).into();
    over_tcp(
        ([192, 0, 2, 1], 0).into(),
        peer,
        async move |tcp, mut listener| {
            let origin = async {
                let stream = listener.accept().await.unwrap();
                let echo = ErrorHandlerLayer::new()
                    .into_layer(WebSocketAcceptor::new().into_echo_service());
                HttpServer::new_http1(WeakScope::detached())
                    .service(echo)
                    .serve(stream)
                    .await
                    .unwrap();
            };
            let request = async {
                let http = HttpConnectorLayer::<Body>::default().into_layer(tcp);
                let web = service_fn(move |req: Request| {
                    let http = http.clone();
                    async move {
                        let EstablishedClientConnection { input, conn } =
                            http.serve(req).await.unwrap();
                        conn.serve(input).await
                    }
                });
                let mut socket = web
                    .websocket(format!("ws://{peer}/echo"))
                    .handshake(Extensions::new())
                    .await
                    .unwrap();
                assert_eq!(socket.response().status, StatusCode::SWITCHING_PROTOCOLS);
                for message in [Message::text("hello"), Message::binary(vec![42; 4096])] {
                    socket.send_message(message.clone()).await.unwrap();
                    assert_eq!(socket.recv_message().await.unwrap(), message);
                }
                socket.close(None).await.unwrap();
                assert_eq!(socket.recv_message().await.unwrap(), Message::Close(None));
            };
            tokio::join!(origin, request);
        },
    )
    .await;
}
