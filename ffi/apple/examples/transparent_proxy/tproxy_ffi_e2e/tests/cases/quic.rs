//! QUIC through the example's per-destination UDP path: a QUIC client on one flow gets its
//! HTTP/3 terminated by the engine, which relays it to the real origin, unless the policy
//! or admission leaves it untouched.

use std::{
    convert::Infallible,
    net::SocketAddr,
    sync::Arc,
    time::{Duration, Instant},
};

use rama::{
    Service,
    bytes::Bytes,
    crypto::pki_types::{CertificateDer, pem::PemObject as _},
    graceful::WeakScope,
    http::{
        Body, Method, Request, Response, StatusCode, Version,
        body::util::BodyExt as _,
        core::h3::{Error as H3Error, client as h3_client, connection::Config as H3Config},
        io::upgrade::handle_upgrade,
        proto::h3::Code as H3Code,
        server::HttpServer,
    },
    net::{address::SocketAddress, tls::ApplicationProtocol, uri::Uri},
    quic::{ClientConfig, Endpoint, ServerConfig, TransportConfig, tls::TlsOptions},
    service::service_fn,
    tls::{
        client::{ServerVerifyMode, TlsClientConfig},
        server::{ServerAuthData, TlsServerConfig},
    },
    udp::{DatagramSenderExt as _, DatagramSocket as _, DatagramSocketExt as _, SendDatagram},
};
use serial_test::serial;
use tokio::{
    io::{AsyncReadExt as _, AsyncWriteExt as _, copy_bidirectional},
    net::{TcpStream, UdpSocket},
    sync::mpsc,
    task::JoinHandle,
    time::timeout,
};

use crate::shared::{
    clients::UdpFfiSession,
    env::{AbortOnDrop, setup_env},
    ffi::{EngineHandle, engine_with_udp_quic_ports, mitm_ca_pem},
    servers::{spawn_http_server, spawn_raw_tcp_echo},
    types::{OBSERVED_HEADER, SharedObservations},
};

const LIMIT: Duration = Duration::from_secs(30);
/// The bound the Swift lifecycle suite holds an engine detach to.
const STOP_LIMIT: Duration = Duration::from_secs(5);

/// An HTTP/3 origin on loopback answering every request with `origin`.
pub(super) async fn spawn_h3_origin() -> (SocketAddr, JoinHandle<()>) {
    spawn_h3_service(service_fn(async |_: Request| {
        Ok::<_, Infallible>(Response::new(Body::from("origin")))
    }))
    .await
}

async fn spawn_h3_service(
    service: impl Service<Request, Output = Response, Error = Infallible> + Clone,
) -> (SocketAddr, JoinHandle<()>) {
    let tls = TlsServerConfig::new()
        .with_server_auth(ServerAuthData::new_self_signed_leaf(Default::default()).unwrap())
        .with_alpn([ApplicationProtocol::HTTP_3].into_iter().collect());
    let server = HttpServer::new_http3(WeakScope::detached());
    let mut transport = TransportConfig::default();
    server.http3().configure_transport(&mut transport).unwrap();
    let mut config = ServerConfig::try_from_rama_tls(&tls, TlsOptions::default()).unwrap();
    config.set_transport_config(Arc::new(transport));
    let endpoint = Endpoint::build(WeakScope::detached())
        .with_server_config(config)
        .bind_address(SocketAddress::local_ipv4(0))
        .await
        .unwrap();
    let address = endpoint.local_addr().unwrap();
    let service = server.service(service);
    let handle = tokio::spawn(async move {
        while let Some(incoming) = endpoint.accept().await {
            let service = service.clone();
            tokio::spawn(async move {
                if let Ok(connection) = incoming.await {
                    drop(service.serve(connection).await);
                }
            });
        }
    });
    (address, handle)
}

#[derive(Clone, Copy)]
enum ConnectExchange {
    Opaque,
    Http,
    Refused,
}

async fn check_h3_forward_proxy_connect(exchange: ConnectExchange) {
    const OPAQUE_REQUEST: &[u8] = b"\0client payload";
    const INNER_GET: &[u8] =
        b"GET /json HTTP/1.1\r\nHost: target.test\r\nConnection: close\r\n\r\n";

    timeout(LIMIT, async {
        let observations = SharedObservations::default();
        let (target_port, target_task) = if matches!(exchange, ConnectExchange::Http) {
            spawn_http_server(observations.clone()).await
        } else {
            spawn_raw_tcp_echo().await
        };
        let authority = format!("target.test:{target_port}");
        let (completion, mut upstream_copy) = mpsc::unbounded_channel();
        let (proxy, task) = spawn_h3_service(service_fn({
            let authority = authority.clone();
            move |request: Request| {
                let authority = authority.clone();
                let completion = completion.clone();
                async move {
                    assert_eq!(request.method(), Method::CONNECT);
                    assert_eq!(request.uri().authority().unwrap().to_string(), authority);
                    let response = if matches!(exchange, ConnectExchange::Refused) {
                        Response::builder()
                            .status(StatusCode::FORBIDDEN)
                            .body(Body::from("upstream refused CONNECT"))
                            .unwrap()
                    } else {
                        let upgrade = handle_upgrade(&request);
                        let mut target = TcpStream::connect(("127.0.0.1", target_port))
                            .await
                            .unwrap();
                        tokio::spawn(async move {
                            let result = async {
                                let mut tunnel = upgrade.await.map_err(std::io::Error::other)?;
                                copy_bidirectional(&mut tunnel, &mut target).await
                            }
                            .await;
                            let _ = completion.send(result);
                        });
                        Response::new(Body::empty())
                    };
                    Ok::<_, Infallible>(response)
                }
            }
        }))
        .await;
        let _listeners = AbortOnDrop(vec![task, target_task]);
        let engine = engine_for(proxy, serde_json::json!({})).await;
        let endpoint = Endpoint::build(WeakScope::detached())
            .with_datagram_socket(
                UdpFfiSession::new(engine.clone(), proxy).into_datagram_socket(proxy),
            )
            .unwrap();
        let tls =
            trusting_the_mitm_ca().with_alpn([ApplicationProtocol::HTTP_3].into_iter().collect());
        let config = ClientConfig::try_from_rama_tls(&tls, TlsOptions::default()).unwrap();
        let connection = endpoint
            .connect_with(config, proxy, "localhost")
            .unwrap()
            .await
            .unwrap();
        let (mut h3, driver) =
            h3_client::handshake::<Body, _>(connection, H3Config::default(), WeakScope::detached())
                .unwrap();
        let _driver = AbortOnDrop(vec![tokio::spawn(async {
            let _ = driver.run().await;
        })]);
        let request = Request::builder()
            .method(Method::CONNECT)
            .version(Version::HTTP_3)
            .uri(Uri::parse_http_request_target(authority.as_str(), true).unwrap())
            .body(Body::empty())
            .unwrap();
        let response = h3.send_request(request).await.unwrap();
        assert_eq!(response.headers().get("x-rama-mitm").unwrap(), "h3");
        if matches!(exchange, ConnectExchange::Refused) {
            assert_eq!(response.status(), StatusCode::FORBIDDEN);
            assert!(
                handle_upgrade(&response).await.is_err(),
                "refusal opened a tunnel"
            );
            let body = response.into_body().collect().await.unwrap().to_bytes();
            assert_eq!(body.as_ref(), b"upstream refused CONNECT");
        } else {
            assert_eq!(response.status(), StatusCode::OK);
            let mut tunnel = handle_upgrade(&response)
                .await
                .expect("downstream CONNECT tunnel");
            if matches!(exchange, ConnectExchange::Opaque) {
                tunnel.write_all(OPAQUE_REQUEST).await.unwrap();
                tunnel.shutdown().await.unwrap();
                let mut reply = [0; OPAQUE_REQUEST.len()];
                tunnel.read_exact(&mut reply).await.unwrap();
                assert_eq!(reply, OPAQUE_REQUEST);
                assert_eq!(tunnel.read(&mut [0]).await.unwrap(), 0, "upstream FIN");
            } else {
                tunnel.write_all(INNER_GET).await.unwrap();
                tunnel.shutdown().await.unwrap();
                let mut reply = String::new();
                tunnel.read_to_string(&mut reply).await.unwrap();
                assert!(reply.starts_with("HTTP/1.1 200 "), "{reply}");
                let (_, body) = reply.split_once("\r\n\r\n").expect("inner response body");
                let body: serde_json::Value =
                    serde_json::from_str(body).expect("complete inner JSON response");
                assert_eq!(body["path"], "/json");
                assert_eq!(body["observed"], true);
                assert!(
                    reply
                        .to_ascii_lowercase()
                        .contains(&format!("\r\n{OBSERVED_HEADER}:")),
                    "{reply}"
                );
                let observations = observations.lock().await;
                assert_eq!(observations.len(), 1);
                assert!(observations[0].observed_header.is_some());
            }
            let copied = upstream_copy
                .recv()
                .await
                .expect("upstream copy completion");
            if matches!(exchange, ConnectExchange::Opaque) {
                let size = OPAQUE_REQUEST.len() as u64;
                assert_eq!(copied.expect("opaque tunnel FINs"), (size, size));
            } else {
                match copied {
                    Ok((sent, received)) => assert!(sent > 0 && received > 0),
                    Err(error) => {
                        // The inner HTTP relay may stop reading the tunnel when the
                        // complete Connection: close response has already arrived.
                        assert_eq!(error.kind(), std::io::ErrorKind::ConnectionReset);
                        assert_eq!(
                            error
                                .get_ref()
                                .and_then(|error| error.downcast_ref::<H3Error>())
                                .map(|error| error.code()),
                            Some(H3Code::H3_REQUEST_CANCELLED),
                            "{error}",
                        );
                    }
                }
            }
        }
        drop(h3);
        endpoint.close(0u32, b"done");
        endpoint.shutdown().await;
        tokio::task::spawn_blocking(move || drop(engine))
            .await
            .unwrap();
    })
    .await
    .expect("HTTP/3 forward-proxy CONNECT exchange");
}

#[tokio::test]
#[serial]
async fn ffi_contract_h3_connect_forwards_opaque_bytes() {
    check_h3_forward_proxy_connect(ConnectExchange::Opaque).await;
}

#[tokio::test]
#[serial]
async fn ffi_contract_h3_connect_inspects_inner_http() {
    check_h3_forward_proxy_connect(ConnectExchange::Http).await;
}

#[tokio::test]
#[serial]
async fn ffi_contract_h3_connect_preserves_upstream_refusal() {
    check_h3_forward_proxy_connect(ConnectExchange::Refused).await;
}

/// An engine serving the origin's port on its QUIC path, with `settings` overriding its config.
async fn engine_for(origin: SocketAddr, settings: serde_json::Value) -> Arc<EngineHandle> {
    // Initializes the FFI once for the binary; each test brings its own engine.
    drop(setup_env().await);
    let port = origin.port();
    tokio::task::spawn_blocking(move || engine_with_udp_quic_ports(&[port], settings))
        .await
        .unwrap()
}

/// One HTTP/3 GET to `origin` on an FFI UDP flow of `engine`: the `x-rama-mitm` header the
/// response carries, if any, and its body.
async fn h3_get(
    engine: Arc<EngineHandle>,
    origin: SocketAddr,
    tls: TlsClientConfig,
) -> (Option<String>, Bytes) {
    let socket = UdpFfiSession::new(engine, origin).into_datagram_socket(origin);
    let client = Endpoint::build(WeakScope::detached())
        .with_datagram_socket(socket)
        .unwrap();
    let tls = tls.with_alpn([ApplicationProtocol::HTTP_3].into_iter().collect());
    let config = ClientConfig::try_from_rama_tls(&tls, TlsOptions::default()).unwrap();
    let connection = timeout(
        LIMIT,
        client.connect_with(config, origin, "localhost").unwrap(),
    )
    .await
    .expect("QUIC handshake through the engine")
    .unwrap();
    let (mut h3, driver) =
        h3_client::handshake::<Body, _>(connection, H3Config::default(), WeakScope::detached())
            .unwrap();
    let driver = tokio::spawn(driver.run());
    let request = Request::get(format!("https://localhost:{}/", origin.port()))
        .body(Body::empty())
        .unwrap();
    let response = timeout(LIMIT, h3.send_request(request))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let marker = response
        .headers()
        .get("x-rama-mitm")
        .map(|value| value.to_str().unwrap().to_owned());
    let body = timeout(LIMIT, response.into_body().collect())
        .await
        .unwrap()
        .unwrap()
        .to_bytes();
    drop(h3);
    client.close(0u32, b"done");
    client.shutdown().await;
    driver.abort();
    (marker, body)
}

/// A client that trusts the engine's MITM CA, as an app with it installed does.
fn trusting_the_mitm_ca() -> TlsClientConfig {
    let ca = CertificateDer::from_pem_slice(mitm_ca_pem().as_bytes()).unwrap();
    TlsClientConfig::new()
        .try_with_server_trust_anchors([ca])
        .unwrap()
}

/// A client that reaches the origin's self-signed certificate when it is not intercepted.
fn without_verification() -> TlsClientConfig {
    TlsClientConfig::new().with_server_verify(ServerVerifyMode::Disable)
}

#[tokio::test]
#[serial]
async fn ffi_contract_quic_h3_on_a_udp_flow_is_terminated_and_relayed() {
    let (origin, origin_task) = spawn_h3_origin().await;
    let engine = engine_for(origin, serde_json::json!({})).await;
    let (marker, body) = h3_get(engine, origin, trusting_the_mitm_ca()).await;
    assert_eq!(
        marker.as_deref(),
        Some("h3"),
        "the engine terminated HTTP/3"
    );
    assert_eq!(&body[..], b"origin", "the engine relayed to the origin");
    origin_task.abort();
}

#[tokio::test]
#[serial]
async fn ffi_contract_quic_to_an_excluded_name_is_forwarded_untouched() {
    let (origin, origin_task) = spawn_h3_origin().await;
    let engine = engine_for(
        origin,
        serde_json::json!({ "exclude_domains": ["localhost"] }),
    )
    .await;
    let (marker, body) = h3_get(engine, origin, without_verification()).await;
    assert_eq!(marker, None, "an excluded name is not intercepted");
    assert_eq!(&body[..], b"origin");
    origin_task.abort();
}

#[tokio::test]
#[serial]
async fn ffi_contract_quic_refused_by_admission_is_forwarded_untouched() {
    let (origin, origin_task) = spawn_h3_origin().await;
    let engine = engine_for(origin, serde_json::json!({ "concurrency_global_limit": 0 })).await;
    let (marker, body) = h3_get(engine, origin, without_verification()).await;
    assert_eq!(
        marker, None,
        "an intercept the limiter refuses passes through"
    );
    assert_eq!(&body[..], b"origin");
    origin_task.abort();
}

/// A UDP origin on loopback echoing every datagram back to its sender.
async fn spawn_udp_echo() -> (SocketAddr, JoinHandle<()>) {
    let origin = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let address = origin.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        let mut buffer = [0; 2048];
        loop {
            let (len, peer) = origin.recv_from(&mut buffer).await.unwrap();
            origin.send_to(&buffer[..len], peer).await.unwrap();
        }
    });
    (address, handle)
}

/// `payload` sent to a UDP echo origin on the engine's QUIC port comes back untouched.
async fn echoed_through_the_quic_path(payload: &[u8]) {
    let (address, echo) = spawn_udp_echo().await;
    let engine = engine_for(address, serde_json::json!({})).await;
    let mut socket = UdpFfiSession::new(engine, address).into_datagram_socket(address);
    socket
        .create_sender()
        .send(SendDatagram::new(address, payload))
        .await
        .unwrap();
    let mut buffer = [0; 2048];
    let metadata = timeout(LIMIT, socket.recv(&mut buffer))
        .await
        .expect("the echo comes back through the engine")
        .unwrap();
    assert_eq!(&buffer[..metadata.len], payload);
    assert_eq!(metadata.peer, SocketAddress::from(address));
    echo.abort();
}

#[tokio::test]
#[serial]
async fn ffi_contract_non_quic_on_a_quic_port_is_forwarded_untouched() {
    echoed_through_the_quic_path(b"not quic").await;
}

/// QUIC the engine cannot inspect, such as a version it does not implement, is forwarded as
/// the TCP path passes through what it cannot peek: the server's version negotiation must reach
/// the client.
#[tokio::test]
#[serial]
async fn ffi_contract_quic_of_an_unknown_version_is_forwarded_untouched() {
    let mut packet = vec![0xc0, 0x1a, 0x2a, 0x3a, 0x4a, 8];
    packet.extend_from_slice(&[1; 8]);
    packet.push(8);
    packet.extend_from_slice(&[2; 8]);
    packet.resize(1200, 0);
    echoed_through_the_quic_path(&packet).await;
}

/// An engine whose UDP flows took the QUIC path stops promptly: no long-lived service holds
/// its shutdown, as one holding the engine's own scope would.
#[tokio::test]
#[serial]
async fn ffi_contract_an_engine_that_served_quic_stops_promptly() {
    let (origin, origin_task) = spawn_h3_origin().await;
    let engine = engine_for(origin, serde_json::json!({})).await;
    let (marker, _) = h3_get(engine.clone(), origin, trusting_the_mitm_ca()).await;
    assert_eq!(marker.as_deref(), Some("h3"));
    timeout(LIMIT, async {
        while Arc::strong_count(&engine) > 1 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("the flow releases the engine");
    let started = Instant::now();
    timeout(LIMIT, tokio::task::spawn_blocking(move || drop(engine)))
        .await
        .expect("the engine stops")
        .unwrap();
    let elapsed = started.elapsed();
    assert!(elapsed < STOP_LIMIT, "stopping took {elapsed:?}");
    origin_task.abort();
}
