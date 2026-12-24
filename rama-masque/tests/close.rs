//! A failed reply must not hide tunnel payloads already received by the carrier.

#![expect(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "integration fixture setup and protocol assertions"
)]

use rama_core::{
    bytes::Bytes,
    extensions::ExtensionsRef as _,
    graceful::{Scope, WeakScope},
    io::Bridge,
    service::service_fn,
};
use rama_http::proto::{ext::HttpDatagrams, ext::Protocol, h3::Code};
use rama_http::{
    Body, Method, Request, Response, datagram::HttpDatagramSession, io::upgrade::handle_upgrade,
};
use rama_http_backend::server::HttpServer;
use rama_http_core::h3::{DatagramConfig, DatagramLimits, client, connection::Config};
use rama_masque::connect_udp::{
    ConnectUdpSocket, ConnectUdpSocketConfig, mitm::ConnectUdpServiceEnd, session_config,
};
use rama_net::address::SocketAddress;
use rama_quic::{ClientConfig, Endpoint, ServerConfig, TransportConfig, tls::TlsOptions};
use rama_tls::{
    client::TlsClientConfig,
    server::{GeneratedServerAuthConfig, ServerAuthData, TlsServerConfig},
};
use rama_udp::{
    DatagramError, DatagramSenderExt as _, DatagramSocket as _, DatagramSocketExt as _,
    SendDatagram, test_utils::MemoryDatagramSocket,
};
use std::{convert::Infallible, num::NonZeroUsize, pin::pin, sync::Arc, time::Duration};
use tokio::{sync::mpsc, time::timeout};

const LIMIT: Duration = Duration::from_secs(5);

#[tokio::test(start_paused = true)]
async fn received_datagrams_survive_a_failed_reply() {
    for native in [false, true] {
        for filed_first in [false, true] {
            failed_reply(native, filed_first).await;
        }
    }
}

async fn failed_reply(native: bool, filed_first: bool) {
    timeout(LIMIT, async {
        let (client_endpoint, server_endpoint, client_connection, server_connection) =
            connection_pair().await;
        // Exercise payloads filed both before and after the failed reply, on each carrier.
        let count = 4;
        let mut http = HttpServer::new_http3(WeakScope::detached());
        http.http3_mut().extended_connect = true;
        http.http3_mut().datagrams = Some(DatagramConfig {
            limits: DatagramLimits {
                queue_len: count,
                ..Default::default()
            },
            ..Default::default()
        });
        if !native {
            http.http3_mut().datagrams = None;
        }
        let (upgrades, mut upgraded) = mpsc::unbounded_channel();
        let mut serving = pin!(http.serve(
            server_connection.clone(),
            service_fn(move |request: Request| {
                let upgrades = upgrades.clone();
                async move {
                    tokio::spawn(async move {
                        upgrades
                            .send(handle_upgrade(&request).await.unwrap())
                            .unwrap();
                    });
                    let response = Response::new(Body::empty());
                    response.extensions().insert(HttpDatagrams);
                    Ok::<_, Infallible>(response)
                }
            }),
        ));
        let (mut client, driver) = client::handshake::<Body, _>(
            client_connection.clone(),
            Config {
                datagrams: native.then(Default::default),
                ..Config::default()
            },
            WeakScope::detached(),
        )
        .unwrap();
        let client_driver = tokio::spawn(driver.run());
        let request = Request::builder()
            .method(Method::CONNECT)
            .uri("https://localhost/datagrams")
            .body(Body::empty())
            .unwrap();
        request.extensions().insert(HttpDatagrams);
        request
            .extensions()
            .insert(Protocol::from_static("connect-udp"));
        let sessions = tokio::select! {
            sessions = async {
                let response = client.send_request(request).await.unwrap();
                (handle_upgrade(&response).await.unwrap(), upgraded.recv().await.unwrap())
            } => Ok(sessions),
            result = &mut serving => Err(result),
        };
        let (client_io, server_io) = sessions.expect("server ended during setup");
        let local = SocketAddress::local_ipv4(9);
        let peer = SocketAddress::local_ipv4(10);
        let mut socket = ConnectUdpSocket::new(
            &Scope::new(),
            HttpDatagramSession::with_config(server_io, session_config()),
            local,
            peer,
            ConnectUdpSocketConfig::default(),
        );
        let mut sender = HttpDatagramSession::new(client_io);
        for index in 0..count {
            sender
                .send_datagram(Bytes::from(vec![0, index as u8]))
                .await
                .unwrap();
        }
        sender.close().await.unwrap();
        assert_eq!(
            server_connection.received_datagrams(),
            if native { count } else { 0 }
        );
        client_connection.close(Code::H3_NO_ERROR.value() as u32, b"done");
        server_connection.closed().await;
        if filed_first {
            serving.as_mut().await.unwrap();
        }
        let mut replies = socket.create_sender();
        replies
            .send(SendDatagram::new(peer, b"origin reply"))
            .await
            .unwrap();
        // Wait for the pump's send failure without advancing paused time to its deadline.
        while !matches!(
            replies.send(SendDatagram::new(peer, b"reply")).await,
            Err(DatagramError::Closed)
        ) {
            tokio::task::yield_now().await;
        }
        if !filed_first {
            serving.await.unwrap();
        }
        assert_eq!(server_connection.received_datagrams(), 0);
        let mut buffer = [0u8; 64];
        for index in 0..count {
            let meta = socket
                .recv(&mut buffer)
                .await
                .expect("received payload survives failed send");
            assert_eq!(&buffer[..meta.len], &[index as u8]);
        }
        assert!(matches!(
            socket.recv(&mut buffer).await,
            Err(DatagramError::Closed)
        ));
        drop(socket);
        drop(client);
        client_driver.await.unwrap().unwrap();
        client_endpoint.close(0u32, b"done");
        server_endpoint.close(0u32, b"done");
        client_endpoint.wait_idle().await;
        server_endpoint.wait_idle().await;
    })
    .await
    .unwrap();
}

#[tokio::test(start_paused = true)]
async fn h3_mitm_selects_connect_udp_relay_before_datagram_fallback() {
    check_h3_relay(ConnectUdpServiceEnd::CloseTunnel).await;
    check_h3_relay(ConnectUdpServiceEnd::KeepSideband).await;
}

async fn check_h3_relay(service_end: ConnectUdpServiceEnd) {
    use rama_core::{Service as _, io::BridgeIo, matcher::match_fn};
    use rama_http::{
        StatusCode, Version,
        datagram::{
            DatagramTransport, SessionEvent,
            handshake::{capsule_response, prepare_capsule_request},
        },
        io::upgrade::Upgraded,
        layer::upgrade::mitm::HttpUpgradeMitmRelayLayer,
        proto::{
            capsule::CapsuleType,
            h3::{SettingId, Settings},
        },
    };
    use rama_http_backend::proxy::h3::Http3MitmRelay;
    use rama_http_core::h3::server;
    use rama_masque::connect_udp::mitm::{
        ConnectUdpMitmLayer, ConnectUdpMitmRelay, ConnectUdpRelayRequestMatcher, ConnectUdpTunnel,
        relay,
    };
    use std::sync::atomic::{AtomicUsize, Ordering};

    let config = |native| Config {
        extended_connect: true,
        datagrams: if native {
            Config::default().datagrams
        } else {
            None
        },
        ..Config::default()
    };
    for (ingress_native, egress_native, independent_settings) in [
        (true, true, false),
        (false, false, false),
        (true, false, false),
        (false, true, false),
        (true, false, true),
        (false, true, true),
    ] {
        timeout(LIMIT, async {
            let (browser_endpoint, ingress_endpoint, browser, ingress) = connection_pair().await;
            let (egress_endpoint, origin_endpoint, egress, origin) = connection_pair().await;
            let scope = WeakScope::detached();
            let (mut origin, origin_driver) =
                server::handshake(origin, config(egress_native)).unwrap();
            let origin_driver = tokio::spawn(origin_driver.run());
            let (mut browser, browser_driver) =
                client::handshake::<Body, _>(browser, config(ingress_native), scope.clone())
                    .unwrap();
            let browser_driver = tokio::spawn(browser_driver.run());

            let selected_calls = Arc::new(AtomicUsize::new(0));
            let fallback_calls = Arc::new(AtomicUsize::new(0));
            let counted_relay = |calls: Arc<AtomicUsize>| {
                let forward = relay(scope.clone());
                service_fn(move |bridge: BridgeIo<Upgraded, Upgraded>| {
                    calls.fetch_add(1, Ordering::SeqCst);
                    let forward = forward.clone();
                    async move { forward.serve(bridge).await }
                })
            };
            let peek_calls = selected_calls.clone();
            let peek = service_fn(move |mut tunnel: ConnectUdpTunnel| {
                peek_calls.fetch_add(1, Ordering::SeqCst);
                async move {
                    use rama_udp::{
                        ConnectedDatagramSender as _, ConnectedDatagrams as _,
                        DatagramPeekInput as _,
                    };
                    match tunnel.peek_socket_mut().recv_payload().await?.as_ref() {
                        b"up" => tunnel.forward(),
                        payload => {
                            assert_eq!(payload, b"inspect");
                            let mut sockets = tunnel.into_datagrams();
                            sockets.egress.payload_sender().send_payload(b"UP").await?;
                            // Every remaining message belongs to a private context.
                            assert!(matches!(
                                sockets.ingress.recv_payload().await,
                                Err(DatagramError::Closed)
                            ));
                        }
                    }
                    Ok::<_, rama_core::error::BoxError>(())
                }
            });
            let selected = ConnectUdpRelayRequestMatcher::new(
                ConnectUdpMitmRelay::routed(peek)
                    .with_service_end(service_end)
                    .with_scope(scope.clone()),
            )
            .with_matcher(match_fn(|request: &Request| {
                request.uri().path_or_root().as_ref() != "/fallback"
            }));
            let mut ingress_config = config(true);
            let mut egress_config = config(true);
            // An explicit profile keeps the native hop's grant when the other
            // peer only supports capsules. Default SETTINGS are mirrored.
            if independent_settings {
                let mut native_settings = Settings::new();
                native_settings.set(SettingId::H3_DATAGRAM, 1).unwrap();
                if ingress_native {
                    native_settings
                        .set(SettingId::ENABLE_CONNECT_PROTOCOL, 1)
                        .unwrap();
                    ingress_config = ingress_config
                        .try_with_server_settings(Arc::new(native_settings))
                        .unwrap();
                } else {
                    egress_config = egress_config
                        .try_with_client_settings(Arc::new(native_settings))
                        .unwrap();
                }
            }
            let mitm = Http3MitmRelay::new(scope.clone())
                .with_ingress_config(ingress_config)
                .with_egress_config(egress_config)
                .with_datagram_fallback(counted_relay(fallback_calls.clone()))
                .with_http_middleware((
                    ConnectUdpMitmLayer::new(),
                    HttpUpgradeMitmRelayLayer::new(scope, selected),
                ));
            let mitm = tokio::spawn(async move { mitm.serve(Bridge::quic(ingress, egress)).await });

            let carrier = |native| {
                if native {
                    DatagramTransport::Native
                } else {
                    DatagramTransport::Capsule
                }
            };
            let both_native = ingress_native && egress_native;
            let browser_carrier =
                carrier(ingress_native && (egress_native || independent_settings));
            let origin_carrier = carrier(egress_native && (ingress_native || independent_settings));
            // An unreliable DATAGRAM can fall back to a capsule. A reliable
            // capsule never becomes a native DATAGRAM in this relay.
            let forwarded_carrier = carrier(both_native);
            for (path, status, selected, fallback) in [
                ("/refused", StatusCode::FORBIDDEN, 0, 0),
                ("/selected", StatusCode::OK, 1, 0),
                ("/inspect", StatusCode::OK, 2, 0),
                ("/fallback", StatusCode::OK, 2, 1),
            ] {
                let mut request = Request::get(format!("https://localhost{path}"))
                    .version(Version::HTTP_3)
                    .body(Body::empty())
                    .unwrap();
                prepare_capsule_request(&mut request, Protocol::CONNECT_UDP).unwrap();
                request.extensions().insert(HttpDatagrams);
                let (response, origin_upgrade) =
                    tokio::join!(browser.send_request(request), async {
                        let (request, response) =
                            origin.accept().await.unwrap().resolve().await.unwrap();
                        assert_eq!(request.uri().path_or_root().as_ref(), path);
                        assert_eq!(
                            request.extensions().get_ref::<Protocol>(),
                            Some(&Protocol::CONNECT_UDP)
                        );
                        if status == StatusCode::FORBIDDEN {
                            response
                                .send_response(
                                    Response::builder()
                                        .status(status)
                                        .body(Body::empty())
                                        .unwrap(),
                                )
                                .await
                                .unwrap();
                            return None;
                        }
                        let upgrade = handle_upgrade(&request);
                        let accepted =
                            capsule_response::<Body>(Version::HTTP_3, &Protocol::CONNECT_UDP)
                                .unwrap();
                        accepted.extensions().insert(HttpDatagrams);
                        response.send_response(accepted).await.unwrap();
                        Some(upgrade.await.unwrap())
                    });
                let response = response.unwrap();
                assert_eq!(response.status(), status);
                if let Some(origin_upgrade) = origin_upgrade {
                    // Only the two endpoints register this private capsule. The
                    // intermediary must stream its value without knowing its type.
                    let private_control = CapsuleType::new(0x1234).unwrap();
                    let mut config = session_config();
                    config.capsules.capsule_types = Box::new([private_control]);
                    let mut browser_session = HttpDatagramSession::with_config(
                        handle_upgrade(&response).await.unwrap(),
                        config.clone(),
                    );
                    let mut origin_session =
                        HttpDatagramSession::with_config(origin_upgrade, config);
                    let (payload, expected, transport) = if path == "/inspect" {
                        (
                            Bytes::from_static(b"\x00inspect"),
                            Bytes::from_static(b"\x00UP"),
                            origin_carrier,
                        )
                    } else {
                        let up = Bytes::from_static(b"\x40\x00up");
                        (up.clone(), up, forwarded_carrier)
                    };
                    assert_eq!(
                        browser_session.send_datagram(payload).await.unwrap(),
                        browser_carrier
                    );
                    assert_eq!(
                        origin_session.recv().await.unwrap(),
                        Some(SessionEvent::Datagram {
                            payload: expected,
                            transport
                        })
                    );
                    // The client and proxy own these nonzero contexts, including
                    // while the selected service handles ordinary UDP.
                    let private = Bytes::from_static(b"\x02private");
                    browser_session
                        .send_datagram(private.clone())
                        .await
                        .unwrap();
                    assert_eq!(
                        origin_session.recv().await.unwrap(),
                        Some(SessionEvent::Datagram {
                            payload: private,
                            transport: forwarded_carrier,
                        })
                    );

                    let payload = Bytes::from_static(b"down");
                    assert_eq!(
                        origin_session.send_datagram(payload.clone()).await.unwrap(),
                        origin_carrier
                    );
                    assert_eq!(
                        browser_session.recv().await.unwrap(),
                        Some(SessionEvent::Datagram {
                            payload,
                            transport: forwarded_carrier
                        })
                    );
                    let payload = Bytes::from_static(b"reliable");
                    browser_session
                        .send_capsule(CapsuleType::DATAGRAM, payload.clone())
                        .await
                        .unwrap();
                    assert_eq!(
                        origin_session.recv().await.unwrap(),
                        Some(SessionEvent::Datagram {
                            payload,
                            transport: DatagramTransport::Capsule,
                        })
                    );
                    let control = Bytes::from_static(b"private control");
                    origin_session
                        .send_capsule(private_control, control.clone())
                        .await
                        .unwrap();
                    assert_eq!(
                        browser_session.recv().await.unwrap(),
                        Some(SessionEvent::Capsule {
                            ty: private_control,
                            value: control,
                        })
                    );
                    // A valid 62-bit Context ID can have an empty payload.
                    let private = Bytes::from_static(&[0xff; 8]);
                    origin_session.send_datagram(private.clone()).await.unwrap();
                    assert_eq!(
                        browser_session.recv().await.unwrap(),
                        Some(SessionEvent::Datagram {
                            payload: private,
                            transport: forwarded_carrier,
                        })
                    );

                    browser_session.close().await.unwrap();
                    assert_eq!(origin_session.recv().await.unwrap(), None);

                    // Only /inspect ends its UDP service on request FIN. With
                    // CloseTunnel the relay then finishes the response itself
                    // and stops reading from the origin. Racing that stop with
                    // an origin FIN is not a reliable way to test half-close.
                    if path != "/inspect" || service_end == ConnectUdpServiceEnd::KeepSideband {
                        let last = Bytes::from_static(b"after request FIN");
                        origin_session
                            .send_capsule(private_control, last.clone())
                            .await
                            .unwrap();
                        assert_eq!(
                            browser_session.recv().await.unwrap(),
                            Some(SessionEvent::Capsule {
                                ty: private_control,
                                value: last,
                            }),
                            "{path} {service_end:?} ingress={ingress_native} egress={egress_native} independent={independent_settings}"
                        );
                        origin_session.close().await.unwrap();
                    }

                    assert_eq!(browser_session.recv().await.unwrap(), None);
                } else {
                    handle_upgrade(&response)
                        .await
                        .expect_err("the refused response must not upgrade");
                }
                assert_eq!(selected_calls.load(Ordering::SeqCst), selected, "{path}");
                assert_eq!(fallback_calls.load(Ordering::SeqCst), fallback, "{path}");
            }

            origin.shutdown().unwrap();
            mitm.await.unwrap().unwrap();
            for endpoint in [
                browser_endpoint,
                ingress_endpoint,
                egress_endpoint,
                origin_endpoint,
            ] {
                endpoint.close(0u32, b"done");
            }
            _ = browser_driver.await.unwrap();
            _ = origin_driver.await.unwrap();
        })
        .await
        .unwrap();
    }
}

async fn connection_pair() -> (
    Endpoint,
    Endpoint,
    rama_quic::Connection,
    rama_quic::Connection,
) {
    let identity = ServerAuthData::new_generated(GeneratedServerAuthConfig::default()).unwrap();
    let alpn = || [b"h3".as_slice().into()].into_iter().collect();
    let server_tls = TlsServerConfig::new()
        .with_alpn(alpn())
        .with_server_auth(identity.clone());
    let client_tls = TlsClientConfig::new()
        .with_alpn(alpn())
        .try_with_server_trust_anchors([identity.cert_chain.last().unwrap().clone()])
        .unwrap();
    let transport = || {
        let mut transport = TransportConfig::default();
        Config::default()
            .configure_transport(&mut transport)
            .unwrap();
        Arc::new(transport)
    };
    let mut server_config =
        ServerConfig::try_from_rama_tls(&server_tls, TlsOptions::default()).unwrap();
    server_config.set_transport_config(transport());
    let mut client_config =
        ClientConfig::try_from_rama_tls(&client_tls, TlsOptions::default()).unwrap();
    client_config.set_transport_config(transport());
    let (server_socket, client_socket) = MemoryDatagramSocket::pair(
        SocketAddress::local_ipv4(443),
        SocketAddress::local_ipv4(444),
        NonZeroUsize::MIN,
    );
    let server_endpoint = Endpoint::build(WeakScope::detached())
        .with_server_config(server_config)
        .with_datagram_socket(server_socket)
        .unwrap();
    let client_endpoint = Endpoint::build(WeakScope::detached())
        .with_datagram_socket(client_socket)
        .unwrap();
    let (client_connection, server_connection) = tokio::join!(
        client_endpoint
            .connect_with(
                client_config,
                server_endpoint.local_addr().unwrap(),
                "localhost"
            )
            .unwrap(),
        async { server_endpoint.accept().await.unwrap().await },
    );
    let client_connection = client_connection.unwrap();
    let server_connection = server_connection.unwrap();

    (
        client_endpoint,
        server_endpoint,
        client_connection,
        server_connection,
    )
}

#[tokio::test(start_paused = true)]
async fn stop_sending_preserves_inbound_native_and_capsule_payloads() {
    use rama_core::bytes::BytesMut;
    use rama_http::proto::{
        capsule::CapsuleType,
        h3::{FrameHeader, FrameType, VarInt},
    };
    use rama_http_core::h3::{
        qpack::{Encoder, EncoderConfig},
        server,
    };
    use rama_quic_proto::coding::Codec as _;
    for native in [false, true] {
        for filed_first in [false, true] {
            timeout(LIMIT, async {
                let (client_endpoint, server_endpoint, client_connection, server_connection) =
                    connection_pair().await;
                let config = Config {
                    extended_connect: true,
                    datagrams: native.then(Default::default),
                    ..Config::default()
                };
                let (_server, server_driver) =
                    server::handshake(server_connection.clone(), config.clone()).unwrap();
                let server_driver = tokio::spawn(server_driver.run());
                let (mut client, client_driver) = client::handshake::<Body, _>(
                    client_connection.clone(),
                    config,
                    WeakScope::detached(),
                )
                .unwrap();
                let client_driver = tokio::spawn(client_driver.run());
                let request = Request::builder()
                    .method(Method::CONNECT)
                    .uri("https://localhost/udp")
                    .body(Body::empty())
                    .unwrap();
                request.extensions().insert(HttpDatagrams);
                request.extensions().insert(Protocol::CONNECT_UDP);
                let (response, (mut send, mut receive)) =
                    tokio::join!(client.send_request(request), async {
                        let (mut send, mut receive) = server_connection.accept_bi().await.unwrap();
                        receive.read_chunk(usize::MAX, true).await.unwrap().unwrap();
                        let headers = Encoder::before_peer_settings(EncoderConfig::default())
                            .encode(u64::from(send.id()), vec![(":status", "200")])
                            .unwrap();
                        let mut frame = BytesMut::new();
                        FrameHeader::new(FrameType::HEADERS, headers.len() as u64)
                            .encode(&mut frame)
                            .unwrap();
                        frame.extend_from_slice(&headers);
                        send.write_chunk(frame.freeze()).await.unwrap();
                        (send, receive)
                    });
                let peer = SocketAddress::local_ipv4(10);
                let mut socket = ConnectUdpSocket::new(
                    &Scope::new(),
                    HttpDatagramSession::with_config(
                        handle_upgrade(&response.unwrap()).await.unwrap(),
                        session_config(),
                    ),
                    SocketAddress::local_ipv4(9),
                    peer,
                    ConnectUdpSocketConfig::default(),
                );
                async fn payload(send: &mut rama_quic::SendStream, native: bool) {
                    let mut frame = BytesMut::new();
                    if native {
                        VarInt::from_u64(u64::from(send.id()) / 4)
                            .unwrap()
                            .encode(&mut frame);
                        frame.extend_from_slice(b"\0last payload");
                        send.handle().send_datagram(frame.freeze()).unwrap();
                    } else {
                        let capsule = rama_http::datagram::capsule::encode_capsule(
                            CapsuleType::DATAGRAM,
                            b"\0last payload",
                        )
                        .unwrap();
                        FrameHeader::new(FrameType::DATA, capsule.len() as u64)
                            .encode(&mut frame)
                            .unwrap();
                        frame.extend_from_slice(&capsule);
                        send.write_chunk(frame.freeze()).await.unwrap();
                    }
                }
                if filed_first {
                    payload(&mut send, native).await;
                }
                receive
                    .stop(VarInt::from_u32(Code::H3_NO_ERROR.value() as u32))
                    .unwrap();
                let mut replies = socket.create_sender();
                while !matches!(
                    replies.send(SendDatagram::new(peer, b"reply")).await,
                    Err(DatagramError::Closed)
                ) {
                    tokio::task::yield_now().await;
                }
                if !filed_first {
                    payload(&mut send, native).await;
                }
                send.finish().unwrap();
                send.stopped().await.unwrap();
                let mut buffer = [0; 64];
                let received = socket.recv(&mut buffer).await.unwrap();
                assert_eq!(&buffer[..received.len], b"last payload");
                assert!(matches!(
                    socket.recv(&mut buffer).await,
                    Err(DatagramError::Closed)
                ));
                drop(socket);
                client_connection.close(Code::H3_NO_ERROR.value() as u32, b"done");
                let _drivers = tokio::join!(client_driver, server_driver);
                client_endpoint.close(0u32, b"done");
                server_endpoint.close(0u32, b"done");
                tokio::join!(client_endpoint.wait_idle(), server_endpoint.wait_idle());
            })
            .await
            .unwrap();
        }
    }
}
