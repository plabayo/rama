//! Native startup overrides observed directly by an authenticated QUIC peer.

use super::*;
use rama_core::{
    Service as _,
    bytes::Bytes,
    extensions::{Extensions, ExtensionsRef as _},
    graceful::WeakScope,
    rt::spawn,
};
use rama_http_core::h3::{
    client,
    connection::Config,
    frame::{FrameDecoder, FrameEvent},
    transport::Connection as _,
};
use rama_http_types::{
    Body,
    proto::h3::{
        ClientSettingsProfile, FrameType, Setting, SettingId, Settings,
        control::{ClientControlFrame, ClientControlPreferences},
        critical_streams::{Order, Preferences, Startup},
        qpack::EncoderPreferences,
    },
};
use rama_net::{
    Protocol,
    address::{HostWithPort, SocketAddress},
    client::ConnectorTarget,
    tls::ApplicationProtocol,
};
use rama_quic::{Endpoint, ServerConfig, tls::TlsOptions};
use rama_tls::{
    client::{TlsClientConfig, TlsProfilePreparation},
    server::{LeafCertRequest, ServerAuthData, TlsServerConfig},
};
use std::{collections::BTreeMap, time::Duration};
use tokio::time::timeout;

#[tokio::test]
async fn request_startup_preferences_reach_the_peer_without_ua() {
    timeout(Duration::from_secs(15), async {
        let identity = ServerAuthData::new_self_signed_leaf(LeafCertRequest::default()).unwrap();
        let server_tls = TlsServerConfig::new()
            .with_alpn([ApplicationProtocol::HTTP_3].into_iter().collect())
            .with_server_auth(identity.clone());
        let server = Endpoint::bind_server(
            WeakScope::detached(),
            ServerConfig::try_from_rama_tls(&server_tls, TlsOptions::default()).unwrap(),
            SocketAddress::local_ipv4(0),
        )
        .await
        .unwrap();
        let address = server.local_addr().unwrap();
        let tls = TlsClientConfig::new()
            .try_with_server_trust_anchors([identity.cert_chain.last().unwrap().clone()])
            .unwrap();
        let fixed = Preferences {
            order: Order::DecoderFirst,
            encoder: Startup::OnDemand,
            decoder: Startup::OnDemand,
            ..Preferences::default()
        };
        let connector = Http3Connector::builder(WeakScope::detached())
            .with_tls_config(tls)
            .with_config(Config {
                critical_streams: fixed,
                ..Config::default()
            })
            .build_lazy()
            .unwrap();

        // Expected IDs/types are read from the peer, independently of the
        // engine's stream-allocation logic. Unwritten reserved IDs have no type.
        let cases = [
            (None, vec![(2, 0)]),
            (Some(Preferences::default()), vec![(2, 0), (6, 2), (10, 3)]),
            (
                Some(Preferences {
                    order: Order::DecoderFirst,
                    encoder: Startup::Immediate,
                    decoder: Startup::OnDemand,
                    ..Preferences::default()
                }),
                vec![(2, 0), (10, 2)],
            ),
            (
                Some(Preferences {
                    order: Order::EncoderFirst,
                    encoder: Startup::OnDemand,
                    decoder: Startup::Immediate,
                    ..Preferences::default()
                }),
                vec![(2, 0), (10, 3)],
            ),
        ];
        for (preferences, expected) in cases {
            let input =
                ConnectRequest::new(HostWithPort::localhost_domain_with_port(address.port()))
                    .with_application_protocol(Protocol::HTTPS);
            input
                .extensions()
                .insert(ConnectorTarget::Authority(HostWithPort::local_ipv4(
                    address.port(),
                )));
            if let Some(preferences) = preferences {
                input.extensions().insert(preferences);
            }
            input.extensions().insert(ClientControlPreferences {
                frames: vec![ClientControlFrame::Ignored {
                    frame_type: FrameType::new(0x21),
                    payload: Bytes::from_static(b"test"),
                }]
                .into(),
            });
            input.extensions().insert(EncoderPreferences {
                target_capacity: Some(128),
                huffman: Some(false),
                defer_dynamic_first_section: Some(true),
                ..EncoderPreferences::default()
            });
            let (transport, peer) = tokio::join!(connector.serve(input), async {
                server
                    .accept()
                    .await
                    .unwrap()
                    .accept()
                    .unwrap()
                    .await
                    .unwrap()
            },);
            let transport = transport.unwrap().conn;
            assert!(transport.config.encoder.defer_dynamic_first_section);
            assert!(!transport.config.encoder.huffman);
            assert_eq!(transport.config.encoder.target_capacity, 128);
            let connection = transport.connection.clone();
            let (_sender, driver) = client::handshake::<Body, _>(
                transport.connection,
                Arc::unwrap_or_clone(transport.config),
                WeakScope::detached(),
            )
            .unwrap();
            let driver = spawn(driver.run());
            let mut observed = BTreeMap::new();
            let mut streams = Vec::new();
            for _ in 0..3 {
                let Ok(incoming) = timeout(Duration::from_millis(100), peer.accept_uni()).await
                else {
                    break;
                };
                let mut stream = incoming.unwrap();
                let mut prefix = [0];
                if let Ok(result) =
                    timeout(Duration::from_millis(100), stream.read_exact(&mut prefix)).await
                {
                    result.unwrap();
                    observed.insert(u64::from(stream.id()), u64::from(prefix[0]));
                    if prefix[0] == 0 {
                        // Read real peer bytes after the stream type, across any QUIC chunking.
                        let mut frames = FrameDecoder::new(1024).with_reserved_payload_capture(4);
                        let mut found = false;
                        timeout(Duration::from_secs(1), async {
                            while !found {
                                let chunk = stream.read_chunk(1024, true).await.unwrap().unwrap();
                                frames.feed(&chunk.bytes).unwrap();
                                while let Some(event) = frames.poll().unwrap() {
                                    if let FrameEvent::Ignored { ty, payload, .. } = event {
                                        assert_eq!(ty, FrameType::new(0x21));
                                        assert_eq!(payload.as_deref(), Some(b"test".as_slice()));
                                        found = true;
                                    }
                                }
                            }
                        })
                        .await
                        .unwrap();
                    }
                }
                streams.push(stream);
            }
            assert_eq!(observed, expected.into_iter().collect(), "{preferences:?}");
            connection.close(0u32.into(), b"startup verified");
            peer.close(0u32, b"startup verified");
            driver.abort();
            drop(streams);
        }
        server.close(0u32, b"fixture complete");
        server.shutdown().await;
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn final_preparation_settings_and_qpack_preferences_reach_the_peer() {
    timeout(Duration::from_secs(15), async {
        let identity = ServerAuthData::new_self_signed_leaf(LeafCertRequest::default()).unwrap();
        let server_tls = TlsServerConfig::new()
            .with_alpn([ApplicationProtocol::HTTP_3].into_iter().collect())
            .with_server_auth(identity.clone());
        let server = Endpoint::bind_server(
            WeakScope::detached(),
            ServerConfig::try_from_rama_tls(&server_tls, TlsOptions::default()).unwrap(),
            SocketAddress::local_ipv4(0),
        )
        .await
        .unwrap();
        let address = server.local_addr().unwrap();
        let tls = TlsClientConfig::new()
            .try_with_server_trust_anchors([identity.cert_chain.last().unwrap().clone()])
            .unwrap();
        let connector = Http3Connector::builder(WeakScope::detached())
            .with_tls_config(tls)
            .build_lazy()
            .unwrap();
        let settings = |capacity| {
            let mut settings = Settings::new();
            settings
                .insert(Setting {
                    id: SettingId::QPACK_MAX_TABLE_CAPACITY,
                    value: capacity,
                })
                .unwrap();
            ClientSettingsProfile(Arc::new(settings))
        };
        let early = settings(128);
        let final_settings = settings(256);
        let input = ConnectRequest::new(HostWithPort::localhost_domain_with_port(address.port()))
            .with_application_protocol(Protocol::HTTPS);
        input
            .extensions()
            .insert(ConnectorTarget::Authority(HostWithPort::local_ipv4(
                address.port(),
            )));
        input.extensions().insert(early);
        let expected = final_settings.clone();
        input
            .extensions()
            .insert(TlsProfilePreparation::new(move |_, _, request| {
                request.insert(final_settings.clone());
                request.insert(EncoderPreferences {
                    target_capacity: Some(256),
                    huffman: Some(false),
                    ..EncoderPreferences::default()
                });
                Ok(Extensions::new())
            }));
        let (connected, peer) = tokio::join!(connector.serve(input), async {
            server.accept().await.unwrap().await.unwrap()
        });
        let transport = connected.unwrap().conn;
        assert_eq!(transport.config.encoder.target_capacity, 256);
        assert!(!transport.config.encoder.huffman);
        let connection = transport.connection.clone();
        let (_sender, driver) = client::handshake::<Body, _>(
            transport.connection,
            Arc::unwrap_or_clone(transport.config),
            WeakScope::detached(),
        )
        .unwrap();
        let driver = spawn(driver.run());
        let mut control = peer.accept_uni().await.unwrap();
        let mut stream_type = [0];
        control.read_exact(&mut stream_type).await.unwrap();
        assert_eq!(stream_type, [0]);
        let mut frames = FrameDecoder::new(1024);
        let observed = loop {
            let chunk = control.read_chunk(1024, true).await.unwrap().unwrap();
            frames.feed(&chunk.bytes).unwrap();
            if let Some(FrameEvent::Settings(settings)) = frames.poll().unwrap() {
                break settings;
            }
        };
        assert_eq!(observed, *expected.0);
        connection.close(0u32.into(), b"verified");
        peer.close(0u32, b"verified");
        driver.abort();
        server.shutdown().await;
    })
    .await
    .unwrap();
}
