//! Loopback native TLS/QUIC/HTTP relay fixture for independent packet comparisons.
//!
//! Build this target with `--no-default-features --features http-full,boring`.
//! The external driver supplies an origin, a local CA and an owned readiness
//! file through RAMA_NATIVE_RELAY_FIXTURE_CONFIG. SSLKEYLOGFILE records both
//! terminated legs. No user-agent profile layer or dependency is needed.

use rama::{
    Layer,
    combinators::Either,
    crypto::pki_types::CertificateDer,
    error::BoxError,
    graceful::Scope,
    http::{
        core::h3::connection::Config as H3Config,
        layer::upgrade::mitm::HttpUpgradeMitmRelayLayer,
        proto::h3::Code,
        proxy::{
            h3::Http3MitmRelay,
            mitm::{DefaultErrorResponse, HttpMitmRelay},
        },
        ws::handshake::matcher::HttpWebSocketRelayServiceRequestMatcher,
    },
    layer::{ArcLayer, ConsumeErrLayer},
    net::{address::HostWithPort, stream::Socket as _},
    quic::{
        TransportConfig,
        proto::VarInt,
        proxy::{PeekQuicClientHelloService, QuicMitmRelay},
        tls::BoringTlsProvider,
    },
    tcp::{proxy::IoToProxyBridgeIoLayer, server::TcpListener},
    telemetry::tracing::{self, subscriber},
    tls::{
        boring::{
            core::{pkey::PKey, x509::X509},
            proxy::{
                TlsMitmRelay,
                cert_issuer::{CachedBoringMitmCertIssuer, InMemoryBoringMitmCertIssuer},
            },
        },
        client::TlsClientConfig,
        server::PeekTlsClientHelloService,
    },
    udp::{DatagramDemux, DemuxBytes, DemuxConfig, UdpPacketSocket, proxy::DatagramToProxyBridge},
    utils::octets::{mib, mib_u32},
};
use serde::Deserialize;
use std::{fs, net::SocketAddr, num::NonZeroUsize, path::PathBuf, sync::Arc, time::Duration};

#[derive(Deserialize)]
#[serde(rename_all = "lowercase")]
enum Protocol {
    H1,
    H2,
    H3,
}

#[derive(Deserialize)]
struct Config {
    protocol: Protocol,
    origin: SocketAddr,
    ca: PathBuf,
    key: PathBuf,
    ready: PathBuf,
    mirror: bool,
    validate_address: bool,
    #[serde(default = "quic_v1")]
    quic_version: u8,
}

fn quic_v1() -> u8 {
    1
}

#[tokio::test]
async fn relay_fixture() -> Result<(), BoxError> {
    // Keep connection failures visible in the retained fixture log.
    subscriber::fmt()
        .with_max_level(tracing::Level::INFO)
        .with_ansi(false)
        .with_writer(std::io::stderr)
        .try_init()?;

    let path = std::env::var("RAMA_NATIVE_RELAY_FIXTURE_CONFIG")?;
    let config: Config = serde_json::from_slice(&fs::read(path)?)?;
    let certificate = X509::from_pem(&fs::read(config.ca)?)?;
    let key = PKey::private_key_from_pem(&fs::read(config.key)?)?;

    let shutdown = Scope::new()
        .with_default_signal()
        .with_grace(Duration::from_secs(5));
    let scope = shutdown.clone_weak();
    let address = match config.protocol {
        Protocol::H1 | Protocol::H2 => {
            let listener = TcpListener::bind_address("127.0.0.1:0", scope.clone()).await?;
            let address = listener.local_addr()?;
            // Upgrade/Extended CONNECT metadata selects the existing byte relay. No
            // WebSocket messages are decoded or rewritten by this transparent fixture.
            // The independent Go peer asks for 1 GiB of initial connection credit.
            let http = HttpMitmRelay::new(scope.clone())
                .with_max_mirrored_h2_connection_credit(mib_u32(1536))
                .with_http_middleware((
                    ConsumeErrLayer::trace_as_debug().with_response(DefaultErrorResponse),
                    HttpUpgradeMitmRelayLayer::new(
                        scope.clone(),
                        HttpWebSocketRelayServiceRequestMatcher::default_with_scope(scope.clone()),
                    ),
                    ArcLayer::new(),
                ));
            let tls = TlsMitmRelay::new_cached_in_memory(certificate, key).into_layer(http);

            // The negative control omits ingress-derived TLS mirroring.
            // Both branches still terminate TLS and use the same native HTTP relay.
            let application = if config.mirror {
                Either::A(
                    ConsumeErrLayer::default().into_layer(PeekTlsClientHelloService::new(tls)),
                )
            } else {
                Either::B(ConsumeErrLayer::default().into_layer(tls))
            };
            let service = IoToProxyBridgeIoLayer::new(HostWithPort::from(config.origin))
                .into_layer(application);
            shutdown.spawn_task(async move {
                listener.serve(service).await;
            });

            address
        }
        Protocol::H3 => {
            let anchors = vec![CertificateDer::from(certificate.to_der()?)];
            let egress_tls = TlsClientConfig::new().try_with_server_trust_anchors(anchors)?;
            let issuer = CachedBoringMitmCertIssuer::new(InMemoryBoringMitmCertIssuer::new(
                certificate,
                key,
            ));
            // Both native hops can carry the datagrams advertised by the independent peer.
            // The mirror still retains the peer's exact frame-size limit on egress.
            //
            // QUIC-GO WORKAROUND, this fixture only: quic-go (v0.63/v0.64) derives QUIC v2
            // key updates with the v1 label "quic ku" instead of "quicv2 ku" (RFC 9369
            // §3.3.2), so it drops every packet after our randomized early key update and
            // the run fails at a random point. Wait for the confidentiality limit instead
            // on v2; v1 keeps the early update. Remove once quic-go derives v2 updates right.
            let datagrams = Arc::new(
                TransportConfig::default()
                    .maybe_with_datagram_receive_buffer_size(Some(65_536))
                    .with_early_key_update(config.quic_version != 2),
            );
            // The independent Go client advertises a finite 10 MiB field limit.
            // Reserve that budget explicitly; mirroring never raises it.
            let mut h3_egress = H3Config::default();
            h3_egress.decoder.max_field_section_size = mib(10);
            h3_egress.max_frame_size = mib(10);
            // The independent origin advertises a finite 1 MiB field limit.
            let mut h3_ingress = H3Config {
                extended_connect: true,
                ..Default::default()
            };
            h3_ingress.decoder.max_field_section_size = mib(1);
            h3_ingress.max_frame_size = mib(1);
            let relay = Http3MitmRelay::new(scope.clone())
                .with_ingress_config(h3_ingress)
                .with_egress_config(h3_egress);
            let terminate = QuicMitmRelay::new(
                issuer,
                scope.clone(),
                egress_tls,
                VarInt::try_from(Code::H3_INTERNAL_ERROR.value())?,
            )
            // This fixture measures one Initial flight; Retry has a separate negative control.
            .with_validate_address(config.validate_address)
            .with_ingress_transport(datagrams.clone())
            .with_egress_transport(datagrams)
            .with_mirror_client(config.mirror)
            .into_layer(relay);
            let peek = PeekQuicClientHelloService::new(BoringTlsProvider::new(), terminate)
                .with_first_flight_retention(config.mirror);
            let association = DatagramToProxyBridge::new(peek, HostWithPort::from(config.origin));
            let listener = UdpPacketSocket::bind("127.0.0.1:0").await?;
            let address = listener.local_addr()?.into_std();
            // A failed local probe cannot retain unbounded associations or queues.
            let demux = DatagramDemux::new(
                listener,
                DemuxConfig {
                    associations: NonZeroUsize::new(16).expect("nonzero association budget"),
                    queue: NonZeroUsize::new(64).expect("nonzero datagram budget"),
                    idle_timeout: Duration::from_secs(15),
                    bytes: DemuxBytes::new(
                        NonZeroUsize::new(65536).expect("nonzero receive budget"),
                        NonZeroUsize::new(65536).expect("nonzero association budget"),
                        NonZeroUsize::new(262144).expect("nonzero queue budget"),
                    )?,
                },
            );
            let demux_scope = scope.clone();
            shutdown.spawn_task(async move {
                demux
                    .serve(demux_scope, association)
                    .await
                    .expect("native fixture datagram demux");
            });
            address
        }
    };

    let pending = config.ready.with_extension("pending");
    fs::write(
        &pending,
        serde_json::to_vec(
            &serde_json::json!({ "listen": address, "ua_enabled": cfg!(feature = "ua") }),
        )?,
    )?;
    fs::rename(pending, config.ready)?;
    drop(scope);
    // Serve until the signal, then wait for the drain within its grace.
    shutdown.cancelled().await;
    shutdown.join().await?;
    Ok(())
}
