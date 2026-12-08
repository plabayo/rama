use std::{
    future::ready,
    io::{self, Write},
    net::SocketAddr,
    num::NonZeroUsize,
    sync::{
        Arc, RwLock,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

use rama_core::{
    Service,
    error::BoxError,
    graceful::WeakScope,
    io::{Bridge, QuicIo},
    service::{RejectService, service_fn},
    telemetry::tracing::test_utils::prepare_for_captures,
};
use rama_crypto::dep::boring::{pkey::PKey, x509::X509};
use rama_net::{
    address::HostWithPort,
    client::ConnectorTarget,
    http::{TargetHttpVersion, Version},
    tls::ApplicationProtocol,
};
use rama_quic_proto::{
    TransportError, TransportErrorCode,
    capture::{FirstFlight, QuicObservation, transport_parameters_from_hello},
    frame::{ApplicationClose, ConnectionClose},
    peek::PeekedClientHello,
};
use rama_tls::{
    SecureTransport,
    alpn::AlpnRouter,
    client::{ClientHello, ClientHelloExtension, ServerVerifyMode, TlsClientConfig, TlsClientSni},
    server::ServerAuthData,
};
use rama_tls_boring::{
    client::BoringClientConfigExt as _,
    proxy::cert_issuer::{BoringMitmCertIssuer, StaticBoringMitmCertIssuer},
};
use rama_udp::test_utils::MemoryDatagramSocket;
use rama_utils::collections::NonEmptyVec;
use tokio::{sync::oneshot::channel, time::timeout};

use super::*;
use crate::{
    ClientConfig, Endpoint, ServerConfig,
    proxy::{PeekQuicClientHelloService, QuicRelay, peek::NoQuicRejectError},
    test_helpers::{identity, untrusted_identity},
    tls::{BoringTlsProvider, TlsOptions},
};

#[derive(Clone, Default)]
struct RefusalLog(Arc<RwLock<Vec<u8>>>);

impl Write for RefusalLog {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0.write().unwrap().extend_from_slice(bytes);
        Ok(bytes.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl RefusalLog {
    fn text(&self) -> String {
        String::from_utf8(self.0.read().unwrap().clone()).unwrap()
    }

    fn assert_class(&self, class: &str) {
        let log = self.text();
        assert!(
            log.contains(&format!("QUIC MITM origin refused: {class}")),
            "{log}"
        );
    }
}

// These tests use Tokio's current-thread runtime, so spawned resolver work uses
// the same thread-local subscriber throughout the awaited test.
fn capture_refusals() -> (RefusalLog, tracing::subscriber::DefaultGuard) {
    let log = RefusalLog::default();
    let writer = log.clone();
    let subscriber = tracing_subscriber::fmt()
        .without_time()
        .with_ansi(false)
        .with_writer(move || writer.clone())
        .finish();
    prepare_for_captures();
    (log, tracing::subscriber::set_default(subscriber))
}

const ALPN: &[u8] = b"rama-quic-test";
const LIMIT: Duration = Duration::from_secs(20);

fn issuer(identity: &ServerAuthData) -> StaticBoringMitmCertIssuer {
    StaticBoringMitmCertIssuer::new(
        NonEmptyVec::new(X509::from_der(&identity.cert_chain[0]).unwrap()),
        PKey::private_key_from_der(identity.private_key.secret_der()).unwrap(),
    )
}

fn trusting(identity: &ServerAuthData) -> TlsClientConfig {
    trusting_with_alpn(identity, ALPN)
}

fn trusting_with_alpn(identity: &ServerAuthData, alpn: &[u8]) -> TlsClientConfig {
    TlsClientConfig::new()
        .with_alpn([alpn.into()].into_iter().collect())
        .try_with_server_trust_anchors([identity.cert_chain.last().unwrap().clone()])
        .unwrap()
}

/// Client ⇄ ingress socket, egress socket ⇄ origin, as a producer would prepare them.
struct Sockets {
    client: Endpoint,
    ingress: MemoryDatagramSocket,
    ingress_address: SocketAddr,
    egress: MemoryDatagramSocket,
    origin: Endpoint,
}

fn sockets(origin_identity: &ServerAuthData, port: u16) -> Sockets {
    sockets_with_alpn(origin_identity, port, ALPN)
}

fn sockets_with_alpn(origin_identity: &ServerAuthData, port: u16, alpn: &[u8]) -> Sockets {
    let address = |offset| SocketAddr::from(([127, 0, 0, 1], port + offset));
    let capacity = rama_utils::macros::nonzero!(64);
    let (client_socket, ingress) = MemoryDatagramSocket::pair(address(0), address(1), capacity);
    let (egress, origin_socket) = MemoryDatagramSocket::pair(address(2), address(3), capacity);
    let tls = rama_tls::server::TlsServerConfig::new()
        .with_alpn([alpn.into()].into_iter().collect())
        .with_server_auth(origin_identity.clone());
    let origin = Endpoint::build(WeakScope::detached())
        .with_server_config(ServerConfig::try_from_rama_tls(&tls, TlsOptions::default()).unwrap())
        .with_datagram_socket(origin_socket)
        .unwrap();
    let client = Endpoint::build(WeakScope::detached())
        .with_datagram_socket(client_socket)
        .unwrap();
    Sockets {
        client,
        ingress,
        ingress_address: address(1),
        egress,
        origin,
    }
}

fn relay<I>(issuer: I, origin_identity: &ServerAuthData) -> QuicMitmRelay<I> {
    QuicMitmRelay::new(
        issuer,
        WeakScope::detached(),
        trusting(origin_identity),
        VarInt::from_u32(0x0101),
    )
}

#[tokio::test]
async fn a_terminated_association_relays_streams_to_the_verified_origin() {
    timeout(LIMIT, async {
        let mitm_identity = identity();
        let origin_identity = untrusted_identity();
        let Sockets {
            client,
            ingress,
            ingress_address,
            egress,
            origin,
        } = sockets(&origin_identity, 24500);
        let service = PeekQuicClientHelloService::new(
            BoringTlsProvider::new(),
            relay(issuer(&mitm_identity), &origin_identity)
                .into_layer(QuicRelay::new(VarInt::from_u32(0x0101))),
        );
        let relaying =
            tokio::spawn(async move { service.serve(Bridge::datagrams(ingress, egress)).await });

        let origin_task = tokio::spawn(async move {
            let connection = origin.accept().await.unwrap().await.unwrap();
            let (mut send, mut recv) = connection.accept_bi().await.unwrap();
            let request = recv.read_to_end(64).await.unwrap();
            send.write_all(&[b"pong:", request.as_slice()].concat())
                .await
                .unwrap();
            send.finish().unwrap();
            connection.closed().await;
            origin
        });

        let config = ClientConfig::try_from_rama_tls(
            &trusting(&mitm_identity).with_store_server_cert_chain(true),
            TlsOptions::default(),
        )
        .unwrap();
        let connection = client
            .connect_with(config, ingress_address, "localhost")
            .unwrap()
            .await
            .unwrap();
        // The client authenticated the relay's certificate, not the origin's.
        let tls = connection
            .extensions()
            .get_ref::<NegotiatedTlsParameters>()
            .unwrap();
        assert_eq!(
            tls.peer_certificate_chain.as_deref().unwrap()[0],
            mitm_identity.cert_chain[0]
        );
        let (mut send, mut recv) = connection.open_bi().await.unwrap();
        send.write_all(b"ping").await.unwrap();
        send.finish().unwrap();
        assert_eq!(recv.read_to_end(64).await.unwrap(), b"pong:ping");
        connection.close(VarInt::from_u32(0), b"done");
        relaying.await.unwrap().unwrap();
        drop(origin_task.await.unwrap());
    })
    .await
    .unwrap();
}

/// One association is one relayed connection: its ingress endpoint mirrors a single origin.
/// Another connection the client opens on the same socket to the same destination must be
/// refused at once, not left to its own handshake timeout, and the first one keeps working.
#[tokio::test]
async fn a_second_connection_on_an_association_is_refused_at_once() {
    second_connection_is_refused(false).await;
}

#[tokio::test]
async fn migration_ingress_refuses_a_second_connection_on_the_active_tuple() {
    second_connection_is_refused(true).await;
}

async fn second_connection_is_refused(migration: bool) {
    timeout(LIMIT, async {
        let mitm_identity = identity();
        let origin_identity = untrusted_identity();
        let Sockets {
            client,
            ingress,
            ingress_address,
            egress,
            origin,
        } = sockets(&origin_identity, 24520);
        let migration_ingress = migration.then(|| {
            super::QuicMitmIngress::new(
                WeakScope::detached(),
                super::QuicMitmIngressConfig {
                    max_registered_connections: rama_utils::macros::nonzero!(2),
                    max_paths_per_connection: rama_utils::macros::nonzero!(2),
                    path_validation_timeout: Duration::from_secs(5),
                    capabilities: None,
                },
            )
        });
        let service = PeekQuicClientHelloService::new(
            BoringTlsProvider::new(),
            relay(issuer(&mitm_identity), &origin_identity)
                .maybe_with_migration_ingress(migration_ingress)
                .into_layer(QuicRelay::new(VarInt::from_u32(0x0101))),
        );
        let relaying =
            tokio::spawn(async move { service.serve(Bridge::datagrams(ingress, egress)).await });

        let origin_task = tokio::spawn(async move {
            let connection = origin.accept().await.unwrap().await.unwrap();
            while let Ok((mut send, mut recv)) = connection.accept_bi().await {
                let request = recv.read_to_end(64).await.unwrap();
                send.write_all(&[b"pong:", request.as_slice()].concat())
                    .await
                    .unwrap();
                send.finish().unwrap();
            }
            origin
        });

        let config =
            ClientConfig::try_from_rama_tls(&trusting(&mitm_identity), TlsOptions::default())
                .unwrap();
        let ping = async |connection: &Connection, payload: &[u8]| {
            let (mut send, mut recv) = connection.open_bi().await.unwrap();
            send.write_all(payload).await.unwrap();
            send.finish().unwrap();
            recv.read_to_end(64).await.unwrap()
        };
        let first = client
            .connect_with(config.clone(), ingress_address, "localhost")
            .unwrap()
            .await
            .unwrap();
        assert_eq!(ping(&first, b"one").await, b"pong:one");

        let second = client
            .connect_with(config, ingress_address, "localhost")
            .unwrap();
        tokio::time::timeout(Duration::from_secs(2), second)
            .await
            .expect("the second connection must be answered, not left to time out")
            .unwrap_err();

        assert_eq!(ping(&first, b"two").await, b"pong:two");
        first.close(VarInt::from_u32(0), b"done");
        relaying.await.unwrap().unwrap();
        drop(origin_task.await.unwrap());
    })
    .await
    .unwrap();
}

/// Counts issuance, which must not happen for an origin that failed verification.
#[derive(Clone)]
struct CountingIssuer {
    inner: StaticBoringMitmCertIssuer,
    issued: Arc<AtomicUsize>,
}

impl BoringMitmCertIssuer for CountingIssuer {
    type Error = BoxError;

    async fn issue_mitm_x509_cert(
        &self,
        original: X509,
    ) -> Result<rama_tls_boring::proxy::cert_issuer::MitmIssuedCert, BoxError> {
        self.issued.fetch_add(1, Ordering::Relaxed);
        self.inner
            .issue_mitm_x509_cert(original)
            .await
            .map_err(Into::into)
    }
}

#[tokio::test]
async fn an_unverified_origin_is_never_mirrored_to_the_client() {
    unverified_origin_is_refused(None).await;
}

#[tokio::test]
async fn an_unverified_origin_with_client_auth_logs_its_handshake_kind() {
    let policy = TlsMitmClientAuthPolicy::new(service_fn(|_: TlsMitmClientAuthInput| {
        ready(Ok::<_, BoxError>(TlsMitmClientAuthPlan::fixed(None)))
    }));
    unverified_origin_is_refused(Some(policy)).await;
}

async fn unverified_origin_is_refused(client_auth: Option<TlsMitmClientAuthPolicy>) {
    let (log, _subscriber) = capture_refusals();
    timeout(LIMIT, async {
        let mitm_identity = identity();
        let origin_identity = untrusted_identity();
        let Sockets {
            client,
            ingress,
            ingress_address,
            egress,
            origin,
        } = sockets(&origin_identity, 24510);
        let issued = Arc::new(AtomicUsize::new(0));
        let issuer = CountingIssuer {
            inner: issuer(&mitm_identity),
            issued: issued.clone(),
        };
        // Egress trusts some other identity, so the origin fails verification.
        let service = PeekQuicClientHelloService::new(
            BoringTlsProvider::new(),
            relay(issuer, &mitm_identity)
                .maybe_with_client_auth(client_auth)
                .into_layer(service_fn(
                    async |_: Bridge<QuicIo<Connection>, QuicIo<Connection<crate::ClientPath>>>| {
                        Ok::<_, BoxError>(())
                    },
                )),
        );
        let relaying =
            tokio::spawn(async move { service.serve(Bridge::datagrams(ingress, egress)).await });
        let origin_task = tokio::spawn(async move {
            // The origin's handshake fails on the relay's side; nothing reaches it after.
            let _refused = origin.accept().await.unwrap().await;
            origin
        });
        let config =
            ClientConfig::try_from_rama_tls(&trusting(&mitm_identity), TlsOptions::default())
                .unwrap()
                .with_transport_config(Arc::new(
                    crate::TransportConfig::default()
                        .with_max_idle_timeout(Duration::from_secs(1).try_into().unwrap()),
                ));
        let connecting = client
            .connect_with(config, ingress_address, "localhost")
            .unwrap();
        let error = relaying
            .await
            .unwrap()
            .unwrap_err()
            .downcast::<TlsMitmRelayError>()
            .unwrap();
        assert_eq!(error.direction(), Some(Egress));
        assert_eq!(
            error.kind(),
            rama_tls_boring::proxy::TlsMitmRelayErrorKind::Handshake {
                direction: Egress,
                classification: rama_tls_boring::proxy::HandshakeRelayClassification::CertTrust,
            }
        );
        assert!(
            std::error::Error::source(&*error)
                .unwrap()
                .is::<ConnectionError>()
        );
        assert_eq!(error.sni().cloned(), Some("localhost".parse().unwrap()));
        connecting.await.unwrap_err();
        assert_eq!(issued.load(Ordering::Relaxed), 0);
        drop(origin_task.await.unwrap());
        log.assert_class("origin-handshake:transport-crypto-0x130");
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn the_alpn_router_dispatches_on_the_negotiated_protocol() {
    timeout(LIMIT, async {
        let mitm_identity = identity();
        let origin_identity = untrusted_identity();
        let Sockets {
            client,
            ingress,
            ingress_address,
            egress,
            origin,
        } = sockets(&origin_identity, 24520);
        let routed = Arc::new(AtomicUsize::new(0));
        let counted = routed.clone();
        let service = PeekQuicClientHelloService::new(
            BoringTlsProvider::new(),
            relay(issuer(&mitm_identity), &origin_identity).into_layer(AlpnRouter::new(
                ApplicationProtocol::from(ALPN),
                service_fn(
                    move |Bridge { ingress, egress }: Bridge<
                        QuicIo<Connection>,
                        QuicIo<Connection<crate::ClientPath>>,
                    >| {
                        let counted = counted.clone();
                        async move {
                            counted.fetch_add(1, Ordering::Relaxed);
                            ingress.close(VarInt::from_u32(0), b"routed");
                            egress.close(VarInt::from_u32(0), b"routed");
                            Ok::<_, BoxError>(())
                        }
                    },
                ),
            )),
        );
        let relaying =
            tokio::spawn(async move { service.serve(Bridge::datagrams(ingress, egress)).await });
        let origin_task = tokio::spawn(async move {
            let connection = origin.accept().await.unwrap().await.unwrap();
            connection.closed().await;
            origin
        });
        let config =
            ClientConfig::try_from_rama_tls(&trusting(&mitm_identity), TlsOptions::default())
                .unwrap();
        let connection = client
            .connect_with(config, ingress_address, "localhost")
            .unwrap()
            .await
            .unwrap();
        relaying.await.unwrap().unwrap();
        connection.closed().await;
        assert_eq!(routed.load(Ordering::Relaxed), 1);
        drop(origin_task.await.unwrap());
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn the_handshake_budget_is_fixed_when_the_association_is_handed_over() {
    timeout(LIMIT, async {
        let mitm_identity = identity();
        let origin_identity = untrusted_identity();
        let Sockets {
            client,
            ingress,
            ingress_address,
            egress,
            origin,
        } = sockets(&origin_identity, 24530);
        let origin_task = tokio::spawn(async move {
            if let Some(incoming) = origin.accept().await {
                let _connection = incoming.await;
            }
            origin
        });
        let config =
            ClientConfig::try_from_rama_tls(&trusting(&mitm_identity), TlsOptions::default())
                .unwrap();
        let connecting = client
            .connect_with(config, ingress_address, "localhost")
            .unwrap();
        // Peek first, keeping its output, so the relay itself is what is handed over late.
        let peeked = PeekQuicClientHelloService::new(
            BoringTlsProvider::new(),
            service_fn(async |input: InputWithQuicClientHello<_>| Ok::<_, BoxError>(input)),
        )
        .with_fallback(service_fn(async |_: Bridge<_, _>| {
            Err::<InputWithQuicClientHello<_>, _>(BoxError::from_static_str("no ClientHello"))
        }))
        .serve(Bridge::datagrams(ingress, egress))
        .await
        .unwrap();
        // Plenty for an in-memory handshake, but spent before the relay is first polled.
        let mitm = relay(issuer(&mitm_identity), &origin_identity)
            .with_handshake_timeout(Duration::from_millis(200))
            .into_layer(QuicRelay::new(VarInt::from_u32(0x0101)));
        let serving = mitm.serve(peeked);
        tokio::time::sleep(Duration::from_millis(400)).await;
        let error = serving.await.unwrap_err();
        assert!(error.to_string().contains("deadline"), "{error}");
        drop(connecting);
        origin_task.abort();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn an_http3_origin_marks_the_egress_http_version() {
    timeout(LIMIT, async {
        let mitm_identity = identity();
        let origin_identity = untrusted_identity();
        let Sockets {
            client,
            ingress,
            ingress_address,
            egress,
            origin,
        } = sockets_with_alpn(&origin_identity, 24540, b"h3");
        let marked = Arc::new(AtomicUsize::new(0));
        let counted = marked.clone();
        let service = PeekQuicClientHelloService::new(
            BoringTlsProvider::new(),
            QuicMitmRelay::new(
                issuer(&mitm_identity),
                WeakScope::detached(),
                trusting_with_alpn(&origin_identity, b"h3"),
                VarInt::from_u32(0x0101),
            )
            .into_layer(service_fn(
                move |Bridge { ingress, egress }: Bridge<
                    QuicIo<Connection>,
                    QuicIo<Connection<crate::ClientPath>>,
                >| {
                    let counted = counted.clone();
                    async move {
                        if egress.extensions().get_ref::<TargetHttpVersion>()
                            == Some(&TargetHttpVersion(Version::HTTP_3))
                        {
                            counted.fetch_add(1, Ordering::Relaxed);
                        }
                        ingress.close(VarInt::from_u32(0), b"checked");
                        egress.close(VarInt::from_u32(0), b"checked");
                        Ok::<_, BoxError>(())
                    }
                },
            )),
        );
        let relaying =
            tokio::spawn(async move { service.serve(Bridge::datagrams(ingress, egress)).await });
        let origin_task = tokio::spawn(async move {
            let connection = origin.accept().await.unwrap().await.unwrap();
            connection.closed().await;
            origin
        });
        let config = ClientConfig::try_from_rama_tls(
            &trusting_with_alpn(&mitm_identity, b"h3"),
            TlsOptions::default(),
        )
        .unwrap();
        let connection = client
            .connect_with(config, ingress_address, "localhost")
            .unwrap()
            .await
            .unwrap();
        relaying.await.unwrap().unwrap();
        connection.closed().await;
        assert_eq!(marked.load(Ordering::Relaxed), 1);
        drop(origin_task.await.unwrap());
    })
    .await
    .unwrap();
}

/// What the relay publishes on the ingress connection, and the hello and first flight it peeked.
async fn published_on_ingress(
    retain: bool,
    port: u16,
) -> (
    Option<ClientHello>,
    Option<QuicObservation>,
    ClientHello,
    Option<FirstFlight>,
) {
    let mitm_identity = identity();
    let origin_identity = untrusted_identity();
    let Sockets {
        client,
        ingress,
        ingress_address,
        egress,
        origin,
    } = sockets_with_alpn(&origin_identity, port, b"h3");
    let terminate = QuicMitmRelay::new(
        issuer(&mitm_identity),
        WeakScope::detached(),
        trusting_with_alpn(&origin_identity, b"h3"),
        VarInt::from_u32(0x0101),
    )
    .into_layer(service_fn(
        async |Bridge { ingress, egress }: Bridge<
            QuicIo<Connection>,
            QuicIo<Connection<crate::ClientPath>>,
        >| {
            let published = (
                ingress
                    .extensions()
                    .get_ref::<SecureTransport>()
                    .and_then(SecureTransport::client_hello)
                    .cloned(),
                ingress.extensions().get_ref::<QuicObservation>().cloned(),
            );
            ingress.close(VarInt::from_u32(0), b"checked");
            egress.close(VarInt::from_u32(0), b"checked");
            Ok::<_, BoxError>(published)
        },
    ));
    let peek = PeekQuicClientHelloService::new(
        BoringTlsProvider::new(),
        service_fn(async |input: InputWithQuicClientHello<_>| Ok::<_, BoxError>(input)),
    )
    .with_fallback(RejectService::new(NoQuicRejectError))
    .with_first_flight_retention(retain);
    let relaying = tokio::spawn(async move {
        let input = peek.serve(Bridge::datagrams(ingress, egress)).await?;
        let peeked = (
            input.peeked.client_hello.clone(),
            input.peeked.first_flight.clone(),
        );
        let published = terminate.serve(input).await?;
        Ok::<_, BoxError>((published, peeked))
    });
    let origin_task = tokio::spawn(async move {
        let connection = origin.accept().await.unwrap().await.unwrap();
        connection.closed().await;
        origin
    });
    let config = ClientConfig::try_from_rama_tls(
        &trusting_with_alpn(&mitm_identity, b"h3"),
        TlsOptions::default(),
    )
    .unwrap();
    let connection = client
        .connect_with(config, ingress_address, "localhost")
        .unwrap()
        .await
        .unwrap();
    let ((hello, observation), (peeked, flight)) = relaying.await.unwrap().unwrap();
    connection.closed().await;
    drop(origin_task.await.unwrap());
    (hello, observation, peeked, flight)
}

#[tokio::test]
async fn the_ingress_connection_carries_the_peeked_client_hello_and_first_flight() {
    timeout(LIMIT, async {
        let (hello, observation, peeked, flight) = published_on_ingress(true, 24620).await;
        let hello = hello.expect("the relay publishes the peeked ClientHello");
        assert_eq!(format!("{hello:?}"), format!("{peeked:?}"));
        let observation = observation.expect("the relay publishes the QUIC observation");
        assert!(flight.is_some());
        assert_eq!(observation.first_flight, flight);
        assert_eq!(
            observation.transport_parameters,
            transport_parameters_from_hello(&peeked, &CaptureLimits::default()).unwrap()
        );
        assert!(observation.completeness.is_complete());

        // Without the retained Initial structure only the hello and its parameters are known.
        let (hello, observation, peeked, flight) = published_on_ingress(false, 24630).await;
        assert_eq!(format!("{:?}", hello.unwrap()), format!("{peeked:?}"));
        let observation = observation.unwrap();
        assert!(flight.is_none());
        assert!(observation.first_flight.is_none());
        assert!(!observation.completeness.datagrams);
        assert!(!observation.completeness.frames);
        assert!(observation.completeness.client_hello);
        assert!(observation.completeness.transport_parameters);
        assert!(!observation.transport_parameters.is_empty());
    })
    .await
    .unwrap();
}

fn trusting_with_alpns(identity: &ServerAuthData, alpns: &[&[u8]]) -> TlsClientConfig {
    TlsClientConfig::new()
        .with_alpn(alpns.iter().map(|alpn| (*alpn).into()).collect())
        .try_with_server_trust_anchors([identity.cert_chain.last().unwrap().clone()])
        .unwrap()
}

/// An origin task counting the attempts that reach it, and recording what they offered.
fn watch_origin(origin: Endpoint) -> (Arc<AtomicUsize>, tokio::task::JoinHandle<Vec<Connection>>) {
    let reached = Arc::new(AtomicUsize::new(0));
    let counted = reached.clone();
    let task = tokio::spawn(async move {
        let mut connections = Vec::new();
        while let Some(incoming) = origin.accept().await {
            counted.fetch_add(1, Ordering::Relaxed);
            if let Ok(connection) = incoming.await {
                connections.push(connection);
            }
        }
        connections
    });
    (reached, task)
}

/// The Initial datagrams of a captured Chrome flight.
fn chrome_flight() -> [Vec<u8>; 2] {
    [
        include_str!("../../../profile/fixtures/chrome-153-initial-1.hex"),
        include_str!("../../../profile/fixtures/chrome-153-initial-2.hex"),
    ]
    .map(|hex| {
        rama_utils::hex::decode::<Vec<u8>>(hex.split_whitespace().collect::<String>()).unwrap()
    })
}

#[tokio::test]
async fn no_origin_work_runs_for_a_client_that_never_proves_its_address() {
    timeout(LIMIT, async {
        for validate in [true, false] {
            let mitm_identity = identity();
            let origin_identity = untrusted_identity();
            let Sockets {
                client,
                ingress,
                ingress_address,
                egress,
                origin,
            } = sockets(&origin_identity, if validate { 24550 } else { 24560 });
            // A first flight nobody answers for, as from a spoofed source.
            for datagram in chrome_flight() {
                let mut metadata = rama_udp::DatagramMetadata::empty();
                metadata.peer = SocketAddr::from(([192, 0, 2, 1], 443)).into();
                metadata.local = ingress_address.into();
                ingress.inject_received(datagram, metadata).unwrap();
            }
            // Kept open, so the ingress lives on, but it never answers the relay.
            let _client = client;
            let issued = Arc::new(AtomicUsize::new(0));
            let issuer = CountingIssuer {
                inner: issuer(&mitm_identity),
                issued: issued.clone(),
            };
            let (reached, origin_task) = watch_origin(origin);
            // Any protocol the client offers may go upstream.
            let egress_tls = TlsClientConfig::new()
                .try_with_server_trust_anchors([origin_identity.cert_chain.last().unwrap().clone()])
                .unwrap();
            let mut mitm = QuicMitmRelay::new(
                issuer,
                WeakScope::detached(),
                egress_tls,
                VarInt::from_u32(0x0101),
            )
            .with_handshake_timeout(Duration::from_millis(500));
            // Validation is the default; only its absence is configured.
            if !validate {
                mitm.set_validate_address(false);
            }
            let service = PeekQuicClientHelloService::new(
                BoringTlsProvider::new(),
                mitm.into_layer(QuicRelay::new(VarInt::from_u32(0x0101))),
            );
            let error = service
                .serve(Bridge::datagrams(ingress, egress))
                .await
                .unwrap_err();
            // Validating, it waits for a token that never comes; otherwise the origin work runs.
            if validate {
                assert!(error.to_string().contains("deadline"), "{error}");
            }
            assert_eq!(
                reached.load(Ordering::Relaxed),
                usize::from(!validate),
                "validate {validate}"
            );
            // The captured flight names a server the test origin cannot prove it is.
            assert_eq!(issued.load(Ordering::Relaxed), 0);
            origin_task.abort();
        }
    })
    .await
    .unwrap();
}

/// What the peek sees of a client offering the same protocols for `server_name`.
async fn peeked_client_hello_for(
    server_name: &str,
    identity: &ServerAuthData,
) -> PeekedClientHello {
    let Sockets {
        client,
        ingress,
        ingress_address,
        egress,
        ..
    } = sockets(identity, 24600);
    let config =
        ClientConfig::try_from_rama_tls(&trusting(identity), TlsOptions::default()).unwrap();
    let _connecting = client
        .connect_with(config, ingress_address, server_name)
        .unwrap();
    PeekQuicClientHelloService::new(
        BoringTlsProvider::new(),
        service_fn(async |input: InputWithQuicClientHello<Bridge<_, _>>| {
            Ok::<_, BoxError>(input.peeked)
        }),
    )
    .with_fallback(service_fn(async |_: Bridge<_, _>| {
        Err::<PeekedClientHello, _>(BoxError::from_static_str("no ClientHello"))
    }))
    .serve(Bridge::datagrams(ingress, egress))
    .await
    .unwrap()
}

#[tokio::test]
async fn an_attempt_other_than_the_peeked_one_is_refused_without_origin_work() {
    // The routing decision saw another server name, or another protocol list.
    for other_name in [true, false] {
        let (log, _subscriber) = capture_refusals();
        timeout(LIMIT, async {
            let mitm_identity = identity();
            let origin_identity = untrusted_identity();
            let Sockets {
                client,
                ingress,
                ingress_address,
                egress,
                origin,
            } = sockets(&origin_identity, 24570);
            let issued = Arc::new(AtomicUsize::new(0));
            let issuer = CountingIssuer {
                inner: issuer(&mitm_identity),
                issued: issued.clone(),
            };
            let (reached, origin_task) = watch_origin(origin);
            let config =
                ClientConfig::try_from_rama_tls(&trusting(&mitm_identity), TlsOptions::default())
                    .unwrap();
            let connecting = client
                .connect_with(config, ingress_address, "localhost")
                .unwrap();
            let mut peeked = PeekQuicClientHelloService::new(
                BoringTlsProvider::new(),
                service_fn(async |input: InputWithQuicClientHello<_>| Ok::<_, BoxError>(input)),
            )
            .with_fallback(service_fn(async |_: Bridge<_, _>| {
                Err::<InputWithQuicClientHello<_>, _>(BoxError::from_static_str("no ClientHello"))
            }))
            .serve(Bridge::datagrams(ingress, egress))
            .await
            .unwrap();
            peeked.peeked = if other_name {
                peeked_client_hello_for("other.localhost", &mitm_identity).await
            } else {
                // Still within what the egress allows, so only the comparison refuses it.
                PeekedClientHello {
                    client_hello: with_extra_alpn(&peeked.peeked.client_hello, b"other"),
                    ..peeked.peeked
                }
            };
            let mitm = relay(issuer, &origin_identity)
                .with_validate_address(false)
                .into_layer(QuicRelay::new(VarInt::from_u32(0x0101)));
            let error = mitm.serve(peeked).await.unwrap_err();
            assert_eq!(
                error.kind(),
                rama_tls_boring::proxy::TlsMitmRelayErrorKind::Handshake {
                    direction: Ingress,
                    classification:
                        rama_tls_boring::proxy::HandshakeRelayClassification::TlsProtocol,
                }
            );
            assert_eq!(error.sni().cloned(), Some("localhost".parse().unwrap()));
            // The client is refused at once rather than left to its own handshake timeout.
            tokio::time::timeout(Duration::from_secs(2), connecting)
                .await
                .unwrap()
                .unwrap_err();
            assert_eq!(reached.load(Ordering::Relaxed), 0);
            assert_eq!(issued.load(Ordering::Relaxed), 0);
            origin_task.abort();
            log.assert_class("attempt-mismatch");
        })
        .await
        .unwrap();
    }
}

#[tokio::test]
async fn a_wrong_tls_handshake_type_is_an_ingress_tls_protocol_failure() {
    use rama_net::stream::Socket as _;
    use rama_tls_boring::proxy::{HandshakeRelayClassification, TlsMitmRelayErrorKind};
    use rama_udp::DatagramMetadata;

    timeout(LIMIT, async {
        let mitm_identity = identity();
        let origin_identity = untrusted_identity();
        let Sockets {
            client: _client,
            ingress,
            egress,
            origin,
            ..
        } = sockets(&origin_identity, 24590);
        let peeked = peeked_client_hello_for("localhost", &mitm_identity).await;
        let (reached, origin_task) = watch_origin(origin);
        let provider = BoringTlsProvider::new();
        // A ServerHello header in the client's first CRYPTO flight.
        for packet in crate::test_helpers::protect_test_initials(&[2, 0, 0, 1, 0], &provider) {
            let mut metadata = DatagramMetadata::empty();
            metadata.peer = ingress.peer_addr().unwrap();
            metadata.local = ingress.local_addr().unwrap();
            ingress.inject_received(packet, metadata).unwrap();
        }
        let relay = relay(issuer(&mitm_identity), &origin_identity)
            .with_validate_address(false)
            .into_layer(QuicRelay::new(VarInt::from_u32(0x0101)));
        let error = relay
            .serve(InputWithQuicClientHello {
                input: Bridge::datagrams(ingress, egress),
                peeked,
            })
            .await
            .unwrap_err();
        assert_eq!(
            error.kind(),
            TlsMitmRelayErrorKind::Handshake {
                direction: Ingress,
                classification: HandshakeRelayClassification::TlsProtocol,
            }
        );
        assert_eq!(reached.load(Ordering::Relaxed), 0);
        origin_task.abort();
    })
    .await
    .unwrap();
}

/// `hello` also offering `protocol`, after its own.
fn with_extra_alpn(hello: &ClientHello, protocol: &[u8]) -> ClientHello {
    let extensions = hello
        .extensions()
        .iter()
        .map(|ext| match ext {
            ClientHelloExtension::ApplicationLayerProtocolNegotiation(offered) => {
                let mut offered = offered.clone();
                offered.push(ApplicationProtocol::from(protocol));
                ClientHelloExtension::ApplicationLayerProtocolNegotiation(offered)
            }
            other => other.clone(),
        })
        .collect();
    ClientHello::new(
        hello.protocol_version(),
        hello.cipher_suites().to_vec(),
        hello.compression_algorithms().to_vec(),
        extensions,
    )
}

#[tokio::test]
async fn the_origin_sees_the_clients_protocols_in_order_and_its_version() {
    timeout(LIMIT, async {
        for version in [rama_quic_proto::Version::V1, rama_quic_proto::Version::V2] {
            let mitm_identity = identity();
            let origin_identity = untrusted_identity();
            let address = |offset: u16| SocketAddr::from(([127, 0, 0, 1], 24580 + offset));
            let capacity = rama_utils::macros::nonzero!(64);
            let (client_socket, ingress) =
                MemoryDatagramSocket::pair(address(0), address(1), capacity);
            let (egress, origin_socket) =
                MemoryDatagramSocket::pair(address(2), address(3), capacity);
            let origin_tls = rama_tls::server::TlsServerConfig::new()
                .with_alpn(
                    [b"b".as_slice().into(), b"a".as_slice().into()]
                        .into_iter()
                        .collect(),
                )
                .with_server_auth(origin_identity.clone());
            let origin = Endpoint::build(WeakScope::detached())
                .with_server_config(
                    ServerConfig::try_from_rama_tls(&origin_tls, TlsOptions::default()).unwrap(),
                )
                .with_datagram_socket(origin_socket)
                .unwrap();
            let client = Endpoint::build(WeakScope::detached())
                .with_datagram_socket(client_socket)
                .unwrap();
            let origin_task = tokio::spawn(async move {
                let mut incoming = origin.accept().await.unwrap();
                let offered: Vec<ApplicationProtocol> = incoming
                    .client_hello()
                    .await
                    .unwrap()
                    .ext_alpn()
                    .unwrap()
                    .to_vec();
                let connection = incoming.await.unwrap();
                let version = connection.version();
                connection.closed().await;
                (offered, version, origin)
            });
            // The egress configuration allows another order, more, and not all the client offers.
            let egress_tls = trusting_with_alpns(&origin_identity, &[b"c", b"b", b"a"]);
            let service = PeekQuicClientHelloService::new(
                BoringTlsProvider::new(),
                QuicMitmRelay::new(
                    issuer(&mitm_identity),
                    WeakScope::detached(),
                    egress_tls,
                    VarInt::from_u32(0x0101),
                )
                .into_layer(service_fn(
                    async |Bridge { ingress, egress }: Bridge<
                        QuicIo<Connection>,
                        QuicIo<Connection<crate::ClientPath>>,
                    >| {
                        let versions = (ingress.version(), egress.version());
                        ingress.close(VarInt::from_u32(0), b"checked");
                        egress.close(VarInt::from_u32(0), b"checked");
                        Ok::<_, BoxError>(versions)
                    },
                )),
            )
            .with_fallback(service_fn(async |_: Bridge<_, _>| {
                Err::<(rama_quic_proto::Version, rama_quic_proto::Version), _>(
                    BoxError::from_static_str("no ClientHello"),
                )
            }));
            let relaying =
                tokio::spawn(
                    async move { service.serve(Bridge::datagrams(ingress, egress)).await },
                );
            let mut config = ClientConfig::try_from_rama_tls(
                &trusting_with_alpns(&mitm_identity, &[b"a", b"d", b"b"]),
                TlsOptions::default(),
            )
            .unwrap();
            config.set_version(version).unwrap();
            let connection = client
                .connect_with(config, address(1), "localhost")
                .unwrap()
                .await
                .unwrap();
            assert_eq!(relaying.await.unwrap().unwrap(), (version, version));
            connection.closed().await;
            let (offered, origin_version, _origin) = origin_task.await.unwrap();
            assert_eq!(
                offered,
                [
                    ApplicationProtocol::from(b"a"),
                    ApplicationProtocol::from(b"b")
                ]
            );
            assert_eq!(origin_version, version);
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn a_client_that_fails_its_handshake_closes_the_origin_with_the_failure_code() {
    timeout(LIMIT, async {
        let mitm_identity = identity();
        let origin_identity = untrusted_identity();
        let Sockets {
            client,
            ingress,
            ingress_address,
            egress,
            origin,
        } = sockets(&origin_identity, 24590);
        let service = PeekQuicClientHelloService::new(
            BoringTlsProvider::new(),
            relay(issuer(&mitm_identity), &origin_identity)
                .into_layer(QuicRelay::new(VarInt::from_u32(0x0101))),
        );
        let relaying =
            tokio::spawn(async move { service.serve(Bridge::datagrams(ingress, egress)).await });
        let origin_task = tokio::spawn(async move {
            let connection = origin.accept().await.unwrap().await.unwrap();
            (connection.closed().await, origin)
        });
        // The client trusts only the origin's identity, so it rejects the mirrored certificate.
        let config =
            ClientConfig::try_from_rama_tls(&trusting(&origin_identity), TlsOptions::default())
                .unwrap();
        client
            .connect_with(config, ingress_address, "localhost")
            .unwrap()
            .await
            .unwrap_err();
        let error = relaying
            .await
            .unwrap()
            .unwrap_err()
            .downcast::<TlsMitmRelayError>()
            .unwrap();
        assert_eq!(error.direction(), Some(Ingress));
        let source = std::error::Error::source(&*error).unwrap();
        let Some(ConnectionError::ConnectionClosed(close)) =
            source.downcast_ref::<ConnectionError>()
        else {
            panic!("expected client close, got {source:?}");
        };
        assert_eq!(close.error_code, TransportErrorCode::crypto(48));
        assert!(close.reason.is_empty());
        let (closed, _origin) = origin_task.await.unwrap();
        assert!(
            matches!(&closed, crate::ConnectionError::ApplicationClosed(close)
                if close.error_code == VarInt::from_u32(0x0101)),
            "{closed:?}"
        );
    })
    .await
    .unwrap();
}

mod answer;
mod client_auth;
mod connected;
mod mirror;
mod spin;

#[test]
fn origin_refusal_classes_are_public_without_private_error_details() {
    let (output, _subscriber) = capture_refusals();
    for class in [
        "attempt-mismatch",
        "egress-unavailable",
        "client-auth-configuration",
        "egress-tls-configuration",
        "transport-configuration",
        "origin-address",
        "origin-endpoint",
        "origin-connect",
        "origin-handshake",
        "origin-certificate",
        "origin-missing-alpn",
        "client-auth-policy",
        "certificate-issuance",
        "issued-identity",
        "ingress-tls-configuration",
    ] {
        let error = origin_refusal(
            class,
            BoxError::from_static_str("private-origin.example: secret certificate"),
        );
        assert!(error.to_string().contains("private-origin.example"));
        let log = output.text();
        assert!(
            log.contains(&format!("QUIC MITM origin refused: {class}")),
            "{log}"
        );
        assert!(!log.contains("private-origin.example"));
        assert!(!log.contains("secret certificate"));
    }
}

#[tokio::test]
async fn origin_connect_failure_logs_its_public_class() {
    let (log, _subscriber) = capture_refusals();
    timeout(LIMIT, async {
        let identity = identity();
        let peeked = peeked_client_hello_for("localhost", &identity).await;
        let (egress, _peer) = MemoryDatagramSocket::pair(
            SocketAddr::from(([127, 0, 0, 1], 24610)),
            SocketAddr::from(([127, 0, 0, 1], 0)),
            rama_utils::macros::nonzero!(64),
        );
        let resolver = OriginResolver {
            relay: relay(issuer(&identity), &identity),
            peeked,
            server_name: "localhost".parse().unwrap(),
            route: None,
            client_auth: None,
            egress: Mutex::new(Some(rama_core::io::DatagramIo::new(egress))),
            origin: Arc::new(Mutex::new(None)),
        };
        assert!(resolver.reach_origin().await.is_err());
        log.assert_class("origin-connect");
    })
    .await
    .unwrap();
}

#[test]
fn origin_handshake_kinds_exclude_private_reasons() {
    let (log, _subscriber) = capture_refusals();
    for (error, class) in [
        (
            ConnectionError::ConnectionClosed(ConnectionClose {
                error_code: TransportErrorCode::crypto(40),
                frame_type: None,
                reason: b"secret origin.example peer reason".as_slice().into(),
            }),
            "peer-transport-crypto-0x128",
        ),
        (
            ConnectionError::ApplicationClosed(ApplicationClose {
                error_code: VarInt::from_u32(12345),
                reason: b"secret origin.example application reason"
                    .as_slice()
                    .into(),
            }),
            "application-closed",
        ),
        (ConnectionError::TimedOut, "timed-out"),
        (ConnectionError::LocallyClosed, "locally-closed"),
        (ConnectionError::Reset, "reset"),
        (ConnectionError::CidsExhausted, "cids-exhausted"),
        (ConnectionError::EndpointInUse, "endpoint-in-use"),
        (
            ConnectionError::VersionMismatch { offered: vec![] },
            "version-mismatch",
        ),
        (
            ConnectionError::TransportError(TransportError::new(
                TransportErrorCode::crypto(48),
                "secret origin.example certificate",
            )),
            "transport-crypto-0x130",
        ),
        (
            ConnectionError::TransportError(TransportError::INTERNAL_ERROR(
                "secret origin.example runtime",
            )),
            "transport-0x1",
        ),
    ] {
        let returned = RelayErrors::new(None, None).connection(
            HandshakePhase::Egress {
                credential_requested: false,
            },
            error.into(),
        );
        let source = std::error::Error::source(&returned).unwrap();
        assert!(source.is::<ConnectionError>());
        log.assert_class(&format!("origin-handshake:{class}"));
        assert!(!log.text().contains("secret"));
        assert!(!log.text().contains("origin.example"));
    }
}

/// A new platform association carries an existing connection's short-header packets. Native
/// CID routing must join it to the same relay, without another inspection or origin handshake.
#[tokio::test]
async fn migration_ingress_survives_repeated_client_port_migration() {
    timeout(LIMIT, async {
        let mitm_identity = identity();
        let origin_identity = untrusted_identity();
        let Sockets {
            client,
            ingress,
            ingress_address,
            egress,
            origin,
        } = sockets(&origin_identity, 24900);
        let shared = QuicMitmIngress::new(
            WeakScope::detached(),
            QuicMitmIngressConfig {
                max_registered_connections: rama_utils::macros::nonzero!(1),
                max_paths_per_connection: rama_utils::macros::nonzero!(2),
                path_validation_timeout: std::time::Duration::from_secs(5),
                capabilities: None,
            },
        );
        let observed = Arc::new(Mutex::new(None::<QuicIo<Connection>>));
        let observed_ingress = observed.clone();
        let terminate = relay(issuer(&mitm_identity), &origin_identity)
            .with_migration_ingress(shared.clone())
            .into_layer(service_fn(
                move |input: Bridge<QuicIo<Connection>, QuicIo<Connection<crate::ClientPath>>>| {
                    *observed_ingress.lock() = Some(input.ingress.clone());
                    async move { QuicRelay::new(VarInt::from_u32(0x0101)).serve(input).await }
                },
            ));
        let origin_socket = Arc::new(Mutex::new(Some(egress)));
        let inspections = Arc::new(AtomicUsize::new(0));
        let count = inspections.clone();
        let supervisor = shared.clone();
        let service = PeekQuicClientHelloService::new(
            BoringTlsProvider::new(),
            service_fn(
                move |input: super::InputWithQuicClientHello<
                    rama_udp::PrefixedDatagramSocket<MemoryDatagramSocket>,
                >| {
                    let terminate = terminate.clone();
                    let supervisor = supervisor.clone();
                    count.fetch_add(1, Ordering::Relaxed);
                    let egress = origin_socket
                        .lock()
                        .take()
                        .expect("only the original attempt reaches policy");
                    async move {
                        supervisor
                            .run_connection(async move {
                                terminate
                                    .serve(super::InputWithQuicClientHello {
                                        input: Bridge::datagrams(input.input, egress),
                                        peeked: input.peeked,
                                    })
                                    .await
                                    .into_box_error()
                            })
                            .await
                    }
                },
            ),
        )
        .with_router(shared.clone());
        let first = service.clone();
        let relaying = tokio::spawn(async move { first.serve(ingress).await });
        let origin_task = tokio::spawn(async move {
            let connection = origin.accept().await.unwrap().await.unwrap();
            for _ in 0..8 {
                let (mut send, mut recv) = connection.accept_bi().await.unwrap();
                let bytes = recv.read_to_end(64).await.unwrap();
                send.write_all(&bytes).await.unwrap();
                send.finish().unwrap();
            }
            connection.closed().await;
            origin
        });
        let config =
            ClientConfig::try_from_rama_tls(&trusting(&mitm_identity), TlsOptions::default())
                .unwrap();
        let connection = client
            .connect_with(config, ingress_address, "localhost")
            .unwrap()
            .await
            .unwrap();
        let mut paths = Vec::new();
        for round in 0..8u16 {
            if round > 0 {
                let (new_client, new_ingress) = MemoryDatagramSocket::pair(
                    ([127, 0, 0, 1], 24910 + round),
                    ingress_address,
                    rama_utils::macros::nonzero!(64),
                );
                if round == 1 {
                    new_client.fault_control().drop_next(1);
                } else {
                    new_client.fault_control().duplicate_next(1);
                }
                let serve = service.clone();
                paths.push(tokio::spawn(async move { serve.serve(new_ingress).await }));
                client.rebind_datagram_socket(new_client).unwrap();
            }
            let (mut send, mut recv) = connection.open_bi().await.unwrap();
            let payload = format!("round-{round}");
            send.write_all(payload.as_bytes()).await.unwrap();
            send.finish().unwrap();
            assert_eq!(recv.read_to_end(64).await.unwrap(), payload.as_bytes());
            if round == 0 {
                // The platform may cancel its original service task. The established relay
                // belongs to the shared ingress scope and must survive that cancellation.
                relaying.abort();
            }
            if round > 0 {
                loop {
                    if observed.lock().as_ref().unwrap().remote_address().port() == 24910 + round {
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(1)).await;
                }
            }
        }
        assert_eq!(inspections.load(Ordering::Relaxed), 1);
        connection.close(VarInt::from_u32(0), b"done");
        assert!(relaying.await.unwrap_err().is_cancelled());
        client.shutdown_now().await;
        for path in paths {
            path.abort();
        }
        drop(origin_task.await.unwrap());
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn migration_ingress_keeps_concurrent_origin_and_alpn_selection_separate() {
    timeout(LIMIT, async {
        let mitm_identity = identity();
        let origin_identity = untrusted_identity();
        let shared = QuicMitmIngress::new(
            WeakScope::detached(),
            QuicMitmIngressConfig {
                max_registered_connections: rama_utils::macros::nonzero!(2),
                max_paths_per_connection: rama_utils::macros::nonzero!(4),
                path_validation_timeout: std::time::Duration::from_secs(5),
                capabilities: None,
            },
        );
        let ingress_address: SocketAddr = ([127, 0, 0, 1], 25001).into();
        let mut clients = Vec::new();
        let mut relays = Vec::new();
        let mut origins = Vec::new();
        for (index, alpn) in [b"origin-a".as_slice(), b"origin-b".as_slice()]
            .into_iter()
            .enumerate()
        {
            let port = 25010 + u16::try_from(index).unwrap() * 10;
            let fixture = sockets_with_alpn(&origin_identity, port, alpn);
            let (client_socket, ingress) = MemoryDatagramSocket::pair(
                ([127, 0, 0, 1], port),
                ingress_address,
                rama_utils::macros::nonzero!(64),
            );
            let client = Endpoint::build(WeakScope::detached())
                .with_datagram_socket(client_socket)
                .unwrap();
            let terminate = QuicMitmRelay::new(
                issuer(&mitm_identity),
                WeakScope::detached(),
                trusting_with_alpn(&origin_identity, alpn),
                VarInt::from_u32(1),
            )
            .with_migration_ingress(shared.clone())
            .into_layer(QuicRelay::new(VarInt::from_u32(1)));
            let egress = Arc::new(Mutex::new(Some(fixture.egress)));
            let service = PeekQuicClientHelloService::new(
                BoringTlsProvider::new(),
                service_fn(
                    move |input: super::InputWithQuicClientHello<
                        rama_udp::PrefixedDatagramSocket<MemoryDatagramSocket>,
                    >| {
                        let terminate = terminate.clone();
                        let egress = egress.lock().take().unwrap();
                        async move {
                            terminate
                                .serve(super::InputWithQuicClientHello {
                                    input: Bridge::datagrams(input.input, egress),
                                    peeked: input.peeked,
                                })
                                .await
                        }
                    },
                ),
            )
            .with_router(shared.clone());
            relays.push(tokio::spawn(async move { service.serve(ingress).await }));
            let origin = fixture.origin;
            origins.push(tokio::spawn(async move {
                let connection = origin.accept().await.unwrap().await.unwrap();
                let (mut send, mut recv) = connection.accept_bi().await.unwrap();
                assert_eq!(recv.read_to_end(64).await.unwrap(), b"request");
                send.write_all(alpn).await.unwrap();
                send.finish().unwrap();
                connection.closed().await;
                origin
            }));
            let config = ClientConfig::try_from_rama_tls(
                &trusting_with_alpn(&mitm_identity, alpn),
                TlsOptions::default(),
            )
            .unwrap();
            clients.push(tokio::spawn(async move {
                let connection = client
                    .connect_with(config, ingress_address, "localhost")
                    .unwrap()
                    .await
                    .unwrap();
                let (mut send, mut recv) = connection.open_bi().await.unwrap();
                send.write_all(b"request").await.unwrap();
                send.finish().unwrap();
                assert_eq!(recv.read_to_end(64).await.unwrap(), alpn);
                assert_eq!(
                    connection
                        .extensions()
                        .get_ref::<NegotiatedTlsParameters>()
                        .unwrap()
                        .application_layer_protocol
                        .as_ref()
                        .unwrap()
                        .as_bytes(),
                    alpn
                );
                connection.close(VarInt::from_u32(0), b"done");
                client
            }));
        }
        for client in clients {
            drop(client.await.unwrap());
        }
        for relay in relays {
            relay.await.unwrap().unwrap();
        }
        for origin in origins {
            drop(origin.await.unwrap());
        }
    })
    .await
    .unwrap();
}

mod migration_bench;

#[tokio::test]
async fn relay_preserves_ip_literal_sni_and_absence_in_both_egress_forms() {
    timeout(LIMIT, async {
        for mirror in [false, true] {
            for literal in [None, Some("192.0.2.1"), Some("2001:db8::1")] {
                let mitm_identity = identity();
                let origin_identity = untrusted_identity();
                let Sockets {
                    client,
                    ingress,
                    ingress_address,
                    egress,
                    origin,
                } = sockets(&origin_identity, 24700);
                ingress.extensions().insert(ConnectorTarget::Authority(
                    "fallback.example:443".parse().unwrap(),
                ));
                let policy = TlsClientConfig::new()
                    .with_alpn([ApplicationProtocol::from(ALPN)].into_iter().collect())
                    .with_server_verify(ServerVerifyMode::Disable);
                let mut relay = QuicMitmRelay::new(
                    issuer(&mitm_identity),
                    WeakScope::detached(),
                    policy.clone(),
                    VarInt::from_u32(0x0101),
                );
                relay.set_mirror_client(mirror);
                let service = PeekQuicClientHelloService::new(
                    BoringTlsProvider::new(),
                    relay.into_layer(QuicRelay::new(VarInt::from_u32(0x0101))),
                );
                let relaying =
                    tokio::spawn(
                        async move { service.serve(Bridge::datagrams(ingress, egress)).await },
                    );
                let (sent, received) = channel();
                let upstream = tokio::spawn(async move {
                    let connection = origin.accept().await.unwrap().await.unwrap();
                    sent.send(
                        connection
                            .extensions()
                            .get_ref::<NegotiatedTlsParameters>()
                            .unwrap()
                            .server_name
                            .clone(),
                    )
                    .unwrap();
                    connection.closed().await;
                    origin
                });
                let config = ClientConfig::try_from_rama_tls_with_provider(
                    &policy.with_sni_policy(if literal.is_some() {
                        TlsClientSni::IncludeIp
                    } else {
                        TlsClientSni::Disabled
                    }),
                    TlsOptions::default(),
                    &BoringTlsProvider::new(),
                )
                .unwrap();
                let connection = client
                    .connect_with(
                        config,
                        ingress_address,
                        literal.unwrap_or("fallback.example"),
                    )
                    .unwrap()
                    .await
                    .unwrap();
                assert_eq!(
                    received.await.unwrap(),
                    literal.map(|name| name.parse().unwrap()),
                    "mirror={mirror}"
                );
                connection.close(0u32, b"done");
                relaying.await.unwrap().unwrap();
                drop(upstream.await.unwrap());
            }
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn relay_keeps_the_sni_policy_its_egress_configuration_names() {
    timeout(LIMIT, async {
        for mirror in [false, true] {
            let mitm_identity = identity();
            let origin_identity = untrusted_identity();
            let Sockets {
                client,
                ingress,
                ingress_address,
                egress,
                origin,
            } = sockets(&origin_identity, 24790);
            ingress.extensions().insert(ConnectorTarget::Authority(
                "fallback.example:443".parse().unwrap(),
            ));
            let policy = TlsClientConfig::new()
                .with_alpn([ApplicationProtocol::from(ALPN)].into_iter().collect())
                .with_server_verify(ServerVerifyMode::Disable);
            let mut relay = QuicMitmRelay::new(
                issuer(&mitm_identity),
                WeakScope::detached(),
                policy.clone().with_sni_policy(TlsClientSni::Disabled),
                VarInt::from_u32(0x0101),
            );
            relay.set_mirror_client(mirror);
            let service = PeekQuicClientHelloService::new(
                BoringTlsProvider::new(),
                relay.into_layer(QuicRelay::new(VarInt::from_u32(0x0101))),
            );
            let relaying =
                tokio::spawn(
                    async move { service.serve(Bridge::datagrams(ingress, egress)).await },
                );
            let (sent, received) = channel();
            let upstream = tokio::spawn(async move {
                let connection = origin.accept().await.unwrap().await.unwrap();
                sent.send(
                    connection
                        .extensions()
                        .get_ref::<NegotiatedTlsParameters>()
                        .unwrap()
                        .server_name
                        .clone(),
                )
                .unwrap();
                connection.closed().await;
                origin
            });
            let config = ClientConfig::try_from_rama_tls_with_provider(
                &policy,
                TlsOptions::default(),
                &BoringTlsProvider::new(),
            )
            .unwrap();
            // The client names the origin; the relay must not pass that name on.
            let connection = client
                .connect_with(config, ingress_address, "fallback.example")
                .unwrap()
                .await
                .unwrap();
            assert_eq!(received.await.unwrap(), None, "mirror={mirror}");
            connection.close(0u32, b"done");
            relaying.await.unwrap().unwrap();
            drop(upstream.await.unwrap());
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn relay_names_the_origin_with_or_without_the_root_dot_as_the_client_did() {
    timeout(LIMIT, async {
        for mirror in [false, true] {
            for (client_policy, relayed) in [
                (TlsClientSni::Auto, "fallback.example"),
                (TlsClientSni::Verbatim, "fallback.example."),
            ] {
                let mitm_identity = identity();
                let origin_identity = untrusted_identity();
                let Sockets {
                    client,
                    ingress,
                    ingress_address,
                    egress,
                    origin,
                } = sockets(&origin_identity, 24800);
                // This engine reports the name as it arrived, root dot included.
                origin.set_server_config(Some(
                    ServerConfig::try_from_rama_tls_with_provider(
                        &rama_tls::server::TlsServerConfig::new()
                            .with_alpn([ALPN.into()].into_iter().collect())
                            .with_server_auth(origin_identity.clone()),
                        TlsOptions::default(),
                        &BoringTlsProvider::new(),
                    )
                    .unwrap(),
                ));
                ingress.extensions().insert(ConnectorTarget::Authority(
                    "fallback.example:443".parse().unwrap(),
                ));
                let policy = TlsClientConfig::new()
                    .with_alpn([ApplicationProtocol::from(ALPN)].into_iter().collect())
                    .with_server_verify(ServerVerifyMode::Disable);
                let mut relay = QuicMitmRelay::new(
                    issuer(&mitm_identity),
                    WeakScope::detached(),
                    policy.clone(),
                    VarInt::from_u32(0x0101),
                );
                relay.set_mirror_client(mirror);
                let service = PeekQuicClientHelloService::new(
                    BoringTlsProvider::new(),
                    relay.into_layer(QuicRelay::new(VarInt::from_u32(0x0101))),
                );
                let relaying =
                    tokio::spawn(
                        async move { service.serve(Bridge::datagrams(ingress, egress)).await },
                    );
                let (sent, received) = channel();
                let upstream = tokio::spawn(async move {
                    let connection = origin.accept().await.unwrap().await.unwrap();
                    sent.send(
                        connection
                            .extensions()
                            .get_ref::<NegotiatedTlsParameters>()
                            .unwrap()
                            .server_name
                            .as_ref()
                            .map(ToString::to_string),
                    )
                    .unwrap();
                    connection.closed().await;
                    origin
                });
                let config = ClientConfig::try_from_rama_tls_with_provider(
                    &policy.with_sni_policy(client_policy),
                    TlsOptions::default(),
                    &BoringTlsProvider::new(),
                )
                .unwrap();
                let connection = client
                    .connect_with(config, ingress_address, "fallback.example.")
                    .unwrap()
                    .await
                    .unwrap();
                assert_eq!(
                    received.await.unwrap().as_deref(),
                    Some(relayed),
                    "mirror={mirror} {client_policy:?}"
                );
                connection.close(0u32, b"done");
                relaying.await.unwrap().unwrap();
                drop(upstream.await.unwrap());
            }
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn mitm_publishes_verified_dns_and_ip_identities_with_logical_route() {
    use rama_tls::server::{CertificateIdentity, LeafCertRequest};

    timeout(LIMIT, async {
        let v4 = "127.0.0.1".parse().unwrap();
        let v6 = "::1".parse().unwrap();
        let mut request = LeafCertRequest::default();
        request
            .identities
            .extend([CertificateIdentity::Ip(v4), CertificateIdentity::Ip(v6)]);
        let certificate = ServerAuthData::new_self_signed_leaf(request).unwrap();

        // Simultaneous associations exercise distinct TLS policy and route facts.
        let mut cases = tokio::task::JoinSet::new();
        for (port, name, no_sni, override_name, verify) in [
            (24800, "localhost", false, None, true),
            (24804, "localhost", true, None, true),
            (24808, "127.0.0.1", true, None, true),
            (24812, "::1", true, None, true),
            (24816, "localhost", false, Some("127.0.0.1"), true),
            (24820, "localhost", false, Some("other.invalid"), false),
            (24824, "localhost", false, Some("other.invalid"), true),
            (24828, "localhost", false, Some("::1"), true),
            (24832, "localhost", false, Some("other.invalid"), false),
        ] {
            let certificate = certificate.clone();
            cases.spawn(async move {
                let Sockets {
                    client,
                    ingress,
                    ingress_address,
                    egress,
                    origin,
                } = sockets(&certificate, port);
                let name: ServerName = name.parse().unwrap();
                let route = if port == 24800 {
                    ConnectorTarget::Socket("127.0.0.1:24803".parse().unwrap())
                } else {
                    let route = ConnectorTarget::Authority(HostWithPort::new((&name).into(), 7443));
                    ingress.extensions().insert(route.clone());
                    route
                };
                let mut client_tls = trusting(&certificate);
                if no_sni {
                    client_tls.set_sni_policy(TlsClientSni::Disabled);
                }
                let mut egress_tls = trusting(&certificate);
                if port >= 24828 {
                    use rama_tls::client::{TlsProfilePreparation, TlsServerVerify};
                    egress_tls.insert(route.clone());
                    egress_tls.insert(TlsProfilePreparation::new(move |_, effective, _| {
                        effective.insert(override_name.unwrap().parse::<ServerName>().unwrap());
                        if !verify {
                            effective.insert(TlsServerVerify(ServerVerifyMode::Disable));
                        }
                        Ok(Extensions::new())
                    }));
                } else {
                    if let Some(name) = override_name {
                        egress_tls.set_server_name(name.parse::<ServerName>().unwrap());
                    }
                    if !verify {
                        egress_tls.set_server_verify(ServerVerifyMode::Disable);
                    }
                }
                let expected = TlsServerAuthentication(verify.then(|| {
                    override_name
                        .map(|name| name.parse().unwrap())
                        .unwrap_or_else(|| name.clone())
                }));
                let relay = QuicMitmRelay::new(
                    issuer(&certificate),
                    WeakScope::detached(),
                    egress_tls,
                    VarInt::from_u32(0x101),
                );
                let service = PeekQuicClientHelloService::new(
                    BoringTlsProvider::new(),
                    relay.into_layer(service_fn(
                        move |bridge: Bridge<
                            QuicIo<Connection>,
                            QuicIo<Connection<crate::ClientPath>>,
                        >| {
                            assert!(bridge.egress.is_handshake_confirmed());
                            assert_eq!(
                                bridge
                                    .egress
                                    .extensions()
                                    .self_get_ref::<TlsServerAuthentication>(),
                                Some(&expected)
                            );
                            assert_eq!(
                                bridge.egress.extensions().self_get_ref::<ConnectorTarget>(),
                                Some(&route)
                            );
                            bridge.ingress.close(0u32, b"checked");
                            bridge.egress.close(0u32, b"checked");
                            ready(Ok::<_, std::convert::Infallible>(()))
                        },
                    )),
                );
                let config = ClientConfig::try_from_rama_tls_with_provider(
                    &client_tls,
                    TlsOptions::default(),
                    &BoringTlsProvider::new(),
                )
                .unwrap();
                let connecting = client
                    .connect_with(config, ingress_address, &name.to_string())
                    .unwrap();
                let (relayed, _, _) = tokio::join!(
                    service.serve(Bridge::datagrams(ingress, egress)),
                    connecting,
                    async { origin.accept().await.unwrap().await }
                );
                if verify && override_name == Some("other.invalid") {
                    let failure = relayed
                        .unwrap_err()
                        .downcast::<TlsMitmRelayError>()
                        .unwrap();
                    assert_eq!(failure.direction(), Some(Egress));
                } else {
                    relayed.unwrap();
                }
            });
        }
        while let Some(outcome) = cases.join_next().await {
            outcome.unwrap();
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn issuer_failure_preserves_its_configuration_cause_and_closes_origin() {
    #[derive(Clone)]
    struct RefusingIssuer;
    impl BoringMitmCertIssuer for RefusingIssuer {
        type Error = io::Error;
        fn issue_mitm_x509_cert(
            &self,
            _: X509,
        ) -> impl Future<
            Output = Result<rama_tls_boring::proxy::cert_issuer::MitmIssuedCert, Self::Error>,
        > + Send
        + '_ {
            ready(Err(io::Error::from(io::ErrorKind::PermissionDenied)))
        }
    }

    timeout(LIMIT, async {
        let cert = &identity();
        let Sockets { client, ingress, ingress_address, egress, origin } = sockets(cert, 24840);
        let service = PeekQuicClientHelloService::new(BoringTlsProvider::new(),
            relay(RefusingIssuer, cert).into_layer(QuicRelay::new(VarInt::from_u32(0x101))));
        let config = crate::test_helpers::client(cert);
        let (relayed, incoming, origin_closed) = tokio::join!(
            service.serve(Bridge::datagrams(ingress, egress)),
            client.connect_with(config, ingress_address, "localhost").unwrap(),
            async {
                let origin = origin.accept().await.unwrap().await.unwrap();
                origin.closed().await
            },
        );
        let failure = relayed.unwrap_err().downcast::<TlsMitmRelayError>().unwrap();
        assert_eq!(failure.kind(), Config);
        assert!(failure.direction().is_none());
        let source = std::error::Error::source(&*failure).unwrap().downcast_ref::<io::Error>().unwrap();
        assert_eq!(source.kind(), io::ErrorKind::PermissionDenied);
        incoming.unwrap_err();
        assert!(matches!(origin_closed, ConnectionError::ApplicationClosed(close) if close.error_code == VarInt::from_u32(0x101)));
    }).await.unwrap();
}
