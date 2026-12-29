//! Balance HTTP/1.1, HTTP/2 and HTTP/3 across two private backends.
//!
//! The client chooses the protocol. HTTP/2 and HTTP/3 share a port because
//! they use different transports. Both backends serve all three protocols.
//!
//! ```text
//! Client             Ingress                       Private backends
//!
//! HTTP/1.1 ------> TCP :8080 ---+
//!                               |   +------------+     +-------------+
//! HTTP/2 (TLS) --> TCP :8443 ---+-->|  Backend   |---->| A  H1 H2 H3 |
//!                               |   |    pool    |     +-------------+
//! HTTP/3 (QUIC) -> UDP :8443 ---+   |            |     +-------------+
//!                                   | round robin|---->| B  H1 H2 H3 |
//!                                   +------------+     +-------------+
//! ```
//!
//! The ingress checks readiness on a private port before serving traffic.
//! New TCP connections to either port share one round-robin sequence. QUIC
//! has its own sequence. A connection stays with its backend across requests.
//! QUIC tracks it by connection ID (CID) even when the client changes ports.
//! TLS terminates at the selected backend.
//!
//! ```text
//! TCP connection 1   request 1 ---> A     request 2 ---> A
//! TCP connection 2   request 1 ---> B
//!
//! QUIC connection 1  Initial -----> A     new client port, same CID ---> A
//! QUIC connection 2  Initial -----> B
//! ```
//!
//! # Run
//!
//! ```sh
//! cargo run -p rama-examples --bin ingress_proxy --features http-full,rustls,ring,haproxy,quic,udp
//! ```
//!
//! In another terminal, run each command twice. Each invocation opens a fresh
//! connection, so you should see greetings from A and B. Use `-k` for this
//! demo's generated certificate only. Check `curl --version` for HTTP2 and
//! HTTP3 support. `--http3-only` prevents a silent fallback to TCP.
//!
//! ```sh
//! curl -4 --http1.1 http://localhost:8080/
//! curl -4 --http2 -k https://localhost:8443/
//! curl -4 --http3-only -k https://localhost:8443/
//! ```
//!
//! Press Ctrl+C to stop. To override the two public addresses, append
//! `-- 127.0.0.1:18080 127.0.0.1:18443` to the cargo command.
//!
//! The public listeners default to loopback. Use a specific interface address
//! for HTTPS so the UDP socket can report the original destination.
//! The private listeners trust PROXY v2 metadata from ingress. Isolate them
//! from untrusted senders. Paired UDP replies carry the client address because
//! the ingress shares a single private socket across clients.

use clap::Parser;

#[cfg(feature = "boring")]
use rama::tls::boring::server::TlsAcceptorLayer;

#[cfg(all(feature = "rustls", not(feature = "boring")))]
use rama::tls::rustls::server::TlsAcceptorLayer;

use rama::{
    Layer as _, Service,
    error::{BoxError, BoxErrorExt as _, ErrorContext as _},
    graceful::{Scope, WeakScope},
    http::{
        Request, StatusCode,
        client::EasyHttpWebClient,
        core::h3::connection::Config,
        server::HttpServer,
        service::{
            client::HttpClientExt as _,
            web::{IntoEndpointService, response::IntoResponse},
        },
    },
    io::Bridge,
    layer::{LimitLayer, limit::policy::ConcurrentPolicy, timeout::Timeout},
    net::{
        address::SocketAddress,
        proxy::{
            IoForwardService,
            backend::{Assignment, Backend, BackendId, BackendPool, ProbePolicy},
        },
        socket::bind_shared_port,
        stream::Socket as _,
        transport::TransportProtocol,
    },
    proxy::haproxy::{client::HaProxyLayer as ProxyHeaderLayer, datagram, server::HaProxyLayer},
    quic::{
        Endpoint, EndpointConfig, ServerConfig, TransportConfig,
        proxy::backend::{QuicBackendRelay, QuicBackendRouter, RoutedConnectionIdGenerator},
        tls::TlsOptions,
    },
    service::service_fn,
    tcp::{
        TcpStream, client::service::TcpConnector, proxy::IoToProxyBridgeIoLayer,
        server::TcpListener,
    },
    telemetry::tracing,
    tls::server::{GeneratedServerAuthConfig, ServerAuthData, TlsServerConfig},
    udp::{
        UdpPacketSocket, UdpSocket, UdpSocketConfig,
        proxy::{DatagramForwardService, EcnPolicy, PacketErrorPolicy, RoutedDatagrams},
    },
};

use std::{convert::Infallible, net::SocketAddr, num::NonZeroUsize, sync::Arc, time::Duration};

pub(crate) const LOCAL: SocketAddr = SocketAddress::local_ipv4(0).into_std();

const LIMIT: Duration = Duration::from_secs(15);

#[derive(Parser)]
struct Listeners {
    /// Public HTTP listener.
    #[arg(default_value_t = SocketAddress::local_ipv4(8080))]
    http: SocketAddress,

    /// Shared HTTPS and QUIC listener address.
    #[arg(default_value_t = SocketAddress::local_ipv4(8443))]
    https: SocketAddress,
}

pub(crate) fn transport() -> Result<Arc<TransportConfig>, BoxError> {
    let mut t = TransportConfig::default();
    Config::default().configure_transport(&mut t)?;
    Ok(Arc::new(t))
}

/// Reserve one port for both HTTPS and QUIC. The kernel chooses an
/// ephemeral TCP port without checking the UDP port of the same number.
pub(crate) async fn bind_secure(
    scope: &Scope,
    addr: SocketAddress,
) -> Result<(TcpListener, UdpSocket), BoxError> {
    bind_shared_port(addr, async |candidate| {
        let tls = TcpListener::bind_address(candidate, scope.clone_weak()).await?;
        let ingress = UdpSocket::bind(candidate.into_std())
            .await
            .context("bind QUIC to HTTPS address")
            .context_field("address", candidate)?;

        Ok((tls, ingress))
    })
    .await
}

#[tokio::main]
async fn main() -> Result<(), BoxError> {
    tracing::subscriber::fmt().init();
    let scope = Scope::new().with_default_signal().with_grace(LIMIT);
    let listeners = Listeners::parse();

    let clear = TcpListener::bind_address(listeners.http, scope.clone_weak()).await?;
    let (tls, ingress) = bind_secure(&scope, listeners.https).await?;
    let public = tls.local_addr()?;
    let plain = clear.local_addr()?;
    let egress = UdpSocket::bind(LOCAL).await?;
    let edge = egress.local_addr()?;

    // Give each backend its own listeners and QUIC connection ID key.
    let auth = ServerAuthData::new_generated(GeneratedServerAuthConfig::default())?;
    let mut routes = QuicBackendRouter::new(8192, Duration::from_secs(30));
    let mut members = Vec::new();
    for (id, greeting) in [(1, "Hello from backend A\n"), (2, "Hello from backend B\n")] {
        let hello = greeting.into_endpoint_service();
        let (member, endpoint) = bind_backend(
            &scope,
            id,
            public,
            edge,
            auth.clone(),
            &mut routes,
            hello.clone(),
        )
        .await?;
        let h3 = HttpServer::new_http3(scope.clone_weak()).service(hello);
        scope.spawn_task(endpoint.serve(scope.clone_weak(), h3));
        members.push(member);
    }

    // Check both backends before accepting the first public connection.
    let pool = new_pool();
    pool.reconcile(1, members.clone());
    for member in members {
        admit(&pool, member.id, &scope).await?;
    }

    tracing::info!("HTTP/1.1 listening on {plain}");
    tracing::info!("HTTP/2 and HTTP/3 listening on {public}");
    scope.spawn_task(tcp(clear, false, pool.clone()));
    scope.spawn_task(tcp(tls, true, pool.clone()));

    // On Ctrl+C the listeners stop accepting. Continue relaying UDP until
    // the HTTP/3 services finish their in-flight requests and close QUIC.
    let relay = udp_forwarder();
    let mut input = udp(ingress, egress, pool, routes, scope.clone_weak())?;
    tokio::select! {
        biased;
        joined = scope.join() => { joined?; }
        result = relay.forward_routed(&mut input) => result?,
    }
    let routes = input.router.get_ref().routes();
    let (expired, denied, misses) = routes.counters();
    tracing::info!(
        pins = routes.active(),
        expired,
        denied,
        misses,
        "QUIC ingress stopped"
    );
    Ok(())
}

pub(crate) fn new_pool() -> Arc<BackendPool<Target>> {
    Arc::new(BackendPool::new(
        NonZeroUsize::MIN,
        ProbePolicy {
            timeout: LIMIT,
            successes: NonZeroUsize::MIN,
            failures: NonZeroUsize::MIN,
        },
    ))
}

pub(crate) async fn admit(
    pool: &BackendPool<Target>,
    id: BackendId,
    scope: &Scope,
) -> Result<(), BoxError> {
    // Probe the private listener directly, bypassing the proxy.
    let client = EasyHttpWebClient::connector_builder(scope.clone_weak())
        .with_default_tcp_connector()
        .without_dns_connector()
        .without_proxy_support()
        .without_tls_support()
        .with_default_http_connector()
        .without_connection_pool()
        .build_client();
    let ready = service_fn(move |target: Target| {
        let client = client.clone();
        async move {
            let response = client
                .get(format!("http://{}/ready", target.readiness))
                .send()
                .await?;
            Ok::<_, BoxError>(response.status() == 204)
        }
    });
    for protocol in [TransportProtocol::Tcp, TransportProtocol::Udp] {
        if pool.probe_service(id, protocol, &ready).await != Some(true) {
            return Err(BoxError::from_static_str("backend failed readiness"));
        }
    }
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Target {
    pub(crate) readiness: SocketAddress,
    pub(crate) http: SocketAddress,
    pub(crate) https: SocketAddress,
    pub(crate) udp: SocketAddress,
}

/// Select once, then relay opaque bytes for the lifetime of the connection.
pub(crate) async fn tcp(listener: TcpListener, tls: bool, pool: Arc<BackendPool<Target>>) {
    let service = service_fn(move |client: TcpStream| {
        let pool = pool.clone();
        async move {
            let Some(flow) = pool.select(TransportProtocol::Tcp) else {
                return Ok::<_, BoxError>(());
            };
            let address = if tls {
                flow.target.https
            } else {
                flow.target.http
            };
            let connector = ProxyHeaderLayer::tcp()
                .with_original_addresses(client.peer_addr()?, client.local_addr()?)
                .into_layer(TcpConnector::new());
            let bridge = IoToProxyBridgeIoLayer::new_socket_address_with_connector(
                address,
                Timeout::new(connector, Duration::from_secs(3)),
            )
            .into_layer(IoForwardService::new(flow.scope()));
            tokio::select! {
                () = flow.forced() => tracing::warn!(backend = ?flow.id, "forced TCP drain"),
                result = bridge.serve(client) => match result {
                    Ok(outcome) => tracing::info!(
                        backend = ?flow.id,
                        sent = outcome.bytes_l_to_r(),
                        received = outcome.bytes_r_to_l(),
                        "TCP relay completed"
                    ),
                    Err(error) => tracing::warn!(backend = ?flow.id, %error, "TCP relay failed"),
                }
            }
            Ok(())
        }
    });
    let limit = LimitLayer::new(ConcurrentPolicy::max(512));
    listener.serve(limit.into_layer(service)).await;
}

pub(crate) fn udp_forwarder() -> DatagramForwardService {
    DatagramForwardService::new(
        rama::utils::macros::nonzero!(datagram::MAX_PROXY_V2_DATAGRAM_SIZE),
        EcnPolicy::Discard,
    )
    .with_packet_errors(PacketErrorPolicy::DropPacketLocal)
}

type UdpIngress<A, F> = RoutedDatagrams<
    UdpPacketSocket,
    UdpPacketSocket,
    datagram::PairedProxyV2Router<QuicBackendRelay<Target, A, F>>,
>;

/// Keep one lease per QUIC endpoint across client port and CID changes.
pub(crate) fn udp(
    ingress: UdpSocket,
    egress: UdpSocket,
    pool: Arc<BackendPool<Target>>,
    routes: QuicBackendRouter,
    scope: WeakScope,
) -> Result<
    UdpIngress<
        impl FnMut(SocketAddress) -> Option<Assignment<Target>>,
        impl Fn(&Target) -> SocketAddress,
    >,
    BoxError,
> {
    let config = UdpSocketConfig::new().with_receive_gro(false);
    Ok(RoutedDatagrams {
        scope,
        bridge: Bridge::datagrams(config.wrap_tokio(ingress)?, config.wrap_tokio(egress)?),
        router: datagram::PairedProxyV2Layer.into_layer(QuicBackendRelay::new(
            routes,
            move |_| pool.select(TransportProtocol::Udp),
            |target| target.udp,
        )),
    })
}

/// Stand up the private HTTP, TLS and QUIC listeners for one backend.
pub(crate) async fn bind_backend<R: IntoResponse + Send + 'static>(
    root: &Scope,
    id: u8,
    public: SocketAddr,
    edge: SocketAddr,
    auth: ServerAuthData,
    routes: &mut QuicBackendRouter,
    handler: impl Service<Request, Output = R, Error = Infallible> + Clone,
) -> Result<(Backend<Target>, Endpoint), BoxError> {
    let id = BackendId {
        backend: id.into(),
        incarnation: 1,
    };
    let issuer = RoutedConnectionIdGenerator::try_new()?;
    if !routes.register(id, issuer.clone()) {
        return Err(BoxError::from_static_str("duplicate backend"));
    }
    let http = TcpListener::bind_address(LOCAL, root.clone_weak()).await?;
    let https = TcpListener::bind_address(LOCAL, root.clone_weak()).await?;
    let socket = UdpSocket::bind(LOCAL).await?;
    let readiness = TcpListener::bind_address(LOCAL, root.clone_weak()).await?;
    let target = Target {
        readiness: readiness.local_addr()?.into(),
        http: http.local_addr()?.into(),
        https: https.local_addr()?.into(),
        udp: socket.local_addr()?.into(),
    };
    let tls = TlsServerConfig::new().with_server_auth(auth);
    let clear = HttpServer::auto(root.clone_weak()).service(handler.clone());
    let h2 = HttpServer::new_h2(root.clone_weak()).service(handler);
    root.spawn_task(http.serve(HaProxyLayer::new().into_layer(clear)));
    root.spawn_task(
        https.serve(
            (
                HaProxyLayer::new(),
                TlsAcceptorLayer::new(tls.clone().with_alpn_http_2()),
            )
                .into_layer(h2),
        ),
    );
    let tls = tls.with_alpn([b"h3".as_slice().into()].into_iter().collect());
    let mut config = ServerConfig::try_from_rama_tls(&tls, TlsOptions::default())?;
    config.set_transport_config(transport()?);
    let mut ec = EndpointConfig::try_with_rand_key()?
        .with_cid_generator(Arc::new(move || Box::new(issuer.clone())));
    ec.max_udp_payload_size(datagram::MAX_INNER_UDP_PAYLOAD as u16)?;
    let socket = UdpSocketConfig::new()
        .with_receive_gro(false)
        .wrap_tokio(socket)?;
    // Endpoint::serve stops the transport after HTTP/3 has finished its work.
    let ep = Endpoint::build(WeakScope::detached())
        .with_config(ec)
        .with_server_config(config)
        .with_datagram_socket(datagram::ProxyDatagramSocket::new(
            socket,
            edge.into(),
            public.into(),
            datagram::ReplyMode::Paired,
        ))?;
    let status = ep.clone();
    root.spawn_task(
        readiness.serve(HttpServer::auto(root.clone_weak()).service(service_fn(
            move |req: Request| {
                let ready = !status.is_closed() && req.uri().path().is_some_and(|p| p == "/ready");
                async move {
                    Ok::<_, Infallible>(if ready {
                        StatusCode::NO_CONTENT
                    } else {
                        StatusCode::SERVICE_UNAVAILABLE
                    })
                }
            },
        ))),
    );
    Ok((
        Backend {
            id,
            target,
            capabilities: vec![TransportProtocol::Tcp, TransportProtocol::Udp],
        },
        ep,
    ))
}
