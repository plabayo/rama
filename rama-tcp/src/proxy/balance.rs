use crate::{TcpStream, client::service::TcpConnector};
use rama_core::io::Io;
use rama_core::{
    Layer, Service,
    error::{BoxError, BoxErrorExt as _},
    extensions::ExtensionsRef,
    graceful::WeakScope,
    io::Bridge,
    layer::timeout::Timeout,
};
use rama_net::{proxy::backend::BackendMetrics, stream::layer::ThrottledIo};

use rama_net::{
    address::SocketAddress,
    client::{ConnectRequest, ConnectorService, ConnectorTarget},
    proxy::{
        IoForwardService,
        backend::{Assignment, BackendPool, BalancePolicy, ProbePolicy},
    },
    stream::{Socket as _, layer::OutgoingThrottleLayer},
    transport::TransportProtocol::Tcp,
};
use std::{sync::Arc, time::Duration};

/// Native TCP forwarding over a shared readiness-aware pool. The caller owns
/// the probe schedule and can drain or replace members through the pool.
pub struct TcpBalancer {
    pool: Arc<BackendPool<SocketAddress>>,
    policy: BalancePolicy,
    affinity_key: [u8; 16],
    connect_timeout: Duration,
    throttle: Option<OutgoingThrottleLayer>,
    passive: bool,
    #[cfg(feature = "haproxy")]
    proxy_protocol: bool,
}

impl TcpBalancer {
    pub(super) fn weak_pool(&self) -> std::sync::Weak<BackendPool<SocketAddress>> {
        Arc::downgrade(&self.pool)
    }

    pub fn new(pool: Arc<BackendPool<SocketAddress>>) -> Self {
        Self {
            pool,
            affinity_key: rand::random(),
            policy: BalancePolicy::default(),
            connect_timeout: Duration::from_secs(3),
            throttle: None,
            passive: false,
            #[cfg(feature = "haproxy")]
            proxy_protocol: false,
        }
    }

    rama_utils::macros::generate_set_and_with! {
        /// Use a stable key to preserve client IP affinity across process restarts.
        pub fn affinity_key(mut self, key: [u8; 16]) -> Self {
            self.affinity_key = key;
            self
        }
    }

    rama_utils::macros::generate_set_and_with! {
        /// Choose once per accepted TCP connection. An established stream is never replayed.
        pub fn balance_policy(mut self, policy: BalancePolicy) -> Self {
            self.policy = policy;
            self
        }
    }

    rama_utils::macros::generate_set_and_with! {
        /// Bound each attempt to open a backend TCP connection.
        pub fn connect_timeout(mut self, timeout: Duration) -> Self {
            self.connect_timeout = timeout;
            self
        }
    }

    rama_utils::macros::generate_set_and_with! {
        /// Pace connections to backends. Reads are downloads and writes are uploads.
        /// Readiness probes use separate, unrestricted connections.
        pub fn throttle(mut self, layer: OutgoingThrottleLayer) -> Self {
            self.throttle = Some(layer);
            self
        }
    }

    /// The backend pacing policy, also used by an HTTP client built over this pool.
    pub fn throttle(&self) -> Option<&OutgoingThrottleLayer> {
        self.throttle.as_ref()
    }

    #[cfg(feature = "haproxy")]
    rama_utils::macros::generate_set_and_with! {
        /// Send the accepted socket's original addresses to a trusted upstream.
        pub fn proxy_protocol_v2(mut self, enabled: bool) -> Self {
            self.proxy_protocol = enabled;
            self
        }
    }

    /// For a fixed inventory, admit all targets or periodically check TCP
    /// connectivity. The initial checks finish before this returns.
    pub async fn fixed(
        addresses: impl IntoIterator<Item = SocketAddress>,
        probe: Option<Duration>,
        scope: WeakScope,
    ) -> Result<Self, BoxError> {
        Self::fixed_tcp(addresses, probe, ProbePolicy::default(), scope).await
    }

    /// Probe TCP connectivity with custom thresholds.
    pub async fn fixed_tcp(
        addresses: impl IntoIterator<Item = SocketAddress>,
        probe: Option<Duration>,
        policy: ProbePolicy,
        scope: WeakScope,
    ) -> Result<Self, BoxError> {
        let check = move |addr: SocketAddress| async move {
            probe.is_none()
                || tokio::net::TcpStream::connect(std::net::SocketAddr::from(addr))
                    .await
                    .is_ok()
        };
        Self::fixed_with_policy(addresses, probe, policy, scope, check).await
    }

    /// Check application readiness concurrently before admission and on each
    /// interval. Without an interval only the initial check runs.
    pub async fn fixed_with_probe<F, Fut>(
        addresses: impl IntoIterator<Item = SocketAddress>,
        probe: Option<Duration>,
        scope: WeakScope,
        check: F,
    ) -> Result<Self, BoxError>
    where
        F: Fn(SocketAddress) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = bool> + Send,
    {
        Self::fixed_with_policy(addresses, probe, ProbePolicy::default(), scope, check).await
    }

    /// Configure the health thresholds and timeout independently of the probe schedule.
    pub async fn fixed_with_policy<F, Fut>(
        addresses: impl IntoIterator<Item = SocketAddress>,
        probe: Option<Duration>,
        policy: ProbePolicy,
        scope: WeakScope,
        check: F,
    ) -> Result<Self, BoxError>
    where
        F: Fn(SocketAddress) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = bool> + Send,
    {
        let pool = BackendPool::fixed(Tcp, addresses, probe, policy, scope, check).await?;
        let mut balancer = Self::new(pool);
        balancer.passive = probe.is_some();
        Ok(balancer)
    }

    /// Select a backend for a new flow. Keep the returned lease until the
    /// stream or response body is finished.
    pub fn assign(&self, client: Option<std::net::IpAddr>) -> Option<Assignment<SocketAddress>> {
        self.policy
            .select(&self.pool, Tcp, client, self.affinity_key)
    }

    /// Snapshot of TCP assignments and availability, including HTTP exchanges.
    pub fn metrics(&self) -> Vec<BackendMetrics<SocketAddress>> {
        self.pool.metrics(Tcp)
    }

    /// Withdraw a backend only when active checks can readmit it.
    pub fn report_failure(&self, flow: &Assignment<SocketAddress>) {
        flow.record_failure();
        if self.passive {
            self.pool.report_failure(flow, Tcp);
        }
    }
}

impl Service<ThrottledIo<TcpStream>> for TcpBalancer {
    type Output = ();

    type Error = BoxError;

    async fn serve(&self, stream: ThrottledIo<TcpStream>) -> Result<(), BoxError> {
        let client = stream.get_ref();
        let addresses = Some((client.peer_addr()?, Some(client.local_addr()?)));
        self.forward(stream, addresses).await
    }
}

impl Service<TcpStream> for TcpBalancer {
    type Output = ();

    type Error = BoxError;

    async fn serve(&self, client: TcpStream) -> Result<(), BoxError> {
        let mut addresses = None;
        #[cfg(feature = "haproxy")]
        if self.proxy_protocol {
            addresses = Some((client.peer_addr()?, Some(client.local_addr()?)));
        }
        if addresses.is_none() && self.policy.requires_client_ip() {
            addresses = Some((client.peer_addr()?, None));
        }
        self.forward(client, addresses).await
    }
}

impl TcpBalancer {
    /// Forward an accepted stream, including a stream prefixed with bytes
    /// already consumed for dispatch. Addresses are the original peer and local socket.
    pub async fn forward<I>(
        &self,
        client: I,
        addresses: Option<(SocketAddress, Option<SocketAddress>)>,
    ) -> Result<(), BoxError>
    where
        I: Io + ExtensionsRef + Unpin,
    {
        let peer = addresses.map(|(peer, _)| peer.ip_addr());
        let connector = TcpConnector::new();

        macro_rules! relay {
            ($connector:expr) => {{
                let connector = Timeout::new($connector, self.connect_timeout);
                // Only retry a failed dial. After connecting, no bytes may be replayed.
                let mut retry = self.passive;
                loop {
                    let flow = self.assign(peer)
                        .ok_or_else(|| BoxError::from_static_str("no healthy TCP backend"))?;
                    let target = ConnectorTarget::Socket(flow.target);
                    let extensions = client.extensions().fork();
                    let authority = target.as_authority().into_owned();
                    extensions.insert(target);
                    let request = ConnectRequest::new_with_extensions(authority, extensions);
                    let result = tokio::select! {
                        () = flow.forced() => return Err(BoxError::from_static_str("backend forcibly drained")),
                        result = connector.connect(request) => result,
                    };
                    let connection = match result {
                        Ok(connected) => connected.conn,
                        Err(err) => {
                            self.report_failure(&flow);
                            if retry {
                                retry = false;
                                continue;
                            }
                            return Err(err.into());
                        }
                    };
                    let forward = IoForwardService::new(flow.scope());
                    return tokio::select! {
                        () = flow.forced() => Err(BoxError::from_static_str("backend forcibly drained")),
                        result = forward.serve(Bridge::io(client, connection)) => {
                            result?;
                            Ok(())
                        }
                    };
                }
            }};
        }

        #[cfg(feature = "haproxy")]
        if self.proxy_protocol {
            let Some((peer, Some(local))) = addresses else {
                return Err(BoxError::from_static_str(
                    "PROXY protocol requires socket addresses",
                ));
            };
            let connector = rama_haproxy::client::HaProxyLayer::tcp()
                .with_original_addresses(peer, local)
                .into_layer(connector);
            if let Some(layer) = &self.throttle {
                relay!(layer.layer(connector));
            }
            relay!(connector);
        }

        if let Some(layer) = &self.throttle {
            relay!(layer.layer(connector));
        }
        relay!(connector)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rama_core::graceful::{Cause, Scope};

    #[cfg(feature = "haproxy")]
    use tokio::net::TcpListener;
    use tokio::time::timeout;

    #[tokio::test]
    async fn fixed_pool_probes_recover_and_stop_with_scope() {
        let scope = Scope::new();
        // Reserve the address without listening until after the initial probe.
        let socket = tokio::net::TcpSocket::new_v4().unwrap();
        socket.bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let addr = socket.local_addr().unwrap();
        let svc = TcpBalancer::fixed(
            vec![addr.into()],
            Some(Duration::from_millis(25)),
            scope.clone_weak(),
        )
        .await
        .unwrap();
        assert!(svc.pool.select(Tcp).is_none());
        let listener = socket.listen(8).unwrap();
        timeout(Duration::from_secs(5), async {
            while svc.pool.select(Tcp).is_none() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();
        drop(listener);
        timeout(Duration::from_secs(5), async {
            while svc.pool.select(Tcp).is_some() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();
        scope.cancel(Cause::Owner);
        scope.join().await.unwrap();
    }

    #[tokio::test]
    #[cfg(feature = "haproxy")]
    async fn proxy_header_precedes_stream_and_preserves_endpoints() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        timeout(Duration::from_secs(5), async {
            let backend = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let ingress = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let svc = TcpBalancer::fixed(
                [backend.local_addr().unwrap().into()],
                None,
                WeakScope::detached(),
            )
            .await
            .unwrap()
            .with_balance_policy(BalancePolicy::least_connections())
            .with_proxy_protocol_v2(true);
            let mut client = tokio::net::TcpStream::connect(ingress.local_addr().unwrap())
                .await
                .unwrap();
            let (stream, source) = ingress.accept().await.unwrap();
            let forward = tokio::spawn(async move { svc.serve(TcpStream::new(stream)).await });
            client.write_all(b"ping").await.unwrap();
            let (mut peer, _) = backend.accept().await.unwrap();
            let mut bytes = [0; 32];
            peer.read_exact(&mut bytes).await.unwrap();
            assert_eq!(&bytes[..16], b"\r\n\r\n\0\r\nQUIT\n\x21\x11\x00\x0c");
            assert_eq!(&bytes[16..24], &[127, 0, 0, 1, 127, 0, 0, 1]);
            assert_eq!(&bytes[24..26], &source.port().to_be_bytes());
            assert_eq!(
                &bytes[26..28],
                &ingress.local_addr().unwrap().port().to_be_bytes()
            );
            assert_eq!(&bytes[28..], b"ping");
            drop(peer);
            drop(client);
            forward.await.unwrap().unwrap();
        })
        .await
        .unwrap();
    }
}
