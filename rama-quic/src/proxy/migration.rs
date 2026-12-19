//! Optional policy supervision for independent ingress and egress QUIC paths.
//!
//! Validated QUIC address changes and trusted platform network snapshots are separate inputs.
//! A policy chooses whether either leg needs a replacement transport. The layer adds no
//! packet queue or per-packet callback; it runs only on these control-plane notifications.

use crate::{Connection, LocalMigrationCapability};
use parking_lot::Mutex;
use rama_core::{
    Layer, Service,
    error::{BoxError, BoxErrorExt as _},
    futures::maybe,
    graceful::WeakScope,
    io::{Bridge, QuicIo},
    service::BoxService,
};
use rama_net::{
    address::SocketAddress,
    availability::{NetworkChanges, NetworkState, prepare_network_change},
    client::{ConnectRequest, ConnectorService},
};
use rama_quic_proto::VarInt;
use rama_udp::{DatagramSocket, proxy::DatagramReplacementConnector};
use rama_utils::{guard::DropGuard, reactive::Changed};
use std::{fmt, io, sync::Arc, time::Duration};
use tokio::sync::watch;

/// Which independently terminated side a policy is considering.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QuicMigrationSide {
    Ingress,
    Egress,
}

/// Latest trusted platform state of both sides, independent of QUIC's authenticated path
/// validation. A side without a subscribed source stays [`NetworkState::default`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct QuicNetworkSnapshot {
    pub ingress: NetworkState,
    pub egress: NetworkState,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QuicMigrationTrigger {
    Initial,
    /// The native connection has authenticated the packet and validated its new path.
    ValidatedPath(QuicMigrationSide),
    NetworkChanged,
}

/// Current connection handles and latest trusted network state for policy evaluation.
#[derive(Debug, Clone)]
pub struct QuicMigrationInput {
    pub trigger: QuicMigrationTrigger,
    pub ingress: Connection,
    pub egress: Connection,
    pub network: QuicNetworkSnapshot,
}

/// An owned, prepared transport. No application bytes are copied or replayed by replacement.
/// Preparing it does not change a connection; the supervisor applies the latest decision.
pub struct QuicTransportReplacement {
    local: SocketAddress,
    apply: Box<dyn FnOnce(&Connection) -> io::Result<()> + Send>,
    on_applied: Option<Box<dyn FnOnce() + Send>>,
}

impl fmt::Debug for QuicTransportReplacement {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("QuicTransportReplacement")
            .field("local", &self.local)
            .finish_non_exhaustive()
    }
}

impl QuicTransportReplacement {
    pub fn new(socket: impl DatagramSocket) -> io::Result<Self> {
        Ok(Self {
            local: socket.local_addr()?,
            apply: Box::new(move |connection| connection.rebind_datagram_socket(socket)),
            on_applied: None,
        })
    }

    rama_utils::macros::generate_set_and_with! {
        /// Observe successful transport registration, including deferred adoption.
        /// This is not confirmation of peer path validation. Cancellation or a rejected
        /// replacement drops the callback without running it. The callback must not block.
        pub fn on_applied(mut self, callback: impl FnOnce() + Send + 'static) -> Self {
            self.on_applied = Some(Box::new(callback));
            self
        }
    }

    fn apply(self, connection: &Connection) -> Result<(), BoxError> {
        match connection.local_migration_capability(self.local) {
            LocalMigrationCapability::SameAddress
            | LocalMigrationCapability::Ready
            | LocalMigrationCapability::Deferred => {
                (self.apply)(connection)?;
                if let Some(on_applied) = self.on_applied {
                    on_applied();
                }
                Ok(())
            }
            LocalMigrationCapability::Prohibited => Err(BoxError::from_static_str(
                "QUIC role or peer prohibits the requested local address change",
            )),
            LocalMigrationCapability::Closed => Err(BoxError::from_static_str(
                "QUIC migration connection closed",
            )),
        }
    }
}

#[derive(Debug, Default)]
pub enum QuicPathAction {
    #[default]
    Keep,
    /// Same socket, but the physical network changed: reset RTT/congestion/MTU estimates.
    Refresh,
    /// Register a new transport. Adoption may be deferred by native QUIC constraints.
    Replace(QuicTransportReplacement),
}

impl QuicPathAction {
    fn apply(self, connection: &Connection) -> Result<(), BoxError> {
        match self {
            Self::Keep => Ok(()),
            Self::Refresh => {
                connection.path_changed();
                Ok(())
            }
            Self::Replace(transport) => transport.apply(connection),
        }
    }
}

/// Decisions are independent. Keeping ingress while replacing egress is an ordinary case.
/// A transparent ingress backed by QuicMitmIngress accepts Keep or Refresh. Replace is
/// refused: platform paths must join its existing aggregate through the ingress router.
#[derive(Debug, Default)]
pub struct QuicMigrationDecision {
    pub ingress: QuicPathAction,
    pub egress: QuicPathAction,
}

/// What to do when policy evaluation, its deadline or transport replacement fails.
#[derive(Debug, Clone, Copy)]
pub enum QuicMigrationFailureAction {
    /// Keep existing transports and reconsider on the next observation.
    Keep,
    /// Close both legs, for policies where retaining the old path is forbidden.
    Close,
}

#[derive(Debug, Clone)]
pub struct QuicMigrationConfig {
    /// Owns the optional control-plane task; aborting the scope stops the relay.
    pub scope: WeakScope,
    pub decision_timeout: Duration,
    pub failure_action: QuicMigrationFailureAction,
    /// Code for Close on failure, or cancellation of the serving future.
    pub failure_code: VarInt,
}

/// Supervise an established QUIC relay with a normal Rama policy service.
///
/// The policy may prepare transports using native sockets, NE/WFP adapters, tunnels or any
/// other DatagramSocket factory. It must preserve the deployment's egress routing policy.
/// Newer notifications cancel an unfinished decision; prepared transports are dropped.
/// Independent connections must have dedicated endpoints for transport replacement.
#[derive(Debug, Clone)]
pub struct QuicMigrationLayer {
    policy: BoxService<QuicMigrationInput, QuicMigrationDecision, BoxError>,
    ingress_network: Option<NetworkChanges>,
    egress_network: Option<NetworkChanges>,
    decision_gate: Option<Arc<tokio::sync::Semaphore>>,
    config: QuicMigrationConfig,
}

impl QuicMigrationLayer {
    pub fn new<P>(policy: P, config: QuicMigrationConfig) -> Self
    where
        P: Service<QuicMigrationInput, Output = QuicMigrationDecision, Error = BoxError>,
    {
        Self {
            policy: BoxService::new(policy),
            ingress_network: None,
            egress_network: None,
            decision_gate: None,
            config,
        }
    }

    rama_utils::macros::generate_set_and_with! {
        /// Bound concurrent policy preparations across connections sharing this gate.
        /// Waiting does not consume the decision timeout. New observations and connection
        /// closure cancel the wait; the permit is released after applying the decision.
        /// This does not bound native QUIC path validations or add packet-path work.
        pub fn decision_gate(mut self, gate: Arc<tokio::sync::Semaphore>) -> Self {
            self.decision_gate = Some(gate);
            self
        }
    }

    rama_utils::macros::generate_set_and_with! {
        /// Subscribe to trusted platform network changes of the ingress side, in addition to
        /// native path changes. Publish observations, never unauthenticated packet claims.
        pub fn ingress_network_changes(mut self, changes: NetworkChanges) -> Self {
            self.ingress_network = Some(changes);
            self
        }
    }

    rama_utils::macros::generate_set_and_with! {
        /// Subscribe to trusted platform network changes of the egress side, in addition to
        /// native path changes. Publish observations, never unauthenticated packet claims.
        pub fn egress_network_changes(mut self, changes: NetworkChanges) -> Self {
            self.egress_network = Some(changes);
            self
        }
    }

    fn network_snapshot(&self) -> QuicNetworkSnapshot {
        QuicNetworkSnapshot {
            ingress: self
                .ingress_network
                .as_ref()
                .map(NetworkChanges::state)
                .unwrap_or_default(),
            egress: self
                .egress_network
                .as_ref()
                .map(NetworkChanges::state)
                .unwrap_or_default(),
        }
    }

    async fn supervise(&self, ingress: &Connection, egress: &Connection) -> Result<(), BoxError> {
        let mut ingress_changes = ingress.path_watch();
        let mut egress_changes = egress.path_watch();
        let mut network = NetworkWatch {
            ingress: self.ingress_network.as_ref().map(NetworkChanges::subscribe),
            egress: self.egress_network.as_ref().map(NetworkChanges::subscribe),
        };
        let mut trigger = QuicMigrationTrigger::Initial;
        loop {
            let input = QuicMigrationInput {
                trigger,
                ingress: ingress.clone(),
                egress: egress.clone(),
                network: self.network_snapshot(),
            };
            // Admission precedes the deadline: queued work retains its preparation budget.
            // The whole operation remains cancellable on closure or a newer observation.
            let prepare_and_apply = prepare_network_change(
                self.decision_gate.as_deref(),
                self.config.decision_timeout,
                || self.policy.serve(input),
                |decision| {
                    decision.ingress.apply(ingress)?;
                    decision.egress.apply(egress)
                },
            );
            // Prefer a newer observation over an already-ready stale decision.
            let result = tokio::select! {
                biased;
                next = next_trigger(&mut ingress_changes, &mut egress_changes, &mut network, ingress, egress) => {
                    let Some(next) = next else { return Ok(()); };
                    trigger = next; continue;
                }
                result = prepare_and_apply => result,
            };
            if let Err(error) = result {
                match self.config.failure_action {
                    QuicMigrationFailureAction::Close => return Err(error),
                    QuicMigrationFailureAction::Keep => {
                        rama_core::telemetry::tracing::debug!(%error, "retaining QUIC paths after migration policy failure");
                    }
                }
            }
            let Some(next) = next_trigger(
                &mut ingress_changes,
                &mut egress_changes,
                &mut network,
                ingress,
                egress,
            )
            .await
            else {
                return Ok(());
            };
            trigger = next;
        }
    }
}

struct NetworkWatch {
    ingress: Option<watch::Receiver<NetworkState>>,
    egress: Option<watch::Receiver<NetworkState>>,
}

async fn next_trigger(
    ingress_changes: &mut Changed<usize>,
    egress_changes: &mut Changed<usize>,
    network: &mut NetworkWatch,
    ingress: &Connection,
    egress: &Connection,
) -> Option<QuicMigrationTrigger> {
    tokio::select! {
        change = ingress_changes.changed() => change.map(|_| QuicMigrationTrigger::ValidatedPath(QuicMigrationSide::Ingress)),
        change = egress_changes.changed() => change.map(|_| QuicMigrationTrigger::ValidatedPath(QuicMigrationSide::Egress)),
        _closed = maybe(network.ingress.as_mut().map(watch::Receiver::changed)) => Some(QuicMigrationTrigger::NetworkChanged),
        _closed = maybe(network.egress.as_mut().map(watch::Receiver::changed)) => Some(QuicMigrationTrigger::NetworkChanged),
        _closed = ingress.closed() => None,
        _closed = egress.closed() => None,
    }
}

impl<S> Layer<S> for QuicMigrationLayer {
    type Service = QuicMigrationService<S>;

    fn layer(&self, inner: S) -> Self::Service {
        QuicMigrationService {
            inner,
            layer: self.clone(),
        }
    }

    fn into_layer(self, inner: S) -> Self::Service {
        QuicMigrationService { inner, layer: self }
    }
}

#[derive(Debug, Clone)]
pub struct QuicMigrationService<S> {
    inner: S,
    layer: QuicMigrationLayer,
}

impl<S> Service<Bridge<QuicIo<Connection>, QuicIo<Connection<crate::ClientPath>>>>
    for QuicMigrationService<S>
where
    S: Service<Bridge<QuicIo<Connection>, QuicIo<Connection>>, Error: Into<BoxError>>,
{
    type Output = S::Output;
    type Error = BoxError;

    async fn serve(
        &self,
        input: Bridge<QuicIo<Connection>, QuicIo<Connection<crate::ClientPath>>>,
    ) -> Result<Self::Output, BoxError> {
        let egress = input.egress.try_map_inner(|conn| {
            conn.into_network().map_err(|_association| {
                BoxError::from_static_str("QUIC path migration requires a network egress")
            })
        })?;
        self.serve(Bridge {
            ingress: input.ingress,
            egress,
        })
        .await
    }
}

impl<S> Service<Bridge<QuicIo<Connection>, QuicIo<Connection>>> for QuicMigrationService<S>
where
    S: Service<Bridge<QuicIo<Connection>, QuicIo<Connection>>, Error: Into<BoxError>>,
{
    type Output = S::Output;
    type Error = BoxError;

    async fn serve(
        &self,
        input: Bridge<QuicIo<Connection>, QuicIo<Connection>>,
    ) -> Result<Self::Output, BoxError> {
        let ingress = input.ingress.clone();
        let egress = input.egress.clone();
        let mut close = DropGuard::new(|| {
            ingress.close(
                self.layer.config.failure_code,
                b"QUIC migration policy ended",
            );
            egress.close(
                self.layer.config.failure_code,
                b"QUIC migration policy ended",
            );
        });
        let scope = self
            .layer
            .config
            .scope
            .try_hold()
            .map_err(|_closed| BoxError::from_static_str("QUIC migration scope closed"))?;
        let layer = self.layer.clone();
        let watched_ingress = ingress.clone();
        let watched_egress = egress.clone();
        // Give control-plane watches their own waker: packet-driven relay polls must not
        // repeatedly consult path watches or network state when no migration occurs.
        let mut monitor = scope.into_spawn_task(async move {
            layer.supervise(&watched_ingress, &watched_egress).await
        });
        let abort = monitor.abort_handle();
        let _stop_monitor = DropGuard::new(move || abort.abort());
        let inner = self.inner.serve(input);
        tokio::pin!(inner);
        let result = tokio::select! {
            result = &mut inner => result.map_err(Into::into),
            result = &mut monitor => {
                result?.ok_or_else(|| BoxError::from_static_str("QUIC migration scope aborted"))??;
                inner.await.map_err(Into::into)
            }
        };
        if result.is_ok() {
            close.disarm();
        }
        result
    }
}

/// Common egress-only policy: ask a factory initially, and when a trusted network update or validated
/// ingress move requires another transport. The factory returns None to retain the old one.
/// Its own egress move does not recursively trigger another replacement.
#[derive(Debug, Clone)]
pub struct QuicEgressMigration<F> {
    factory: F,
    connected_revision: Option<Arc<Mutex<Option<u64>>>>,
}

impl<F> QuicEgressMigration<F> {
    pub fn new(factory: F) -> Self {
        Self {
            factory,
            connected_revision: None,
        }
    }
}

impl<C> QuicEgressMigration<QuicEgressConnector<C>> {
    /// Replace egress through `connector` and the `request` of the original egress.
    ///
    /// The configuration of `connector` applies to every replacement and each attempt forks
    /// the request's extensions. Serves one connection: it tracks the routing revision its
    /// egress was connected under.
    pub fn from_connector(connector: C, request: ConnectRequest) -> Self {
        Self {
            factory: QuicEgressConnector {
                connector: DatagramReplacementConnector::new(connector, request),
            },
            connected_revision: Some(Arc::new(Mutex::new(None))),
        }
    }

    rama_utils::macros::generate_set_and_with! {
        /// The egress routing revision the original egress was connected under.
        ///
        /// The initial evaluation replaces the egress when the observed revision differs.
        /// Without it, the first observed revision is assumed to be the connected one.
        pub fn connected_revision(mut self, revision: u64) -> Self {
            let connected = self.connected_revision.get_or_insert_with(Default::default);
            *connected.lock() = Some(revision);
            self
        }
    }
}

/// Replacement factory of [`QuicEgressMigration::from_connector`].
///
/// The policy connects a replacement when the egress side is [`NetworkAvailability::Available`]
/// on a revision it has yet to apply. Path notifications can resume interrupted preparation.
/// [`NetworkAvailability::Unknown`] and [`NetworkAvailability::Unavailable`] keep the current egress.
///
/// [`NetworkAvailability::Available`]: rama_net::availability::NetworkAvailability::Available
/// [`NetworkAvailability::Unknown`]: rama_net::availability::NetworkAvailability::Unknown
/// [`NetworkAvailability::Unavailable`]: rama_net::availability::NetworkAvailability::Unavailable
#[derive(Debug, Clone)]
pub struct QuicEgressConnector<C> {
    connector: DatagramReplacementConnector<C>,
}

impl<C> Service<QuicMigrationInput> for QuicEgressConnector<C>
where
    C: ConnectorService<ConnectRequest, Connection: DatagramSocket>,
{
    type Output = Option<C::Connection>;
    type Error = BoxError;

    async fn serve(&self, _: QuicMigrationInput) -> Result<Self::Output, BoxError> {
        self.connector.serve(()).await.map(Some)
    }
}

impl<F, Socket> Service<QuicMigrationInput> for QuicEgressMigration<F>
where
    F: Service<QuicMigrationInput, Output = Option<Socket>, Error: Into<BoxError>>,
    Socket: DatagramSocket,
{
    type Output = QuicMigrationDecision;
    type Error = BoxError;

    async fn serve(&self, input: QuicMigrationInput) -> Result<Self::Output, BoxError> {
        let state = input.network.egress;
        if let Some(connected) = &self.connected_revision {
            let mut revision = connected.lock();
            if *revision.get_or_insert(state.revision) == state.revision
                || !state.availability.is_available()
            {
                return Ok(QuicMigrationDecision::default());
            }
        } else if matches!(
            input.trigger,
            QuicMigrationTrigger::ValidatedPath(QuicMigrationSide::Egress)
        ) {
            return Ok(QuicMigrationDecision::default());
        }
        let egress = match self.factory.serve(input).await.map_err(Into::into)? {
            Some(socket) => {
                let mut replacement = QuicTransportReplacement::new(socket)?;
                if let Some(connected) = &self.connected_revision {
                    let connected = connected.clone();
                    replacement.set_on_applied(move || *connected.lock() = Some(state.revision));
                }
                QuicPathAction::Replace(replacement)
            }
            None => QuicPathAction::Keep,
        };
        Ok(QuicMigrationDecision {
            ingress: QuicPathAction::Keep,
            egress,
        })
    }
}

#[cfg(all(test, feature = "boring"))]
mod tests {
    use super::*;
    use crate::{Endpoint, test_helpers};
    use rama_core::service::service_fn;
    use rama_net::availability::NetworkAvailability;
    use rama_udp::proxy::UdpConnector;
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };
    use tokio::time::timeout;

    #[expect(clippy::unwrap_used, reason = "test fixture construction")]
    async fn pair() -> (Endpoint, Endpoint, Connection, Connection) {
        let identity = test_helpers::identity();
        let server_tls = rama_tls::server::TlsServerConfig::new()
            .with_alpn([b"migration-test".as_slice().into()].into_iter().collect())
            .with_server_auth(identity.clone());
        let client_tls = rama_tls::client::TlsClientConfig::new()
            .with_alpn([b"migration-test".as_slice().into()].into_iter().collect())
            .try_with_server_trust_anchors([identity.cert_chain.last().unwrap().clone()])
            .unwrap();
        let server_config =
            crate::ServerConfig::try_from_rama_tls(&server_tls, crate::tls::TlsOptions::default())
                .unwrap();
        let client_config =
            crate::ClientConfig::try_from_rama_tls(&client_tls, crate::tls::TlsOptions::default())
                .unwrap();
        // The stress test keeps four sockets per flow alive. Requesting the
        // production 7 MiB floor in each direction can exhaust Winsock buffers
        // before any migration begins. These loopback exchanges are tiny.
        let server = Endpoint::build(WeakScope::detached())
            .with_server_config(server_config)
            .bind_address_with_socket_config(
                SocketAddress::local_ipv4(0),
                rama_udp::UdpSocketConfig::default(),
            )
            .await
            .unwrap();
        let client = Endpoint::build(WeakScope::detached())
            .bind_address_with_socket_config(
                SocketAddress::local_ipv4(0),
                rama_udp::UdpSocketConfig::default(),
            )
            .await
            .unwrap();
        let connecting = client
            .connect_with(client_config, server.local_addr().unwrap(), "localhost")
            .unwrap();
        let (client_connection, server_connection) =
            tokio::join!(connecting, async { server.accept().await.unwrap().await });
        (
            client,
            server,
            client_connection.unwrap(),
            server_connection.unwrap(),
        )
    }

    #[test]
    fn network_snapshot_reports_each_side_from_its_own_source() {
        let ingress = NetworkChanges::new();
        let egress = NetworkChanges::new();
        let layer = QuicMigrationLayer::new(
            service_fn(|_: QuicMigrationInput| async {
                Ok::<_, BoxError>(QuicMigrationDecision::default())
            }),
            QuicMigrationConfig {
                scope: WeakScope::detached(),
                decision_timeout: Duration::from_secs(1),
                failure_action: QuicMigrationFailureAction::Keep,
                failure_code: VarInt::from_u32(1),
            },
        )
        .with_ingress_network_changes(ingress.clone())
        .with_egress_network_changes(egress.clone());
        ingress.advance(NetworkAvailability::Unavailable);
        egress.update(NetworkState {
            revision: 9,
            availability: NetworkAvailability::Available,
        });
        let latest = layer.network_snapshot();
        assert_eq!(latest.ingress, ingress.state());
        assert_eq!(latest.egress.revision, 9);
        assert_eq!(
            latest.ingress.availability,
            NetworkAvailability::Unavailable
        );
        assert_eq!(latest.egress.availability, NetworkAvailability::Available);
    }

    #[tokio::test]
    async fn connector_migration_replaces_egress_once_per_available_revision() {
        let (client_endpoint, server_endpoint, client, server) = pair().await;
        let request = ConnectRequest::new(SocketAddress::from(client.remote_address()).into());
        let input = |trigger, revision, availability| QuicMigrationInput {
            trigger,
            ingress: server.clone(),
            egress: client.clone(),
            network: QuicNetworkSnapshot {
                ingress: NetworkState::default(),
                egress: NetworkState {
                    revision,
                    availability,
                },
            },
        };
        let replaces = |decision: QuicMigrationDecision| {
            assert!(matches!(decision.ingress, QuicPathAction::Keep));
            matches!(decision.egress, QuicPathAction::Replace(_))
        };
        let available = NetworkAvailability::Available;

        let policy = QuicEgressMigration::from_connector(UdpConnector::new(), request.clone());
        for (trigger, revision, availability) in [
            (QuicMigrationTrigger::Initial, 1, available),
            (QuicMigrationTrigger::NetworkChanged, 1, available),
            (
                QuicMigrationTrigger::NetworkChanged,
                2,
                NetworkAvailability::Unknown,
            ),
            (
                QuicMigrationTrigger::NetworkChanged,
                2,
                NetworkAvailability::Unavailable,
            ),
        ] {
            let decision = policy
                .serve(input(trigger, revision, availability))
                .await
                .unwrap();
            assert!(
                !replaces(decision),
                "{trigger:?} {revision} {availability:?}"
            );
        }

        // Reject the prepared transport on a server connection. Both kinds of path
        // observation must revisit the unapplied network change, even if one interrupted preparation.
        let decision = policy
            .serve(input(QuicMigrationTrigger::NetworkChanged, 2, available))
            .await
            .unwrap();
        decision.egress.apply(&server).unwrap_err();
        for side in [QuicMigrationSide::Ingress, QuicMigrationSide::Egress] {
            let decision = policy
                .serve(input(
                    QuicMigrationTrigger::ValidatedPath(side),
                    2,
                    available,
                ))
                .await
                .unwrap();
            assert!(replaces(decision));
        }
        let decision = policy
            .serve(input(QuicMigrationTrigger::NetworkChanged, 2, available))
            .await
            .unwrap();
        decision.egress.apply(&client).unwrap();
        let decision = policy
            .serve(input(QuicMigrationTrigger::NetworkChanged, 2, available))
            .await
            .unwrap();
        assert!(!replaces(decision));
        let policy = QuicEgressMigration::from_connector(UdpConnector::new(), request)
            .with_connected_revision(1);
        let decision = policy
            .serve(input(QuicMigrationTrigger::Initial, 2, available))
            .await
            .unwrap();
        assert!(
            replaces(decision),
            "routing changed before supervision started"
        );

        client.close(VarInt::from_u32(0), b"done");
        server.close(VarInt::from_u32(0), b"done");
        client_endpoint.shutdown_now().await;
        server_endpoint.shutdown_now().await;
    }

    #[tokio::test]
    async fn egress_network_move_preserves_ingress_and_existing_stream_relay() {
        timeout(Duration::from_secs(15), async {
            let (client_endpoint, ingress_endpoint, client, ingress) = pair().await;
            let (egress_endpoint, origin_endpoint, egress, origin) = pair().await;
            let ingress_peer = ingress.remote_address();
            let original_egress_peer = origin.remote_address();
            let changes = NetworkChanges::new();
            let calls = Arc::new(AtomicUsize::new(0));
            let count = calls.clone();
            let policy = QuicEgressMigration::new(service_fn(move |input: QuicMigrationInput| {
                let count = count.clone();
                async move {
                    if input.trigger != QuicMigrationTrigger::NetworkChanged {
                        return Ok::<_, BoxError>(None);
                    }
                    count.fetch_add(1, Ordering::Relaxed);
                    Ok(Some(
                        rama_udp::UdpPacketSocket::bind(SocketAddress::local_ipv4(0)).await?,
                    ))
                }
            }));
            let service = QuicMigrationLayer::new(
                policy,
                QuicMigrationConfig {
                    scope: WeakScope::detached(),
                    decision_timeout: Duration::from_secs(2),
                    failure_action: QuicMigrationFailureAction::Close,
                    failure_code: VarInt::from_u32(1),
                },
            )
            .with_egress_network_changes(changes.clone())
            .into_layer(super::super::QuicRelay::new(VarInt::from_u32(1)).with_datagrams(true));
            let observed_ingress = ingress.clone();
            let relay =
                tokio::spawn(async move { service.serve(Bridge::quic(ingress, egress)).await });
            let observed_origin = origin.clone();
            let echo = tokio::spawn(async move {
                for _ in 0..2 {
                    let (mut send, mut receive) = origin.accept_bi().await.unwrap();
                    let bytes = receive.read_to_end(64).await.unwrap();
                    send.write_all(&bytes).await.unwrap();
                    send.finish().unwrap();
                }
                origin.closed().await;
            });
            for round in 0..2 {
                if round == 1 {
                    changes.advance(NetworkAvailability::Available);
                    while calls.load(Ordering::Relaxed) == 0 {
                        tokio::task::yield_now().await;
                    }
                }
                let (mut send, mut receive) = client.open_bi().await.unwrap();
                send.write_all(b"same logical relay").await.unwrap();
                send.finish().unwrap();
                assert_eq!(
                    receive.read_to_end(64).await.unwrap(),
                    b"same logical relay"
                );
            }
            while observed_origin.remote_address() == original_egress_peer {
                tokio::task::yield_now().await;
            }
            assert_eq!(observed_ingress.remote_address(), ingress_peer);
            assert_eq!(calls.load(Ordering::Relaxed), 1);
            client.close(VarInt::from_u32(0), b"done");
            relay.await.unwrap().unwrap();
            echo.await.unwrap();
            for endpoint in [
                client_endpoint,
                ingress_endpoint,
                egress_endpoint,
                origin_endpoint,
            ] {
                endpoint.shutdown_now().await;
            }
        })
        .await
        .unwrap();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn concurrent_relays_recover_through_a_shared_preparation_gate() {
        const FLOWS: usize = 32;
        const MOVES: usize = 4;
        timeout(Duration::from_secs(30), async {
            let changes = NetworkChanges::new();
            let gate = Arc::new(tokio::sync::Semaphore::new(4));
            let barrier = Arc::new(tokio::sync::Barrier::new(FLOWS + 1));
            let active = Arc::new(AtomicUsize::new(0));
            let high_water = Arc::new(AtomicUsize::new(0));
            let mut tasks = tokio::task::JoinSet::new();
            for _ in 0..FLOWS {
                let changes = changes.clone();
                let gate = gate.clone();
                let barrier = barrier.clone();
                let active = active.clone();
                let high_water = high_water.clone();
                tasks.spawn(async move {
                    let (client_endpoint, ingress_endpoint, client, ingress) = pair().await;
                    let (egress_endpoint, origin_endpoint, egress, origin) = pair().await;
                    let ingress_peer = ingress.remote_address();
                    let observed_ingress = ingress.clone();
                    let observed_origin = origin.clone();
                    let applied = Arc::new(AtomicUsize::new(0));
                    let ready = Arc::new(AtomicUsize::new(0));
                    let accepted = applied.clone();
                    let started = ready.clone();
                    let policy = service_fn(move |input: QuicMigrationInput| {
                        let active = active.clone();
                        let high_water = high_water.clone();
                        let accepted = accepted.clone();
                        let started = started.clone();
                        async move {
                            if input.trigger == QuicMigrationTrigger::Initial {
                                started.store(1, Ordering::Release);
                            }
                            if input.trigger != QuicMigrationTrigger::NetworkChanged {
                                return Ok::<_, BoxError>(QuicMigrationDecision::default());
                            }
                            let now = active.fetch_add(1, Ordering::AcqRel) + 1;
                            high_water.fetch_max(now, Ordering::Relaxed);
                            let _finished = DropGuard::new(move || {
                                active.fetch_sub(1, Ordering::AcqRel);
                            });
                            tokio::task::yield_now().await;
                            let socket =
                                rama_udp::UdpPacketSocket::bind(SocketAddress::local_ipv4(0))
                                    .await?;
                            Ok(QuicMigrationDecision {
                                ingress: QuicPathAction::Keep,
                                egress: QuicPathAction::Replace(
                                    QuicTransportReplacement::new(socket)?.with_on_applied(
                                        move || {
                                            accepted.fetch_add(1, Ordering::Release);
                                        },
                                    ),
                                ),
                            })
                        }
                    });
                    let service = QuicMigrationLayer::new(
                        policy,
                        QuicMigrationConfig {
                            scope: WeakScope::detached(),
                            decision_timeout: Duration::from_secs(5),
                            failure_action: QuicMigrationFailureAction::Close,
                            failure_code: VarInt::from_u32(1),
                        },
                    )
                    .with_egress_network_changes(changes)
                    .with_decision_gate(gate)
                    .into_layer(
                        super::super::QuicRelay::new(VarInt::from_u32(1)).with_datagrams(true),
                    );
                    let relay =
                        tokio::spawn(
                            async move { service.serve(Bridge::quic(ingress, egress)).await },
                        );
                    let echo = tokio::spawn(async move {
                        let (mut send, mut recv) = origin.accept_bi().await.unwrap();
                        for _ in 0..=MOVES {
                            let mut bytes = [0; 1024];
                            recv.read_exact(&mut bytes).await.unwrap();
                            send.write_all(&bytes).await.unwrap();
                        }
                        origin.closed().await;
                    });
                    let (mut send, mut recv) = client.open_bi().await.unwrap();
                    send.write_all(&[0; 1024]).await.unwrap();
                    let mut echoed = [0; 1024];
                    recv.read_exact(&mut echoed).await.unwrap();
                    while ready.load(Ordering::Acquire) == 0 {
                        tokio::task::yield_now().await;
                    }
                    for round in 0..MOVES {
                        let old_peer = observed_origin.remote_address();
                        barrier.wait().await;
                        barrier.wait().await;
                        while applied.load(Ordering::Acquire) <= round {
                            tokio::task::yield_now().await;
                        }
                        let bytes = [round as u8 + 1; 1024];
                        send.write_all(&bytes).await.unwrap();
                        recv.read_exact(&mut echoed).await.unwrap();
                        assert_eq!(echoed, bytes);
                        while observed_origin.remote_address() == old_peer {
                            tokio::task::yield_now().await;
                        }
                        assert_eq!(observed_ingress.remote_address(), ingress_peer);
                        barrier.wait().await;
                    }
                    client.close(VarInt::from_u32(0), b"done");
                    relay.await.unwrap().unwrap();
                    echo.await.unwrap();
                    for endpoint in [
                        client_endpoint,
                        ingress_endpoint,
                        egress_endpoint,
                        origin_endpoint,
                    ] {
                        endpoint.shutdown_now().await;
                    }
                });
            }
            for _ in 0..MOVES {
                barrier.wait().await;
                changes.advance(NetworkAvailability::Available);
                barrier.wait().await;
                barrier.wait().await;
            }
            while let Some(result) = tasks.join_next().await {
                result.unwrap();
            }
            // Relay shutdown requests monitor cancellation. Wait for in-flight
            // decisions to drop their permits within the test's outer timeout.
            let _permits = gate.acquire_many(4).await.unwrap();
            assert_eq!(active.load(Ordering::Relaxed), 0);
            assert!(high_water.load(Ordering::Relaxed) <= 4);
            assert!(high_water.load(Ordering::Relaxed) > 0);
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn policy_timeout_closes_both_legs_and_cancels_pending_work() {
        let (client_endpoint, ingress_endpoint, client, ingress) = pair().await;
        let (egress_endpoint, origin_endpoint, egress, origin) = pair().await;
        let dropped = Arc::new(AtomicUsize::new(0));
        let observed = dropped.clone();
        let policy = service_fn(move |_: QuicMigrationInput| {
            let dropped = dropped.clone();
            async move {
                let _guard = DropGuard::new(move || {
                    dropped.fetch_add(1, Ordering::Relaxed);
                });
                std::future::pending::<Result<QuicMigrationDecision, BoxError>>().await
            }
        });
        let service = QuicMigrationLayer::new(
            policy,
            QuicMigrationConfig {
                scope: WeakScope::detached(),
                decision_timeout: Duration::from_millis(10),
                failure_action: QuicMigrationFailureAction::Close,
                failure_code: VarInt::from_u32(42),
            },
        )
        .into_layer(service_fn(
            |_: Bridge<QuicIo<Connection>, QuicIo<Connection>>| async {
                std::future::pending::<Result<(), BoxError>>().await
            },
        ));
        let error = timeout(
            Duration::from_secs(2),
            service.serve(Bridge::quic(ingress, egress)),
        )
        .await
        .unwrap()
        .unwrap_err();
        assert!(error.to_string().contains("timed out"));
        assert_eq!(observed.load(Ordering::Relaxed), 1);
        for connection in [client, origin] {
            let reason = timeout(Duration::from_secs(2), connection.closed())
                .await
                .unwrap();
            assert!(
                matches!(reason, crate::ConnectionError::ApplicationClosed(close)
                if close.error_code == VarInt::from_u32(42))
            );
        }
        for endpoint in [
            client_endpoint,
            ingress_endpoint,
            egress_endpoint,
            origin_endpoint,
        ] {
            endpoint.shutdown_now().await;
        }
    }

    #[tokio::test]
    async fn keep_on_failure_preserves_connections_and_waits_for_new_observation() {
        let (client_endpoint, ingress_endpoint, client, ingress) = pair().await;
        let (egress_endpoint, origin_endpoint, egress, origin) = pair().await;
        let notified = Arc::new(tokio::sync::Notify::new());
        let calls = Arc::new(AtomicUsize::new(0));
        let called = notified.clone();
        let counted = calls.clone();
        let changes = NetworkChanges::new();
        let layer = QuicMigrationLayer::new(
            service_fn(move |_: QuicMigrationInput| {
                let called = called.clone();
                let counted = counted.clone();
                async move {
                    counted.fetch_add(1, Ordering::Relaxed);
                    called.notify_one();
                    Err::<QuicMigrationDecision, _>(BoxError::from_static_str(
                        "replacement unavailable",
                    ))
                }
            }),
            QuicMigrationConfig {
                scope: WeakScope::detached(),
                decision_timeout: Duration::from_secs(2),
                failure_action: QuicMigrationFailureAction::Keep,
                failure_code: VarInt::from_u32(42),
            },
        )
        .with_egress_network_changes(changes.clone());
        let monitor = tokio::spawn(async move { layer.supervise(&ingress, &egress).await });
        timeout(Duration::from_secs(2), notified.notified())
            .await
            .unwrap();
        assert!(!monitor.is_finished());
        assert_eq!(calls.load(Ordering::Relaxed), 1);
        assert!(client.close_reason().is_none() && origin.close_reason().is_none());
        changes.advance(NetworkAvailability::Available);
        timeout(Duration::from_secs(2), notified.notified())
            .await
            .unwrap();
        assert_eq!(calls.load(Ordering::Relaxed), 2);
        assert!(!monitor.is_finished());
        client.close(VarInt::from_u32(0), b"done");
        timeout(Duration::from_secs(2), monitor)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        origin.close(VarInt::from_u32(0), b"done");
        for endpoint in [
            client_endpoint,
            ingress_endpoint,
            egress_endpoint,
            origin_endpoint,
        ] {
            endpoint.shutdown_now().await;
        }
    }

    #[tokio::test]
    async fn newer_network_snapshot_cancels_unfinished_policy() {
        let (client_endpoint, ingress_endpoint, client, ingress) = pair().await;
        let (egress_endpoint, origin_endpoint, egress, origin) = pair().await;
        let changes = NetworkChanges::new();
        let started = Arc::new(tokio::sync::Notify::new());
        let finished = Arc::new(tokio::sync::Notify::new());
        let cancelled = Arc::new(AtomicUsize::new(0));
        let started_policy = started.clone();
        let finished_policy = finished.clone();
        let cancelled_policy = cancelled.clone();
        let policy = service_fn(move |input: QuicMigrationInput| {
            let started = started_policy.clone();
            let finished = finished_policy.clone();
            let cancelled = cancelled_policy.clone();
            async move {
                if input.trigger == QuicMigrationTrigger::Initial {
                    let _guard = DropGuard::new(move || {
                        cancelled.fetch_add(1, Ordering::Relaxed);
                    });
                    started.notify_one();
                    std::future::pending::<()>().await;
                }
                assert_eq!(input.network.egress.revision, 1);
                finished.notify_one();
                Ok::<_, BoxError>(QuicMigrationDecision::default())
            }
        });
        let layer = QuicMigrationLayer::new(
            policy,
            QuicMigrationConfig {
                scope: WeakScope::detached(),
                decision_timeout: Duration::from_secs(5),
                failure_action: QuicMigrationFailureAction::Close,
                failure_code: VarInt::from_u32(42),
            },
        )
        .with_egress_network_changes(changes.clone());
        let monitor = tokio::spawn(async move { layer.supervise(&ingress, &egress).await });
        timeout(Duration::from_secs(2), started.notified())
            .await
            .unwrap();
        changes.advance(NetworkAvailability::Available);
        timeout(Duration::from_secs(2), finished.notified())
            .await
            .unwrap();
        assert_eq!(cancelled.load(Ordering::Relaxed), 1);
        client.close(VarInt::from_u32(0), b"done");
        timeout(Duration::from_secs(2), monitor)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        origin.close(VarInt::from_u32(0), b"done");
        for endpoint in [
            client_endpoint,
            ingress_endpoint,
            egress_endpoint,
            origin_endpoint,
        ] {
            endpoint.shutdown_now().await;
        }
    }

    #[tokio::test]
    async fn closed_decision_gate_respects_keep_and_connection_closure() {
        let (client_endpoint, ingress_endpoint, client, ingress) = pair().await;
        let (egress_endpoint, origin_endpoint, egress, origin) = pair().await;
        let gate = Arc::new(tokio::sync::Semaphore::new(1));
        gate.close();
        let calls = Arc::new(AtomicUsize::new(0));
        let count = calls.clone();
        let layer = QuicMigrationLayer::new(
            service_fn(move |_: QuicMigrationInput| {
                count.fetch_add(1, Ordering::Relaxed);
                async { Ok::<_, BoxError>(QuicMigrationDecision::default()) }
            }),
            QuicMigrationConfig {
                scope: WeakScope::detached(),
                decision_timeout: Duration::from_millis(10),
                failure_action: QuicMigrationFailureAction::Keep,
                failure_code: VarInt::from_u32(42),
            },
        )
        .with_decision_gate(gate);
        let monitor = tokio::spawn(async move { layer.supervise(&ingress, &egress).await });
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(!monitor.is_finished());
        assert_eq!(calls.load(Ordering::Relaxed), 0);
        assert!(client.close_reason().is_none() && origin.close_reason().is_none());
        client.close(VarInt::from_u32(0), b"done");
        timeout(Duration::from_secs(2), monitor)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        origin.close(VarInt::from_u32(0), b"done");
        for endpoint in [
            client_endpoint,
            ingress_endpoint,
            egress_endpoint,
            origin_endpoint,
        ] {
            endpoint.shutdown_now().await;
        }
    }

    #[tokio::test]
    async fn replacement_acknowledges_only_successful_registration() {
        let (client_endpoint, server_endpoint, client, server) = pair().await;
        let acknowledged = Arc::new(AtomicUsize::new(0));
        for (connection, expected_success) in [(&server, false), (&client, true)] {
            let count = acknowledged.clone();
            let socket = rama_udp::UdpPacketSocket::bind(SocketAddress::local_ipv4(0))
                .await
                .unwrap();
            let replacement = QuicTransportReplacement::new(socket)
                .unwrap()
                .with_on_applied(move || {
                    count.fetch_add(1, Ordering::Relaxed);
                });
            assert_eq!(replacement.apply(connection).is_ok(), expected_success);
            assert_eq!(
                acknowledged.load(Ordering::Relaxed),
                usize::from(expected_success)
            );
        }
        client.close(VarInt::from_u32(0), b"done");
        server.close(VarInt::from_u32(0), b"done");
        client_endpoint.shutdown_now().await;
        server_endpoint.shutdown_now().await;
    }

    #[tokio::test]
    async fn admission_wait_does_not_consume_the_policy_deadline() {
        let (client_endpoint, ingress_endpoint, client, ingress) = pair().await;
        let (egress_endpoint, origin_endpoint, egress, origin) = pair().await;
        let gate = Arc::new(tokio::sync::Semaphore::new(1));
        let held = gate.clone().acquire_owned().await.unwrap();
        let calls = Arc::new(AtomicUsize::new(0));
        let count = calls.clone();
        let finished = Arc::new(tokio::sync::Notify::new());
        let done = finished.clone();
        let layer = QuicMigrationLayer::new(
            service_fn(move |_input: QuicMigrationInput| {
                count.fetch_add(1, Ordering::Relaxed);
                done.notify_one();
                async { Ok::<_, BoxError>(QuicMigrationDecision::default()) }
            }),
            QuicMigrationConfig {
                scope: WeakScope::detached(),
                decision_timeout: Duration::from_millis(20),
                failure_action: QuicMigrationFailureAction::Close,
                failure_code: VarInt::from_u32(42),
            },
        )
        .with_decision_gate(gate.clone());
        let monitor = tokio::spawn(async move { layer.supervise(&ingress, &egress).await });
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(calls.load(Ordering::Relaxed), 0);
        assert!(!monitor.is_finished());
        drop(held);
        timeout(Duration::from_secs(2), finished.notified())
            .await
            .unwrap();
        // The permit must not remain held while waiting for the next network event.
        let permit = timeout(Duration::from_secs(2), gate.acquire())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(calls.load(Ordering::Relaxed), 1);
        drop(permit);
        client.close(VarInt::from_u32(0), b"done");
        timeout(Duration::from_secs(2), monitor)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        origin.close(VarInt::from_u32(0), b"done");
        for endpoint in [
            client_endpoint,
            ingress_endpoint,
            egress_endpoint,
            origin_endpoint,
        ] {
            endpoint.shutdown_now().await;
        }
    }

    #[tokio::test]
    async fn local_migration_reports_server_constraint_and_connection_closure() {
        let (client_endpoint, server_endpoint, client, server) = pair().await;
        assert_eq!(
            server.local_migration_capability(SocketAddress::local_ipv4(1)),
            LocalMigrationCapability::Prohibited
        );
        assert_eq!(
            server.local_migration_capability(server.local_socket_address().unwrap()),
            LocalMigrationCapability::SameAddress
        );
        server.close(VarInt::from_u32(0), b"done");
        assert_eq!(
            server.local_migration_capability(SocketAddress::local_ipv4(1)),
            LocalMigrationCapability::Closed
        );
        client.closed().await;
        client_endpoint.shutdown_now().await;
        server_endpoint.shutdown_now().await;
    }
}
