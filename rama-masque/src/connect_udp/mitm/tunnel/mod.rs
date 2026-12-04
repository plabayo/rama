//! Route ordinary UDP through a service inside a client's accepted tunnel.

mod direction;
mod socket;
pub use socket::{TunnelDatagramSender, TunnelDatagramSocket};

use crate::connect_udp::ConnectUdpTarget;
use direction::Direction;
use rama_core::{
    Service,
    error::BoxError,
    extensions::{ExtensionsRef, ExtensionsTransfer, SharedExtensionsTransfer},
    graceful::WeakScope,
    io::{Bridge, BridgeIo, Io, MessageIo},
    layer::MapInput,
};
use rama_net::stream::DefaultExtensionsTransfer;
use rama_udp::DatagramPeekInput;
use rama_utils::macros::nonzero;
use std::{
    num::{NonZeroU16, NonZeroUsize},
    time::Duration,
};
use tokio::sync::watch;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Mode {
    Peek,
    Forward,
    Inspect,
}

/// Lifetime of an inspected tunnel after its UDP service completes successfully.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ConnectUdpServiceEnd {
    /// Drain queued replies and close both HTTP legs.
    #[default]
    CloseTunnel,
    /// Continue relaying private capsules and nonzero contexts until the peers close.
    /// Drain already accepted sends. Outstanding UDP sender handles close when
    /// the service returns, and new inbound context-zero packets are discarded.
    KeepSideband,
}

/// Per-tunnel bounds for the UDP service and first-flight replay.
#[derive(Debug, Clone, Copy)]
pub struct ConnectUdpRelayBuffers {
    /// Packets per send or receive queue on each UDP leg. Full queues apply backpressure.
    pub queue: NonZeroU16,
    /// Retained HTTP events per direction while peeking, including empty capsules.
    pub peek_events: NonZeroUsize,
    /// Pause carrier reads once retained bytes reach this threshold. The last
    /// bounded carrier event may cross it. Applies only before the route decides.
    pub peek_bytes: NonZeroUsize,
}

impl Default for ConnectUdpRelayBuffers {
    fn default() -> Self {
        Self {
            queue: nonzero!(8),
            peek_events: nonzero!(512),
            peek_bytes: nonzero!(1_048_576),
        }
    }
}

/// The two established context-zero UDP sockets passed to a relay service.
/// After a peek, ingress may be a prefix-replaying socket.
pub type TunnelDatagrams<I = TunnelDatagramSocket> =
    Bridge<MessageIo<I>, MessageIo<TunnelDatagramSocket>>;

/// An accepted CONNECT-UDP tunnel that still owns its original HTTP events.
/// A datagram peeker can read its ingress. Consume the tunnel to either resume
/// forwarding its original events or serve ordinary context-zero UDP. Dropping
/// it without selecting either path closes the accepted tunnel. During a
/// peek the socket is receive-only. [`Self::into_datagrams`] enables sending
/// on both UDP legs, including senders acquired before the decision.
#[derive(ExtensionsRef)]
pub struct ConnectUdpTunnel<I = TunnelDatagramSocket> {
    #[extensions_ref]
    sockets: TunnelDatagrams<I>,
    mode: Option<watch::Sender<Mode>>,
}

impl<I> ConnectUdpTunnel<I> {
    /// Forward the retained first flight and all following events through the
    /// existing HTTP relay. Completion and errors belong to the enclosing relay.
    pub fn forward(self) {
        if let Some(mode) = self.mode {
            mode.send_replace(Mode::Forward);
        }
    }

    /// Hand context-zero traffic to an ordinary UDP service. A peeker's prefix
    /// stays on ingress. The outer relay continues to forward other contexts
    /// and private control capsules in both directions.
    pub fn into_datagrams(self) -> TunnelDatagrams<I> {
        if let Some(mode) = self.mode {
            mode.send_replace(Mode::Inspect);
        }
        self.sockets
    }
}

impl<I: ExtensionsRef> ConnectUdpTunnel<I> {
    /// Optional URI-derived metadata, including the evidence for an inferred target.
    pub fn target_hint(&self) -> Option<&crate::connect_udp::ConnectUdpTargetHint> {
        self.extensions().self_get_ref()
    }

    /// The original hostname or IP and port, when supplied by the request matcher.
    /// See [`super::ConnectUdpRelayRequestMatcher::with_target_extraction`].
    #[must_use]
    pub fn target(&self) -> Option<&ConnectUdpTarget> {
        self.extensions().self_get_ref()
    }
}

impl<I: Send + 'static> DatagramPeekInput for ConnectUdpTunnel<I> {
    type Socket = I;
    type Mapped<P: Send + 'static> = ConnectUdpTunnel<P>;

    fn peek_socket_mut(&mut self) -> &mut I {
        &mut self.sockets.ingress
    }
    fn into_peek_socket(self) -> I {
        self.into_datagrams().ingress.into_inner()
    }
    fn map_peek_socket<P: Send + 'static, F: FnOnce(I) -> P>(self, map: F) -> Self::Mapped<P> {
        ConnectUdpTunnel {
            sockets: Bridge::messages(
                map(self.sockets.ingress.into_inner()),
                self.sockets.egress.into_inner(),
            ),
            mode: self.mode,
        }
    }
}

/// Adapt accepted HTTP tunnel legs to a service over context-zero datagrams.
/// Custom control capsules and nonzero contexts continue through the transparent
/// relay. For policy based on a first flight, use [`Self::routed`] with a peeker.
/// The HTTP relay owns both streams for the lifetime of the tunnel. Its end
/// cancels any pending inner service. An inner error aborts both streams.
/// By default a successful UDP service drains queued replies and closes the tunnel.
/// See [`ConnectUdpServiceEnd`] for applications with independent sideband protocols.
///
/// By default each direction retains up to 512 events while peeking and pauses
/// reads once retained payloads reach 1 MiB. See [`ConnectUdpRelayBuffers`].
/// A peeker with a deadline can still select forwarding while reads are paused.
#[derive(Debug, Clone)]
pub struct ConnectUdpMitmRelay<S> {
    inner: S,
    relay: rama_http::datagram::HttpDatagramRelay,
    buffers: ConnectUdpRelayBuffers,
    extensions_transfer: SharedExtensionsTransfer,
    peek: bool,
    service_end: ConnectUdpServiceEnd,
}

impl<S> ConnectUdpMitmRelay<S> {
    /// Run `inner` on a peekable tunnel. It can forward, take the UDP bridge,
    /// or refuse by returning without accepting either path.
    pub fn routed(inner: S) -> Self {
        Self {
            inner,
            relay: super::relay(WeakScope::detached()),
            buffers: ConnectUdpRelayBuffers::default(),
            extensions_transfer: DefaultExtensionsTransfer::new().into_shared(),
            peek: true,
            service_end: ConnectUdpServiceEnd::default(),
        }
    }

    rama_utils::macros::generate_set_and_with! {
        /// Select the tunnel lifetime after successful inspection. Defaults to closing the tunnel.
        pub fn service_end(mut self, end: ConnectUdpServiceEnd) -> Self {
            self.service_end = end;
            self
        }
    }

    rama_utils::macros::generate_set_and_with! {
        /// Select which connection-scoped extensions each UDP socket keeps from
        /// its own HTTP leg. Defaults to [`DefaultExtensionsTransfer`].
        pub fn extensions_transfer(mut self, transfer: impl ExtensionsTransfer) -> Self {
            self.extensions_transfer = transfer.into_shared();
            self
        }
    }

    rama_utils::macros::generate_set_and_with! {
        /// Configure queue and peek limits independently of the carrier's framing limits.
        pub fn buffers(mut self, buffers: ConnectUdpRelayBuffers) -> Self {
            self.buffers = buffers;
            self
        }
    }

    rama_utils::macros::generate_set_and_with! {
        /// Bound inactivity across both legs. Defaults to two minutes.
        pub fn idle_timeout(mut self, timeout: Option<Duration>) -> Self {
            self.relay.maybe_set_idle_timeout(timeout);
            self
        }
    }

    rama_utils::macros::generate_set_and_with! {
        /// Bound draining after one forwarding direction finishes. Defaults to five seconds.
        pub fn close_timeout(mut self, timeout: Option<Duration>) -> Self {
            self.relay.maybe_set_close_timeout(timeout);
            self
        }
    }

    rama_utils::macros::generate_set_and_with! {
        /// Tie both tunnel legs to the server's shutdown scope.
        pub fn scope(mut self, scope: impl Into<WeakScope>) -> Self {
            self.relay.set_scope(scope);
            self
        }
    }
}

impl<S> ConnectUdpMitmRelay<MapInput<S, fn(ConnectUdpTunnel) -> TunnelDatagrams>> {
    /// Run an ordinary datagram bridge service without a separate routing step.
    pub fn new(inner: S) -> Self {
        Self {
            peek: false,
            ..Self::routed(MapInput::new(inner, ConnectUdpTunnel::into_datagrams))
        }
    }
}

impl<L, R, S> Service<BridgeIo<L, R>> for ConnectUdpMitmRelay<S>
where
    L: Io + Unpin + ExtensionsRef,
    R: Io + Unpin + ExtensionsRef,
    S: Service<ConnectUdpTunnel, Error: Into<BoxError>>,
{
    type Output = ();
    type Error = BoxError;

    fn serve(&self, bridge: BridgeIo<L, R>) -> impl Future<Output = Result<(), BoxError>> + Send {
        let (mode, state) = self.peek.then(|| watch::channel(Mode::Peek)).unzip();
        let (lifetime, running) = watch::channel(());
        let ingress = bridge.ingress.extensions();
        let target = ingress.self_get_arc::<ConnectUdpTarget>();
        let (client, client_io) = TunnelDatagramSocket::channel(
            ingress,
            &self.extensions_transfer,
            self.buffers.queue,
            state.clone(),
            running.clone(),
        );
        let (upstream, upstream_io) = TunnelDatagramSocket::channel(
            bridge.egress.extensions(),
            &self.extensions_transfer,
            self.buffers.queue,
            state.clone(),
            running.clone(),
        );
        if let Some(hint) = ingress.self_get_arc::<crate::connect_udp::ConnectUdpTargetHint>() {
            client.extensions().insert_arc(hint.clone());
            upstream.extensions().insert_arc(hint);
        }
        if let Some(target) = target {
            client.extensions().insert_arc(target.clone());
            upstream.extensions().insert_arc(target);
        }

        let tunnel = ConnectUdpTunnel {
            sockets: Bridge::messages(client, upstream),
            mode,
        };
        // A selected tunnel owns two HTTP sessions. Keep that state out of the
        // parent upgrade and peeker futures, which may themselves be nested.
        let mut driver = Box::pin(self.relay.serve_with_sources(
            bridge,
            Direction::new(
                state.clone(),
                client_io.to_socket,
                upstream_io.from_socket,
                self.buffers,
                self.service_end,
                running.clone(),
            ),
            Direction::new(
                state,
                upstream_io.to_socket,
                client_io.from_socket,
                self.buffers,
                self.service_end,
                running,
            ),
        ));
        async move {
            tokio::select! {
                biased;
                result = self.inner.serve(tunnel) => {
                    result.map_err(Into::into)?;
                    drop(lifetime);

                    driver.await?;
                }
                result = &mut driver => { result?; }
            }
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests;
