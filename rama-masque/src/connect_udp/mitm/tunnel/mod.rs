//! Route ordinary UDP through a service inside a client's accepted tunnel.

mod direction;
mod socket;
pub use socket::{TunnelDatagramSender, TunnelDatagramSocket};

use direction::Direction;
use rama_core::{
    Service,
    error::BoxError,
    extensions::ExtensionsRef,
    graceful::WeakScope,
    io::{Bridge, BridgeIo, DatagramIo, Io},
    layer::MapInput,
};
use rama_net::address::SocketAddress;
use rama_udp::{DatagramPeekInput, DatagramSocket};
use tokio::sync::{mpsc, watch};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Mode {
    Peek,
    Forward,
    Inspect,
}

/// The two established context-zero UDP sockets passed to a relay service.
/// After a peek, ingress may be a prefix-replaying socket.
pub type TunnelDatagrams<I = TunnelDatagramSocket> =
    Bridge<DatagramIo<I>, DatagramIo<TunnelDatagramSocket>>;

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
    mode: watch::Sender<Mode>,
}

impl<I> ConnectUdpTunnel<I> {
    /// Forward the retained first flight and all following events through the
    /// existing HTTP relay. Completion and errors belong to the enclosing relay.
    pub fn forward(self) {
        self.mode.send_replace(Mode::Forward);
    }

    /// Hand context-zero traffic to an ordinary UDP service. A peeker's prefix
    /// stays on ingress. The outer relay continues to forward other contexts
    /// and private control capsules in both directions.
    pub fn into_datagrams(self) -> TunnelDatagrams<I> {
        self.mode.send_replace(Mode::Inspect);
        self.sockets
    }
}

impl<I: DatagramSocket> DatagramPeekInput for ConnectUdpTunnel<I> {
    type Socket = I;
    type Mapped<P: DatagramSocket> = ConnectUdpTunnel<P>;

    fn peek_socket_mut(&mut self) -> &mut I {
        &mut self.sockets.ingress
    }
    fn into_peek_socket(self) -> I {
        self.into_datagrams().ingress.into_inner()
    }
    fn map_peek_socket<P: DatagramSocket, F: FnOnce(I) -> P>(self, map: F) -> Self::Mapped<P> {
        ConnectUdpTunnel {
            sockets: self.sockets.map_peek_socket(map),
            mode: self.mode,
        }
    }
}

/// Adapt accepted HTTP tunnel legs to a service over context-zero datagrams.
/// Custom control capsules and nonzero contexts continue through the transparent
/// relay. For policy based on a first flight, use [`Self::routed`] with a peeker.
/// The HTTP relay owns both streams for the lifetime of the tunnel. Its end
/// cancels any pending inner service. An inner error aborts both streams.
/// After the service releases its UDP sockets, subsequent context-zero traffic
/// is discarded. Other contexts and capsules continue until the carrier ends.
///
/// Until a route chooses, each direction buffers at most 512 events and pauses
/// reads once retained payloads reach 1 MiB.
/// A peeker with a deadline can still select forwarding while reads are paused.
#[derive(Debug, Clone)]
pub struct ConnectUdpMitmRelay<S> {
    inner: S,
    relay: rama_http::datagram::HttpDatagramRelay,
}

impl<S> ConnectUdpMitmRelay<S> {
    /// Run `inner` on a peekable tunnel. It can forward, take the UDP bridge,
    /// or refuse by returning without accepting either path.
    pub fn routed(inner: S) -> Self {
        Self {
            inner,
            relay: super::relay(WeakScope::detached()),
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
        Self::routed(MapInput::new(inner, ConnectUdpTunnel::into_datagrams))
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
        // A tunnel has one peer. These socket-local addresses identify the two
        // ends to UDP consumers without resolving or dialing the remote proxy's target.
        let client = SocketAddress::local_ipv4(1);
        let proxy = SocketAddress::local_ipv4(2);
        let (mode, state) = watch::channel(Mode::Peek);
        let (client_in, ingress) = mpsc::channel(8);
        let (proxy_in, egress) = mpsc::channel(8);
        let (client_out, to_client) = mpsc::channel(8);
        let (proxy_out, to_proxy) = mpsc::channel(8);
        let sockets = Bridge::datagrams(
            TunnelDatagramSocket::new(
                proxy,
                client,
                bridge.ingress.extensions(),
                ingress,
                client_out,
                state.clone(),
            ),
            TunnelDatagramSocket::new(
                client,
                proxy,
                bridge.egress.extensions(),
                egress,
                proxy_out,
                state.clone(),
            ),
        );
        let tunnel = ConnectUdpTunnel { sockets, mode };
        // A selected tunnel owns two HTTP sessions. Keep that state out of the
        // parent upgrade and peeker futures, which may themselves be nested.
        let mut driver = Box::pin(self.relay.serve_with_sources(
            bridge,
            Direction::new(state.clone(), client_in, to_proxy),
            Direction::new(state, proxy_in, to_client),
        ));
        async move {
            tokio::select! {
                biased;
                result = self.inner.serve(tunnel) => {
                    result.map_err(Into::into)?;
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
