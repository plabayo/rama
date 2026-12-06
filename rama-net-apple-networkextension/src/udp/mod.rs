use std::{
    future::poll_fn,
    net::SocketAddr,
    sync::Arc,
    task::{Context, Poll, ready},
};

use rama_core::{
    bytes::Bytes,
    extensions::{Extensions, ExtensionsRef},
    graceful::WeakScope,
};
use tokio::sync::mpsc;

mod socket;
pub use socket::{UdpFlowSender, UdpFlowSocket};

/// One UDP datagram together with its peer endpoint.
///
/// `peer` is the *other end* of the wire relative to the proxy:
///
/// * For datagrams **flowing toward the wire** (`UdpFlow::recv`)
///   it is the destination — the peer the originating app wanted
///   this datagram delivered to.
/// * For datagrams **flowing back from the wire** (`UdpFlow::send`)
///   it is the source — the peer the reply came from, which then
///   becomes the `sentBy` endpoint when the transparent proxy
///   delivers the datagram back to the kernel via
///   `NEAppProxyUDPFlow.writeDatagrams(_:sentBy:)`.
///
/// UDP is stateless and the kernel exposes per-datagram source /
/// destination endpoints on both `flow.readDatagrams` and
/// `flow.writeDatagrams`. Encoding that in the framework type means
/// multi-peer flows (DNS resolvers, NTP, mDNS, game protocols) are
/// faithfully proxied — every outbound datagram goes where the app
/// addressed it and every reply is tagged with the correct source.
///
/// `peer = None` is reserved for the edge case where the kernel
/// did not supply an endpoint (rare; mostly a safety valve). Real
/// production traffic always has a peer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Datagram {
    /// Payload bytes (may be empty — RFC 768 admits zero-length).
    pub payload: Bytes,
    /// Peer endpoint. See type docs for direction-dependent meaning.
    pub peer: Option<SocketAddr>,
}

impl Datagram {
    /// Construct a datagram with a known peer.
    #[inline]
    #[must_use]
    pub fn new(payload: Bytes, peer: SocketAddr) -> Self {
        Self {
            payload,
            peer: Some(peer),
        }
    }

    /// Construct a datagram whose peer is unknown.
    ///
    /// Used as a safety valve for paths that lack a per-datagram
    /// endpoint (e.g. tests, or NWConnection receives where Apple
    /// returns no source attribution).
    #[inline]
    #[must_use]
    pub fn without_peer(payload: Bytes) -> Self {
        Self {
            payload,
            peer: None,
        }
    }
}

pub(crate) enum UdpReply<'a> {
    Owned(Datagram),
    Borrowed(&'a [u8], SocketAddr),
}

impl UdpReply<'_> {
    #[inline(always)]
    pub(crate) fn parts(&self) -> (&[u8], Option<SocketAddr>) {
        match self {
            Self::Owned(datagram) => (&datagram.payload, datagram.peer),
            Self::Borrowed(payload, peer) => (payload, Some(*peer)),
        }
    }

    #[inline(always)]
    pub(crate) fn into_owned(self) -> Datagram {
        match self {
            Self::Owned(datagram) => datagram,
            Self::Borrowed(payload, peer) => Datagram::new(Bytes::copy_from_slice(payload), peer),
        }
    }
}

pub(crate) type UdpReplySink =
    Arc<dyn Fn(UdpReply<'_>) -> Result<(), rama_udp::DatagramError> + Send + Sync>;

/// A per-flow UDP datagram socket abstraction for transparent proxy services.
#[derive(ExtensionsRef)]
pub struct UdpFlow {
    incoming: mpsc::Receiver<Datagram>,
    outgoing: UdpReplySink,
    /// Whether the kernel read for the receive in progress was already asked for.
    demand_signalled: bool,
    extensions: Extensions,
    scope: Option<WeakScope>,
    on_read_demand: Option<Arc<dyn Fn() + Send + Sync + 'static>>,
    on_ingress_received: Option<Arc<dyn Fn() + Send + Sync + 'static>>,
    on_ingress_closed: Option<Arc<dyn Fn() + Send + Sync + 'static>>,
}

impl UdpFlow {
    pub(crate) fn new_with_io_demand(
        incoming: mpsc::Receiver<Datagram>,
        outgoing: UdpReplySink,
        on_read_demand: Option<Arc<dyn Fn() + Send + Sync + 'static>>,
        on_ingress_received: Option<Arc<dyn Fn() + Send + Sync + 'static>>,
        on_ingress_closed: Option<Arc<dyn Fn() + Send + Sync + 'static>>,
        scope: Option<WeakScope>,
    ) -> Self {
        Self {
            incoming,
            outgoing,
            demand_signalled: false,
            extensions: Extensions::new(),
            scope,
            on_read_demand,
            on_ingress_received,
            on_ingress_closed,
        }
    }

    /// The scope for work this flow's service spawns: it ends with the flow, so an engine
    /// stopping never waits on a service that outlives its flows.
    #[must_use]
    pub fn scope(&self) -> Option<&WeakScope> {
        self.scope.as_ref()
    }

    #[inline(always)]
    fn signal_read_demand(&self) {
        if let Some(on_read_demand) = &self.on_read_demand {
            on_read_demand();
        }
    }

    /// Receive one datagram from the intercepted client flow. The
    /// datagram's `peer` is the destination the originating app
    /// addressed it to.
    pub async fn recv(&mut self) -> Option<Datagram> {
        poll_fn(|cx| self.poll_recv(cx)).await
    }

    /// [`Self::recv`], polled.
    pub(crate) fn poll_recv(&mut self, cx: &mut Context<'_>) -> Poll<Option<Datagram>> {
        // Pull one kernel read for each service receive. The engine-side hook
        // suppresses this while count/byte pressure has the flow paused; the
        // matching capacity-release hook below is then the sole resume edge.
        if !self.demand_signalled {
            self.signal_read_demand();
            self.demand_signalled = true;
        }
        let datagram = ready!(self.incoming.poll_recv(cx));
        self.demand_signalled = false;
        if datagram.is_some() {
            // `mpsc::Receiver::poll_recv` has released the bounded channel slot
            // by this point. Byte reservations deliberately remain attached to
            // the payload and survive any `Bytes` clones.
            if let Some(on_ingress_received) = &self.on_ingress_received {
                on_ingress_received();
            }
        } else {
            self.close_ingress();
        }
        Poll::Ready(datagram)
    }

    /// Send one datagram back to the intercepted client flow. The
    /// datagram's `peer` is the source the reply came from; the
    /// kernel uses it as the `sentBy` endpoint when writing to
    /// `NEAppProxyUDPFlow`. Contended or closed reply admission drops the datagram.
    #[inline(always)]
    pub fn send(&self, datagram: Datagram) {
        drop((self.outgoing)(UdpReply::Owned(datagram)));
    }

    fn close_ingress(&mut self) {
        if let Some(on_ingress_closed) = self.on_ingress_closed.take() {
            on_ingress_closed();
        }
    }
}

impl Drop for UdpFlow {
    fn drop(&mut self) {
        self.close_ingress();
    }
}
