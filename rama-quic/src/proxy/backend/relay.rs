use super::QuicBackendRouter;
use ahash::HashMap;
use rama_net::{
    address::SocketAddress,
    proxy::backend::{Assignment, BackendId},
};
use rama_udp::{DatagramMetadata, SendDatagram, proxy::DatagramRouter};
use tokio::time::Instant;

/// Adapt CID routing to a shared UDP relay. Select only on a fresh Initial.
/// Hold one lease per endpoint, independent of temporary pins and the number
/// of connections. Retire a draining endpoint when it reports completion.
/// Each endpoint must have a unique, trusted private socket address.
/// This router alone drops replies. Wrap it in a return-routing layer,
/// such as Rama's paired PROXY v2 datagram layer, for bidirectional traffic.
/// On rollout, stop new handshakes, gracefully shut down the HTTP/3 service,
/// then retire its lease once the endpoint closes. After a forced close or
/// loss of the endpoint's connection state, affected clients must reconnect.
///
/// The address projection runs synchronously. Established datagrams avoid
/// the pool lock. As with [QuicBackendRouter], use this for small fleets.
pub struct QuicBackendRelay<T, A, F> {
    routes: QuicBackendRouter,
    admit: Option<A>,
    address: F,
    leases: HashMap<BackendId, Assignment<T>>,
}

impl<T, A: FnMut(SocketAddress) -> Option<Assignment<T>>, F: Fn(&T) -> SocketAddress>
    QuicBackendRelay<T, A, F>
{
    /// On a new Initial, `admit` receives the current client address. Use
    /// [select](rama_net::proxy::backend::BackendPool::select) for round robin or
    /// [select_with](rama_net::proxy::backend::BackendPool::select_with) for a
    /// custom picker. The client address is unverified at admission time.
    /// The `address` projection maps a leased target to its private UDP socket.
    pub fn new(routes: QuicBackendRouter, admit: A, address: F) -> Self {
        Self {
            routes,
            admit: Some(admit),
            address,
            leases: HashMap::default(),
        }
    }

    /// Keep established paths usable after losing admission authority.
    pub fn stop_admission(&mut self) {
        self.admit = None;
    }

    /// Inspect pin counts and routing counters.
    #[inline(always)]
    pub fn routes(&self) -> &QuicBackendRouter {
        &self.routes
    }

    /// Install a new issuer before advertising the backend in the pool.
    pub fn register(&mut self, id: BackendId, issuer: super::RoutedConnectionIdGenerator) -> bool {
        self.routes.register(id, issuer)
    }

    /// Restore a live endpoint after an ingress restart, before admitting
    /// new connections. Supply a lease for the same backend incarnation and
    /// the original key. A server-issued CID can then route immediately,
    /// without waiting for another Initial. Lost client-chosen Initial pins
    /// cannot be recovered from the key. Those handshakes may need a retry.
    pub fn restore(
        &mut self,
        lease: Assignment<T>,
        issuer: super::RoutedConnectionIdGenerator,
    ) -> bool {
        if lease.is_forced() || !self.register(lease.id, issuer) {
            return false;
        }
        self.leases.insert(lease.id, lease);
        true
    }

    /// Stop routing in both directions and release the endpoint lease.
    pub fn retire(&mut self, id: BackendId) {
        self.routes.retire(id);
        self.leases.remove(&id);
    }

    /// Reclaim forced endpoints and expired pins during idle periods.
    /// Forced endpoints are excluded from forwarding immediately.
    pub fn expire(&mut self, now: Instant) {
        self.routes.expire(now);
        self.leases.retain(|id, flow| {
            if flow.is_forced() {
                self.routes.retire(*id);
                return false;
            }
            true
        });
    }
}

impl<T, A, F> DatagramRouter for QuicBackendRelay<T, A, F>
where
    T: Send,
    A: FnMut(SocketAddress) -> Option<Assignment<T>> + Send,
    F: Fn(&T) -> SocketAddress + Send,
{
    #[inline(always)]
    fn max_ingress_payload(&self, _: &DatagramMetadata) -> usize {
        rama_udp::MAX_UDP_PAYLOAD_IPV6
    }

    #[inline(always)]
    fn max_egress_payload(&self, _: &DatagramMetadata) -> usize {
        rama_udp::MAX_UDP_PAYLOAD_IPV6
    }

    fn to_egress<'a>(
        &'a mut self,
        client: SocketAddress,
        _: SocketAddress,
        payload: &'a [u8],
    ) -> Option<SendDatagram<'a>> {
        // An inventory update may precede registration of the matching key.
        // Retain a lease only once the router has accepted the identity.
        let mut pending = None;
        let id = self.routes.route(payload, Instant::now(), || {
            let flow = self.admit.as_mut()?(client)?;
            let id = flow.id;
            pending = Some(flow);
            Some(id)
        })?;
        let flow = if let Some(flow) = pending {
            self.leases.entry(id).or_insert(flow)
        } else {
            self.leases.get(&id)?
        };
        (!flow.is_forced()).then(|| SendDatagram::new((self.address)(&flow.target), payload))
    }

    fn accepts_reply(&self, peer: SocketAddress) -> bool {
        self.leases
            .values()
            .any(|flow| (self.address)(&flow.target) == peer && !flow.is_forced())
    }

    fn to_ingress<'a>(
        &'a mut self,
        _: SocketAddress,
        _: SocketAddress,
        _: &'a [u8],
    ) -> Option<SendDatagram<'a>> {
        // A server CID identifies the backend, not a client's current path.
        // Require an explicit return route on a shared egress socket.
        None
    }
}
