use std::{
    cell::RefCell,
    fmt,
    future::poll_fn,
    io::{self, IoSliceMut},
    net::{SocketAddr, SocketAddrV6},
    num::NonZeroUsize,
    ops::ControlFlow,
    sync::{Arc, Weak},
    task::{Context, Poll, Waker, ready},
};

use ahash::HashMap;
use parking_lot::Mutex;
use rama_core::graceful::WeakScope;
use rama_net::address::{
    SocketAddress,
    ip::{IntoCanonicalIpAddr as _, has_interface_zone},
};
use rama_utils::octets::kib;
use tokio_util::sync::{CancellationToken, DropGuard};

use crate::{
    DatagramActivity, DatagramCapabilities, DatagramError, DatagramMetadata, DatagramSender,
    DatagramSocket, SendDatagram, SendFailure, UdpPacketSender, UdpPacketSocket, UdpSocketConfig,
    is_datagram_too_large, packet_socket::receive_metadata, sys,
};

#[cfg(target_vendor = "apple")]
mod connected;

const SLOT_BYTES: usize = kib(64);

thread_local! {
    static SCRATCH: RefCell<Vec<u8>> = const { RefCell::new(Vec::new()) };
}

type ReplyFilter = dyn Fn(&DatagramMetadata) -> bool + Send + Sync;

/// Options for opaque forwarding through a shared origin port.
#[derive(Default)]
pub struct SharedPortEgressConfig {
    unmatched: Option<(SocketAddress, Box<ReplyFilter>)>,
    #[cfg(target_vendor = "apple")]
    connected: Option<connected::Config>,
}

impl fmt::Debug for SharedPortEgressConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SharedPortEgressConfig")
            .field(
                "unmatched_app",
                &self.unmatched.as_ref().map(|(app, _)| app),
            )
            .finish_non_exhaustive()
    }
}

impl SharedPortEgressConfig {
    rama_utils::macros::generate_set_and_with! {
        /// Allow replies from unregistered peers to `app` while a relay is active.
        ///
        /// The filter runs on the shared receive path and must return immediately.
        /// The default denies all unmatched replies.
        #[inline(always)]
        pub fn reply_filter(
            mut self,
            app: SocketAddress,
            filter: impl Fn(&DatagramMetadata) -> bool + Send + Sync + 'static,
        ) -> Self {
            self.unmatched = Some((app.into_canonical_ip_addr(), Box::new(filter)));
            self
        }
    }

    /// Opt in to at most `limit` connected sockets on this port on Apple platforms.
    ///
    /// Use compatible routing options for both sockets and enable address and port reuse
    /// on the primary and connected sockets. Unavailable legs fall back to the primary.
    /// This setting has no effect on other platforms.
    #[must_use]
    pub fn with_connected_peers(self, config: UdpSocketConfig, limit: NonZeroUsize) -> Self {
        #[cfg(target_vendor = "apple")]
        {
            Self {
                connected: Some(connected::Config {
                    socket: config,
                    limit,
                }),
                ..self
            }
        }
        #[cfg(not(target_vendor = "apple"))]
        {
            let _ = (config, limit);
            self
        }
    }
}

/// Opaque UDP relays sharing one bound origin port and one application reply sender.
///
/// All sends are lossy under pressure. The shared receive path has no per-peer queue and
/// never waits for application write readiness. Opaque forwarding discards ECN.
#[derive(Debug)]
pub struct SharedPortEgress {
    local: SocketAddr,
    origin: Weak<UdpPacketSender>,
    routes: Arc<Mutex<Routes>>,
    stopped: CancellationToken,
    #[cfg(target_vendor = "apple")]
    connected: Option<connected::Opener>,
}

impl SharedPortEgress {
    /// Start a reply pump on a bound, unconnected socket for one IP family.
    ///
    /// The app sender receives the ingress app as destination and the origin IP, port
    /// and IPv6 zone as source. Its `poll_send` must return promptly and must be safe to
    /// abandon on `Pending` with no outstanding reservation. The pump drops a reply on
    /// `Pending` or send failure and continues reading. Dropping this handle or cancelling
    /// the scope closes the pump and its origin socket.
    pub fn new(
        socket: UdpPacketSocket,
        to_app: impl DatagramSender,
        scope: WeakScope,
        config: SharedPortEgressConfig,
    ) -> Result<Self, DatagramError> {
        let local = socket.shared_port_addr()?;
        let hold = scope.into_scope().ok_or(DatagramError::Closed)?;
        let origin = Arc::new(socket.create_sender());
        let routes = Arc::new(Mutex::new(Routes::default()));
        let stopped = CancellationToken::new();
        // Install the guard before spawning so abort-before-first-poll also closes relays.
        let guard = stopped.clone().drop_guard();
        #[cfg(target_vendor = "apple")]
        let (connected, readers) = connected::start(config.connected, local);
        let origin_weak = Arc::downgrade(&origin);
        let mut pump = ReplyPump {
            socket,
            to_app,
            routes: routes.clone(),
            unmatched: config.unmatched,
            slots: 1,
            full: false,
            local,
            #[cfg(target_vendor = "apple")]
            connected: readers,
            _origin: origin,
            _guard: guard,
        };
        let stop = stopped.clone();
        hold.into_spawn_cancellable_task(async move {
            let mut stop = std::pin::pin!(stop.cancelled());
            loop {
                tokio::select! {
                    biased;
                    () = &mut stop => break,
                    result = poll_fn(|cx| pump.poll(cx)) => {
                        if let Err(error) = result {
                            rama_core::telemetry::tracing::debug!(%error, "shared UDP origin receive stopped");
                            break;
                        }
                    }
                }
                tokio::task::consume_budget().await;
            }
        });
        Ok(Self {
            local,
            origin: origin_weak,
            routes,
            stopped,
            #[cfg(target_vendor = "apple")]
            connected,
        })
    }

    /// The bound origin address.
    #[must_use]
    #[inline(always)]
    pub fn local_addr(&self) -> SocketAddress {
        self.local.into()
    }

    /// Whether the shared receive path is still running.
    #[must_use]
    #[inline(always)]
    pub fn is_live(&self) -> bool {
        !self.stopped.is_cancelled()
    }

    /// Relay opaque ingress to `peer` and register replies for the ingress app endpoint.
    ///
    /// The caller authorizes the peer and owns ingress admission and idle policy. A new
    /// registration for the same scoped peer supersedes the older relay. Replies already
    /// on the network for an identical tuple can reach the new registration.
    /// IPv6 peers with interface-local or link-local scope require a nonzero zone.
    pub async fn relay(
        &self,
        mut ingress: impl DatagramSocket,
        peer: SocketAddr,
        activity: Option<Arc<DatagramActivity>>,
    ) -> Result<(), DatagramError> {
        if !self.is_live() {
            return Err(DatagramError::Closed);
        }
        let peer = scoped_peer(peer, None);
        if let SocketAddr::V6(peer) = peer
            && peer.scope_id() == 0
            && has_interface_zone((*peer.ip()).into())
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "shared UDP egress requires an IPv6 zone for this peer",
            )
            .into());
        }
        if peer.is_ipv4() != self.local.is_ipv4() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "UDP peer and origin families differ",
            )
            .into());
        }
        let capacity = ingress.capabilities().min_receive_buffer_size;
        if capacity > SLOT_BYTES {
            return Err(DatagramError::PayloadTooLarge {
                len: capacity,
                max: SLOT_BYTES,
            });
        }

        let app = ingress.peer_addr()?.into_canonical_ip_addr();
        let registration = Registration::new(&self.routes, peer, app, activity);
        #[cfg(target_vendor = "apple")]
        let leg = self
            .connected
            .as_ref()
            .and_then(|opener| opener.open(peer, &registration));

        let mut stopped = std::pin::pin!(self.stopped.cancelled());
        let mut replaced = std::pin::pin!(registration.replaced.cancelled());
        loop {
            let forward = poll_fn(|cx| {
                with_scratch(1, |scratch| {
                    let mut metadata = [DatagramMetadata::empty()];
                    match ready!(ingress.poll_recv(
                        cx,
                        &mut [IoSliceMut::new(scratch)],
                        &mut metadata
                    )) {
                        Ok(1)
                            if metadata[0].is_from(app)
                                && metadata[0].validate(scratch.len()).is_ok() => {}
                        Ok(_) => return Poll::Ready(Ok(ControlFlow::Continue(()))),
                        Err(DatagramError::Closed) => {
                            return Poll::Ready(Ok(ControlFlow::Break(())));
                        }
                        Err(DatagramError::Io(error)) if is_datagram_too_large(&error) => {
                            return Poll::Ready(Ok(ControlFlow::Continue(())));
                        }
                        Err(error) => return Poll::Ready(Err(error)),
                    }
                    let metadata = &metadata[0];
                    let payload = &scratch[..metadata.len];

                    #[cfg(target_vendor = "apple")]
                    if let Some(leg) = &leg
                        && leg.send(peer, metadata, payload)
                    {
                        return Poll::Ready(Ok(ControlFlow::Continue(())));
                    }

                    let origin = self.origin.upgrade().ok_or(DatagramError::Closed)?;
                    Poll::Ready(
                        send_to_origin(&origin, peer, metadata, payload).map(ControlFlow::Continue),
                    )
                })
            });
            tokio::select! {
                biased;
                () = &mut stopped => return Err(DatagramError::Closed),
                () = &mut replaced => return Err(DatagramError::Closed),
                result = forward => if result? == ControlFlow::Break(()) {
                    return Ok(());
                }
            }
            tokio::task::consume_budget().await;
        }
    }
}

impl Drop for SharedPortEgress {
    #[inline(always)]
    fn drop(&mut self) {
        self.stopped.cancel();
    }
}

#[derive(Debug, Default)]
struct Routes {
    peers: HashMap<SocketAddr, Route>,
    generation: u64,
}

#[derive(Debug)]
struct Route {
    app: SocketAddress,
    activity: Option<Arc<DatagramActivity>>,
    generation: u64,
    replaced: CancellationToken,
}

struct Registration<'a> {
    routes: &'a Mutex<Routes>,
    peer: SocketAddr,
    generation: u64,
    replaced: CancellationToken,
}

impl<'a> Registration<'a> {
    fn new(
        routes: &'a Mutex<Routes>,
        peer: SocketAddr,
        app: SocketAddress,
        activity: Option<Arc<DatagramActivity>>,
    ) -> Self {
        let replaced = CancellationToken::new();
        let mut registry = routes.lock();
        registry.generation = registry.generation.wrapping_add(1);
        let generation = registry.generation;
        let old = registry.peers.insert(
            peer,
            Route {
                app,
                activity,
                generation,
                replaced: replaced.clone(),
            },
        );
        drop(registry);
        if let Some(old) = old {
            old.replaced.cancel();
        }
        Self {
            routes,
            peer,
            generation,
            replaced,
        }
    }
}

impl Drop for Registration<'_> {
    #[inline(always)]
    fn drop(&mut self) {
        let mut registry = self.routes.lock();
        if let std::collections::hash_map::Entry::Occupied(entry) = registry.peers.entry(self.peer)
            && entry.get().generation == self.generation
        {
            entry.remove();
        }
    }
}

struct ReplyPump<S> {
    socket: UdpPacketSocket,
    to_app: S,
    routes: Arc<Mutex<Routes>>,
    unmatched: Option<(SocketAddress, Box<ReplyFilter>)>,
    slots: usize,
    full: bool,
    local: SocketAddr,
    #[cfg(target_vendor = "apple")]
    connected: Option<connected::Readers>,
    _origin: Arc<UdpPacketSender>,
    _guard: DropGuard,
}

impl<S: DatagramSender> ReplyPump<S> {
    fn poll(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), DatagramError>> {
        let primary = self.poll_primary(cx);
        #[cfg(target_vendor = "apple")]
        if let Some(readers) = &mut self.connected
            && !matches!(primary, Poll::Ready(Err(_)))
            && readers.poll(cx, |peer, generation, stride, payload| {
                dispatch(
                    &self.routes,
                    || None,
                    &mut self.to_app,
                    peer,
                    Some(generation),
                    stride,
                    payload,
                );
            })
        {
            return Poll::Ready(Ok(()));
        }
        primary
    }

    #[inline(always)]
    fn poll_primary(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), DatagramError>> {
        #[cfg(target_vendor = "apple")]
        if self.local.is_ipv4() && self.unmatched.is_none() {
            return self.poll_primary_ipv4(cx);
        }
        if self.slots == 1 {
            self.poll_primary_slots::<1>(cx)
        } else {
            self.poll_primary_slots::<{ sys::BATCH_SIZE }>(cx)
        }
    }

    #[cfg(target_vendor = "apple")]
    fn poll_primary_ipv4(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), DatagramError>> {
        // Darwin delivers one packet per slot. The full-size IPv4 buffer cannot
        // truncate, and registered IPv4 routes need neither a zone nor ancillary data.
        with_scratch(1, |scratch| {
            match ready!(self.socket.poll_recv_from_plain(cx, scratch)) {
                Ok((len, peer @ SocketAddr::V4(_))) => {
                    dispatch(
                        &self.routes,
                        || None,
                        &mut self.to_app,
                        peer,
                        None,
                        None,
                        &scratch[..len],
                    );
                }
                Ok(_) => {}
                Err(DatagramError::Io(error)) if error.kind() == io::ErrorKind::Interrupted => {}
                Err(error) if sys::is_datagram_receive_error(&error) => {}
                Err(error) => return Poll::Ready(Err(error)),
            }
            Poll::Ready(Ok(()))
        })
    }

    fn poll_primary_slots<const SLOTS: usize>(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<(), DatagramError>> {
        let count = self.slots.min(SLOTS);
        with_scratch(count, |scratch| {
            let mut chunks = scratch.as_chunks_mut::<SLOT_BYTES>().0.iter_mut();
            let mut buffers: [IoSliceMut<'_>; SLOTS] = std::array::from_fn(|_| {
                IoSliceMut::new(
                    chunks
                        .next()
                        .map(<[u8; SLOT_BYTES]>::as_mut_slice)
                        .unwrap_or_default(),
                )
            });
            let mut metadata = [sys::RecvMeta::default(); SLOTS];
            let buffers = &mut buffers[..count];
            let metadata = &mut metadata[..count];

            let receive = self.socket.poll_recv_raw(cx, buffers, metadata);

            let result = match receive {
                Poll::Pending => {
                    self.full = false;
                    return Poll::Pending;
                }
                Poll::Ready(result) => result,
            };
            let received = match result {
                Ok(received) => received,
                // Retry on the next pump turn, with the same cooperative budget as data.
                Err(error) if sys::is_datagram_receive_error(&error) => return Poll::Ready(Ok(())),
                Err(error) => return Poll::Ready(Err(error)),
            };
            if received == count && self.full {
                self.slots = (count * 2).min(sys::BATCH_SIZE);
            }
            self.full = received == count;

            for (buffer, raw) in buffers.iter().zip(&metadata[..received]) {
                let Some(payload) = complete_payload(buffer, raw) else {
                    continue;
                };
                let peer = scoped_peer(raw.addr, raw.interface_index);
                if peer.is_ipv4() != self.local.is_ipv4() {
                    continue;
                }
                dispatch(
                    &self.routes,
                    || {
                        let (app, filter) = self.unmatched.as_ref()?;
                        filter(&receive_metadata(self.local, raw)).then_some(*app)
                    },
                    &mut self.to_app,
                    peer,
                    None,
                    raw.segment_size(),
                    payload,
                );
            }
            Poll::Ready(Ok(()))
        })
    }
}

#[inline(always)]
fn complete_payload<'a>(buffer: &'a [u8], raw: &sys::RecvMeta) -> Option<&'a [u8]> {
    if raw.truncated || raw.len != raw.original_len {
        return None;
    }
    buffer.get(..raw.len)
}

fn scoped_peer(address: SocketAddr, interface: Option<u32>) -> SocketAddr {
    let address = address.into_canonical_ip_addr();
    match address {
        SocketAddr::V6(v6) => {
            let zone = if !has_interface_zone((*v6.ip()).into()) {
                0
            } else if v6.scope_id() != 0 {
                v6.scope_id()
            } else {
                interface.unwrap_or(0)
            };
            SocketAddrV6::new(*v6.ip(), v6.port(), 0, zone).into()
        }
        SocketAddr::V4(_) => address,
    }
}

fn with_scratch<T>(slots: usize, use_bytes: impl FnOnce(&mut [u8]) -> T) -> T {
    let len = slots * SLOT_BYTES;
    SCRATCH.with(|scratch| match scratch.try_borrow_mut() {
        Ok(mut bytes) => {
            if bytes.len() < len {
                let additional = len - bytes.len();
                bytes.reserve_exact(additional);
                bytes.resize(len, 0);
            }
            use_bytes(&mut bytes[..len])
        }
        Err(_) => use_bytes(&mut vec![0; len]),
    })
}

fn dispatch(
    routes: &Mutex<Routes>,
    unmatched: impl FnOnce() -> Option<SocketAddress>,
    to_app: &mut impl DatagramSender,
    peer: SocketAddr,
    generation: Option<u64>,
    stride: Option<NonZeroUsize>,
    payload: &[u8],
) {
    let Some(registry) = routes.try_lock() else {
        return;
    };
    let (app, activity) = match registry.peers.get(&peer) {
        Some(route) if generation.is_none_or(|generation| generation == route.generation) => {
            (route.app, route.activity.clone())
        }
        None if generation.is_none() && !registry.peers.is_empty() => {
            drop(registry);
            if let Some(app) = unmatched() {
                send_to_app(to_app, app, peer, stride, payload);
            }
            return;
        }
        _ => return,
    };
    drop(registry);
    if send_to_app(to_app, app, peer, stride, payload)
        && let Some(activity) = activity
    {
        activity.record_reply();
    }
}

fn send_to_app(
    to_app: &mut impl DatagramSender,
    app: SocketAddress,
    peer: SocketAddr,
    stride: Option<NonZeroUsize>,
    payload: &[u8],
) -> bool {
    let packet = |payload| SendDatagram::new(app, payload).with_source_addr(peer);
    let mut cx = Context::from_waker(Waker::noop());
    let Some(stride) = stride else {
        return matches!(
            to_app.poll_send(&mut cx, &packet(payload)),
            Poll::Ready(Ok(()))
        );
    };
    if can_segment(to_app.capabilities(), app, payload.len(), stride) {
        match to_app.poll_send(&mut cx, &packet(payload).with_segment_size(stride)) {
            Poll::Ready(Ok(())) => return true,
            Poll::Ready(Err(error)) if can_split(&error) => {}
            _ => return false,
        }
    }
    let mut accepted = false;
    let mut segments = payload.chunks(stride.get());
    while let Some(segment) = segments.next() {
        match to_app.poll_send(&mut cx, &packet(segment)) {
            Poll::Ready(Ok(())) => accepted = true,
            Poll::Ready(Err(error)) if !is_would_block(&error) => {}
            _ => {
                rama_core::telemetry::tracing::trace!(
                    dropped = segments.len() + 1,
                    "shared UDP reply dropped under backpressure",
                );
                break;
            }
        }
    }
    accepted
}

fn send_to_origin(
    origin: &UdpPacketSender,
    peer: SocketAddr,
    metadata: &DatagramMetadata,
    payload: &[u8],
) -> Result<(), DatagramError> {
    let destination = peer.into();
    if let Some(stride) = metadata.segment_size {
        if can_segment(origin.capabilities(), destination, payload.len(), stride) {
            let packet = SendDatagram::new(destination, payload).with_segment_size(stride);
            match origin.try_send_to(&packet, peer) {
                Ok(()) => return Ok(()),
                Err(error) if can_split(&error) => {}
                Err(error) => return ignore_packet_error(error),
            }
        }
        #[cfg(target_os = "linux")]
        {
            let mut segments = metadata.segments(payload);
            let mut batch = [SendDatagram::new(destination, &[]); sys::BATCH_SIZE];
            loop {
                let mut count = 0;
                for (slot, segment) in batch.iter_mut().zip(&mut segments) {
                    *slot = SendDatagram::new(destination, segment);
                    count += 1;
                }
                if count == 0 {
                    return Ok(());
                }
                let mut remaining = &batch[..count];
                while !remaining.is_empty() {
                    match origin.try_send_batch_to(remaining, peer) {
                        Ok(sent) => remaining = &remaining[sent..],
                        Err(error) if is_would_block(&error) => return Ok(()),
                        Err(error) => {
                            ignore_packet_error(error)?;
                            remaining = &remaining[1..];
                        }
                    }
                }
            }
        }
    }
    for segment in metadata.segments(payload) {
        if let Err(error) = origin.try_send_to(&SendDatagram::new(destination, segment), peer) {
            if is_would_block(&error) {
                break;
            }
            ignore_packet_error(error)?;
        }
    }
    Ok(())
}

#[inline(always)]
fn ignore_packet_error(error: DatagramError) -> Result<(), DatagramError> {
    if error.send_failure() == SendFailure::Socket {
        Err(error)
    } else {
        Ok(())
    }
}

#[inline(always)]
fn can_segment(
    caps: DatagramCapabilities,
    destination: SocketAddress,
    len: usize,
    stride: NonZeroUsize,
) -> bool {
    len.div_ceil(stride.get()) <= caps.max_send_segments
        && stride.get() <= caps.max_payload_for(destination)
}

#[inline(always)]
fn can_split(error: &DatagramError) -> bool {
    matches!(
        error,
        DatagramError::SegmentationRejected(_)
            | DatagramError::Unsupported(crate::DatagramFeature::Segmentation)
            | DatagramError::TooManySegments { .. }
    ) || error.send_failure() == SendFailure::TooLarge
}

#[inline(always)]
fn is_would_block(error: &DatagramError) -> bool {
    matches!(error, DatagramError::Io(error) if error.kind() == io::ErrorKind::WouldBlock)
}

#[cfg(test)]
mod tests;
