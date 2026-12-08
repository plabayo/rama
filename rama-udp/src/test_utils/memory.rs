//! Deterministic in-memory datagram transport for protocol tests.

use std::{
    collections::VecDeque,
    io::{self, IoSliceMut},
    num::{NonZeroU64, NonZeroUsize},
    sync::{
        Arc, Weak,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    task::{Context, Poll, Waker},
    time::Duration,
};

use parking_lot::{Mutex, MutexGuard};
use rama_core::extensions::{Extensions, ExtensionsRef};
use rama_net::{
    address::{SocketAddress, ip::IntoCanonicalIpAddr as _},
    stream::Socket,
};

use crate::{
    DatagramCapabilities, DatagramError, DatagramMetadata, DatagramSender, DatagramSocket,
    EcnCodepoint, ReceiveTimestamp, SendDatagram, packet::resolve_destination_zone,
};

/// One endpoint of an in-memory datagram pair used by protocol tests.
///
/// Sending from either endpoint queues a datagram for the other. The fixed
/// queue capacity models backpressure without using an operating-system socket.
#[derive(ExtensionsRef)]
pub struct MemoryDatagramSocket {
    shared: Arc<Shared>,
    side: usize,
    extensions: Extensions,
}

impl MemoryDatagramSocket {
    /// Construct two connected endpoints with `capacity` datagrams per side.
    #[must_use]
    pub fn pair(
        first: impl Into<SocketAddress>,
        second: impl Into<SocketAddress>,
        capacity: NonZeroUsize,
    ) -> (Self, Self) {
        let first = first.into().into_canonical_ip_addr();
        let second = second.into().into_canonical_ip_addr();
        let shared = Arc::new(Shared {
            state: Mutex::new(PairState {
                endpoints: [EndpointState::new(), EndpointState::new()],
                sequence: NonZeroU64::MIN,
            }),
            addresses: [first, second],
            capacity: capacity.get(),
            max_send_segments: AtomicUsize::new(64),
            max_payload: AtomicUsize::new(usize::MAX),
            send_source_port: AtomicBool::new(false),
        });
        (
            Self {
                shared: shared.clone(),
                side: 0,
                extensions: Extensions::new(),
            },
            Self {
                shared,
                side: 1,
                extensions: Extensions::new(),
            },
        )
    }

    /// Control loss and reordering on datagrams sent by this endpoint.
    ///
    /// The handle does not keep either endpoint logically open.
    #[must_use]
    pub fn fault_control(&self) -> MemoryDatagramControl {
        MemoryDatagramControl {
            shared: self.shared.clone(),
            side: self.side,
        }
    }

    /// Insert a datagram directly into this endpoint's receive queue.
    ///
    /// This is useful for deterministic tests of metadata that cannot be
    /// produced by the ordinary paired send path, such as original destination.
    pub fn inject_received(
        &self,
        payload: Vec<u8>,
        mut metadata: DatagramMetadata,
    ) -> Result<(), DatagramError> {
        if let Some(segment_size) = metadata.segment_size
            && (payload.is_empty()
                || segment_size.get() >= metadata.original_len.max(payload.len()))
        {
            return Err(DatagramError::InvalidSegmentSize {
                payload_len: metadata.original_len.max(payload.len()),
                segment_size: segment_size.get(),
            });
        }
        if let Some(segment_size) = metadata.segment_size {
            let count = metadata
                .original_len
                .max(payload.len())
                .div_ceil(segment_size.get());
            if count > 64 {
                return Err(DatagramError::TooManySegments { count, max: 64 });
            }
        }
        let mut state = self.lock();
        let held = usize::from(state.endpoints[other(self.side)].held.is_some());
        let endpoint = &mut state.endpoints[self.side];
        if endpoint.queue.len() + held >= self.shared.capacity {
            return Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                "in-memory datagram receive queue is full",
            )
            .into());
        }
        metadata.len = payload.len();
        metadata.original_len = metadata.original_len.max(payload.len());
        endpoint
            .queue
            .push_back(OwnedDatagram { payload, metadata });
        let waker = endpoint.recv_waker.take();
        drop(state);
        if let Some(waker) = waker {
            waker.wake();
        }
        Ok(())
    }

    /// Change the segmented-send limit exposed by both endpoints.
    ///
    /// This deterministic hook lets protocol tests model a backend that lowers
    /// its offload limit after a runtime rejection. Already-created sender
    /// handles observe the new value through their next capability query.
    pub fn set_max_send_segments(&self, value: NonZeroUsize) {
        self.shared
            .max_send_segments
            .store(value.get().min(64), Ordering::Relaxed);
    }

    /// Lower the payload limit both endpoints expose and enforce, as a UDP tunnel whose path
    /// shrank does; larger sends fail with [`DatagramError::PayloadTooLarge`]. Existing
    /// sender handles observe it on their next send.
    pub fn set_max_payload(&self, value: usize) {
        self.shared.max_payload.store(value, Ordering::Relaxed);
    }

    /// Let both endpoints select a reply's source port too (off by default), as a
    /// transparent proxy flow can.
    pub fn set_send_source_port(&self, enabled: bool) {
        self.shared
            .send_source_port
            .store(enabled, Ordering::Relaxed);
    }

    fn lock(&self) -> MutexGuard<'_, PairState> {
        self.shared.state.lock()
    }
}

/// Deterministic outbound faults for a [`MemoryDatagramSocket`].
#[derive(Clone)]
pub struct MemoryDatagramControl {
    shared: Arc<Shared>,
    side: usize,
}

impl std::fmt::Debug for MemoryDatagramControl {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("MemoryDatagramControl")
            .field("stats", &self.stats())
            .finish_non_exhaustive()
    }
}

/// Faults actually applied, counted after segmented sends are split.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MemoryDatagramFaultStats {
    /// Datagrams discarded while reporting a successful send.
    pub dropped: usize,
    /// Datagrams delivered twice.
    pub duplicated: usize,
    /// Pairs delivered in reverse send order.
    pub reordered_pairs: usize,
}

impl MemoryDatagramControl {
    /// Lower the payload limit both endpoints expose and enforce; see
    /// [`MemoryDatagramSocket::set_max_payload`]. Works after the sockets moved into their
    /// owners.
    pub fn set_max_payload(&self, value: usize) {
        self.shared.max_payload.store(value, Ordering::Relaxed);
    }

    /// Drop the next `count` outbound datagrams, including individual GSO segments.
    /// Replaces any remaining drop count. Dropped datagrams consume no queue space.
    pub fn drop_next(&self, count: usize) {
        let mut state = self.shared.state.lock();
        let endpoint = &mut state.endpoints[self.side];
        endpoint.drop_next = count;
        let waiters = take_waiters(&mut endpoint.send_waiters);
        drop(state);
        wake_all(waiters);
    }

    /// Deliver each of the next `count` surviving outbound datagrams twice, including
    /// individual GSO segments. Replaces any remaining duplication count.
    ///
    /// Duplicates never take part in admission: a copy uses a queue slot only when one is
    /// spare after the whole send was admitted, and is otherwise skipped without consuming
    /// the count. Drops happen first; a copy is delivered before a held reordered original.
    pub fn duplicate_next(&self, count: usize) {
        let mut state = self.shared.state.lock();
        let endpoint = &mut state.endpoints[self.side];
        endpoint.duplicate_next = count;
        let waiters = take_waiters(&mut endpoint.send_waiters);
        drop(state);
        wake_all(waiters);
    }

    /// Hold one outgoing datagram until the following datagram can pass it.
    ///
    /// Requires at least two queue slots. Reserves one slot by lowering the
    /// segmented-send limit to at most `capacity - 1`, so a held datagram never
    /// prevents an otherwise empty receive queue from accepting a GSO batch.
    /// Drops happen before reordering; only surviving datagrams form the pair.
    pub fn reorder_next_pair(&self) -> Result<(), DatagramError> {
        let Some(max_segments) = self.shared.capacity.checked_sub(1).filter(|n| *n > 0) else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "datagram reordering needs at least two queue slots",
            )
            .into());
        };
        self.shared
            .max_send_segments
            .fetch_min(max_segments, Ordering::Relaxed);
        self.shared.state.lock().endpoints[self.side].reorder_next = true;
        Ok(())
    }

    /// Return cumulative applied faults for this direction.
    #[must_use]
    pub fn stats(&self) -> MemoryDatagramFaultStats {
        self.shared.state.lock().endpoints[self.side].fault_stats
    }
}

impl std::fmt::Debug for MemoryDatagramSocket {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("MemoryDatagramSocket")
            .field("local_addr", &self.shared.addresses[self.side])
            .field("peer_addr", &self.shared.addresses[other(self.side)])
            .field("capacity", &self.shared.capacity)
            .finish()
    }
}

impl Drop for MemoryDatagramSocket {
    fn drop(&mut self) {
        let mut state = self.shared.state.lock();
        state.endpoints[self.side].receiver_alive = false;
        let peer = other(self.side);
        let recv_waker = if state.endpoints[self.side].senders == 0 {
            state.endpoints[peer].recv_waker.take()
        } else {
            None
        };
        let send_wakers = take_waiters(&mut state.endpoints[peer].send_waiters);
        drop(state);
        if let Some(waker) = recv_waker {
            waker.wake();
        }
        wake_all(send_wakers);
    }
}

impl Socket for MemoryDatagramSocket {
    fn local_addr(&self) -> io::Result<SocketAddress> {
        Ok(self.shared.addresses[self.side])
    }

    fn peer_addr(&self) -> io::Result<SocketAddress> {
        Ok(self.shared.addresses[other(self.side)])
    }
}

impl DatagramSocket for MemoryDatagramSocket {
    type Sender = MemoryDatagramSender;

    fn create_sender(&self) -> Self::Sender {
        self.shared.state.lock().endpoints[self.side].senders += 1;
        MemoryDatagramSender {
            shared: self.shared.clone(),
            side: self.side,
            waiter: Arc::new(SendWaiter::default()),
        }
    }

    fn poll_recv(
        &mut self,
        cx: &mut Context<'_>,
        buffers: &mut [IoSliceMut<'_>],
        metadata: &mut [DatagramMetadata],
    ) -> Poll<Result<usize, DatagramError>> {
        if buffers.len() != metadata.len() {
            return Poll::Ready(Err(DatagramError::ReceiveSlotMismatch {
                buffers: buffers.len(),
                metadata: metadata.len(),
            }));
        }
        if buffers.is_empty() {
            return Poll::Ready(Err(DatagramError::EmptyReceiveBatch));
        }

        let mut state = self.lock();
        let peer = other(self.side);
        let mut received = 0;
        while received < buffers.len() {
            let Some(packet) = state.endpoints[self.side].queue.pop_front() else {
                break;
            };
            let copied = packet.payload.len().min(buffers[received].len());
            buffers[received][..copied].copy_from_slice(&packet.payload[..copied]);
            metadata[received] = DatagramMetadata {
                len: copied,
                truncated: copied < packet.payload.len() || packet.metadata.truncated,
                ..packet.metadata
            };
            received += 1;
        }

        if received > 0 {
            let wakers = take_waiters(&mut state.endpoints[peer].send_waiters);
            drop(state);
            wake_all(wakers);
            return Poll::Ready(Ok(received));
        }
        if !state.endpoints[peer].receiver_alive && state.endpoints[peer].senders == 0 {
            return Poll::Ready(Err(DatagramError::Closed));
        }
        register(&mut state.endpoints[self.side].recv_waker, cx.waker());
        Poll::Pending
    }

    fn capabilities(&self) -> DatagramCapabilities {
        memory_capabilities(&self.shared)
    }
}

/// Send handle for a [`MemoryDatagramSocket`].
pub struct MemoryDatagramSender {
    shared: Arc<Shared>,
    side: usize,
    waiter: Arc<SendWaiter>,
}

/// Another handle with its own readiness registration, as [`DatagramSocket::create_sender`]
/// gives.
impl Clone for MemoryDatagramSender {
    fn clone(&self) -> Self {
        self.lock().endpoints[self.side].senders += 1;
        Self {
            shared: self.shared.clone(),
            side: self.side,
            waiter: Arc::new(SendWaiter::default()),
        }
    }
}

impl MemoryDatagramSender {
    fn lock(&self) -> MutexGuard<'_, PairState> {
        self.shared.state.lock()
    }
}

impl std::fmt::Debug for MemoryDatagramSender {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("MemoryDatagramSender")
            .field("local_addr", &self.shared.addresses[self.side])
            .finish()
    }
}

impl Drop for MemoryDatagramSender {
    fn drop(&mut self) {
        let mut state = self.shared.state.lock();
        state.endpoints[self.side].senders = state.endpoints[self.side].senders.saturating_sub(1);
        state.endpoints[self.side]
            .send_waiters
            .retain(|waiter| waiter.as_ptr() != Arc::as_ptr(&self.waiter));
        let recv_waker = if state.endpoints[self.side].senders == 0
            && !state.endpoints[self.side].receiver_alive
        {
            let peer = other(self.side);
            state.endpoints[peer].recv_waker.take()
        } else {
            None
        };
        drop(state);
        if let Some(waker) = recv_waker {
            waker.wake();
        }
    }
}

impl DatagramSender for MemoryDatagramSender {
    fn poll_send(
        &mut self,
        cx: &mut Context<'_>,
        datagram: &SendDatagram<'_>,
    ) -> Poll<Result<(), DatagramError>> {
        if let Err(error) = datagram.validate(memory_capabilities(&self.shared)) {
            return Poll::Ready(Err(error));
        }

        let peer = other(self.side);
        let target = self.shared.addresses[peer];
        let interface = datagram
            .source_interface()
            .filter(|&interface| interface != 0);
        let bound = self.shared.addresses[self.side];
        let interface = interface.or_else(|| bound.interface_zone());
        let destination = resolve_destination_zone(datagram.destination(), interface.unwrap_or(0))?;
        if destination != target {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::AddrNotAvailable,
                "destination is not this in-memory socket's peer",
            )
            .into()));
        }
        let segment_size = datagram
            .segment_size()
            .map_or(datagram.payload().len(), NonZeroUsize::get);
        let segment_count = datagram.segment_count();
        let mut state = self.lock();
        if !state.endpoints[peer].receiver_alive {
            return Poll::Ready(Err(DatagramError::Closed));
        }
        let retained = state.endpoints[peer].queue.len()
            + usize::from(state.endpoints[self.side].held.is_some());
        let incoming = segment_count.saturating_sub(state.endpoints[self.side].drop_next);
        if retained + incoming > self.shared.capacity {
            register_waiter(
                &mut state.endpoints[self.side].send_waiters,
                &self.waiter,
                cx.waker(),
            );
            return Poll::Pending;
        }

        let source_port = datagram.source_port().unwrap_or(bound.port());
        let source = datagram
            .source_address()
            .unwrap_or(bound)
            .with_port(source_port);
        let source = resolve_destination_zone(source, interface.unwrap_or(0))?;
        // The receiving side reports its own interface, whatever the sender selected.
        let interface = target.interface_zone().unwrap_or((peer + 1) as u32);
        // Slots left once every admitted original is placed: only these can hold copies.
        let mut spare = self.shared.capacity - (retained + incoming);
        let chunks: Box<dyn Iterator<Item = &[u8]> + '_> = if datagram.segment_size().is_some() {
            Box::new(datagram.payload().chunks(segment_size))
        } else {
            Box::new(std::iter::once(datagram.payload()))
        };
        for payload in chunks {
            let endpoint = &mut state.endpoints[self.side];
            if endpoint.drop_next > 0 {
                endpoint.drop_next -= 1;
                endpoint.fault_stats.dropped += 1;
                continue;
            }
            let packet = OwnedDatagram {
                payload: payload.to_vec(),
                metadata: DatagramMetadata {
                    len: payload.len(),
                    original_len: payload.len(),
                    segment_size: None,
                    peer: source,
                    local: destination,
                    original_destination: None,
                    mark: datagram.mark(),
                    interface_index: Some(interface),
                    ecn: Some(datagram.ecn().unwrap_or(EcnCodepoint::NotEct)),
                    timestamp: None,
                    truncated: false,
                },
            };
            if endpoint.duplicate_next > 0 && spare > 0 {
                spare -= 1;
                endpoint.duplicate_next -= 1;
                endpoint.fault_stats.duplicated += 1;
                let copy = OwnedDatagram {
                    payload: packet.payload.clone(),
                    metadata: packet.metadata,
                };
                state.deliver(peer, copy);
            }
            let endpoint = &mut state.endpoints[self.side];
            if endpoint.reorder_next {
                if let Some(held) = endpoint.held.take() {
                    endpoint.reorder_next = false;
                    endpoint.fault_stats.reordered_pairs += 1;
                    state.deliver(peer, packet);
                    state.deliver(peer, held);
                } else {
                    endpoint.held = Some(packet);
                }
            } else {
                state.deliver(peer, packet);
            }
        }
        let waker = state.endpoints[peer].recv_waker.take();
        drop(state);
        if let Some(waker) = waker {
            waker.wake();
        }
        Poll::Ready(Ok(()))
    }

    fn capabilities(&self) -> DatagramCapabilities {
        memory_capabilities(&self.shared)
    }
}

struct Shared {
    state: Mutex<PairState>,
    addresses: [SocketAddress; 2],
    capacity: usize,
    max_send_segments: AtomicUsize,
    /// A payload limit for both families; `usize::MAX` keeps the UDP maxima.
    max_payload: AtomicUsize,
    send_source_port: AtomicBool,
}

struct PairState {
    endpoints: [EndpointState; 2],
    sequence: NonZeroU64,
}

impl PairState {
    fn deliver(&mut self, peer: usize, mut packet: OwnedDatagram) {
        packet.metadata.timestamp = Some(ReceiveTimestamp::Monotonic(Duration::from_nanos(
            self.sequence.get(),
        )));
        self.sequence = self.sequence.checked_add(1).unwrap_or(NonZeroU64::MAX);
        self.endpoints[peer].queue.push_back(packet);
    }
}

struct EndpointState {
    receiver_alive: bool,
    senders: usize,
    queue: VecDeque<OwnedDatagram>,
    recv_waker: Option<Waker>,
    send_waiters: Vec<Weak<SendWaiter>>,
    drop_next: usize,
    duplicate_next: usize,
    reorder_next: bool,
    held: Option<OwnedDatagram>,
    fault_stats: MemoryDatagramFaultStats,
}

#[derive(Default)]
struct SendWaiter {
    waker: Mutex<Option<Waker>>,
}

impl EndpointState {
    fn new() -> Self {
        Self {
            receiver_alive: true,
            senders: 0,
            queue: VecDeque::new(),
            recv_waker: None,
            send_waiters: Vec::new(),
            drop_next: 0,
            duplicate_next: 0,
            reorder_next: false,
            held: None,
            fault_stats: MemoryDatagramFaultStats::default(),
        }
    }
}

struct OwnedDatagram {
    payload: Vec<u8>,
    metadata: DatagramMetadata,
}

const fn other(side: usize) -> usize {
    side ^ 1
}

fn register(slot: &mut Option<Waker>, waker: &Waker) {
    if slot
        .as_ref()
        .is_none_or(|current| !current.will_wake(waker))
    {
        *slot = Some(waker.clone());
    }
}

fn register_waiter(waiters: &mut Vec<Weak<SendWaiter>>, waiter: &Arc<SendWaiter>, waker: &Waker) {
    register(&mut waiter.waker.lock(), waker);
    waiters.retain(|registered| registered.strong_count() != 0);
    if !waiters
        .iter()
        .any(|registered| registered.as_ptr() == Arc::as_ptr(waiter))
    {
        waiters.push(Arc::downgrade(waiter));
    }
}

fn take_waiters(waiters: &mut Vec<Weak<SendWaiter>>) -> Vec<Waker> {
    waiters
        .drain(..)
        .filter_map(|waiter| waiter.upgrade())
        .filter_map(|waiter| waiter.waker.lock().take())
        .collect()
}

fn wake_all(waiters: Vec<Waker>) {
    for waker in waiters {
        waker.wake();
    }
}

fn memory_capabilities(shared: &Shared) -> DatagramCapabilities {
    let batch_limit = shared.capacity.min(64);
    let segment_limit = shared
        .max_send_segments
        .load(Ordering::Relaxed)
        .min(batch_limit);
    let max_payload = shared.max_payload.load(Ordering::Relaxed);
    DatagramCapabilities {
        max_payload_ipv4: crate::MAX_UDP_PAYLOAD_IPV4.min(max_payload),
        max_payload_ipv6: crate::MAX_UDP_PAYLOAD_IPV6.min(max_payload),
        max_receive_payload: None,
        max_receive_batch: batch_limit,
        max_send_batch: batch_limit,
        max_send_segments: segment_limit,
        max_receive_segments: 64,
        min_receive_buffer_size: 0,
        may_fragment: false,
        send_ecn: true,
        receive_ecn: true,
        send_source_ip: true,
        send_source_port: shared.send_source_port.load(Ordering::Relaxed),
        receive_local_ip: true,
        receive_interface: true,
        receive_original_destination: true,
        receive_mark: true,
        send_mark: true,
        receive_timestamp: true,
        receive_truncation: true,
    }
}

#[cfg(test)]
mod tests {
    use std::assert_matches;
    use std::{
        pin::pin,
        sync::atomic::AtomicUsize,
        task::{Context, Poll, Wake, Waker},
    };

    use super::*;
    use crate::{DatagramSenderExt as _, DatagramSocketExt as _};

    fn memory_pair(capacity: NonZeroUsize) -> (MemoryDatagramSocket, MemoryDatagramSocket) {
        MemoryDatagramSocket::pair(
            SocketAddress::local_ipv4(40_000),
            SocketAddress::local_ipv4(40_001),
            capacity,
        )
    }

    #[derive(Default)]
    struct WakeCounter(AtomicUsize);

    impl Wake for WakeCounter {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, Ordering::Relaxed);
        }
    }

    #[tokio::test]
    async fn loss_counts_individual_gso_segments() {
        let (mut receiver, socket) = memory_pair(NonZeroUsize::new(4).unwrap());
        let control = socket.fault_control();
        control.drop_next(2);
        let mut sender = socket.create_sender();
        sender
            .send(
                SendDatagram::new(receiver.local_addr().unwrap(), b"aabbcc")
                    .with_segment_size(NonZeroUsize::new(2).unwrap()),
            )
            .await
            .unwrap();

        let mut buffer = [0; 2];
        assert_eq!(receiver.recv(&mut buffer).await.unwrap().len, 2);
        assert_eq!(&buffer, b"cc");
        assert_eq!(control.stats().dropped, 2);
        assert_eq!(control.stats().reordered_pairs, 0);
        assert_eq!(socket.fault_control().stats(), control.stats());
    }

    #[tokio::test]
    async fn duplication_delivers_each_surviving_segment_twice() {
        let (mut receiver, socket) = memory_pair(NonZeroUsize::new(4).unwrap());
        let control = socket.fault_control();
        control.drop_next(1);
        control.duplicate_next(1);
        let mut sender = socket.create_sender();
        sender
            .send(
                SendDatagram::new(receiver.local_addr().unwrap(), b"aabbcc")
                    .with_segment_size(NonZeroUsize::new(2).unwrap()),
            )
            .await
            .unwrap();

        let mut received = Vec::new();
        for _ in 0..3 {
            let mut buffer = [0; 2];
            assert_eq!(receiver.recv(&mut buffer).await.unwrap().len, 2);
            received.push(buffer);
        }
        assert_eq!(received, [*b"bb", *b"bb", *b"cc"]);
        assert_eq!(control.stats().dropped, 1);
        assert_eq!(control.stats().duplicated, 1);
    }

    /// One send poll: an admissible send completes without being woken.
    fn send_now(
        sender: &mut MemoryDatagramSender,
        datagram: &SendDatagram<'_>,
    ) -> Poll<Result<(), DatagramError>> {
        sender.poll_send(&mut Context::from_waker(Waker::noop()), datagram)
    }

    #[tokio::test]
    async fn duplication_never_blocks_an_admissible_send() {
        // A single slot, and a full-size GSO batch: no room for copies, nothing parked.
        for (capacity, payload) in [(1, &b"xx"[..]), (4, &b"aabbccdd"[..])] {
            let (mut receiver, socket) = memory_pair(NonZeroUsize::new(capacity).unwrap());
            let control = socket.fault_control();
            control.duplicate_next(1);
            let mut sender = socket.create_sender();
            let destination = receiver.local_addr().unwrap();
            let datagram = SendDatagram::new(destination, payload);
            let datagram = if payload.len() > 2 {
                datagram.with_segment_size(NonZeroUsize::new(2).unwrap())
            } else {
                datagram
            };
            assert_matches!(send_now(&mut sender, &datagram), Poll::Ready(Ok(())));
            let mut received = Vec::new();
            for _ in 0..payload.len() / 2 {
                let mut buffer = [0; 2];
                receiver.recv(&mut buffer).await.unwrap();
                received.push(buffer);
            }
            assert_eq!(received.len(), payload.len() / 2);
            assert!(receiver.shared.state.lock().endpoints[0].queue.is_empty());
            assert_eq!(control.stats().duplicated, 0);
        }
    }

    #[tokio::test]
    async fn duplication_uses_only_spare_slots_beside_a_held_reorder() {
        let (mut receiver, socket) = memory_pair(NonZeroUsize::new(2).unwrap());
        let control = socket.fault_control();
        control.reorder_next_pair().unwrap();
        control.duplicate_next(2);
        let mut sender = socket.create_sender();
        let destination = receiver.local_addr().unwrap();
        // Held for reordering; its copy fills the only other slot.
        assert_matches!(
            send_now(&mut sender, &SendDatagram::new(destination, b"one")),
            Poll::Ready(Ok(()))
        );
        let mut buffer = [0; 3];
        receiver.recv(&mut buffer).await.unwrap();
        assert_eq!(&buffer, b"one");
        // The next send still fits beside the held datagram, now without a spare slot.
        assert_matches!(
            send_now(&mut sender, &SendDatagram::new(destination, b"two")),
            Poll::Ready(Ok(()))
        );
        let mut order = Vec::new();
        for _ in 0..2 {
            let mut buffer = [0; 3];
            receiver.recv(&mut buffer).await.unwrap();
            order.push(buffer);
        }
        assert_eq!(order, [*b"two", *b"one"]);
        assert_eq!(control.stats().duplicated, 1);
        assert_eq!(control.stats().reordered_pairs, 1);
    }

    #[tokio::test]
    async fn changing_duplication_wakes_waiting_senders() {
        let (receiver, socket) = memory_pair(NonZeroUsize::new(1).unwrap());
        let mut sender = socket.create_sender();
        let destination = receiver.local_addr().unwrap();
        sender
            .send(SendDatagram::new(destination, b"full"))
            .await
            .unwrap();
        let wakes = Arc::new(WakeCounter::default());
        let waker = Waker::from(wakes.clone());
        let mut cx = Context::from_waker(&waker);
        let datagram = SendDatagram::new(destination, b"wait");
        assert!(sender.poll_send(&mut cx, &datagram).is_pending());
        socket.fault_control().duplicate_next(3);
        assert!(wakes.0.load(Ordering::Relaxed) > 0);
    }

    #[tokio::test]
    async fn reordering_preserves_gso_boundaries_and_queue_bound() {
        let (mut receiver, socket) = memory_pair(NonZeroUsize::new(4).unwrap());
        let control = socket.fault_control();
        control.reorder_next_pair().unwrap();
        let mut sender = socket.create_sender();
        let destination = receiver.local_addr().unwrap();
        sender
            .send(SendDatagram::new(destination, b"first"))
            .await
            .unwrap();
        assert!(receiver.shared.state.lock().endpoints[0].queue.is_empty());
        sender
            .send(
                SendDatagram::new(destination, b"aabbcc")
                    .with_segment_size(NonZeroUsize::new(2).unwrap()),
            )
            .await
            .unwrap();
        assert_eq!(receiver.shared.state.lock().endpoints[0].queue.len(), 4);
        assert_matches!(
            sender.poll_send(
                &mut Context::from_waker(Waker::noop()),
                &SendDatagram::new(destination, b"full"),
            ),
            Poll::Pending,
        );
        for expected in [b"aa".as_slice(), b"first", b"bb", b"cc"] {
            let mut buffer = [0; 8];
            let metadata = receiver.recv(&mut buffer).await.unwrap();
            assert_eq!(&buffer[..metadata.len], expected);
        }
        assert_eq!(control.stats().reordered_pairs, 1);
        assert_eq!(control.stats().dropped, 0);
    }

    #[tokio::test]
    async fn dropped_datagrams_do_not_need_queue_capacity() {
        let (mut receiver, socket) = memory_pair(NonZeroUsize::MIN);
        let control = socket.fault_control();
        assert!(control.reorder_next_pair().is_err());
        let mut sender = socket.create_sender();
        let destination = receiver.local_addr().unwrap();
        sender
            .send(SendDatagram::new(destination, b"kept"))
            .await
            .unwrap();
        let wake_counter = Arc::new(WakeCounter::default());
        let waker = Waker::from(wake_counter.clone());
        let mut context = Context::from_waker(&waker);
        let lost = SendDatagram::new(destination, b"lost");
        assert!(sender.poll_send(&mut context, &lost).is_pending());
        control.drop_next(1);
        assert_eq!(wake_counter.0.load(Ordering::Relaxed), 1);
        assert_matches!(sender.poll_send(&mut context, &lost), Poll::Ready(Ok(())));
        assert_eq!(control.stats().dropped, 1);
        let mut buffer = [0; 4];
        receiver.recv(&mut buffer).await.unwrap();
        assert_eq!(&buffer, b"kept");
    }

    #[tokio::test]
    async fn fault_handle_does_not_keep_peer_open() {
        let (mut receiver, socket) = memory_pair(NonZeroUsize::new(2).unwrap());
        let control = socket.fault_control();
        control.reorder_next_pair().unwrap();
        let mut sender = socket.create_sender();
        sender
            .send(SendDatagram::new(receiver.local_addr().unwrap(), b"held"))
            .await
            .unwrap();
        drop(sender);
        drop(socket);
        let mut buffer = [0; 8];
        assert_matches!(receiver.recv(&mut buffer).await, Err(DatagramError::Closed));
        assert_eq!(control.stats().reordered_pairs, 0);
    }

    #[tokio::test]
    async fn preserves_boundaries_metadata_and_zero_length() {
        let (mut receiver, sender_socket) = memory_pair(NonZeroUsize::MIN);
        let destination = receiver.local_addr().unwrap();
        let mut sender = sender_socket.create_sender();

        sender
            .send(SendDatagram::new(destination, b"").with_ecn(EcnCodepoint::Ce))
            .await
            .unwrap();
        let mut buffer = [0; 8];
        let metadata = receiver.recv(&mut buffer).await.unwrap();

        assert_eq!(metadata.len, 0);
        assert_eq!(metadata.original_len, 0);
        assert_eq!(metadata.interface_index, Some(1));
        assert_eq!(metadata.ecn, Some(EcnCodepoint::Ce));
        assert!(!metadata.truncated);
    }

    #[tokio::test]
    async fn a_reply_uses_the_peer_address_from_the_packet() {
        let first = "[fe80::1%3]:4000".parse::<SocketAddress>().unwrap();
        let second = "[fe80::2%3]:4001".parse::<SocketAddress>().unwrap();
        let (mut client, mut server) = MemoryDatagramSocket::pair(first, second, NonZeroUsize::MIN);
        client
            .create_sender()
            .send(SendDatagram::new(second, b"request"))
            .await
            .unwrap();

        let mut buf = [0; 16];
        let request = server.recv(&mut buf).await.unwrap();
        assert_eq!(&buf[..request.len], b"request");
        assert_eq!(request.peer, first);
        assert_eq!(server.peer_addr().unwrap(), first);

        server
            .create_sender()
            .send(SendDatagram::new(request.peer, b"reply"))
            .await
            .unwrap();
        let reply = client.recv(&mut buf).await.unwrap();
        assert_eq!(&buf[..reply.len], b"reply");
        assert_eq!(reply.peer, second);
    }

    #[tokio::test]
    async fn a_source_interface_hint_does_not_change_the_receiving_interface() {
        let first = SocketAddress::local_ipv4(4000);
        let second = SocketAddress::local_ipv4(4001);
        let (client, mut server) =
            MemoryDatagramSocket::pair(first, second, NonZeroUsize::new(2).unwrap());
        let mut sender = client.create_sender();
        sender
            .send(SendDatagram::new(second, b"plain"))
            .await
            .unwrap();
        sender
            .send(SendDatagram::new(second, b"hinted").with_source_interface(9))
            .await
            .unwrap();
        let mut buf = [0; 16];
        let plain = server.recv(&mut buf).await.unwrap();
        let hinted = server.recv(&mut buf).await.unwrap();
        assert_eq!(&buf[..hinted.len], b"hinted");
        assert_eq!(hinted.interface_index, plain.interface_index);
    }

    #[tokio::test]
    async fn a_conflicting_destination_interface_does_not_enqueue_a_packet() {
        let first = "[fe80::1]:4000".parse::<SocketAddress>().unwrap();
        let second = "[fe80::2%3]:4001".parse::<SocketAddress>().unwrap();
        let (client, mut server) = MemoryDatagramSocket::pair(first, second, NonZeroUsize::MIN);
        let mut sender = client.create_sender();
        let wrong_interface = second.scope_id() + 1;
        assert_matches!(
            sender
                .send(SendDatagram::new(second, b"wrong").with_source_interface(wrong_interface))
                .await,
            Err(DatagramError::Io(error)) if error.kind() == io::ErrorKind::InvalidInput
        );

        sender
            .send(SendDatagram::new(second, b"right").with_source_interface(second.scope_id()))
            .await
            .unwrap();
        let mut buf = [0; 16];
        let received = server.recv(&mut buf).await.unwrap();
        assert_eq!(&buf[..received.len], b"right");
        assert_eq!(received.interface_index, Some(second.scope_id()));
    }

    #[test]
    fn pair_uses_the_supplied_endpoint_addresses() {
        let first = SocketAddress::local_ipv4(41_000);
        let second = SocketAddress::local_ipv6(41_001);
        let (first_socket, second_socket) =
            MemoryDatagramSocket::pair(first, second, NonZeroUsize::MIN);

        assert_eq!(first_socket.local_addr().unwrap(), first);
        assert_eq!(first_socket.peer_addr().unwrap(), second);
        assert_eq!(second_socket.local_addr().unwrap(), second);
        assert_eq!(second_socket.peer_addr().unwrap(), first);
    }

    #[tokio::test]
    async fn reports_truncation_without_consuming_the_next_datagram() {
        let (mut receiver, sender_socket) = memory_pair(NonZeroUsize::new(2).unwrap());
        let destination = receiver.local_addr().unwrap();
        let mut sender = sender_socket.create_sender();
        sender
            .send(SendDatagram::new(destination, b"large"))
            .await
            .unwrap();
        sender
            .send(SendDatagram::new(destination, b"ok"))
            .await
            .unwrap();

        let mut small = [0; 2];
        let first = receiver.recv(&mut small).await.unwrap();
        assert_eq!(first.len, 2);
        assert!(first.truncated);
        assert_eq!(first.original_len, 5);

        let mut next = [0; 2];
        let second = receiver.recv(&mut next).await.unwrap();
        assert_eq!(&next, b"ok");
        assert!(!second.truncated);
    }

    #[tokio::test]
    async fn shutdown_closes_both_directions() {
        let (mut socket, peer) = memory_pair(NonZeroUsize::MIN);
        let destination = peer.local_addr().unwrap();
        let mut sender = socket.create_sender();
        drop(peer);

        assert_matches!(
            sender
                .send(SendDatagram::new(destination, b"after close"))
                .await,
            Err(DatagramError::Closed),
        );

        let mut buffer = [0; 1];
        assert_matches!(socket.recv(&mut buffer).await, Err(DatagramError::Closed));
    }

    #[test]
    fn receive_closes_after_the_last_sender_is_dropped() {
        let (mut receiver, sender_socket) = memory_pair(NonZeroUsize::MIN);
        let sender = sender_socket.create_sender();

        let wake_counter = Arc::new(WakeCounter::default());
        let waker = Waker::from(wake_counter.clone());
        let mut context = Context::from_waker(&waker);
        let mut buffer = [0];
        let mut buffers = [IoSliceMut::new(&mut buffer)];
        let mut metadata = [DatagramMetadata::empty()];
        assert_matches!(
            receiver.poll_recv(&mut context, &mut buffers, &mut metadata),
            Poll::Pending,
        );

        drop(sender_socket);
        assert_eq!(wake_counter.0.load(Ordering::Relaxed), 0);
        assert_matches!(
            receiver.poll_recv(&mut context, &mut buffers, &mut metadata),
            Poll::Pending,
        );

        drop(sender);
        assert_eq!(wake_counter.0.load(Ordering::Relaxed), 1);
        assert_matches!(
            receiver.poll_recv(&mut context, &mut buffers, &mut metadata),
            Poll::Ready(Err(DatagramError::Closed)),
        );
    }

    #[test]
    fn capability_changes_reach_existing_senders() {
        let (socket, peer) = memory_pair(NonZeroUsize::new(64).unwrap());
        let sender = peer.create_sender();
        assert_eq!(socket.capabilities(), sender.capabilities());
        assert!(socket.capabilities().receive_interface);
        assert_eq!(sender.capabilities().max_send_segments, 64);

        socket.set_max_send_segments(NonZeroUsize::MIN);
        assert_eq!(sender.capabilities().max_send_segments, 1);
    }

    #[test]
    fn full_queue_tracks_each_live_sender_once() {
        let (mut receiver, sender_socket) = memory_pair(NonZeroUsize::MIN);
        let destination = receiver.local_addr().unwrap();
        let mut first = sender_socket.create_sender();
        let mut second = sender_socket.create_sender();
        let mut cancelled = sender_socket.create_sender();
        let mut filler = sender_socket.create_sender();
        let old_first = Arc::new(WakeCounter::default());
        let new_first = Arc::new(WakeCounter::default());
        let live_second = Arc::new(WakeCounter::default());
        let dropped = Arc::new(WakeCounter::default());

        let mut filler_context = Context::from_waker(Waker::noop());
        assert_matches!(
            filler.poll_send(
                &mut filler_context,
                &SendDatagram::new(destination, b"full")
            ),
            Poll::Ready(Ok(())),
        );

        let old_first_waker = Waker::from(old_first.clone());
        let new_first_waker = Waker::from(new_first.clone());
        let live_second_waker = Waker::from(live_second.clone());
        let dropped_waker = Waker::from(dropped.clone());
        assert_matches!(
            first.poll_send(
                &mut Context::from_waker(&old_first_waker),
                &SendDatagram::new(destination, b"a")
            ),
            Poll::Pending,
        );
        assert_matches!(
            first.poll_send(
                &mut Context::from_waker(&new_first_waker),
                &SendDatagram::new(destination, b"a")
            ),
            Poll::Pending,
        );
        assert_matches!(
            second.poll_send(
                &mut Context::from_waker(&live_second_waker),
                &SendDatagram::new(destination, b"b")
            ),
            Poll::Pending,
        );
        assert_matches!(
            cancelled.poll_send(
                &mut Context::from_waker(&dropped_waker),
                &SendDatagram::new(destination, b"cancelled")
            ),
            Poll::Pending,
        );
        drop(cancelled);

        let mut receive_buffer = [0; 8];
        let mut receive = pin!(receiver.recv(&mut receive_buffer));
        assert_matches!(
            receive
                .as_mut()
                .poll(&mut Context::from_waker(Waker::noop())),
            Poll::Ready(Ok(_)),
        );
        assert_eq!(old_first.0.load(Ordering::Relaxed), 0);
        assert_eq!(new_first.0.load(Ordering::Relaxed), 1);
        assert_eq!(live_second.0.load(Ordering::Relaxed), 1);
        assert_eq!(dropped.0.load(Ordering::Relaxed), 0);
    }

    #[tokio::test]
    async fn injected_coalescing_preserves_normative_boundaries() {
        let (mut receiver, _peer) = memory_pair(NonZeroUsize::new(2).unwrap());
        let metadata = DatagramMetadata {
            original_len: 7,
            segment_size: NonZeroUsize::new(3),
            ..DatagramMetadata::empty()
        };
        receiver
            .inject_received(b"abcdefg".to_vec(), metadata)
            .unwrap();

        let mut buffer = [0; 7];
        let metadata = receiver.recv(&mut buffer).await.unwrap();
        assert_eq!(&buffer, b"abcdefg");
        assert_eq!(metadata.segment_count(), 3);
        assert!(!metadata.truncated);

        let invalid = DatagramMetadata {
            original_len: 0,
            segment_size: NonZeroUsize::new(1),
            ..DatagramMetadata::empty()
        };
        assert_matches!(
            receiver.inject_received(Vec::new(), invalid),
            Err(DatagramError::InvalidSegmentSize { .. }),
        );

        let invalid = DatagramMetadata {
            segment_size: NonZeroUsize::new(3),
            ..DatagramMetadata::empty()
        };
        assert_matches!(
            receiver.inject_received(b"abc".to_vec(), invalid),
            Err(DatagramError::InvalidSegmentSize { .. }),
        );

        let valid = DatagramMetadata {
            segment_size: NonZeroUsize::MIN.into(),
            ..DatagramMetadata::empty()
        };
        receiver.inject_received(vec![0; 64], valid).unwrap();

        let invalid = DatagramMetadata {
            segment_size: NonZeroUsize::MIN.into(),
            ..DatagramMetadata::empty()
        };
        assert_matches!(
            receiver.inject_received(vec![0; 65], invalid),
            Err(DatagramError::TooManySegments { count: 65, max: 64 }),
        );
    }
}

#[cfg(test)]
mod endpoint_tests {
    use std::net::IpAddr;

    use super::*;
    use crate::{DatagramSenderExt as _, DatagramSocketExt as _};
    use rama_net::address::SocketAddressV6;

    #[tokio::test]
    async fn replacing_a_memory_sources_ip_does_not_inherit_the_former_native_fields() {
        let bound = SocketAddress::from(SocketAddressV6::new(
            "2001:db8::1".parse().unwrap(),
            5000,
            7,
            12,
        ));
        let peer = SocketAddress::local_ipv6(5001);
        let (socket, mut receiver) = MemoryDatagramSocket::pair(bound, peer, NonZeroUsize::MIN);
        let ip = "fe80::1".parse().unwrap();
        socket
            .create_sender()
            .send(
                SendDatagram::new(peer, b"test")
                    .with_source_ip(IpAddr::V6(ip))
                    .with_source_interface(3),
            )
            .await
            .unwrap();
        let metadata = receiver.recv(&mut [0; 8]).await.unwrap();
        assert!(
            metadata
                .peer
                .eq_exact(&SocketAddressV6::new(ip, 5000, 0, 3).into())
        );
    }
}
