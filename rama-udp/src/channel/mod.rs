//! Bounded ingress for a single peer.

use std::{
    error::Error,
    fmt,
    future::Future as _,
    io::{self, IoSliceMut},
    net::IpAddr,
    num::{NonZeroU8, NonZeroUsize},
    pin::Pin,
    sync::{Arc, Weak},
    task::{Context, Poll},
};

use parking_lot::Mutex;
use rama_core::{
    bytes::Bytes,
    extensions::{Extensions, ExtensionsRef},
};
use rama_net::{
    address::{SocketAddress, ip::IntoCanonicalIpAddr as _},
    stream::Socket,
};
use tokio::sync::{mpsc, oneshot};

pub(crate) mod budget;
use budget::{AdmissionError, Charge, LocalBudget, QueueBudgets};
pub use budget::{QueueBudgetReservation, SharedQueueBudget};

use crate::{
    DatagramCapabilities, DatagramError, DatagramMetadata, DatagramSender, DatagramSocket,
    EcnCodepoint, ReceiveTimestamp, meta::validate_slots,
};

/// Entry and payload limits and the receive profile of a [`DatagramChannelSocket`].
#[derive(Debug, Clone)]
pub struct DatagramChannelConfig {
    entries: NonZeroUsize,
    bytes: NonZeroUsize,
    budgets: QueueBudgets,
    receive: DatagramCapabilities,
    coalesce: u8,
}

impl DatagramChannelConfig {
    /// Set the maximum queued entries and payload bytes for one association.
    #[must_use]
    #[inline(always)]
    pub fn new(queue: NonZeroUsize, bytes: NonZeroUsize) -> Self {
        Self {
            entries: queue,
            bytes,
            budgets: QueueBudgets::default(),
            receive: DatagramCapabilities::portable(),
            coalesce: 1,
        }
    }

    rama_utils::macros::generate_set_and_with! {
        /// Also charge queued payload to a budget shared across associations.
        #[inline(always)]
        pub fn shared_budget(mut self, budget: SharedQueueBudget) -> Self {
            self.budgets.shared = Some(budget);
            self
        }
    }

    rama_utils::macros::generate_set_and_with! {
        /// Describe the receive metadata and native segment limit the producer supplies.
        #[inline(always)]
        pub fn receive_capabilities(mut self, capabilities: DatagramCapabilities) -> Self {
            self.receive = capabilities;
            self
        }
    }

    rama_utils::macros::generate_set_and_with! {
        /// Group up to this many compatible packets already available in the queue.
        ///
        /// The socket never waits to fill a group. Native coalesced entries are passed through.
        #[inline(always)]
        pub fn receive_coalescing(mut self, max_segments: NonZeroU8) -> Self {
            self.coalesce = max_segments.get();
            self
        }
    }

    rama_utils::macros::generate_set_and_with! {
        #[inline(always)]
        pub(crate) fn budgets(mut self, budgets: QueueBudgets) -> Self {
            self.budgets = budgets;
            self
        }
    }
}

/// Why ingress discarded a datagram.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum DatagramIngressError {
    /// The channel's entry limit was reached.
    Full,
    /// The channel or a shared byte budget was exhausted.
    Budget,
    /// The receiving socket closed.
    Closed,
    /// The metadata, peer, native segment count or payload length was invalid.
    Invalid,
}

impl fmt::Display for DatagramIngressError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Full => "datagram ingress queue full",
            Self::Budget => "datagram ingress byte budget exhausted",
            Self::Closed => "datagram ingress closed",
            Self::Invalid => "invalid datagram ingress packet",
        })
    }
}

impl Error for DatagramIngressError {}

impl From<AdmissionError> for DatagramIngressError {
    #[inline(always)]
    fn from(error: AdmissionError) -> Self {
        match error {
            AdmissionError::Full => Self::Full,
            AdmissionError::AssociationBytes
            | AdmissionError::DemuxBytes
            | AdmissionError::SharedBytes => Self::Budget,
            AdmissionError::Closed => Self::Closed,
            AdmissionError::Invalid => Self::Invalid,
        }
    }
}

struct Queued {
    _charge: Charge,
    payload: Bytes,
    metadata: QueuedMetadata,
}

#[derive(Clone, Copy)]
struct QueuedMetadata {
    original_len: usize,
    segment_size: Option<NonZeroUsize>,
    local: SocketAddress,
    original_destination: Option<SocketAddress>,
    interface_index: Option<u32>,
    mark: Option<u32>,
    ecn: Option<EcnCodepoint>,
    timestamp: Option<ReceiveTimestamp>,
    truncated: bool,
    mapped_peer: bool,
}

impl QueuedMetadata {
    #[inline]
    fn new(metadata: DatagramMetadata, channel_peer: SocketAddress) -> Self {
        let DatagramMetadata {
            len: _,
            original_len,
            segment_size,
            peer,
            local,
            original_destination,
            interface_index,
            mark,
            ecn,
            timestamp,
            truncated,
        } = metadata;
        debug_assert!(peer == channel_peer || metadata.is_from(channel_peer));
        Self {
            original_len,
            segment_size,
            local,
            original_destination,
            interface_index,
            mark,
            ecn,
            timestamp,
            truncated,
            mapped_peer: peer != channel_peer,
        }
    }

    #[inline]
    fn restore(&self, len: usize, mut peer: SocketAddress) -> DatagramMetadata {
        // Admission accepts either representation of an IPv4 peer. Preserve the
        // caller's representation so mapped and unmapped packets still group separately.
        if self.mapped_peer
            && let IpAddr::V4(ip) = peer.ip_addr
        {
            peer.ip_addr = ip.to_ipv6_mapped().into();
        }
        DatagramMetadata {
            len,
            original_len: self.original_len,
            segment_size: self.segment_size,
            peer,
            local: self.local,
            original_destination: self.original_destination,
            interface_index: self.interface_index,
            mark: self.mark,
            ecn: self.ecn,
            timestamp: self.timestamp,
            truncated: self.truncated,
        }
    }

    #[inline(always)]
    fn can_coalesce(&self, next: &Self) -> bool {
        next.segment_size.is_none()
            && self.mapped_peer == next.mapped_peer
            && self.local == next.local
            && self.original_destination == next.original_destination
            && self.interface_index == next.interface_index
            && self.mark == next.mark
            && self.ecn == next.ecn
            && self.timestamp == next.timestamp
            && self.truncated == next.truncated
    }
}

struct Queue {
    tx: mpsc::UnboundedSender<Queued>,
    // This also covers producers in flight and the receiver's lookahead.
    local: LocalBudget,
    budgets: QueueBudgets,
}

struct Producer {
    queue: Weak<Queue>,
    peer: SocketAddress,
    max_segments: usize,
    _last: oneshot::Sender<()>,
}

/// A cloneable producer for one datagram channel. Retaining ingress handles does not
/// keep the queue alive after its socket is dropped.
#[derive(Clone)]
pub struct DatagramIngress(Arc<Producer>);

impl fmt::Debug for DatagramIngress {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DatagramIngress")
            .field("peer", &self.0.peer)
            .finish_non_exhaustive()
    }
}

impl DatagramIngress {
    /// Admit a packet without waiting, constructing its owned payload only after reserving
    /// queue and byte capacity. The returned bytes must have exactly `metadata.len` bytes.
    ///
    /// Once the callback starts, a concurrent close may discard the admitted datagram.
    #[inline(always)]
    pub fn try_deliver(
        &self,
        metadata: DatagramMetadata,
        payload: impl FnOnce() -> Bytes,
    ) -> Result<(), DatagramIngressError> {
        let peer = self.0.peer;
        if (metadata.peer != peer && !metadata.is_from(peer))
            || metadata.validate(metadata.len).is_err()
        {
            return Err(DatagramIngressError::Invalid);
        }
        self.deliver_validated(metadata, None, payload)
            .map_err(DatagramIngressError::from)
    }

    /// Admit a packet without waiting, copying from scratch only after reserving capacity.
    #[inline(always)]
    pub fn try_deliver_copy(
        &self,
        metadata: DatagramMetadata,
        payload: &[u8],
    ) -> Result<(), DatagramIngressError> {
        if metadata.len != payload.len() {
            return Err(DatagramIngressError::Invalid);
        }
        self.try_deliver(metadata, || Bytes::copy_from_slice(payload))
    }

    /// Whether the receiving socket has closed.
    #[must_use]
    #[inline(always)]
    pub fn is_closed(&self) -> bool {
        self.0
            .queue
            .upgrade()
            .is_none_or(|queue| queue.tx.is_closed())
    }

    #[inline]
    pub(crate) fn deliver_validated(
        &self,
        metadata: DatagramMetadata,
        charge: Option<Charge>,
        payload: impl FnOnce() -> Bytes,
    ) -> Result<(), AdmissionError> {
        let Some(queue) = self.0.queue.upgrade().filter(|queue| !queue.tx.is_closed()) else {
            return Err(AdmissionError::Closed);
        };
        if metadata.segment_size.is_some() && metadata.segment_count() > self.0.max_segments {
            return Err(AdmissionError::Invalid);
        }
        queue.local.reserve(metadata.len)?;
        let mut local = LocalReservation {
            budget: Some(&queue.local),
            entries: 1,
            bytes: metadata.len,
        };
        let charge = match charge {
            Some(charge) => charge,
            None => queue.budgets.reserve(metadata.len)?,
        };
        let payload = payload();
        if metadata.len != payload.len() {
            return Err(AdmissionError::Invalid);
        }
        let queued = Queued {
            _charge: charge,
            payload,
            metadata: QueuedMetadata::new(metadata, self.0.peer),
        };
        // Publication can wake the receiver before send returns.
        local.budget = None;
        if let Err(undelivered) = queue.tx.send(queued) {
            queue.local.release(1, metadata.len);
            drop(undelivered);
        }
        Ok(())
    }
}

struct LocalReservation<'a> {
    budget: Option<&'a LocalBudget>,
    entries: usize,
    bytes: usize,
}

impl Drop for LocalReservation<'_> {
    #[inline(always)]
    fn drop(&mut self) {
        if let Some(budget) = self.budget {
            budget.release(self.entries, self.bytes);
        }
    }
}

struct ReceiveQueue {
    queue: Arc<Queue>,
    rx: mpsc::UnboundedReceiver<Queued>,
    last: Option<oneshot::Receiver<()>>,
    lookahead: Option<Queued>,
}

impl ReceiveQueue {
    #[inline(always)]
    fn release(&self, entries: usize, bytes: usize) {
        self.queue.local.release(entries, bytes);
    }

    #[inline]
    fn poll_entry(&mut self, cx: &mut Context<'_>) -> Poll<Option<Queued>> {
        if self.lookahead.is_some() {
            return Poll::Ready(self.lookahead.take());
        }
        match self.rx.poll_recv(cx) {
            Poll::Pending => {
                if let Some(last) = &mut self.last
                    && Pin::new(last).poll(cx).is_ready()
                {
                    self.last = None;
                    self.rx.close();
                    return self.rx.poll_recv(cx);
                }
                Poll::Pending
            }
            result @ Poll::Ready(_) => result,
        }
    }
}

/// A bounded receive queue paired with a caller-provided reply sender.
#[derive(ExtensionsRef)]
pub struct DatagramChannelSocket<S> {
    local: SocketAddress,
    peer: SocketAddress,
    sender: Mutex<S>,
    receive: DatagramCapabilities,
    queue: Option<ReceiveQueue>,
    coalesce: u8,
    reject_truncated: bool,
    extensions: Extensions,
}

impl<S> fmt::Debug for DatagramChannelSocket<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DatagramChannelSocket")
            .field("local", &self.local)
            .field("peer", &self.peer)
            .finish_non_exhaustive()
    }
}

impl<S: DatagramSender + Clone> DatagramChannelSocket<S> {
    /// Create a socket and its producer using a peer-bound, independently cloneable sender.
    pub fn new(
        local: SocketAddress,
        peer: SocketAddress,
        sender: S,
        config: DatagramChannelConfig,
    ) -> (Self, DatagramIngress) {
        let (tx, rx) = mpsc::unbounded_channel();
        let (last_tx, last) = oneshot::channel();
        let queue = Arc::new(Queue {
            tx,
            local: LocalBudget::new(config.entries, config.bytes),
            budgets: config.budgets,
        });
        let peer = peer.into_canonical_ip_addr();
        let ingress = DatagramIngress(Arc::new(Producer {
            queue: Arc::downgrade(&queue),
            peer,
            max_segments: config.receive.max_receive_segments.max(1),
            _last: last_tx,
        }));
        let receive = DatagramCapabilities {
            max_receive_batch: config
                .entries
                .get()
                .min(config.receive.max_receive_batch.max(1)),
            max_receive_segments: ingress.0.max_segments.max(usize::from(config.coalesce)),
            receive_truncation: true,
            ..config.receive
        };
        let socket = Self {
            local,
            peer,
            sender: Mutex::new(sender),
            receive,
            queue: Some(ReceiveQueue {
                queue,
                rx,
                last: Some(last),
                lookahead: None,
            }),
            coalesce: config.coalesce,
            reject_truncated: false,
            extensions: Extensions::new(),
        };
        (socket, ingress)
    }

    pub(crate) fn poll_receive(
        &mut self,
        cx: &mut Context<'_>,
        buffers: &mut [IoSliceMut<'_>],
        metadata: &mut [DatagramMetadata],
    ) -> Poll<Result<usize, DatagramError>> {
        let Some(queue) = &mut self.queue else {
            return Poll::Ready(Err(DatagramError::Closed));
        };
        let mut count = 0;
        for (buffer, output) in buffers
            .iter_mut()
            .zip(metadata)
            .take(self.receive.max_receive_batch)
        {
            let entry = match queue.poll_entry(cx) {
                Poll::Ready(Some(entry)) => entry,
                Poll::Ready(None) if count == 0 => return Poll::Ready(Err(DatagramError::Closed)),
                Poll::Pending if count == 0 => return Poll::Pending,
                _ => break,
            };
            if self.reject_truncated && entry.payload.len() > buffer.len() {
                if count != 0 {
                    queue.lookahead = Some(entry);
                    break;
                }
                let len = entry.payload.len();
                queue.release(1, len);
                return Poll::Ready(Err(DatagramError::PayloadTooLarge {
                    len,
                    max: buffer.len(),
                }));
            }
            *output = receive(queue, cx, buffer, entry, self.coalesce, self.peer);
            count += 1;
        }
        Poll::Ready(Ok(count))
    }

    #[inline(always)]
    pub(crate) fn reject_truncated(&mut self) {
        self.reject_truncated = true;
    }

    #[inline(always)]
    pub(crate) fn close(&mut self) {
        drop(self.queue.take());
    }
}

impl<S: Send + 'static> Socket for DatagramChannelSocket<S> {
    #[inline(always)]
    fn local_addr(&self) -> io::Result<SocketAddress> {
        Ok(self.local)
    }

    #[inline(always)]
    fn peer_addr(&self) -> io::Result<SocketAddress> {
        Ok(self.peer)
    }
}

impl<S: DatagramSender + Clone> DatagramSocket for DatagramChannelSocket<S> {
    type Sender = S;

    #[inline(always)]
    fn create_sender(&self) -> Self::Sender {
        self.sender.lock().clone()
    }

    #[inline(always)]
    fn poll_recv(
        &mut self,
        cx: &mut Context<'_>,
        buffers: &mut [IoSliceMut<'_>],
        metadata: &mut [DatagramMetadata],
    ) -> Poll<Result<usize, DatagramError>> {
        validate_slots(buffers.len(), metadata.len())?;
        self.poll_receive(cx, buffers, metadata)
    }

    fn poll_discard(
        &mut self,
        cx: &mut Context<'_>,
        limit: NonZeroUsize,
    ) -> Poll<Result<usize, DatagramError>> {
        let Some(queue) = &mut self.queue else {
            return Poll::Ready(Err(DatagramError::Closed));
        };
        // A queued native coalesced group occupies one entry. Discarding skips
        // the optional grouping of individual entries into a receive buffer.
        let mut count = 0;
        while count < limit.get() {
            match queue.poll_entry(cx) {
                Poll::Ready(Some(entry)) => {
                    queue.release(1, entry.payload.len());
                    count += 1;
                }
                Poll::Ready(None) if count == 0 => return Poll::Ready(Err(DatagramError::Closed)),
                Poll::Pending if count == 0 => return Poll::Pending,
                Poll::Ready(None) | Poll::Pending => break,
            }
        }
        Poll::Ready(Ok(count))
    }

    fn capabilities(&self) -> DatagramCapabilities {
        let mut capabilities = self.sender.lock().capabilities();
        capabilities.max_receive_payload = self.receive.max_receive_payload;
        capabilities.min_receive_buffer_size = self.receive.min_receive_buffer_size;
        capabilities.max_receive_batch = self.receive.max_receive_batch;
        capabilities.max_receive_segments = self.receive.max_receive_segments;
        capabilities.receive_ecn = self.receive.receive_ecn;
        capabilities.receive_local_ip = self.receive.receive_local_ip;
        capabilities.receive_interface = self.receive.receive_interface;
        capabilities.receive_original_destination = self.receive.receive_original_destination;
        capabilities.receive_timestamp = self.receive.receive_timestamp;
        capabilities.receive_truncation = self.receive.receive_truncation;
        capabilities.receive_mark = self.receive.receive_mark;
        capabilities
    }
}

#[inline]
fn receive(
    queue: &mut ReceiveQueue,
    cx: &mut Context<'_>,
    buffer: &mut [u8],
    entry: Queued,
    max_segments: u8,
    peer: SocketAddress,
) -> DatagramMetadata {
    let payload_len = entry.payload.len();
    let len = payload_len.min(buffer.len());
    if len == payload_len
        && max_segments > 1
        && entry.metadata.segment_size.is_none()
        && let Some(stride) = NonZeroUsize::new(len)
    {
        return coalesce(queue, cx, buffer, entry, stride, max_segments, peer);
    }

    queue.release(1, payload_len);
    buffer[..len].copy_from_slice(&entry.payload[..len]);
    let mut metadata = entry.metadata.restore(len, peer);
    metadata.truncated |= len != payload_len;
    metadata
}

#[inline]
fn coalesce(
    queue: &mut ReceiveQueue,
    cx: &mut Context<'_>,
    buffer: &mut [u8],
    first: Queued,
    stride: NonZeroUsize,
    max_segments: u8,
    peer: SocketAddress,
) -> DatagramMetadata {
    let mut consumed = LocalReservation {
        budget: Some(&queue.queue.local),
        entries: 1,
        bytes: stride.get(),
    };
    let first_metadata = first.metadata;
    buffer[..consumed.bytes].copy_from_slice(&first.payload);
    drop(first);
    while consumed.entries < usize::from(max_segments) && consumed.bytes < buffer.len() {
        // The first entry consumed any lookahead. Closure or a temporarily
        // empty queue simply ends this group.
        let Poll::Ready(Some(next)) = queue.rx.poll_recv(cx) else {
            break;
        };
        let len = next.payload.len();
        if len == 0
            || len > stride.get()
            || len > buffer.len() - consumed.bytes
            || !first_metadata.can_coalesce(&next.metadata)
        {
            queue.lookahead = Some(next);
            break;
        }
        let start = consumed.bytes;
        consumed.bytes += len;
        consumed.entries += 1;
        buffer[start..consumed.bytes].copy_from_slice(&next.payload);
        if len < stride.get() {
            break;
        }
    }
    let mut metadata = first_metadata.restore(consumed.bytes, peer);
    if consumed.entries > 1 {
        metadata.original_len = consumed.bytes;
        metadata.segment_size = Some(stride);
    }
    metadata
}

#[cfg(test)]
mod tests;
