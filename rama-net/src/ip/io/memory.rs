//! Linked in-memory packet endpoints for tests, simulations and in-process bridges.
//!
//! Each direction is a bounded ring of preallocated packet slots: steady-state
//! traffic allocates nothing, and a full ring applies backpressure to senders.
//! A direction ends when a sender closes it, or once the sending endpoint and
//! all of its senders are dropped; the other direction is unaffected.
//!
//! Wakers are external code, so they are cloned, invoked and dropped only
//! while no ring lock is held.

use std::{
    fmt,
    io::{IoSlice, IoSliceMut},
    mem,
    num::NonZeroUsize,
    sync::Arc,
    task::{Context, Poll, Waker},
    vec::Vec,
};

use parking_lot::Mutex;

use super::{
    PacketCapabilities, PacketIoError, PacketMetadata, PacketReceiver, PacketSender,
    check_receive_slots,
};

/// Create two linked endpoints; packets sent by one are received by the other.
///
/// Each direction buffers up to `capacity` packets of at most `max_packet_size`
/// bytes. Both limits are also the batch limits reported as capabilities.
#[must_use]
pub fn linked_pair(
    capacity: NonZeroUsize,
    max_packet_size: NonZeroUsize,
) -> (MemoryPacketEndpoint, MemoryPacketEndpoint) {
    let shared = Arc::new(Shared {
        directions: [
            Mutex::new(Ring::new(capacity.get(), max_packet_size.get())),
            Mutex::new(Ring::new(capacity.get(), max_packet_size.get())),
        ],
        capabilities: PacketCapabilities::new(
            max_packet_size.get(),
            capacity.get(),
            capacity.get(),
        ),
    });
    (
        MemoryPacketEndpoint {
            shared: shared.clone(),
            side: 0,
        },
        MemoryPacketEndpoint { shared, side: 1 },
    )
}

/// One endpoint of a [`linked_pair`]; receives what the other endpoint sends.
pub struct MemoryPacketEndpoint {
    shared: Arc<Shared>,
    side: usize,
}

/// Send handle of a [`MemoryPacketEndpoint`].
pub struct MemoryPacketSender {
    shared: Arc<Shared>,
    side: usize,
    // This sender's own entry in the ring's waker list, held until drop.
    slot: usize,
}

struct Shared {
    // `directions[i]` carries packets sent by side `i`.
    directions: [Mutex<Ring>; 2],
    capabilities: PacketCapabilities,
}

struct Ring {
    storage: Box<[u8]>,
    lengths: Box<[usize]>,
    slot_size: usize,
    head: usize,
    count: usize,
    // The sending endpoint plus its live senders; zero means no more packets.
    writers: usize,
    // Set by an explicit close: queued packets drain, then the receiver sees the end.
    send_closed: bool,
    reader_alive: bool,
    reader_waker: Option<Waker>,
    // One entry per live sender, so a wake never hands a sender's entry to another.
    sender_wakers: Vec<Option<Waker>>,
    free_sender_slots: Vec<usize>,
    // Reused storage for sender wakers that are invoked after unlocking.
    wake_scratch: Vec<Waker>,
}

/// Wakers detached under a ring lock, invoked once it is released.
#[derive(Default)]
struct Wakeups {
    reader: Option<Waker>,
    senders: Vec<Waker>,
}

impl Wakeups {
    fn wake(mut self, ring: &Mutex<Ring>) {
        if let Some(waker) = self.reader.take() {
            waker.wake();
        }
        if self.senders.capacity() == 0 {
            return;
        }
        for waker in self.senders.drain(..) {
            waker.wake();
        }
        let mut ring = ring.lock();
        if ring.wake_scratch.capacity() == 0 {
            ring.wake_scratch = self.senders;
        }
    }
}

impl Ring {
    fn new(capacity: usize, slot_size: usize) -> Self {
        Self {
            storage: vec![0; capacity * slot_size].into_boxed_slice(),
            lengths: vec![0; capacity].into_boxed_slice(),
            slot_size,
            head: 0,
            count: 0,
            writers: 1,
            send_closed: false,
            reader_alive: true,
            reader_waker: None,
            sender_wakers: Vec::new(),
            free_sender_slots: Vec::new(),
            wake_scratch: Vec::new(),
        }
    }

    fn capacity(&self) -> usize {
        self.lengths.len()
    }

    fn slot(&mut self, index: usize) -> &mut [u8] {
        let start = index * self.slot_size;
        &mut self.storage[start..start + self.slot_size]
    }

    fn finished(&self) -> bool {
        self.send_closed || self.writers == 0
    }

    fn detach_reader(&mut self, wakeups: &mut Wakeups) {
        wakeups.reader = self.reader_waker.take();
    }

    fn detach_senders(&mut self, wakeups: &mut Wakeups) {
        if self.sender_wakers.iter().all(Option::is_none) {
            return;
        }
        let mut senders = mem::take(&mut self.wake_scratch);
        senders.extend(self.sender_wakers.iter_mut().filter_map(Option::take));
        wakeups.senders = senders;
    }
}

impl MemoryPacketEndpoint {
    fn inbound(&self) -> &Mutex<Ring> {
        &self.shared.directions[1 - self.side]
    }

    fn outbound(&self) -> &Mutex<Ring> {
        &self.shared.directions[self.side]
    }
}

impl PacketReceiver for MemoryPacketEndpoint {
    type Sender = MemoryPacketSender;

    fn create_sender(&self) -> Result<MemoryPacketSender, PacketIoError> {
        let mut ring = self.outbound().lock();
        ring.writers += 1;
        let slot = ring.free_sender_slots.pop().unwrap_or_else(|| {
            ring.sender_wakers.push(None);
            ring.sender_wakers.len() - 1
        });
        // Size the wake scratch now, so a later receive never allocates for it.
        let senders = ring.sender_wakers.len();
        ring.wake_scratch.reserve(senders);
        Ok(MemoryPacketSender {
            shared: self.shared.clone(),
            side: self.side,
            slot,
        })
    }

    fn poll_recv(
        &mut self,
        cx: &mut Context<'_>,
        buffers: &mut [IoSliceMut<'_>],
        metadata: &mut [PacketMetadata],
    ) -> Poll<Result<usize, PacketIoError>> {
        check_receive_slots(buffers, metadata, &self.shared.capabilities)?;
        let inbound = self.inbound();
        let mut registration = None;
        loop {
            let mut ring = inbound.lock();
            if ring.count > 0 {
                let received = ring.count.min(buffers.len());
                for (buffer, slot_metadata) in
                    buffers.iter_mut().zip(metadata.iter_mut()).take(received)
                {
                    let index = ring.head;
                    let len = ring.lengths[index];
                    buffer[..len].copy_from_slice(&ring.slot(index)[..len]);
                    *slot_metadata = PacketMetadata::new(len);
                    ring.head = (index + 1) % ring.capacity();
                }
                ring.count -= received;
                let mut wakeups = Wakeups::default();
                ring.detach_senders(&mut wakeups);
                drop(ring);
                wakeups.wake(inbound);
                return Poll::Ready(Ok(received));
            }
            if ring.finished() {
                return Poll::Ready(Err(PacketIoError::Closed));
            }
            if ring
                .reader_waker
                .as_ref()
                .is_some_and(|waker| waker.will_wake(cx.waker()))
            {
                return Poll::Pending;
            }
            if let Some(waker) = registration.take() {
                let previous = ring.reader_waker.replace(waker);
                drop(ring);
                drop(previous);
                return Poll::Pending;
            }
            drop(ring);
            registration = Some(cx.waker().clone());
        }
    }

    fn capabilities(&self) -> PacketCapabilities {
        self.shared.capabilities
    }
}

impl PacketSender for MemoryPacketSender {
    fn poll_send(
        &mut self,
        cx: &mut Context<'_>,
        packets: &[IoSlice<'_>],
    ) -> Poll<Result<usize, PacketIoError>> {
        let max = self.shared.capabilities.max_packet_size;
        let outbound = &self.shared.directions[self.side];
        let mut registration = None;
        loop {
            let mut ring = outbound.lock();
            if ring.send_closed || !ring.reader_alive {
                return Poll::Ready(Err(PacketIoError::Closed));
            }
            let mut sent = 0;
            for packet in packets {
                let len = packet.len();
                let invalid = if len > max {
                    Some(PacketIoError::PacketTooLarge { len, max })
                } else if len == 0 {
                    Some(PacketIoError::MalformedPacket)
                } else {
                    None
                };
                if let Some(err) = invalid {
                    if sent == 0 {
                        return Poll::Ready(Err(err));
                    }
                    break;
                }
                if ring.count == ring.capacity() {
                    break;
                }
                let index = (ring.head + ring.count) % ring.capacity();
                ring.slot(index)[..len].copy_from_slice(packet);
                ring.lengths[index] = len;
                ring.count += 1;
                sent += 1;
            }
            if sent > 0 {
                let mut wakeups = Wakeups::default();
                ring.detach_reader(&mut wakeups);
                drop(ring);
                wakeups.wake(outbound);
                return Poll::Ready(Ok(sent));
            }
            if packets.is_empty() {
                return Poll::Ready(Ok(0));
            }
            let entry = &mut ring.sender_wakers[self.slot];
            if entry
                .as_ref()
                .is_some_and(|waker| waker.will_wake(cx.waker()))
            {
                return Poll::Pending;
            }
            if let Some(waker) = registration.take() {
                let previous = entry.replace(waker);
                drop(ring);
                drop(previous);
                return Poll::Pending;
            }
            drop(ring);
            registration = Some(cx.waker().clone());
        }
    }

    fn poll_close(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), PacketIoError>> {
        let outbound = &self.shared.directions[self.side];
        let mut ring = outbound.lock();
        if ring.send_closed {
            return Poll::Ready(Ok(()));
        }
        ring.send_closed = true;
        let mut wakeups = Wakeups::default();
        ring.detach_reader(&mut wakeups);
        ring.detach_senders(&mut wakeups);
        drop(ring);
        wakeups.wake(outbound);
        Poll::Ready(Ok(()))
    }

    fn capabilities(&self) -> PacketCapabilities {
        self.shared.capabilities
    }
}

impl Drop for MemoryPacketEndpoint {
    fn drop(&mut self) {
        let inbound = self.inbound();
        let mut ring = inbound.lock();
        ring.reader_alive = false;
        let mut wakeups = Wakeups::default();
        ring.detach_reader(&mut wakeups);
        ring.detach_senders(&mut wakeups);
        drop(ring);
        wakeups.wake(inbound);

        let outbound = self.outbound();
        let mut ring = outbound.lock();
        ring.writers -= 1;
        let mut wakeups = Wakeups::default();
        if ring.writers == 0 {
            ring.detach_reader(&mut wakeups);
        }
        drop(ring);
        wakeups.wake(outbound);
    }
}

impl Drop for MemoryPacketSender {
    fn drop(&mut self) {
        let outbound = &self.shared.directions[self.side];
        let mut ring = outbound.lock();
        let registration = ring.sender_wakers[self.slot].take();
        ring.free_sender_slots.push(self.slot);
        ring.writers -= 1;
        let mut wakeups = Wakeups::default();
        if ring.writers == 0 {
            ring.detach_reader(&mut wakeups);
        }
        drop(ring);
        drop(registration);
        wakeups.wake(outbound);
    }
}

impl fmt::Debug for MemoryPacketEndpoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MemoryPacketEndpoint")
            .field("side", &self.side)
            .field("capabilities", &self.shared.capabilities)
            .finish()
    }
}

impl fmt::Debug for MemoryPacketSender {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MemoryPacketSender")
            .field("side", &self.side)
            .finish()
    }
}
