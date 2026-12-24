//! Runtime-neutral, batched I/O of complete IP packets.
//!
//! A packet endpoint can be a tunnel interface, an IP tunnel session or an
//! in-memory pair: consumers such as a userspace stack or a packet bridge are
//! written once against [`PacketReceiver`] and [`PacketSender`].
//!
//! Choose an endpoint according to who should process the traffic. Use
//! [memory::linked_pair] for userspace stack tests. Linux [raw] sockets
//! let diagnostics see local IPv4 packets while the kernel handles them too.
//!
//! Each buffer holds exactly one complete IPv4 or IPv6 packet, without link
//! layer or address-family framing. Receives go straight into caller memory;
//! every receive buffer must hold [`PacketCapabilities::max_packet_size`]
//! bytes, so a packet is never silently truncated.
//!
//! [`PacketReceiverOwned`] and [`PacketSenderOwned`] are the owned-buffer form
//! of the same endpoints, for backends that keep buffers across a whole
//! operation. Every borrowed endpoint is also an owned one; consumers that
//! should run on both kinds are written against the owned traits.

use std::{
    error::Error,
    fmt::{self, Debug},
    future::{Future, poll_fn},
    io::{self, IoSlice, IoSliceMut},
    task::{Context, Poll},
};

pub mod memory;
pub mod raw;

mod owned;
#[doc(inline)]
pub use owned::{
    PacketReceiverOwned, PacketReceiverOwnedExt, PacketSenderOwned, PacketSenderOwnedExt,
};

#[cfg(test)]
mod tests;

/// Receive side of an asynchronous IP packet endpoint.
///
/// Receive polling is a single-logical-consumer operation: at most one task
/// polls a receiver at a time. Senders created by [`create_sender`] register
/// readiness independently, so several tasks can send concurrently.
///
/// [`create_sender`]: Self::create_sender
pub trait PacketReceiver: Debug {
    /// Independently wakeable send handle for the same endpoint.
    type Sender: PacketSender;

    /// Create a send handle with its own readiness registration.
    ///
    /// Fallible because a backend may need operating-system resources, such
    /// as a duplicated descriptor, for each independent registration.
    fn create_sender(&self) -> Result<Self::Sender, PacketIoError>;

    /// Receive one or more packets, or register for readiness.
    ///
    /// `buffers` and `metadata` must have equal, non-zero lengths and every
    /// buffer must hold [`PacketCapabilities::max_packet_size`] bytes. On
    /// success the returned count is in `1..=buffers.len()` and `metadata[i]`
    /// describes `buffers[i]` for that many entries. Cancelling a pending call
    /// never consumes a packet.
    fn poll_recv(
        &mut self,
        cx: &mut Context<'_>,
        buffers: &mut [IoSliceMut<'_>],
        metadata: &mut [PacketMetadata],
    ) -> Poll<Result<usize, PacketIoError>>;

    /// Current capabilities of this endpoint.
    fn capabilities(&self) -> PacketCapabilities;
}

/// Independently wakeable send side of a [`PacketReceiver`]'s endpoint.
pub trait PacketSender: Send + Debug + 'static {
    /// Send as many packets as can be accepted now, in order.
    ///
    /// A ready `Ok(n)` means the first `n` packets were accepted; an empty
    /// batch returns `Ok(0)`. When the first packet cannot be accepted yet this
    /// returns `Pending`; an error after an accepted prefix is reported by the
    /// next call instead.
    fn poll_send(
        &mut self,
        cx: &mut Context<'_>,
        packets: &[IoSlice<'_>],
    ) -> Poll<Result<usize, PacketIoError>>;

    /// Finish this endpoint's send direction while its receive direction continues.
    ///
    /// Later sends from any sender of the endpoint fail with
    /// [`PacketIoError::Closed`]. Where the endpoint can signal end of stream,
    /// its peer drains queued packets and then receives `Closed`; a tunnel
    /// interface has no such signal and only refuses further local sends.
    fn poll_close(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), PacketIoError>>;

    /// Current capabilities of this endpoint.
    fn capabilities(&self) -> PacketCapabilities;
}

/// A reusable batch of receive buffers that adapts to packet demand.
///
/// The borrowed adapter must initialize each offered buffer up to the
/// link MTU. Offer a small prefix on sparse links and grow when it fills.
/// Keep ownership and the offered width stable across pending polls.
#[derive(Debug)]
pub struct ReceiveBatch {
    buffers: Vec<Vec<u8>>,
    width: usize,
    limit: usize,
    packet_size: usize,
}

impl ReceiveBatch {
    /// Initially offer up to eight slots, growing on full batches.
    #[must_use]
    pub fn new(max_batch: usize, packet_size: usize) -> Self {
        let limit = max_batch.clamp(1, Self::LIMIT);
        let width = limit.min(8);
        Self {
            width,
            limit,
            packet_size,
            buffers: (0..width)
                .map(|_| Vec::with_capacity(packet_size))
                .collect(),
        }
    }

    /// Maximum receive width shared by userspace transports.
    pub const LIMIT: usize = 32;

    /// Current number of buffers to pair with metadata slots.
    #[must_use]
    pub const fn width(&self) -> usize {
        self.width
    }

    /// Double the last receive count and retain spare buffers for later bursts.
    pub fn adjust(&mut self, received: usize) {
        self.width = received.saturating_mul(2).clamp(1, self.limit);
        if self.width > self.buffers.len() {
            self.buffers
                .resize_with(self.width, || Vec::with_capacity(self.packet_size));
        }
    }
}

impl AsMut<[Vec<u8>]> for ReceiveBatch {
    fn as_mut(&mut self) -> &mut [Vec<u8>] {
        &mut self.buffers[..self.width]
    }
}

/// Description of one received packet.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[non_exhaustive]
pub struct PacketMetadata {
    /// Number of packet bytes written into the receive buffer.
    pub len: usize,
}

impl PacketMetadata {
    /// Metadata for a packet of `len` bytes.
    #[must_use]
    pub const fn new(len: usize) -> Self {
        Self { len }
    }
}

/// Limits of a packet endpoint.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct PacketCapabilities {
    /// Largest IP packet sent or received, excluding any backend framing; also
    /// the required receive buffer size.
    pub max_packet_size: usize,
    /// Maximum packets filled by one receive call.
    pub max_receive_batch: usize,
    /// Maximum packets accepted by one send call.
    pub max_send_batch: usize,
    /// The sender can replace zero IPv4 IDs. Fragment producers must
    /// assign a single nonzero ID before submitting any part. Wrappers
    /// must forward this flag from the underlying sender.
    pub rewrites_zero_ipv4_id: bool,
}

impl PacketCapabilities {
    /// Capabilities with the given packet size and batch limits.
    #[must_use]
    pub const fn new(
        max_packet_size: usize,
        max_receive_batch: usize,
        max_send_batch: usize,
    ) -> Self {
        Self {
            max_packet_size,
            max_receive_batch,
            max_send_batch,
            rewrites_zero_ipv4_id: false,
        }
    }
}

/// Error from a packet I/O operation.
#[derive(Debug)]
#[non_exhaustive]
pub enum PacketIoError {
    /// Operating-system or runtime I/O error.
    Io(io::Error),
    /// The endpoint's peer or device is gone; no further packets will flow.
    Closed,
    /// A receive buffer is smaller than the endpoint's maximum packet size.
    BufferTooSmall {
        /// Submitted buffer length.
        len: usize,
        /// Required buffer length.
        required: usize,
    },
    /// A packet exceeds the endpoint's maximum packet size.
    PacketTooLarge {
        /// Submitted packet length.
        len: usize,
        /// Maximum accepted length.
        max: usize,
    },
    /// A packet is not a well-formed IPv4 or IPv6 packet for this endpoint.
    MalformedPacket,
    /// Receive buffers and metadata slots are empty or of different lengths.
    InvalidReceiveSlots {
        /// Number of receive buffers.
        buffers: usize,
        /// Number of metadata slots.
        metadata: usize,
    },
}

impl fmt::Display for PacketIoError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(err) => write!(f, "packet I/O: {err}"),
            Self::Closed => f.write_str("packet endpoint closed"),
            Self::BufferTooSmall { len, required } => {
                write!(f, "receive buffer of {len} bytes, {required} required")
            }
            Self::PacketTooLarge { len, max } => {
                write!(f, "packet of {len} bytes exceeds maximum {max}")
            }
            Self::MalformedPacket => f.write_str("malformed IP packet"),
            Self::InvalidReceiveSlots { buffers, metadata } => {
                write!(f, "{buffers} receive buffers for {metadata} metadata slots")
            }
        }
    }
}

impl Error for PacketIoError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Io(err) => Some(err),
            _ => None,
        }
    }
}

impl From<io::Error> for PacketIoError {
    fn from(err: io::Error) -> Self {
        Self::Io(err)
    }
}

/// Validate receive slots against `capabilities`, as every receiver must.
pub fn check_receive_slots(
    buffers: &[IoSliceMut<'_>],
    metadata: &[PacketMetadata],
    capabilities: &PacketCapabilities,
) -> Result<(), PacketIoError> {
    if buffers.is_empty() || buffers.len() != metadata.len() {
        return Err(PacketIoError::InvalidReceiveSlots {
            buffers: buffers.len(),
            metadata: metadata.len(),
        });
    }
    let required = capabilities.max_packet_size;
    match buffers.iter().find(|buffer| buffer.len() < required) {
        Some(buffer) => Err(PacketIoError::BufferTooSmall {
            len: buffer.len(),
            required,
        }),
        None => Ok(()),
    }
}

mod private {
    pub trait PacketReceiverExtSealed {}
    impl<T: super::PacketReceiver + ?Sized> PacketReceiverExtSealed for T {}

    pub trait PacketSenderExtSealed {}
    impl<T: super::PacketSender + ?Sized> PacketSenderExtSealed for T {}
}

/// Async convenience methods for [`PacketReceiver`].
pub trait PacketReceiverExt: PacketReceiver + private::PacketReceiverExtSealed {
    /// Receive one packet into `buffer`.
    fn recv<'a>(
        &'a mut self,
        buffer: &'a mut [u8],
    ) -> impl Future<Output = Result<PacketMetadata, PacketIoError>> + Send + 'a
    where
        Self: Sized + Send;

    /// Receive up to `buffers.len()` packets, returning how many were filled.
    fn recv_batch<'a, 'buffer: 'a>(
        &'a mut self,
        buffers: &'a mut [IoSliceMut<'buffer>],
        metadata: &'a mut [PacketMetadata],
    ) -> impl Future<Output = Result<usize, PacketIoError>> + Send + 'a
    where
        Self: Sized + Send;
}

impl<T> PacketReceiverExt for T
where
    T: PacketReceiver + ?Sized,
{
    fn recv<'a>(
        &'a mut self,
        buffer: &'a mut [u8],
    ) -> impl Future<Output = Result<PacketMetadata, PacketIoError>> + Send + 'a
    where
        Self: Sized + Send,
    {
        poll_fn(move |cx| {
            let mut metadata = [PacketMetadata::default()];
            self.poll_recv(cx, &mut [IoSliceMut::new(&mut *buffer)], &mut metadata)
                .map_ok(|_| metadata[0])
        })
    }

    fn recv_batch<'a, 'buffer: 'a>(
        &'a mut self,
        buffers: &'a mut [IoSliceMut<'buffer>],
        metadata: &'a mut [PacketMetadata],
    ) -> impl Future<Output = Result<usize, PacketIoError>> + Send + 'a
    where
        Self: Sized + Send,
    {
        poll_fn(move |cx| self.poll_recv(cx, buffers, metadata))
    }
}

/// Async convenience methods for [`PacketSender`].
pub trait PacketSenderExt: PacketSender + private::PacketSenderExtSealed {
    /// Send one packet.
    fn send<'a>(
        &'a mut self,
        packet: &'a [u8],
    ) -> impl Future<Output = Result<(), PacketIoError>> + Send + 'a
    where
        Self: Sized;

    /// Send a batch, returning the accepted prefix length.
    fn send_batch<'a, 'buffer: 'a>(
        &'a mut self,
        packets: &'a [IoSlice<'buffer>],
    ) -> impl Future<Output = Result<usize, PacketIoError>> + Send + 'a
    where
        Self: Sized;

    /// Finish the endpoint's send direction; see [`PacketSender::poll_close`].
    fn close(&mut self) -> impl Future<Output = Result<(), PacketIoError>> + Send + '_
    where
        Self: Sized;
}

impl<T> PacketSenderExt for T
where
    T: PacketSender + ?Sized,
{
    fn send<'a>(
        &'a mut self,
        packet: &'a [u8],
    ) -> impl Future<Output = Result<(), PacketIoError>> + Send + 'a
    where
        Self: Sized,
    {
        poll_fn(move |cx| self.poll_send(cx, &[IoSlice::new(packet)]).map_ok(drop))
    }

    fn send_batch<'a, 'buffer: 'a>(
        &'a mut self,
        packets: &'a [IoSlice<'buffer>],
    ) -> impl Future<Output = Result<usize, PacketIoError>> + Send + 'a
    where
        Self: Sized,
    {
        poll_fn(move |cx| self.poll_send(cx, packets))
    }

    fn close(&mut self) -> impl Future<Output = Result<(), PacketIoError>> + Send + '_
    where
        Self: Sized,
    {
        poll_fn(move |cx| self.poll_close(cx))
    }
}
