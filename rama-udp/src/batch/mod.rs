//! Runtime-neutral packet-oriented datagram traits.

use std::{
    cell::RefCell,
    fmt::Debug,
    future::{Future, poll_fn},
    io::IoSliceMut,
    num::NonZeroUsize,
    task::{Context, Poll},
};

use rama_core::io::DatagramIo;
use rama_utils::octets::kib;

use crate::{
    DatagramCapabilities, DatagramError, DatagramIdleTimeout, DatagramMetadata, IdleDatagramSocket,
    SendDatagram, meta::validate_receive_count,
};

pub(crate) const DISCARD_BATCH: usize = 32;
const MAX_DISCARD_SCRATCH: usize = kib(64);

thread_local! {
    static DISCARD_SCRATCH: RefCell<Vec<u8>> = const { RefCell::new(Vec::new()) };
}

/// Receive side of an asynchronous packet-oriented datagram socket.
///
/// This deliberately does not implement stream-oriented `AsyncRead` or
/// `AsyncWrite`: a successful operation always preserves datagram boundaries,
/// and a zero-length datagram is data rather than end-of-file.
///
/// Async convenience methods live on [`DatagramSocketExt`]. Receive polling is
/// a single-logical-consumer operation: at most one task may poll a socket's
/// receive side at a time.
pub trait DatagramSocket: rama_net::stream::Socket + Debug {
    /// Hand this socket to a transport consumer such as QUIC. A tunnel can
    /// provide its established association directly, even when neither socket
    /// address is available to the caller. The default describes an addressed
    /// socket. Wrappers must delegate to the wrapped transport and preserve any
    /// datagrams they own, including packets read ahead by a peeker.
    fn into_transport(self) -> crate::DatagramTransport<Self>
    where
        Self: Sized,
    {
        crate::DatagramTransport::Network(self)
    }

    /// Independently wakeable send handle created by this socket.
    type Sender: DatagramSender;

    /// Create a send handle with independent readiness registration.
    ///
    /// Separate handles let several tasks wait for send readiness without one
    /// task replacing another task's waker.
    fn create_sender(&self) -> Self::Sender;

    /// Receive one or more datagrams, or register for readiness.
    ///
    /// `buffers` and `metadata` must have equal, non-zero lengths. On success,
    /// the returned count is in `1..=buffers.len()`, and only that many entries
    /// have been filled. Cancelling a pending call never consumes a datagram.
    fn poll_recv(
        &mut self,
        cx: &mut Context<'_>,
        buffers: &mut [IoSliceMut<'_>],
        metadata: &mut [DatagramMetadata],
    ) -> Poll<Result<usize, DatagramError>>;

    /// Receive with optional per-entry IP wire observations. Providers
    /// without wire visibility set the corresponding slots to None.
    fn poll_recv_observed(
        &mut self,
        cx: &mut Context<'_>,
        buffers: &mut [IoSliceMut<'_>],
        metadata: &mut [DatagramMetadata],
        observations: &mut [Option<Box<crate::userspace::Observation>>],
    ) -> Poll<Result<usize, DatagramError>> {
        crate::meta::validate_slots(buffers.len(), observations.len())?;
        let count = std::task::ready!(self.poll_recv(cx, buffers, metadata))?;
        crate::meta::validate_receive_count(count, buffers.len())?;
        observations[..count].fill(None);
        Poll::Ready(Ok(count))
    }

    /// Consume and discard up to `limit` receive entries, or register for readiness.
    ///
    /// A successful call consumes at least one entry. Empty and truncated datagrams each
    /// count as one entry, as does a coalesced group. A pending call consumes nothing.
    /// The default uses small receive buffers and borrows larger scratch space for
    /// advertised retained input, up to 64 KiB. Socket implementations with an owned
    /// queue or a different truncation contract should override this method.
    fn poll_discard(
        &mut self,
        cx: &mut Context<'_>,
        limit: NonZeroUsize,
    ) -> Poll<Result<usize, DatagramError>> {
        let caps = self.capabilities();
        let required = caps.min_receive_buffer_size;
        if required > 1 {
            if required > MAX_DISCARD_SCRATCH {
                return Poll::Ready(Err(DatagramError::PayloadTooLarge {
                    len: required,
                    max: MAX_DISCARD_SCRATCH,
                }));
            }
            let mut receive = |scratch: &mut Vec<u8>| {
                if scratch.len() < required {
                    scratch.reserve_exact(required - scratch.len());
                    scratch.resize(required, 0);
                }
                self.poll_recv(
                    cx,
                    &mut [IoSliceMut::new(scratch)],
                    &mut [DatagramMetadata::empty()],
                )
            };
            return DISCARD_SCRATCH.with(|scratch| match scratch.try_borrow_mut() {
                Ok(mut scratch) => receive(&mut scratch),
                Err(_) => receive(&mut Vec::new()),
            });
        }

        let count = limit
            .get()
            .min(caps.max_receive_batch.max(1))
            .min(DISCARD_BATCH);
        if count == 1 {
            return self.poll_recv(
                cx,
                &mut [IoSliceMut::new(&mut [0])],
                &mut [DatagramMetadata::empty()],
            );
        }
        let mut bytes = [[0]; DISCARD_BATCH];
        let mut slots = bytes.each_mut().map(|byte| IoSliceMut::new(byte));
        let mut metadata = [DatagramMetadata::empty(); DISCARD_BATCH];
        self.poll_recv(cx, &mut slots[..count], &mut metadata[..count])
    }

    /// Current runtime-detected capabilities.
    fn capabilities(&self) -> DatagramCapabilities;
}

impl<S: DatagramSocket> DatagramSocket for DatagramIo<S> {
    type Sender = S::Sender;

    fn into_transport(self) -> crate::DatagramTransport<Self> {
        self.into_inner().into_transport().map_network(Self::new)
    }

    #[inline]
    fn create_sender(&self) -> Self::Sender {
        (**self).create_sender()
    }

    #[inline]
    fn poll_recv(
        &mut self,
        cx: &mut Context<'_>,
        buffers: &mut [IoSliceMut<'_>],
        metadata: &mut [DatagramMetadata],
    ) -> Poll<Result<usize, DatagramError>> {
        (**self).poll_recv(cx, buffers, metadata)
    }

    fn poll_recv_observed(
        &mut self,
        cx: &mut Context<'_>,
        buffers: &mut [IoSliceMut<'_>],
        metadata: &mut [DatagramMetadata],
        observations: &mut [Option<Box<crate::userspace::Observation>>],
    ) -> Poll<Result<usize, DatagramError>> {
        (**self).poll_recv_observed(cx, buffers, metadata, observations)
    }

    #[inline]
    fn capabilities(&self) -> DatagramCapabilities {
        (**self).capabilities()
    }

    #[inline(always)]
    fn poll_discard(
        &mut self,
        cx: &mut Context<'_>,
        limit: NonZeroUsize,
    ) -> Poll<Result<usize, DatagramError>> {
        (**self).poll_discard(cx, limit)
    }
}

/// Independently wakeable send side of a [`DatagramSocket`].
///
/// The base trait is object-safe. Each handle must use an independent
/// readiness registration or an equivalent multi-waker mechanism.
pub trait DatagramSender: Send + Debug + 'static {
    /// Send one descriptor, or register for readiness.
    ///
    /// A descriptor with segmentation metadata represents several UDP
    /// datagrams atomically at this API boundary.
    fn poll_send(
        &mut self,
        cx: &mut Context<'_>,
        datagram: &SendDatagram<'_>,
    ) -> Poll<Result<(), DatagramError>>;

    /// Send as many descriptors as can be accepted now.
    ///
    /// The default is a correct per-datagram fallback. A ready `Ok(n)` means
    /// the first `n` descriptors were accepted in order. An empty batch returns
    /// `Ok(0)`. When the first descriptor is pending, this returns `Pending`.
    fn poll_send_batch(
        &mut self,
        cx: &mut Context<'_>,
        datagrams: &[SendDatagram<'_>],
    ) -> Poll<Result<usize, DatagramError>> {
        let mut sent = 0;
        for datagram in datagrams {
            match self.poll_send(cx, datagram) {
                Poll::Ready(Ok(())) => sent += 1,
                Poll::Ready(Err(error)) => {
                    return if sent == 0 {
                        Poll::Ready(Err(error))
                    } else {
                        Poll::Ready(Ok(sent))
                    };
                }
                Poll::Pending => {
                    return if sent == 0 {
                        Poll::Pending
                    } else {
                        Poll::Ready(Ok(sent))
                    };
                }
            }
        }
        Poll::Ready(Ok(sent))
    }

    /// Current runtime-detected capabilities.
    fn capabilities(&self) -> DatagramCapabilities;
}

mod private;

/// Async convenience methods for [`DatagramSender`].
pub trait DatagramSenderExt: DatagramSender + private::DatagramSenderExtSealed {
    /// Send one descriptor.
    fn send<'a>(
        &'a mut self,
        datagram: SendDatagram<'a>,
    ) -> impl Future<Output = Result<(), DatagramError>> + Send + 'a
    where
        Self: Sized,
    {
        poll_fn(move |cx| self.poll_send(cx, &datagram))
    }

    /// Send a batch, returning the accepted prefix length.
    fn send_batch<'a>(
        &'a mut self,
        datagrams: &'a [SendDatagram<'a>],
    ) -> impl Future<Output = Result<usize, DatagramError>> + Send + 'a
    where
        Self: Sized,
    {
        poll_fn(move |cx| self.poll_send_batch(cx, datagrams))
    }
}

impl<T> DatagramSenderExt for T where T: DatagramSender + ?Sized {}

/// Async convenience methods for [`DatagramSocket`].
pub trait DatagramSocketExt: DatagramSocket + private::DatagramSocketExtSealed {
    /// Close the receive side of this dedicated association after inactivity.
    ///
    /// Successful receives and accepted replies both refresh the deadline.
    #[inline(always)]
    fn with_idle_timeout(self, timeout: impl Into<DatagramIdleTimeout>) -> IdleDatagramSocket<Self>
    where
        Self: Sized,
    {
        IdleDatagramSocket::new(self, timeout.into())
    }

    /// Receive one datagram into `buffer`.
    fn recv<'a>(
        &'a mut self,
        buffer: &'a mut [u8],
    ) -> impl Future<Output = Result<DatagramMetadata, DatagramError>> + Send + 'a
    where
        Self: Sized,
    {
        async move {
            let mut metadata = [DatagramMetadata::empty()];
            let mut buffers = [IoSliceMut::new(buffer)];
            let count = poll_fn(|cx| self.poll_recv(cx, &mut buffers, &mut metadata)).await?;
            validate_receive_count(count, 1)?;
            Ok(metadata[0])
        }
    }

    /// Receive one or more datagrams into parallel buffer and metadata slices.
    fn recv_batch<'a, 'buffer>(
        &'a mut self,
        buffers: &'a mut [IoSliceMut<'buffer>],
        metadata: &'a mut [DatagramMetadata],
    ) -> impl Future<Output = Result<usize, DatagramError>> + Send + 'a
    where
        Self: Sized,
        'buffer: 'a,
    {
        async move {
            let count = poll_fn(|cx| self.poll_recv(cx, buffers, metadata)).await?;
            validate_receive_count(count, buffers.len().min(metadata.len()))?;
            Ok(count)
        }
    }
}

impl<T> DatagramSocketExt for T where T: DatagramSocket + ?Sized {}

#[cfg(test)]
mod tests;
