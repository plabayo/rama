//! Owned-buffer packet I/O, on rama's owned IO buffers.
//!
//! [`PacketReceiver`] and [`PacketSender`] lend borrowed buffers for one poll,
//! which suits readiness backends. A completion backend (a kernel ring, a
//! platform packet flow that keeps buffers across calls) instead needs to own
//! the buffers for the whole operation: these traits move a batch of
//! [`IoBufMut`]/[`IoBuf`] buffers into the operation and hand it back with the
//! result, as [`rama_core::io::AsyncReadOwned`] does for byte streams.
//!
//! Every borrowed endpoint is an owned endpoint for free. That adapter copies
//! no packet bytes and allocates nothing; because a borrowed receiver writes
//! into initialized memory, it zero-fills only the part of each receive buffer
//! that is not initialized yet, up to the maximum packet size. Owned-native
//! backends implement these traits directly and must not also implement the
//! borrowed ones, which would overlap that blanket. Borrowed consumers of an
//! owned-native backend would need a copy, so no such adapter exists.
//!
//! A receive overwrites each buffer from offset 0: after it, a filled buffer's
//! initialized length is its packet's length and every other buffer of the
//! batch is empty. The borrowed adapter zero-fills the gap back to maximum
//! packet size on every reuse. A batch reclaimed during cancellation can hold
//! old or zero-filled bytes at any initialized length. Treat it as empty.

use std::{
    array,
    future::{Future, poll_fn},
    io::{self, IoSlice, IoSliceMut},
    task::{Context, Poll},
};

use rama_core::io::{BufSlot, IoBuf, IoBufMut, IoBufMutExt as _};

use super::{PacketCapabilities, PacketIoError, PacketMetadata, PacketReceiver, PacketSender};

/// Most packets the borrowed adapters hand to one borrowed call; larger
/// batches complete over several calls.
const ADAPTER_BATCH: usize = 64;

/// Receive side of a packet endpoint that takes ownership of its buffers.
///
/// As for [`PacketReceiver`], at most one task receives at a time and senders
/// created by [`create_sender_owned`] wake independently.
///
/// [`create_sender_owned`]: Self::create_sender_owned
pub trait PacketReceiverOwned {
    /// Independently wakeable owned send handle for the same endpoint.
    type Sender: PacketSenderOwned;

    /// Create a send handle with its own readiness registration.
    fn create_sender_owned(&self) -> Result<Self::Sender, PacketIoError>;

    /// Receive one or more packets into the buffers in `slot`.
    ///
    /// The batch is moved through the operation and is back in `slot` once
    /// this returns `Ready`, on success and on error. `metadata` must have as
    /// many entries as the batch, and every buffer must have a capacity of at
    /// least [`PacketCapabilities::max_packet_size`]. On success the returned
    /// count is in `1..=batch.len()`: buffer `i` below it holds packet `i`,
    /// with `metadata[i]` describing it. Dropping a pending operation never
    /// consumes a packet.
    fn poll_recv_owned<B, V>(
        &mut self,
        cx: &mut Context<'_>,
        slot: &mut BufSlot<V>,
        metadata: &mut [PacketMetadata],
    ) -> Poll<Result<usize, PacketIoError>>
    where
        B: IoBufMut,
        V: AsMut<[B]> + Send + 'static;

    /// Current capabilities of this endpoint.
    fn capabilities_owned(&self) -> PacketCapabilities;
}

/// Send side of a packet endpoint that takes ownership of its buffers.
pub trait PacketSenderOwned: Send + 'static {
    /// Send as many packets of the batch in `slot` as can be accepted now, in order.
    ///
    /// The batch is back in `slot` once this returns `Ready`, on success and
    /// on error. A ready `Ok(n)` means its first `n` packets were accepted; an
    /// empty batch returns `Ok(0)`. Otherwise as [`PacketSender::poll_send`].
    fn poll_send_owned<B, V>(
        &mut self,
        cx: &mut Context<'_>,
        slot: &mut BufSlot<V>,
    ) -> Poll<Result<usize, PacketIoError>>
    where
        B: IoBuf,
        V: AsRef<[B]> + Send + 'static;

    /// Finish this endpoint's send direction; see [`PacketSender::poll_close`].
    fn poll_close_owned(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), PacketIoError>>;

    /// Current capabilities of this endpoint.
    fn capabilities_owned(&self) -> PacketCapabilities;
}

impl<T: PacketReceiver + ?Sized> PacketReceiverOwned for T {
    type Sender = T::Sender;

    fn create_sender_owned(&self) -> Result<Self::Sender, PacketIoError> {
        self.create_sender()
    }

    fn poll_recv_owned<B, V>(
        &mut self,
        cx: &mut Context<'_>,
        slot: &mut BufSlot<V>,
        metadata: &mut [PacketMetadata],
    ) -> Poll<Result<usize, PacketIoError>>
    where
        B: IoBufMut,
        V: AsMut<[B]> + Send + 'static,
    {
        #[expect(
            clippy::expect_used,
            reason = "a borrowed receiver never moves the batch out of the slot"
        )]
        let mut batch = slot
            .take()
            .expect("poll_recv_owned: slot empty (a borrowed receiver never moves the batch)");
        let result = recv_borrowed(self, cx, batch.as_mut(), metadata);
        if result.is_pending() {
            slot.park(batch);
        } else {
            slot.fill(batch);
        }
        result
    }

    fn capabilities_owned(&self) -> PacketCapabilities {
        self.capabilities()
    }
}

impl<T: PacketSender + ?Sized> PacketSenderOwned for T {
    fn poll_send_owned<B, V>(
        &mut self,
        cx: &mut Context<'_>,
        slot: &mut BufSlot<V>,
    ) -> Poll<Result<usize, PacketIoError>>
    where
        B: IoBuf,
        V: AsRef<[B]> + Send + 'static,
    {
        #[expect(
            clippy::expect_used,
            reason = "a borrowed sender never moves the batch out of the slot"
        )]
        let batch = slot
            .take()
            .expect("poll_send_owned: slot empty (a borrowed sender never moves the batch)");
        let result = send_borrowed(self, cx, batch.as_ref());
        if result.is_pending() {
            slot.park(batch);
        } else {
            slot.fill(batch);
        }
        result
    }

    fn poll_close_owned(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), PacketIoError>> {
        self.poll_close(cx)
    }

    fn capabilities_owned(&self) -> PacketCapabilities {
        self.capabilities()
    }
}

/// Receive into owned buffers through the borrowed interface.
fn recv_borrowed<T, B>(
    receiver: &mut T,
    cx: &mut Context<'_>,
    batch: &mut [B],
    metadata: &mut [PacketMetadata],
) -> Poll<Result<usize, PacketIoError>>
where
    T: PacketReceiver + ?Sized,
    B: IoBufMut,
{
    if batch.is_empty() || batch.len() != metadata.len() {
        return Poll::Ready(Err(PacketIoError::InvalidReceiveSlots {
            buffers: batch.len(),
            metadata: metadata.len(),
        }));
    }
    let required = receiver.capabilities().max_packet_size;
    let count = batch.len().min(ADAPTER_BATCH);
    for buffer in &mut batch[..count] {
        if !buffer.set_len_filled(required) {
            let len = buffer.buf_capacity();
            empty_all(batch);
            return Poll::Ready(Err(PacketIoError::BufferTooSmall { len, required }));
        }
    }
    let result = {
        let mut slices: [IoSliceMut<'_>; ADAPTER_BATCH] =
            array::from_fn(|_| IoSliceMut::new(&mut []));
        for (slice, buffer) in slices.iter_mut().zip(batch.iter_mut()) {
            *slice = IoSliceMut::new(buffer.as_mut_slice());
        }
        receiver.poll_recv(cx, &mut slices[..count], &mut metadata[..count])
    };
    // A pending receive keeps the filled buffers, so the next poll needs no fill.
    let Poll::Ready(result) = result else {
        return Poll::Pending;
    };
    // The borrowed receiver is caller code: check its answer before trusting it.
    let result = result.and_then(|filled| {
        let valid = (1..=count).contains(&filled)
            && metadata[..filled].iter().all(|meta| meta.len <= required);
        if valid {
            Ok(filled)
        } else {
            Err(broken_contract())
        }
    });
    match result {
        Ok(filled) => {
            for (index, buffer) in batch.iter_mut().enumerate() {
                let len = if index < filled {
                    metadata[index].len
                } else {
                    0
                };
                buffer.truncate_init(len);
            }
            Poll::Ready(Ok(filled))
        }
        Err(err) => {
            empty_all(batch);
            Poll::Ready(Err(err))
        }
    }
}

/// Send owned buffers through the borrowed interface.
fn send_borrowed<T, B>(
    sender: &mut T,
    cx: &mut Context<'_>,
    batch: &[B],
) -> Poll<Result<usize, PacketIoError>>
where
    T: PacketSender + ?Sized,
    B: IoBuf,
{
    let count = batch.len().min(ADAPTER_BATCH);
    let mut slices: [IoSlice<'_>; ADAPTER_BATCH] = array::from_fn(|_| IoSlice::new(&[]));
    for (slice, buffer) in slices.iter_mut().zip(batch) {
        *slice = IoSlice::new(buffer.as_init());
    }
    match sender.poll_send(cx, &slices[..count]) {
        Poll::Ready(Ok(sent)) if sent > count => Poll::Ready(Err(broken_contract())),
        result => result,
    }
}

fn empty_all<B: IoBufMut>(batch: &mut [B]) {
    for buffer in batch {
        buffer.truncate_init(0);
    }
}

fn broken_contract() -> PacketIoError {
    PacketIoError::Io(io::Error::new(
        io::ErrorKind::InvalidData,
        "packet endpoint reported more than it was given",
    ))
}

#[cfg(test)]
mod tests;

mod private {
    pub trait PacketReceiverOwnedExtSealed {}
    impl<T: super::PacketReceiverOwned + ?Sized> PacketReceiverOwnedExtSealed for T {}

    pub trait PacketSenderOwnedExtSealed {}
    impl<T: super::PacketSenderOwned + ?Sized> PacketSenderOwnedExtSealed for T {}
}

/// Async convenience methods for [`PacketReceiverOwned`].
pub trait PacketReceiverOwnedExt:
    PacketReceiverOwned + private::PacketReceiverOwnedExtSealed
{
    /// Receive into the owned `batch`, handing it back with the packet count.
    fn recv_owned<'a, B, V>(
        &'a mut self,
        batch: V,
        metadata: &'a mut [PacketMetadata],
    ) -> impl Future<Output = (Result<usize, PacketIoError>, V)> + Send + 'a
    where
        Self: Send,
        B: IoBufMut,
        V: AsMut<[B]> + Send + 'static;
}

impl<T: PacketReceiverOwned + ?Sized> PacketReceiverOwnedExt for T {
    async fn recv_owned<'a, B, V>(
        &'a mut self,
        batch: V,
        metadata: &'a mut [PacketMetadata],
    ) -> (Result<usize, PacketIoError>, V)
    where
        Self: Send,
        B: IoBufMut,
        V: AsMut<[B]> + Send + 'static,
    {
        let mut slot = BufSlot::new(batch);
        let result = poll_fn(|cx| self.poll_recv_owned(cx, &mut slot, metadata)).await;
        #[expect(
            clippy::expect_used,
            reason = "a resolved operation leaves the batch in the slot"
        )]
        let batch = slot
            .reclaim()
            .expect("the operation resolved, leaving the batch in the slot");
        (result, batch)
    }
}

/// Async convenience methods for [`PacketSenderOwned`].
pub trait PacketSenderOwnedExt: PacketSenderOwned + private::PacketSenderOwnedExtSealed {
    /// Send the owned `batch`, handing it back with the accepted prefix length.
    fn send_owned<B, V>(
        &mut self,
        batch: V,
    ) -> impl Future<Output = (Result<usize, PacketIoError>, V)> + Send + '_
    where
        B: IoBuf,
        V: AsRef<[B]> + Send + 'static;

    /// Finish the endpoint's send direction; see [`PacketSender::poll_close`].
    fn close_owned(&mut self) -> impl Future<Output = Result<(), PacketIoError>> + Send + '_;
}

impl<T: PacketSenderOwned + ?Sized> PacketSenderOwnedExt for T {
    async fn send_owned<B, V>(&mut self, batch: V) -> (Result<usize, PacketIoError>, V)
    where
        B: IoBuf,
        V: AsRef<[B]> + Send + 'static,
    {
        let mut slot = BufSlot::new(batch);
        let result = poll_fn(|cx| self.poll_send_owned(cx, &mut slot)).await;
        #[expect(
            clippy::expect_used,
            reason = "a resolved operation leaves the batch in the slot"
        )]
        let batch = slot
            .reclaim()
            .expect("the operation resolved, leaving the batch in the slot");
        (result, batch)
    }

    fn close_owned(&mut self) -> impl Future<Output = Result<(), PacketIoError>> + Send + '_ {
        poll_fn(move |cx| self.poll_close_owned(cx))
    }
}
