//! Owned-buffer datagram I/O, on rama's owned IO buffers.
//!
//! [`DatagramSocket`] and [`DatagramSender`] lend borrowed buffers for one
//! poll, which suits readiness backends. A completion backend instead needs to
//! own the buffers for the whole operation: these traits move a batch of
//! [`IoBufMut`]/[`IoBuf`] buffers into the operation and hand it back with the
//! result, as [`rama_core::io::AsyncReadOwned`] does for byte streams.
//!
//! Every borrowed socket is an owned socket for free. That adapter copies no
//! datagram bytes and allocates nothing; because a borrowed socket writes into
//! initialized memory, it zero-fills only the part of each receive buffer, up
//! to its capacity, that is not initialized yet. Size receive buffers to the
//! largest datagram (or coalesced group) expected. Owned-native backends
//! implement these traits directly and must not also implement the borrowed
//! ones, which would overlap that blanket. Borrowed consumers of an
//! owned-native backend would need a copy, so no such adapter exists.
//!
//! A receive overwrites each buffer from offset 0: after it, a filled buffer's
//! initialized length is its entry's length and every other buffer of the
//! batch is empty.

use std::{
    array,
    fmt::Debug,
    future::{Future, poll_fn},
    io::{self, IoSliceMut},
    task::{Context, Poll},
};

use rama_core::io::{BufSlot, IoBuf, IoBufMut, IoBufMutExt as _};
use rama_net::address::SocketAddress;

use crate::{
    DatagramCapabilities, DatagramError, DatagramMetadata, DatagramSender, DatagramSocket,
    SendDatagram,
};

/// Most datagrams the borrowed adapters hand to one borrowed call; larger
/// batches complete over several calls.
const ADAPTER_BATCH: usize = 64;

/// One outgoing datagram, or segmented datagram group, that owns its bytes.
#[derive(Debug)]
pub struct OwnedSendDatagram<B> {
    // Everything but the payload, which `buffer` holds.
    descriptor: SendDatagram<'static>,
    buffer: B,
}

impl<B: IoBuf> OwnedSendDatagram<B> {
    /// An ordinary unsegmented datagram of `buffer`'s initialized bytes.
    #[must_use]
    pub fn new(destination: impl Into<SocketAddress>, buffer: B) -> Self {
        Self {
            descriptor: SendDatagram::new(destination, &[]),
            buffer,
        }
    }

    /// A datagram with `descriptor`'s destination and options and `buffer`'s
    /// initialized bytes as its payload; the descriptor's own payload is ignored.
    #[must_use]
    pub fn from_descriptor(descriptor: SendDatagram<'_>, buffer: B) -> Self {
        Self {
            descriptor: descriptor.with_payload(&[]),
            buffer,
        }
    }

    /// The borrowed descriptor of this datagram, payload included.
    #[must_use]
    pub fn descriptor(&self) -> SendDatagram<'_> {
        self.descriptor.with_payload(self.buffer.as_init())
    }

    /// The buffer holding the payload.
    #[must_use]
    pub fn buffer(&self) -> &B {
        &self.buffer
    }

    /// Take the buffer back.
    #[must_use]
    pub fn into_buffer(self) -> B {
        self.buffer
    }
}

/// Receive side of a datagram socket that takes ownership of its buffers.
///
/// As for [`DatagramSocket`], at most one task receives at a time and senders
/// created by [`create_sender_owned`] wake independently.
///
/// [`create_sender_owned`]: Self::create_sender_owned
pub trait DatagramSocketOwned: Debug {
    /// Independently wakeable owned send handle created by this socket.
    type Sender: DatagramSenderOwned;

    /// Create a send handle with independent readiness registration.
    fn create_sender_owned(&self) -> Self::Sender;

    /// Receive one or more datagrams into the buffers in `slot`.
    ///
    /// The batch is moved through the operation and is back in `slot` once
    /// this returns `Ready`, on success and on error. `metadata` must have as
    /// many entries as the non-empty batch. On success the returned count is in
    /// `1..=batch.len()`: buffer `i` below it holds entry `i`, with
    /// `metadata[i]` describing it. Dropping a pending operation never
    /// consumes a datagram.
    fn poll_recv_owned<B, V>(
        &mut self,
        cx: &mut Context<'_>,
        slot: &mut BufSlot<V>,
        metadata: &mut [DatagramMetadata],
    ) -> Poll<Result<usize, DatagramError>>
    where
        B: IoBufMut,
        V: AsMut<[B]> + Send + 'static;

    /// Current runtime-detected capabilities.
    fn capabilities_owned(&self) -> DatagramCapabilities;
}

/// Send side of a datagram socket that takes ownership of its buffers.
pub trait DatagramSenderOwned: Send + Debug + 'static {
    /// Send as many datagrams of the batch in `slot` as can be accepted now, in order.
    ///
    /// The batch is back in `slot` once this returns `Ready`, on success and
    /// on error. A ready `Ok(n)` means its first `n` entries were accepted; an
    /// empty batch returns `Ok(0)`. Otherwise as
    /// [`DatagramSender::poll_send_batch`].
    fn poll_send_owned<B, V>(
        &mut self,
        cx: &mut Context<'_>,
        slot: &mut BufSlot<V>,
    ) -> Poll<Result<usize, DatagramError>>
    where
        B: IoBuf,
        V: AsRef<[OwnedSendDatagram<B>]> + Send + 'static;

    /// Current runtime-detected capabilities.
    fn capabilities_owned(&self) -> DatagramCapabilities;
}

impl<T: DatagramSocket + ?Sized> DatagramSocketOwned for T {
    type Sender = T::Sender;

    fn create_sender_owned(&self) -> Self::Sender {
        self.create_sender()
    }

    fn poll_recv_owned<B, V>(
        &mut self,
        cx: &mut Context<'_>,
        slot: &mut BufSlot<V>,
        metadata: &mut [DatagramMetadata],
    ) -> Poll<Result<usize, DatagramError>>
    where
        B: IoBufMut,
        V: AsMut<[B]> + Send + 'static,
    {
        #[expect(
            clippy::expect_used,
            reason = "a borrowed socket never moves the batch out of the slot"
        )]
        let mut batch = slot
            .take()
            .expect("poll_recv_owned: slot empty (a borrowed socket never moves the batch)");
        let result = recv_borrowed(self, cx, batch.as_mut(), metadata, None);
        if result.is_pending() {
            slot.park(batch);
        } else {
            slot.fill(batch);
        }
        result
    }

    fn capabilities_owned(&self) -> DatagramCapabilities {
        self.capabilities()
    }
}

impl<T: DatagramSender + ?Sized> DatagramSenderOwned for T {
    fn poll_send_owned<B, V>(
        &mut self,
        cx: &mut Context<'_>,
        slot: &mut BufSlot<V>,
    ) -> Poll<Result<usize, DatagramError>>
    where
        B: IoBuf,
        V: AsRef<[OwnedSendDatagram<B>]> + Send + 'static,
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

    fn capabilities_owned(&self) -> DatagramCapabilities {
        self.capabilities()
    }
}

/// Receive into owned buffers through the borrowed interface.
/// Receive owned datagrams and any available IP observations in parallel
/// slots. The batch is returned even on error, just as with ordinary owned I/O.
pub async fn recv_owned_observed<T, B, V>(
    socket: &mut T,
    mut batch: V,
    metadata: &mut [DatagramMetadata],
    observations: &mut [Option<Box<crate::userspace::Observation>>],
) -> (Result<usize, DatagramError>, V)
where
    T: DatagramSocket + ?Sized,
    B: IoBufMut,
    V: AsMut<[B]> + Send,
{
    let result = poll_fn(|cx| {
        let buffers = batch.as_mut();
        crate::meta::validate_slots(buffers.len(), observations.len())?;
        recv_borrowed(socket, cx, buffers, metadata, Some(observations))
    })
    .await;
    (result, batch)
}

fn recv_borrowed<T, B>(
    socket: &mut T,
    cx: &mut Context<'_>,
    batch: &mut [B],
    metadata: &mut [DatagramMetadata],
    observations: Option<&mut [Option<Box<crate::userspace::Observation>>]>,
) -> Poll<Result<usize, DatagramError>>
where
    T: DatagramSocket + ?Sized,
    B: IoBufMut,
{
    if batch.is_empty() {
        return Poll::Ready(Err(DatagramError::EmptyReceiveBatch));
    }
    if batch.len() != metadata.len() {
        return Poll::Ready(Err(DatagramError::ReceiveSlotMismatch {
            buffers: batch.len(),
            metadata: metadata.len(),
        }));
    }
    let count = batch.len().min(ADAPTER_BATCH);
    for buffer in &mut batch[..count] {
        let capacity = buffer.buf_capacity();
        // A buffer is never asked for more than its own capacity.
        let _filled = buffer.set_len_filled(capacity);
    }
    let result = {
        let mut slices: [IoSliceMut<'_>; ADAPTER_BATCH] =
            array::from_fn(|_| IoSliceMut::new(&mut []));
        for (slice, buffer) in slices.iter_mut().zip(batch.iter_mut()) {
            *slice = IoSliceMut::new(buffer.as_mut_slice());
        }
        if let Some(obs) = observations {
            socket.poll_recv_observed(
                cx,
                &mut slices[..count],
                &mut metadata[..count],
                &mut obs[..count],
            )
        } else {
            socket.poll_recv(cx, &mut slices[..count], &mut metadata[..count])
        }
    };
    // A pending receive keeps the filled buffers, so the next poll needs no fill.
    let Poll::Ready(result) = result else {
        return Poll::Pending;
    };
    // The borrowed socket is caller code: check its answer before trusting it.
    let result = result.and_then(|filled| {
        let valid = (1..=count).contains(&filled)
            && batch[..filled]
                .iter()
                .zip(&metadata[..filled])
                .all(|(buffer, meta)| meta.len <= buffer.buf_len());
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
            for buffer in batch.iter_mut() {
                buffer.truncate_init(0);
            }
            Poll::Ready(Err(err))
        }
    }
}

/// Send owned datagrams through the borrowed interface.
fn send_borrowed<T, B>(
    sender: &mut T,
    cx: &mut Context<'_>,
    batch: &[OwnedSendDatagram<B>],
) -> Poll<Result<usize, DatagramError>>
where
    T: DatagramSender + ?Sized,
    B: IoBuf,
{
    let count = batch.len().min(ADAPTER_BATCH);
    let Some(first) = batch.first() else {
        return Poll::Ready(Ok(0));
    };
    let mut descriptors = [first.descriptor(); ADAPTER_BATCH];
    for (descriptor, datagram) in descriptors.iter_mut().zip(batch).skip(1) {
        *descriptor = datagram.descriptor();
    }
    match sender.poll_send_batch(cx, &descriptors[..count]) {
        Poll::Ready(Ok(sent)) if sent > count => Poll::Ready(Err(broken_contract())),
        result => result,
    }
}

fn broken_contract() -> DatagramError {
    DatagramError::Io(io::Error::new(
        io::ErrorKind::InvalidData,
        "datagram socket reported more than it was given",
    ))
}

#[cfg(test)]
mod tests;

mod private {
    pub trait DatagramSocketOwnedExtSealed {}
    impl<T: super::DatagramSocketOwned + ?Sized> DatagramSocketOwnedExtSealed for T {}

    pub trait DatagramSenderOwnedExtSealed {}
    impl<T: super::DatagramSenderOwned + ?Sized> DatagramSenderOwnedExtSealed for T {}
}

/// Async convenience methods for [`DatagramSocketOwned`].
pub trait DatagramSocketOwnedExt:
    DatagramSocketOwned + private::DatagramSocketOwnedExtSealed
{
    /// Receive into the owned `batch`, handing it back with the entry count.
    fn recv_owned<'a, B, V>(
        &'a mut self,
        batch: V,
        metadata: &'a mut [DatagramMetadata],
    ) -> impl Future<Output = (Result<usize, DatagramError>, V)> + Send + 'a
    where
        Self: Send,
        B: IoBufMut,
        V: AsMut<[B]> + Send + 'static;
}

impl<T: DatagramSocketOwned + ?Sized> DatagramSocketOwnedExt for T {
    async fn recv_owned<'a, B, V>(
        &'a mut self,
        batch: V,
        metadata: &'a mut [DatagramMetadata],
    ) -> (Result<usize, DatagramError>, V)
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

/// Async convenience methods for [`DatagramSenderOwned`].
pub trait DatagramSenderOwnedExt:
    DatagramSenderOwned + private::DatagramSenderOwnedExtSealed
{
    /// Send the owned `batch`, handing it back with the accepted prefix length.
    fn send_owned<B, V>(
        &mut self,
        batch: V,
    ) -> impl Future<Output = (Result<usize, DatagramError>, V)> + Send + '_
    where
        B: IoBuf,
        V: AsRef<[OwnedSendDatagram<B>]> + Send + 'static;
}

impl<T: DatagramSenderOwned + ?Sized> DatagramSenderOwnedExt for T {
    async fn send_owned<B, V>(&mut self, batch: V) -> (Result<usize, DatagramError>, V)
    where
        B: IoBuf,
        V: AsRef<[OwnedSendDatagram<B>]> + Send + 'static,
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
}
