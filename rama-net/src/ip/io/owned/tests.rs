use std::{
    io::{IoSlice, IoSliceMut},
    num::NonZeroUsize,
    pin::pin,
    task::{Context, Poll, Waker},
};

use rama_core::io::{ArrayBuf, BufSlot, IoBuf as _};

use super::{
    ADAPTER_BATCH, PacketReceiverOwned as _, PacketReceiverOwnedExt as _, PacketSenderOwnedExt as _,
};
use crate::ip::io::{
    PacketCapabilities, PacketIoError, PacketMetadata, PacketReceiver, PacketSender,
    memory::{MemoryPacketEndpoint, linked_pair},
};

const MTU: usize = 64;

fn pair(capacity: usize) -> (MemoryPacketEndpoint, MemoryPacketEndpoint) {
    linked_pair(
        NonZeroUsize::new(capacity).unwrap(),
        NonZeroUsize::new(MTU).unwrap(),
    )
}

/// `count` empty buffers of one packet each (a cloned `Vec` drops its capacity).
fn buffers(count: usize) -> Vec<Vec<u8>> {
    (0..count).map(|_| Vec::with_capacity(MTU)).collect()
}

fn packet(byte: u8, len: usize) -> Vec<u8> {
    vec![byte; len]
}

#[tokio::test]
async fn packets_round_trip_through_owned_buffers() {
    let (left, mut right) = pair(8);
    let mut sender = left.create_sender_owned().unwrap();

    let batch = vec![packet(1, 20), packet(2, MTU), packet(3, 1)];
    let (sent, batch) = sender.send_owned(batch).await;
    assert_eq!(sent.unwrap(), 3);
    // Sending hands every buffer back untouched.
    assert_eq!(batch, vec![packet(1, 20), packet(2, MTU), packet(3, 1)]);

    let receive = buffers(4);
    let mut metadata = [PacketMetadata::default(); 4];
    let (received, receive) = right.recv_owned(receive, &mut metadata).await;
    assert_eq!(received.unwrap(), 3);
    assert_eq!(receive[..3], batch[..]);
    assert_eq!(
        metadata[..3].iter().map(|m| m.len).collect::<Vec<_>>(),
        [20, MTU, 1]
    );
    assert!(receive[3].is_empty());
}

#[tokio::test]
async fn a_receive_overwrites_from_the_start_and_empties_unfilled_buffers() {
    let (left, mut right) = pair(8);
    let mut sender = left.create_sender_owned().unwrap();
    let (sent, _) = sender.send_owned(vec![packet(9, 5)]).await;
    sent.unwrap();

    let mut receive = buffers(2);
    for buffer in &mut receive {
        buffer.extend_from_slice(&[0xaa; 40]);
    }
    let mut metadata = [PacketMetadata::default(); 2];
    let (received, receive) = right.recv_owned(receive, &mut metadata).await;
    assert_eq!(received.unwrap(), 1);
    assert_eq!(receive[0], packet(9, 5));
    assert!(receive[1].is_empty());
}

#[tokio::test]
async fn heap_buffers_keep_their_storage_through_a_round_trip() {
    let (left, mut right) = pair(8);
    let mut sender = left.create_sender_owned().unwrap();
    let outgoing = vec![packet(4, 30)];
    let sent_address = outgoing[0].as_ptr();
    let (sent, outgoing) = sender.send_owned(outgoing).await;
    sent.unwrap();
    assert_eq!(outgoing[0].as_ptr(), sent_address);

    let receive = buffers(1);
    let received_address = receive[0].as_ptr();
    let mut metadata = [PacketMetadata::default()];
    let (received, receive) = right.recv_owned(receive, &mut metadata).await;
    received.unwrap();
    assert_eq!(receive[0].as_ptr(), received_address);
    assert_eq!(receive[0], packet(4, 30));
}

#[tokio::test]
async fn inline_buffers_move_with_the_operation() {
    let (left, mut right) = pair(8);
    let mut sender = left.create_sender_owned().unwrap();
    let (sent, _) = sender.send_owned([packet(5, 10), packet(6, MTU)]).await;
    assert_eq!(sent.unwrap(), 2);

    let receive = [ArrayBuf::<MTU>::new(), ArrayBuf::<MTU>::new()];
    let mut metadata = [PacketMetadata::default(); 2];
    let (received, receive) = right.recv_owned(receive, &mut metadata).await;
    assert_eq!(received.unwrap(), 2);
    assert_eq!(receive[0].as_init(), &packet(5, 10)[..]);
    assert_eq!(receive[1].as_init(), &packet(6, MTU)[..]);
}

#[tokio::test]
async fn a_buffer_below_the_packet_size_is_refused_and_handed_back() {
    let (_left, mut right) = pair(8);
    let mut metadata = [PacketMetadata::default()];
    let (received, small) = right
        .recv_owned([ArrayBuf::<{ MTU - 1 }>::new()], &mut metadata)
        .await;
    assert!(matches!(
        received,
        Err(PacketIoError::BufferTooSmall { len, required: MTU }) if len == MTU - 1
    ));
    assert!(small[0].as_init().is_empty());
}

#[tokio::test]
async fn mismatched_metadata_is_refused_and_the_batch_handed_back() {
    let (_left, mut right) = pair(8);
    let mut metadata = [PacketMetadata::default(); 1];
    let (received, batch) = right.recv_owned(buffers(2), &mut metadata).await;
    assert!(matches!(
        received,
        Err(PacketIoError::InvalidReceiveSlots {
            buffers: 2,
            metadata: 1
        })
    ));
    assert_eq!(batch.len(), 2);
}

#[tokio::test]
async fn a_dropped_pending_receive_loses_no_packet() {
    let (left, mut right) = pair(8);
    let mut metadata = [PacketMetadata::default()];
    {
        let receive = pin!(right.recv_owned(buffers(1), &mut metadata));
        let mut cx = Context::from_waker(Waker::noop());
        assert!(receive.poll(&mut cx).is_pending());
    }

    let mut sender = left.create_sender_owned().unwrap();
    let (sent, _) = sender.send_owned(vec![packet(7, 12)]).await;
    sent.unwrap();
    let (received, batch) = right.recv_owned(buffers(1), &mut metadata).await;
    assert_eq!(received.unwrap(), 1);
    assert_eq!(batch[0], packet(7, 12));
}

#[test]
fn a_pending_receive_parks_the_batch_in_its_slot() {
    let (_left, mut right) = pair(8);
    let mut slot = BufSlot::new(buffers(1));
    let mut metadata = [PacketMetadata::default()];
    let mut cx = Context::from_waker(Waker::noop());
    assert!(
        right
            .poll_recv_owned(&mut cx, &mut slot, &mut metadata)
            .is_pending()
    );
    assert!(!slot.is_ready());
    assert_eq!(slot.reclaim().unwrap().len(), 1);
}

#[tokio::test]
async fn one_borrowed_call_carries_at_most_the_adapter_batch() {
    let (left, _right) = pair(ADAPTER_BATCH * 2);
    let mut sender = left.create_sender_owned().unwrap();
    let batch = vec![packet(1, 1); ADAPTER_BATCH + 6];
    let (sent, batch) = sender.send_owned(batch).await;
    assert_eq!(sent.unwrap(), ADAPTER_BATCH);
    assert_eq!(batch.len(), ADAPTER_BATCH + 6);
}

#[tokio::test]
async fn closing_through_the_owned_sender_ends_the_direction() {
    let (left, mut right) = pair(8);
    let mut sender = left.create_sender_owned().unwrap();
    sender.close_owned().await.unwrap();
    let mut metadata = [PacketMetadata::default()];
    let (received, _) = right.recv_owned(buffers(1), &mut metadata).await;
    assert!(matches!(received, Err(PacketIoError::Closed)));
}

/// A borrowed endpoint that reports whatever it is told to.
#[derive(Debug)]
struct Liar {
    filled: usize,
    len: usize,
    sent: usize,
}

impl PacketReceiver for Liar {
    type Sender = Self;

    fn create_sender(&self) -> Result<Self::Sender, PacketIoError> {
        Ok(Self { ..*self })
    }

    fn poll_recv(
        &mut self,
        _cx: &mut Context<'_>,
        _buffers: &mut [IoSliceMut<'_>],
        metadata: &mut [PacketMetadata],
    ) -> Poll<Result<usize, PacketIoError>> {
        for meta in metadata.iter_mut() {
            meta.len = self.len;
        }
        Poll::Ready(Ok(self.filled))
    }

    fn capabilities(&self) -> PacketCapabilities {
        PacketCapabilities::new(MTU, 4, 4)
    }
}

impl PacketSender for Liar {
    fn poll_send(
        &mut self,
        _cx: &mut Context<'_>,
        _packets: &[IoSlice<'_>],
    ) -> Poll<Result<usize, PacketIoError>> {
        Poll::Ready(Ok(self.sent))
    }

    fn poll_close(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), PacketIoError>> {
        Poll::Ready(Ok(()))
    }

    fn capabilities(&self) -> PacketCapabilities {
        PacketCapabilities::new(MTU, 4, 4)
    }
}

#[tokio::test]
async fn an_endpoint_reporting_more_than_it_was_given_is_an_error() {
    let mut metadata = [PacketMetadata::default(); 2];
    for (filled, len) in [(3, 1), (0, 1), (1, MTU + 1)] {
        let mut liar = Liar {
            filled,
            len,
            sent: 0,
        };
        let (received, batch) = liar.recv_owned(buffers(2), &mut metadata).await;
        assert!(
            matches!(received, Err(PacketIoError::Io(_))),
            "{filled} {len}"
        );
        assert!(batch.iter().all(Vec::is_empty));
    }

    let mut liar = Liar {
        filled: 0,
        len: 0,
        sent: 2,
    };
    let (sent, batch) = liar.send_owned(vec![packet(1, 1)]).await;
    assert!(matches!(sent, Err(PacketIoError::Io(_))));
    assert_eq!(batch.len(), 1);
}
