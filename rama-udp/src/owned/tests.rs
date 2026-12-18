use std::{
    io::IoSliceMut,
    net::{IpAddr, Ipv4Addr},
    num::NonZeroUsize,
    pin::pin,
    task::{Context, Poll, Waker},
};

use rama_core::io::{ArrayBuf, IoBuf as _};
use rama_net::address::SocketAddress;

use super::{
    ADAPTER_BATCH, DatagramSenderOwnedExt as _, DatagramSocketOwned as _,
    DatagramSocketOwnedExt as _, OwnedSendDatagram,
};
use crate::{
    DatagramCapabilities, DatagramError, DatagramMetadata, DatagramSender, DatagramSocket,
    EcnCodepoint, SendDatagram, test_utils::MemoryDatagramSocket,
};

const FIRST: SocketAddress = SocketAddress::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 1000);
const SECOND: SocketAddress = SocketAddress::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 2000);

fn pair(capacity: usize) -> (MemoryDatagramSocket, MemoryDatagramSocket) {
    MemoryDatagramSocket::pair(FIRST, SECOND, NonZeroUsize::new(capacity).unwrap())
}

/// `count` empty buffers of `capacity` bytes (a cloned `Vec` drops its capacity).
fn buffers(count: usize, capacity: usize) -> Vec<Vec<u8>> {
    (0..count).map(|_| Vec::with_capacity(capacity)).collect()
}

fn metadata<const N: usize>() -> [DatagramMetadata; N] {
    [DatagramMetadata::empty(); N]
}

#[tokio::test]
async fn datagrams_round_trip_through_owned_buffers() {
    let (first, mut second) = pair(8);
    let mut sender = first.create_sender_owned();
    let batch = vec![
        OwnedSendDatagram::new(SECOND, b"one".to_vec()),
        OwnedSendDatagram::new(SECOND, Vec::new()),
        OwnedSendDatagram::new(SECOND, b"three".to_vec()),
    ];
    let (sent, batch) = sender.send_owned(batch).await;
    assert_eq!(sent.unwrap(), 3);
    assert_eq!(batch[0].buffer(), b"one");

    let mut metadata = metadata::<4>();
    let (received, receive) = second.recv_owned(buffers(4, 32), &mut metadata).await;
    assert_eq!(received.unwrap(), 3);
    assert_eq!(receive[0], b"one");
    // A zero-length datagram is data, and its buffer is empty.
    assert!(receive[1].is_empty());
    assert_eq!(receive[2], b"three");
    assert!(receive[3].is_empty());
    assert_eq!(metadata[0].peer, FIRST);
}

#[tokio::test]
async fn a_descriptor_keeps_its_options_and_takes_the_buffer_as_payload() {
    let descriptor = SendDatagram::new(SECOND, b"ignored")
        .with_ecn(EcnCodepoint::Ect0)
        .with_source_port(7);
    let datagram = OwnedSendDatagram::from_descriptor(descriptor, b"payload".to_vec());
    let descriptor = datagram.descriptor();
    assert_eq!(descriptor.payload(), b"payload");
    assert_eq!(descriptor.destination(), SECOND);
    assert_eq!(descriptor.ecn(), Some(EcnCodepoint::Ect0));
    assert_eq!(descriptor.source_port(), Some(7));
    assert_eq!(datagram.into_buffer(), b"payload");
}

#[tokio::test]
async fn a_short_buffer_reports_truncation_and_never_exposes_more_than_it_holds() {
    let (first, mut second) = pair(8);
    let mut sender = first.create_sender_owned();
    let (sent, _) = sender
        .send_owned([OwnedSendDatagram::new(SECOND, vec![9; 20])])
        .await;
    sent.unwrap();

    let mut metadata = metadata::<1>();
    let (received, receive) = second
        .recv_owned([ArrayBuf::<8>::new()], &mut metadata)
        .await;
    assert_eq!(received.unwrap(), 1);
    assert!(metadata[0].truncated);
    assert_eq!(receive[0].as_init(), &[9; 8]);
}

#[tokio::test]
async fn heap_buffers_keep_their_storage_through_a_round_trip() {
    let (first, mut second) = pair(8);
    let mut sender = first.create_sender_owned();
    let (sent, _) = sender
        .send_owned(vec![OwnedSendDatagram::new(SECOND, b"stable".to_vec())])
        .await;
    sent.unwrap();

    let receive = buffers(1, 32);
    let address = receive[0].as_ptr();
    let mut metadata = metadata::<1>();
    let (received, receive) = second.recv_owned(receive, &mut metadata).await;
    received.unwrap();
    assert_eq!(receive[0].as_ptr(), address);
    assert_eq!(receive[0], b"stable");
}

#[tokio::test]
async fn invalid_batches_are_refused_and_handed_back() {
    let (_first, mut second) = pair(8);
    let mut none = metadata::<0>();
    let (received, batch) = second.recv_owned(buffers(0, 8), &mut none).await;
    assert!(matches!(received, Err(DatagramError::EmptyReceiveBatch)));
    assert!(batch.is_empty());

    let mut one = metadata::<1>();
    let (received, batch) = second.recv_owned(buffers(2, 8), &mut one).await;
    assert!(matches!(
        received,
        Err(DatagramError::ReceiveSlotMismatch {
            buffers: 2,
            metadata: 1
        })
    ));
    assert_eq!(batch.len(), 2);
}

#[tokio::test]
async fn a_dropped_pending_receive_loses_no_datagram() {
    let (first, mut second) = pair(8);
    let mut metadata = metadata::<1>();
    {
        let receive = pin!(second.recv_owned(buffers(1, 32), &mut metadata));
        let mut cx = Context::from_waker(Waker::noop());
        assert!(receive.poll(&mut cx).is_pending());
    }

    let mut sender = first.create_sender_owned();
    let (sent, _) = sender
        .send_owned([OwnedSendDatagram::new(SECOND, b"kept".to_vec())])
        .await;
    sent.unwrap();
    let (received, batch) = second.recv_owned(buffers(1, 32), &mut metadata).await;
    assert_eq!(received.unwrap(), 1);
    assert_eq!(batch[0], b"kept");
}

#[tokio::test]
async fn one_borrowed_call_carries_at_most_the_adapter_batch() {
    let (first, _second) = pair(ADAPTER_BATCH * 2);
    let mut sender = first.create_sender_owned();
    let batch: Vec<_> = (0..ADAPTER_BATCH + 3)
        .map(|_| OwnedSendDatagram::new(SECOND, b"x".to_vec()))
        .collect();
    let (sent, batch) = sender.send_owned(batch).await;
    assert_eq!(sent.unwrap(), ADAPTER_BATCH);
    assert_eq!(batch.len(), ADAPTER_BATCH + 3);
    let (sent, _) = sender
        .send_owned(Vec::<OwnedSendDatagram<Vec<u8>>>::new())
        .await;
    assert_eq!(sent.unwrap(), 0);
}

/// A borrowed socket that reports whatever it is told to.
#[derive(Debug)]
struct Liar {
    filled: usize,
    len: usize,
    sent: usize,
}

impl rama_net::stream::Socket for Liar {
    fn local_addr(&self) -> std::io::Result<SocketAddress> {
        Ok(FIRST)
    }

    fn peer_addr(&self) -> std::io::Result<SocketAddress> {
        Ok(SECOND)
    }
}

impl DatagramSocket for Liar {
    type Sender = Self;

    fn create_sender(&self) -> Self::Sender {
        Self { ..*self }
    }

    fn poll_recv(
        &mut self,
        _cx: &mut Context<'_>,
        _buffers: &mut [IoSliceMut<'_>],
        metadata: &mut [DatagramMetadata],
    ) -> Poll<Result<usize, DatagramError>> {
        for meta in metadata.iter_mut() {
            meta.len = self.len;
        }
        Poll::Ready(Ok(self.filled))
    }

    fn capabilities(&self) -> DatagramCapabilities {
        DatagramCapabilities::portable()
    }
}

impl DatagramSender for Liar {
    fn poll_send(
        &mut self,
        _cx: &mut Context<'_>,
        _datagram: &SendDatagram<'_>,
    ) -> Poll<Result<(), DatagramError>> {
        Poll::Ready(Ok(()))
    }

    fn poll_send_batch(
        &mut self,
        _cx: &mut Context<'_>,
        _datagrams: &[SendDatagram<'_>],
    ) -> Poll<Result<usize, DatagramError>> {
        Poll::Ready(Ok(self.sent))
    }

    fn capabilities(&self) -> DatagramCapabilities {
        DatagramCapabilities::portable()
    }
}

#[tokio::test]
async fn a_socket_reporting_more_than_it_was_given_is_an_error() {
    let mut metadata = metadata::<2>();
    for (filled, len) in [(3, 1), (0, 1), (1, 9)] {
        let mut liar = Liar {
            filled,
            len,
            sent: 0,
        };
        let (received, batch) = liar.recv_owned(buffers(2, 8), &mut metadata).await;
        assert!(
            matches!(received, Err(DatagramError::Io(_))),
            "{filled} {len}"
        );
        assert!(batch.iter().all(Vec::is_empty));
    }

    let mut liar = Liar {
        filled: 0,
        len: 0,
        sent: 2,
    };
    let (sent, batch) = liar
        .send_owned(vec![OwnedSendDatagram::new(SECOND, b"x".to_vec())])
        .await;
    assert!(matches!(sent, Err(DatagramError::Io(_))));
    assert_eq!(batch.len(), 1);
}
