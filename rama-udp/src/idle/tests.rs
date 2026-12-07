use std::{assert_matches, collections::VecDeque, task::Waker};

use tokio::time::{Instant, advance};

use super::*;
use crate::{
    DatagramSenderExt as _, DatagramSocketExt as _, PrefixedDatagramSocket, RetainedDatagram,
    test_utils::{MemoryDatagramSender, MemoryDatagramSocket},
};

const LOCAL: SocketAddress = SocketAddress::local_ipv4(4433);
const PEER: SocketAddress = SocketAddress::local_ipv4(443);

#[tokio::test(start_paused = true)]
async fn delayed_reply_publication_cannot_move_the_deadline_back() {
    let (_peer, inner) = pair();
    let timeout = Duration::from_secs(10);
    let mut socket = inner.with_idle_timeout(timeout);
    let earlier = Instant::now();
    advance(Duration::from_secs(5)).await;
    socket.activity().record_reply();
    let latest = Instant::now();
    socket.activity().record_reply_at(earlier);
    assert_matches!(socket.recv(&mut [0]).await, Err(DatagramError::Closed));
    assert_eq!(latest.elapsed(), timeout);
}

#[tokio::test(start_paused = true)]
async fn discarded_empty_datagram_enables_the_configured_reply_timeout() {
    let (_peer, inner) = pair();
    inner
        .inject_received(Vec::new(), DatagramMetadata::empty())
        .unwrap();
    let initial = Duration::from_secs(5);
    let replied = Duration::from_secs(10);
    let mut socket =
        inner.with_idle_timeout(DatagramIdleTimeout::from(initial).with_reply_timeout(replied));
    let start = Instant::now();
    let count = std::future::poll_fn(|cx| socket.poll_discard(cx, NonZeroUsize::MIN))
        .await
        .unwrap();
    assert_eq!(count, 1);
    advance(Duration::from_secs(2)).await;
    socket.activity().record_reply();
    assert_matches!(socket.recv(&mut [0]).await, Err(DatagramError::Closed));
    assert_eq!(start.elapsed(), Duration::from_secs(2) + replied);
}

fn pair() -> (MemoryDatagramSocket, MemoryDatagramSocket) {
    MemoryDatagramSocket::pair(LOCAL, PEER, NonZeroUsize::new(4).unwrap())
}

#[tokio::test(start_paused = true)]
async fn idle_promotes_after_both_directions_in_either_order() {
    for reply_first in [true, false] {
        let (_peer, inner) = pair();
        inner
            .inject_received(Vec::new(), DatagramMetadata::empty())
            .unwrap();
        let mut socket = inner.with_idle_timeout(DatagramIdleTimeout::default());
        let mut buffer = [0; 1];
        let start = Instant::now();
        if reply_first {
            socket.activity().record_reply();
            advance(Duration::from_secs(29)).await;
        }
        assert_eq!(socket.recv(&mut buffer).await.unwrap().len, 0);
        if !reply_first {
            advance(Duration::from_secs(29)).await;
            socket.activity().record_reply();
        }
        assert_matches!(socket.recv(&mut buffer).await, Err(DatagramError::Closed));
        assert_eq!(start.elapsed(), Duration::from_secs(149));
    }
}

#[tokio::test(start_paused = true)]
async fn one_direction_refreshes_without_promotion() {
    for reply in [false, true] {
        let (_peer, inner) = pair();
        let mut socket = inner.with_idle_timeout(DatagramIdleTimeout::default());
        let start = Instant::now();
        advance(Duration::from_secs(29)).await;
        if reply {
            socket.activity().record_reply();
        } else {
            // The one-byte discard truncates this input, which still counts as activity.
            socket
                .inner
                .inject_received(vec![0; 1200], DatagramMetadata::empty())
                .unwrap();
            let discarded =
                std::future::poll_fn(|cx| socket.poll_discard(cx, NonZeroUsize::MIN)).await;
            assert_eq!(discarded.unwrap(), 1);
        }
        assert_matches!(socket.recv(&mut [0]).await, Err(DatagramError::Closed));
        assert_eq!(start.elapsed(), Duration::from_secs(59));
    }
}

#[tokio::test(start_paused = true)]
async fn a_reply_at_the_deadline_can_defer_expiry_but_cannot_reopen() {
    let (_peer, inner) = pair();
    let timeout = Duration::from_secs(2);
    let mut socket = inner.with_idle_timeout(timeout);
    let mut cx = Context::from_waker(Waker::noop());
    assert!(socket.poll_discard(&mut cx, NonZeroUsize::MIN).is_pending());
    advance(timeout).await;
    socket.activity().record_reply();
    let start = Instant::now();
    assert_matches!(socket.recv(&mut [0]).await, Err(DatagramError::Closed));
    assert_eq!(start.elapsed(), timeout);
    socket
        .create_sender()
        .send(SendDatagram::new(LOCAL, b"still accepted"))
        .await
        .unwrap();
    socket
        .inner
        .inject_received(vec![1], DatagramMetadata::empty())
        .unwrap();
    assert_matches!(
        socket.poll_discard(&mut cx, NonZeroUsize::MIN),
        Poll::Ready(Err(DatagramError::Closed))
    );
}

#[derive(Debug, Clone)]
struct BatchSender;

impl DatagramSender for BatchSender {
    fn poll_send(
        &mut self,
        _: &mut Context<'_>,
        _: &SendDatagram<'_>,
    ) -> Poll<Result<(), DatagramError>> {
        panic!("optimized batch must be delegated")
    }

    fn poll_send_batch(
        &mut self,
        _: &mut Context<'_>,
        batch: &[SendDatagram<'_>],
    ) -> Poll<Result<usize, DatagramError>> {
        match batch.first().map(SendDatagram::payload) {
            None => Poll::Ready(Ok(0)),
            Some(b"wait") => Poll::Pending,
            Some(b"error") => Poll::Ready(Err(DatagramError::Closed)),
            Some(_) => Poll::Ready(Ok(1)),
        }
    }

    fn capabilities(&self) -> DatagramCapabilities {
        DatagramCapabilities::portable()
    }
}

#[tokio::test(start_paused = true)]
async fn batch_refreshes_only_for_an_accepted_prefix() {
    let (_peer, inner) = pair();
    let timeout = Duration::from_secs(5);
    let mut socket = inner.with_idle_timeout(timeout);
    let mut sender = IdleDatagramSender {
        inner: BatchSender,
        activity: socket.activity().clone(),
    };
    let mut clone = sender.clone();
    let mut cx = Context::from_waker(Waker::noop());
    advance(Duration::from_secs(3)).await;
    assert_matches!(
        clone.poll_send_batch(
            &mut cx,
            &[
                SendDatagram::new(LOCAL, b""),
                SendDatagram::new(LOCAL, b"suffix")
            ]
        ),
        Poll::Ready(Ok(1))
    );
    let last = Instant::now();
    advance(Duration::from_secs(3)).await;
    assert_matches!(sender.poll_send_batch(&mut cx, &[]), Poll::Ready(Ok(0)));
    assert!(
        sender
            .poll_send_batch(&mut cx, &[SendDatagram::new(LOCAL, b"wait")])
            .is_pending()
    );
    assert_matches!(
        sender.poll_send_batch(&mut cx, &[SendDatagram::new(LOCAL, b"error")]),
        Poll::Ready(Err(DatagramError::Closed))
    );
    assert_matches!(socket.recv(&mut [0]).await, Err(DatagramError::Closed));
    assert_eq!(last.elapsed(), timeout);
}

#[derive(Debug)]
struct Addressless;

impl Socket for Addressless {
    fn local_addr(&self) -> io::Result<SocketAddress> {
        Err(io::ErrorKind::Unsupported.into())
    }
    fn peer_addr(&self) -> io::Result<SocketAddress> {
        Err(io::ErrorKind::Unsupported.into())
    }
}

impl DatagramSocket for Addressless {
    type Sender = MemoryDatagramSender;
    fn create_sender(&self) -> Self::Sender {
        panic!("addressless transport must use its payload sender")
    }
    fn poll_recv(
        &mut self,
        _: &mut Context<'_>,
        _: &mut [IoSliceMut<'_>],
        _: &mut [DatagramMetadata],
    ) -> Poll<Result<usize, DatagramError>> {
        panic!("addressless transport must use its payload receiver")
    }
    fn capabilities(&self) -> DatagramCapabilities {
        DatagramCapabilities::portable()
    }
    fn into_transport(self) -> DatagramTransport<Self> {
        DatagramTransport::Connected(BoxedConnectedDatagrams::new(
            crate::PrefixedConnectedDatagrams::new(
                PayloadEndpoint,
                VecDeque::from([Bytes::from_static(b"carrier")]),
            ),
        ))
    }
}

#[derive(Debug)]
struct PayloadEndpoint;

impl ConnectedDatagrams for PayloadEndpoint {
    type Sender = Self;
    fn payload_sender(&self) -> Self {
        Self
    }
    fn poll_recv(&mut self, _: &mut Context<'_>) -> Poll<Result<Bytes, DatagramError>> {
        Poll::Pending
    }
    fn capabilities(&self) -> DatagramCapabilities {
        DatagramCapabilities::portable()
    }
}
impl ConnectedDatagramSender for PayloadEndpoint {
    fn poll_send(&mut self, _: &mut Context<'_>, _: &[u8]) -> Poll<Result<(), DatagramError>> {
        Poll::Ready(Ok(()))
    }
}

#[tokio::test(start_paused = true)]
async fn connected_conversion_preserves_the_guard_activity_and_prefix() {
    let prefix = RetainedDatagram {
        payload: Bytes::from_static(b"prefix"),
        metadata: DatagramMetadata {
            len: 6,
            original_len: 6,
            ..DatagramMetadata::empty()
        },
    };
    let socket = PrefixedDatagramSocket::new(Addressless, [prefix])
        .with_idle_timeout(DatagramIdleTimeout::default());
    let activity = Arc::downgrade(socket.activity());
    advance(Duration::from_secs(20)).await;
    let DatagramTransport::Connected(mut socket) = socket.into_transport() else {
        panic!("expected connected transport")
    };
    assert_eq!(socket.recv_payload().await.unwrap(), b"prefix"[..]);
    assert_eq!(socket.recv_payload().await.unwrap(), b"carrier"[..]);
    let mut sender = socket.payload_sender();
    sender.send_payload(b"reply").await.unwrap();
    advance(Duration::from_secs(100)).await;
    activity.upgrade().unwrap().record_reply();
    let last = Instant::now();
    assert_matches!(socket.recv_payload().await, Err(DatagramError::Closed));
    assert_eq!(last.elapsed(), Duration::from_secs(120));
}

#[tokio::test(start_paused = true)]
async fn connected_conversion_does_not_restart_the_initial_timeout() {
    let socket = Addressless.with_idle_timeout(Duration::from_secs(15));
    advance(Duration::from_secs(16)).await;
    let DatagramTransport::Connected(mut socket) = socket.into_transport() else {
        panic!("expected connected transport")
    };
    assert_matches!(socket.recv_payload().await, Err(DatagramError::Closed));
}
