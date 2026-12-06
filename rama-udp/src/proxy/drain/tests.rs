use std::{
    assert_matches,
    io::IoSliceMut,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    task::Context,
};

use rama_core::{
    bytes::Bytes,
    graceful::{Cause, Scope},
};
use rama_net::{address::SocketAddress, stream::Socket};
use rama_utils::octets::kib;
use tokio::time::{Instant, advance};

use super::*;
use crate::{
    DatagramCapabilities, DatagramMetadata, PrefixedDatagramSocket, RetainedDatagram,
    test_utils::{MemoryDatagramSender, MemoryDatagramSocket},
};

const LOCAL: SocketAddress = SocketAddress::local_ipv4(4433);
const PEER: SocketAddress = SocketAddress::local_ipv4(443);
const TIMEOUT: Duration = Duration::from_secs(5);

fn pair() -> (MemoryDatagramSocket, MemoryDatagramSocket) {
    MemoryDatagramSocket::pair(LOCAL, PEER, NonZeroUsize::new(4).unwrap())
}

#[tokio::test(start_paused = true)]
async fn drain_restarts_the_quiet_interval_and_counts_owned_prefixes() {
    let (other, socket) = pair();
    let prefix = [0, kib(2), kib(128)].map(|size| RetainedDatagram {
        payload: Bytes::from(vec![0; size]),
        metadata: DatagramMetadata {
            len: size,
            original_len: size,
            segment_size: NonZeroUsize::new(1200).filter(|_| size == kib(2)),
            ..DatagramMetadata::empty()
        },
    });
    let socket = PrefixedDatagramSocket::new(socket, prefix);
    let start = Instant::now();
    let scope = WeakScope::detached();
    let mut drain = pin!(drain_until_idle(socket, TIMEOUT, &scope));
    assert!(rama_core::futures::poll(drain.as_mut()).await.is_pending());
    advance(Duration::from_secs(4)).await;
    // Polling an idle queue did not refresh the timeout. A new empty entry does.
    let mut sender = other.create_sender();
    use crate::DatagramSenderExt as _;
    sender
        .send(crate::SendDatagram::new(PEER, b""))
        .await
        .unwrap();
    assert!(rama_core::futures::poll(drain.as_mut()).await.is_pending());
    assert_eq!(drain.await.unwrap(), 4);
    assert_eq!(start.elapsed(), Duration::from_secs(9));
}

#[tokio::test]
async fn prefix_discard_respects_every_batch_limit_and_returns_exact_counts() {
    for limit in 1..=64 {
        let (_other, socket) = pair();
        let prefix = (0..100).map(|i| RetainedDatagram {
            payload: Bytes::from(vec![0; i]),
            metadata: DatagramMetadata::empty(),
        });
        let mut socket = PrefixedDatagramSocket::new(socket, prefix);
        let mut cx = Context::from_waker(std::task::Waker::noop());
        let mut remaining = 100;
        while remaining != 0 {
            let count = remaining.min(limit);
            assert_matches!(socket.poll_discard(&mut cx, NonZeroUsize::new(limit).unwrap()), Poll::Ready(Ok(n)) if n == count);
            remaining -= count;
            assert_eq!(socket.retained().len(), remaining);
        }
        assert!(socket.poll_discard(&mut cx, NonZeroUsize::MIN).is_pending());
    }
}

#[derive(Debug)]
struct Scripted {
    calls: Arc<AtomicUsize>,
    counts: fn(usize) -> Result<usize, DatagramError>,
}

impl Socket for Scripted {
    fn local_addr(&self) -> io::Result<SocketAddress> {
        Ok(LOCAL)
    }
    fn peer_addr(&self) -> io::Result<SocketAddress> {
        Ok(PEER)
    }
}

impl DatagramSocket for Scripted {
    type Sender = MemoryDatagramSender;
    fn create_sender(&self) -> Self::Sender {
        panic!("discard only uses ingress")
    }
    fn poll_recv(
        &mut self,
        _: &mut Context<'_>,
        _: &mut [IoSliceMut<'_>],
        _: &mut [DatagramMetadata],
    ) -> Poll<Result<usize, DatagramError>> {
        panic!("discard must be delegated through wrappers")
    }
    fn poll_discard(
        &mut self,
        _: &mut Context<'_>,
        _: NonZeroUsize,
    ) -> Poll<Result<usize, DatagramError>> {
        Poll::Ready((self.counts)(self.calls.fetch_add(1, Ordering::Relaxed)))
    }
    fn capabilities(&self) -> DatagramCapabilities {
        DatagramCapabilities::portable()
    }
}

#[tokio::test(start_paused = true)]
async fn a_saturated_drain_yields_and_checks_cancellation_before_another_batch() {
    let scope = Scope::new();
    let weak = scope.clone_weak();
    let calls = Arc::new(AtomicUsize::new(0));
    let socket = Scripted {
        calls: calls.clone(),
        counts: |_| Ok(DISCARD_BATCH),
    };
    // These wrappers must still take the owned discard path.
    let socket = rama_net::client::MaybeProxied::<_, Scripted>::Direct { conn: socket };
    let socket = rama_core::io::DatagramIo::new(socket);
    let mut drain = pin!(drain_until_idle(socket, TIMEOUT, &weak));
    for batch in 1..=100 {
        assert!(rama_core::futures::poll(drain.as_mut()).await.is_pending());
        assert_eq!(calls.load(Ordering::Relaxed), 4 * batch);
    }
    scope.cancel(Cause::Owner);
    assert_eq!(drain.await.unwrap(), (400 * DISCARD_BATCH) as u64);
    assert_eq!(calls.load(Ordering::Relaxed), 400);
}

#[tokio::test]
async fn drain_returns_the_count_on_close_and_rejects_bad_counts_or_fatal_errors() {
    let scope = WeakScope::detached();
    let socket = |counts| Scripted {
        calls: Arc::new(AtomicUsize::new(0)),
        counts,
    };
    let closing = socket(|call| {
        if call == 0 {
            Ok(3)
        } else {
            Err(DatagramError::Closed)
        }
    });
    assert_eq!(drain_until_idle(closing, TIMEOUT, &scope).await.unwrap(), 3);
    for counts in [(|_| Ok(0)) as fn(_) -> _, |_| Ok(DISCARD_BATCH + 1)] {
        assert_matches!(drain_until_idle(socket(counts), TIMEOUT, &scope).await,
            Err(DatagramError::Io(error)) if error.kind() == io::ErrorKind::InvalidData);
    }
    let failure = socket(|_| Err(DatagramError::PayloadTooLarge { len: 100, max: 1 }));
    assert_matches!(
        drain_until_idle(failure, TIMEOUT, &scope).await,
        Err(DatagramError::PayloadTooLarge { len: 100, max: 1 })
    );
}

#[derive(Debug)]
struct RetainingSocket {
    required: usize,
    ready: bool,
}

impl Socket for RetainingSocket {
    fn local_addr(&self) -> io::Result<SocketAddress> {
        Ok(LOCAL)
    }
    fn peer_addr(&self) -> io::Result<SocketAddress> {
        Ok(PEER)
    }
}
impl DatagramSocket for RetainingSocket {
    type Sender = MemoryDatagramSender;
    fn create_sender(&self) -> Self::Sender {
        panic!("discard only uses ingress")
    }
    fn poll_recv(
        &mut self,
        _: &mut Context<'_>,
        buffers: &mut [IoSliceMut<'_>],
        _: &mut [DatagramMetadata],
    ) -> Poll<Result<usize, DatagramError>> {
        assert_eq!(buffers.len(), 1);
        assert!(buffers[0].len() >= self.required);
        if std::mem::take(&mut self.ready) {
            Poll::Ready(Ok(1))
        } else {
            Poll::Ready(Err(DatagramError::Closed))
        }
    }
    fn capabilities(&self) -> DatagramCapabilities {
        DatagramCapabilities {
            min_receive_buffer_size: self.required,
            ..DatagramCapabilities::portable()
        }
    }
}

#[tokio::test]
async fn default_discard_honors_the_advertised_receive_buffer_up_to_64_kib() {
    let scope = WeakScope::detached();
    let socket = |required| RetainingSocket {
        required,
        ready: true,
    };
    assert_eq!(
        drain_until_idle(socket(32_000), TIMEOUT, &scope)
            .await
            .unwrap(),
        1
    );
    assert_eq!(
        drain_until_idle(socket(2000), TIMEOUT, &scope)
            .await
            .unwrap(),
        1
    );
    const MAX: usize = kib(64);
    const OVERSIZED: usize = MAX + 1;
    assert_matches!(
        drain_until_idle(socket(OVERSIZED), TIMEOUT, &scope).await,
        Err(DatagramError::PayloadTooLarge {
            len: OVERSIZED,
            max: MAX
        })
    );
}
