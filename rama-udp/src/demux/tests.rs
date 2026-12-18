use std::{
    net::{IpAddr, Ipv4Addr},
    sync::atomic::{AtomicUsize, Ordering as AtomicOrdering},
    task::Waker,
};

use rama_core::{
    error::BoxErrorExt as _,
    graceful::{Cause, Scope},
    service::service_fn,
    telemetry::tracing::{
        self,
        field::{Field, Visit},
        span,
        subscriber::Interest,
        test_utils::prepare_for_captures,
    },
};
use rama_net::{address::SocketAddressV6, client::ConnectorTarget, stream::Socket};
use rama_utils::octets::kib;
use tokio::{
    sync::{mpsc::UnboundedReceiver, oneshot},
    time::{Instant, advance, timeout},
};
#[cfg(target_os = "linux")]
use {
    crate::{UdpSocketConfig, UdpSocketFactory},
    rama_net::socket::SocketOptions,
};

use super::{
    drops::{SUMMARY_INTERVAL, SummaryGate},
    *,
};
use crate::{
    DatagramSenderExt as _, DatagramSocketExt as _, UdpPacketSender, UdpPacketSocket,
    proxy::{DatagramForwardService, DatagramToProxyBridge, EcnPolicy},
    test_utils::{MemoryDatagramSender, MemoryDatagramSocket},
};

const LIMIT: Duration = Duration::from_secs(20);

fn bytes(receive: usize, association: usize, queued: usize) -> DemuxBytes {
    let n = |bytes| NonZeroUsize::new(bytes).unwrap();
    DemuxBytes::new(n(receive), n(association), n(queued)).unwrap()
}

fn config() -> DemuxConfig {
    DemuxConfig {
        associations: NonZeroUsize::new(4).unwrap(),
        queue: NonZeroUsize::new(4).unwrap(),
        idle_timeout: Duration::from_secs(30),
        bytes: bytes(2048, kib(16), kib(64)),
    }
}

/// Client ⇄ listener.
fn listener() -> (MemoryDatagramSocket, MemoryDatagramSocket) {
    MemoryDatagramSocket::pair(
        SocketAddress::local_ipv4(5000),
        SocketAddress::local_ipv4(443),
        NonZeroUsize::new(64).unwrap(),
    )
}

fn peer(last: u8) -> SocketAddress {
    SocketAddress::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, last)), 4000)
}

fn inject(listener: &MemoryDatagramSocket, from: SocketAddress, payload: &[u8]) {
    let mut metadata = DatagramMetadata::empty();
    metadata.peer = from;
    metadata.local = SocketAddress::local_ipv4(443);
    listener
        .inject_received(payload.to_vec(), metadata)
        .unwrap();
}

type Sockets = UnboundedReceiver<DemuxedSocket<MemoryDatagramSender>>;

/// Serve `listener`, handing every association to the test.
fn serve(listener: MemoryDatagramSocket, config: DemuxConfig) -> Sockets {
    serve_demux(DatagramDemux::new(listener, config))
}

/// Serve `demux`, handing every association to the test.
fn serve_demux(
    demux: DatagramDemux<impl DatagramSocket<Sender = MemoryDatagramSender> + Send + 'static>,
) -> Sockets {
    let (sockets, received) = tokio::sync::mpsc::unbounded_channel();
    tokio::spawn(demux.serve(
        WeakScope::detached(),
        service_fn(move |socket| {
            let sockets = sockets.clone();
            async move {
                sockets.send(socket).unwrap();
                Ok::<_, BoxError>(())
            }
        }),
    ));
    received
}

/// A budget too large to bind, through which a test reads what the demuxes sharing it hold.
fn gauge() -> SharedQueueBudget {
    SharedQueueBudget::new(NonZeroUsize::MAX)
}

/// The datagram `socket` holds queued right now, without waiting for one.
fn queued(socket: &mut DemuxedSocket<MemoryDatagramSender>) -> Option<Vec<u8>> {
    let mut buffer = [0; 2048];
    let mut metadata = [DatagramMetadata::empty()];
    let mut cx = Context::from_waker(Waker::noop());
    match socket.poll_recv(&mut cx, &mut [IoSliceMut::new(&mut buffer)], &mut metadata) {
        Poll::Ready(received) => {
            received.unwrap();
            Some(buffer[..metadata[0].len].to_vec())
        }
        Poll::Pending => None,
    }
}

async fn next(socket: &mut DemuxedSocket<MemoryDatagramSender>) -> Vec<u8> {
    let mut buffer = [0; 2048];
    let metadata = socket.recv(&mut buffer).await.unwrap();
    buffer[..metadata.len].to_vec()
}

#[tokio::test]
async fn each_peer_gets_its_own_association_in_order() {
    timeout(LIMIT, async {
        let (_client, listener) = listener();
        for (from, payload) in [(1, b"a1"), (2, b"b1"), (1, b"a2"), (2, b"b2")] {
            inject(&listener, peer(from), payload);
        }
        let mut sockets = serve(listener, config());
        let mut first = sockets.recv().await.unwrap();
        let mut second = sockets.recv().await.unwrap();
        assert_eq!(first.peer_addr().unwrap(), peer(1));
        assert_eq!(first.local_addr().unwrap(), SocketAddress::local_ipv4(443));
        assert_eq!(
            (next(&mut first).await, next(&mut first).await),
            (b"a1".to_vec(), b"a2".to_vec())
        );
        assert_eq!(second.peer_addr().unwrap(), peer(2));
        assert_eq!(
            (next(&mut second).await, next(&mut second).await),
            (b"b1".to_vec(), b"b2".to_vec())
        );
    })
    .await
    .unwrap();
}

#[derive(Debug)]
struct TestListener {
    socket: MemoryDatagramSocket,
    report: Option<io::Error>,
    send_source_ip: bool,
}

impl Socket for TestListener {
    fn local_addr(&self) -> io::Result<SocketAddress> {
        self.socket.local_addr()
    }

    fn peer_addr(&self) -> io::Result<SocketAddress> {
        self.socket.peer_addr()
    }
}

impl DatagramSocket for TestListener {
    type Sender = MemoryDatagramSender;

    fn create_sender(&self) -> Self::Sender {
        self.socket.create_sender()
    }

    fn poll_recv(
        &mut self,
        cx: &mut Context<'_>,
        buffers: &mut [IoSliceMut<'_>],
        metadata: &mut [DatagramMetadata],
    ) -> Poll<Result<usize, DatagramError>> {
        if let Some(error) = self.report.take() {
            return Poll::Ready(Err(DatagramError::Io(error)));
        }
        self.socket.poll_recv(cx, buffers, metadata)
    }

    fn capabilities(&self) -> DatagramCapabilities {
        DatagramCapabilities {
            send_source_ip: self.send_source_ip,
            ..self.socket.capabilities()
        }
    }
}

#[test]
fn an_unzoned_listener_can_select_the_observed_source_zone() {
    let listening = "[ff05::1]:443".parse().unwrap();
    let local = "[ff05::1%3]:443".parse().unwrap();
    let context = ServeContext {
        listening,
        capabilities: DatagramCapabilities {
            send_source_ip: true,
            ..DatagramCapabilities::portable()
        },
        channel: DatagramChannelConfig::new(NonZeroUsize::MIN, NonZeroUsize::MIN),
        scope: Scope::new(),
        service: (),
    };
    assert!(context.can_reply_from(listening, local));
    assert!(context.is_listener_destination(listening, local));
}

// Winsock reports an ICMP port unreachable on UDP as a reset.
#[tokio::test]
async fn an_unreachable_peer_report_does_not_end_the_listener() {
    serves_after_reporting(io::ErrorKind::ConnectionReset.into()).await;
}

// A caller's socket can queue ICMP errors, such as a reply above the path MTU.
#[cfg(unix)]
#[tokio::test]
async fn a_too_large_reply_report_does_not_end_the_listener() {
    serves_after_reporting(io::Error::from_raw_os_error(libc::EMSGSIZE)).await;
}

async fn serves_after_reporting(error: io::Error) {
    timeout(LIMIT, async {
        let (_client, listener) = listener();
        inject(&listener, peer(1), b"after");
        let (sockets, mut received) = tokio::sync::mpsc::unbounded_channel();
        let demux = DatagramDemux::new(
            TestListener {
                socket: listener,
                report: Some(error),
                send_source_ip: true,
            },
            config(),
        );
        tokio::spawn(demux.serve(
            WeakScope::detached(),
            service_fn(move |socket| {
                let sockets = sockets.clone();
                async move {
                    sockets.send(socket).unwrap();
                    Ok::<_, BoxError>(())
                }
            }),
        ));
        let mut socket = received.recv().await.expect("the listener kept serving");
        assert_eq!(socket.peer_addr().unwrap(), peer(1));
        let mut buffer = [0; 2048];
        let metadata = socket.recv(&mut buffer).await.unwrap();
        assert_eq!(&buffer[..metadata.len], b"after");
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn queues_and_association_count_are_bounded() {
    timeout(LIMIT, async {
        let (client, listener) = listener();
        let listening = listener.local_addr().unwrap();
        let client_address = client.local_addr().unwrap();
        let config = DemuxConfig {
            associations: NonZeroUsize::MIN,
            queue: NonZeroUsize::new(2).unwrap(),
            ..config()
        };
        let mut sender = client.create_sender();
        for payload in [b"1", b"2", b"3"] {
            sender
                .send(SendDatagram::new(listening, payload))
                .await
                .unwrap();
        }
        inject(&listener, peer(2), b"other");
        let mut sockets = serve(listener, config);
        let mut first = sockets.recv().await.unwrap();
        assert_eq!(first.peer_addr().unwrap(), client_address);
        // The queue held two; the third was dropped, so the next one sent follows them.
        assert_eq!(next(&mut first).await, b"1");
        assert_eq!(next(&mut first).await, b"2");
        sender
            .send(SendDatagram::new(listening, b"4"))
            .await
            .unwrap();
        assert_eq!(next(&mut first).await, b"4");
        // The second peer's datagram opened no association: the next one is the client's again.
        drop(first);
        sender
            .send(SendDatagram::new(listening, b"5"))
            .await
            .unwrap();
        let mut second = sockets.recv().await.unwrap();
        assert_eq!(second.peer_addr().unwrap(), client_address);
        assert_eq!(next(&mut second).await, b"5");
        sockets.try_recv().unwrap_err();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn a_released_association_lets_its_peer_open_a_new_one() {
    timeout(LIMIT, async {
        let (client, listener) = listener();
        let config = DemuxConfig {
            associations: NonZeroUsize::MIN,
            ..config()
        };
        let mut sender = client.create_sender();
        let target = SocketAddress::local_ipv4(443);
        sender
            .send(SendDatagram::new(target, b"first"))
            .await
            .unwrap();
        let mut sockets = serve(listener, config);
        let mut first = sockets.recv().await.unwrap();
        assert_eq!(next(&mut first).await, b"first");
        drop(first);
        sender
            .send(SendDatagram::new(target, b"again"))
            .await
            .unwrap();
        let mut second = sockets.recv().await.unwrap();
        assert_eq!(next(&mut second).await, b"again");
    })
    .await
    .unwrap();
}

#[tokio::test(start_paused = true)]
async fn an_idle_association_closes_and_releases_its_peer() {
    timeout(LIMIT, async {
        let (client, listener) = listener();
        let mut sender = client.create_sender();
        let target = SocketAddress::local_ipv4(443);
        sender
            .send(SendDatagram::new(target, b"first"))
            .await
            .unwrap();
        let config = DemuxConfig {
            idle_timeout: Duration::from_secs(5),
            ..config()
        };
        let mut sockets = serve(listener, config);
        let mut first = sockets.recv().await.unwrap();
        assert_eq!(next(&mut first).await, b"first");
        let mut buffer = [0; 64];
        // Nothing arrives within the idle timeout.
        assert!(matches!(
            first.recv(&mut buffer).await,
            Err(DatagramError::Closed)
        ));
        sender
            .send(SendDatagram::new(target, b"later"))
            .await
            .unwrap();
        let mut second = sockets.recv().await.unwrap();
        assert_eq!(next(&mut second).await, b"later");
    })
    .await
    .unwrap();
}

#[tokio::test(start_paused = true)]
async fn discard_releases_queue_charges_and_keeps_receive_side_idle_policy() {
    let (_client, listener) = listener();
    for payload in [b"".as_slice(), &[7; 1200], &[8; 250], &[9; 100]] {
        inject(&listener, peer(1), payload);
    }
    let held = gauge();
    let mut sockets =
        serve_demux(DatagramDemux::new(listener, config()).with_shared_budget(held.clone()));
    let mut socket = sockets.recv().await.unwrap();
    assert_eq!(held.queued(), 1550);
    let mut cx = Context::from_waker(Waker::noop());
    let limit = NonZeroUsize::new(2).unwrap();
    advance(Duration::from_secs(20)).await;
    assert!(matches!(
        socket.poll_discard(&mut cx, limit),
        Poll::Ready(Ok(2))
    ));
    assert_eq!(held.queued(), 350);
    advance(Duration::from_secs(20)).await;
    assert!(matches!(
        socket.poll_discard(&mut cx, NonZeroUsize::MIN),
        Poll::Ready(Ok(1))
    ));
    assert_eq!(held.queued(), 100);
    advance(Duration::from_secs(31)).await;
    assert!(matches!(
        socket.poll_discard(&mut cx, limit),
        Poll::Ready(Err(DatagramError::Closed))
    ));
    assert_eq!(held.queued(), 0);
}

#[tokio::test]
async fn listener_mark_reaches_the_association() {
    let (client, listener) = listener();
    let mut sender = client.create_sender();
    sender
        .send(SendDatagram::new(SocketAddress::local_ipv4(443), b"marked").with_mark(42))
        .await
        .unwrap();
    let mut sockets = serve(listener, config());
    let mut socket = sockets.recv().await.unwrap();
    assert!(socket.capabilities().receive_mark);
    let metadata = socket.recv(&mut [0; 8]).await.unwrap();
    assert_eq!(metadata.mark, Some(42));
}

#[tokio::test]
async fn replies_go_to_the_associations_peer_only() {
    timeout(LIMIT, async {
        let (mut client, listener) = listener();
        let client_address = client.local_addr().unwrap();
        client
            .create_sender()
            .send(SendDatagram::new(SocketAddress::local_ipv4(443), b"hello"))
            .await
            .unwrap();
        let mut sockets = serve(listener, config());
        let association = sockets.recv().await.unwrap();
        let mut reply = association.create_sender();
        assert!(matches!(
            reply.send(SendDatagram::new(peer(9), b"elsewhere")).await,
            Err(DatagramError::ForeignDestination(_))
        ));
        reply
            .send(SendDatagram::new(client_address, b"reply"))
            .await
            .unwrap();
        let mut buffer = [0; 64];
        let metadata = client.recv(&mut buffer).await.unwrap();
        assert_eq!(&buffer[..metadata.len], b"reply");
        assert_eq!(metadata.peer, SocketAddress::local_ipv4(443));
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn datagrams_that_cannot_be_answered_or_are_invalid_are_dropped() {
    timeout(LIMIT, async {
        let (_client, listener) = listener();
        // Redirected here from another destination: a reply from this socket would come from
        // the wrong address.
        let mut redirected = DatagramMetadata::empty();
        redirected.peer = peer(1);
        redirected.local = SocketAddress::local_ipv4(443);
        redirected.original_destination = Some(SocketAddress::new(OTHER_IP, 8443));
        listener.inject_received(b"x".to_vec(), redirected).unwrap();
        let mut cut = DatagramMetadata::empty();
        cut.peer = peer(2);
        cut.local = SocketAddress::local_ipv4(443);
        cut.truncated = true;
        cut.original_len = 2;
        listener.inject_received(b"x".to_vec(), cut).unwrap();
        inject(&listener, peer(3), b"fine");
        let mut sockets = serve(listener, config());
        // Neither datagram queued before it opened an association.
        let mut association = sockets.recv().await.unwrap();
        assert_eq!(association.peer_addr().unwrap(), peer(3));
        assert_eq!(next(&mut association).await, b"fine");
        sockets.try_recv().unwrap_err();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn graceful_shutdown_stops_serving_and_ends_its_associations() {
    timeout(LIMIT, async {
        let (_client, listener) = listener();
        inject(&listener, peer(1), b"live");
        let (signal, cancelled) = oneshot::channel::<()>();
        let scope = Scope::new().with_signal(async move {
            cancelled.await.unwrap_err();
        });
        let (sockets, mut received) = tokio::sync::mpsc::unbounded_channel();
        let serving = tokio::spawn(DatagramDemux::new(listener, config()).serve(
            scope.clone_weak(),
            service_fn(move |socket: DemuxedSocket<_>| {
                let sockets = sockets.clone();
                async move {
                    sockets.send(socket).unwrap();
                    Ok::<_, BoxError>(())
                }
            }),
        ));
        let mut association = received.recv().await.unwrap();
        assert_eq!(next(&mut association).await, b"live");
        drop(signal);
        serving.await.unwrap().unwrap();
        // Nothing more arrives for an association once its demux stopped.
        let mut buffer = [0; 64];
        assert!(matches!(
            association.recv(&mut buffer).await,
            Err(DatagramError::Closed)
        ));
        drop(association);
        scope.join().await.unwrap();
    })
    .await
    .unwrap();
}

/// A released association whose socket is dropped late leaves the peer's next association
/// open: only its own entry is removed.
#[tokio::test(start_paused = true)]
async fn a_stale_association_dropped_late_leaves_its_successor_open() {
    timeout(LIMIT, async {
        let (client, listener) = listener();
        let mut sender = client.create_sender();
        let target = SocketAddress::local_ipv4(443);
        sender
            .send(SendDatagram::new(target, b"first"))
            .await
            .unwrap();
        let config = DemuxConfig {
            idle_timeout: Duration::from_secs(5),
            ..config()
        };
        let mut sockets = serve(listener, config);
        let mut stale = sockets.recv().await.unwrap();
        assert_eq!(next(&mut stale).await, b"first");
        let mut buffer = [0; 64];
        assert!(matches!(
            stale.recv(&mut buffer).await,
            Err(DatagramError::Closed)
        ));
        sender
            .send(SendDatagram::new(target, b"second"))
            .await
            .unwrap();
        let mut current = sockets.recv().await.unwrap();
        assert_eq!(next(&mut current).await, b"second");
        drop(stale);
        sender
            .send(SendDatagram::new(target, b"third"))
            .await
            .unwrap();
        assert_eq!(next(&mut current).await, b"third");
        sockets.try_recv().unwrap_err();
    })
    .await
    .unwrap();
}

/// Every received datagram restarts the idle timeout, so a busy association outlives it.
#[tokio::test(start_paused = true)]
async fn an_association_receiving_within_its_idle_timeout_stays_open() {
    timeout(LIMIT, async {
        let (client, listener) = listener();
        let mut sender = client.create_sender();
        let target = SocketAddress::local_ipv4(443);
        sender
            .send(SendDatagram::new(target, b"first"))
            .await
            .unwrap();
        let config = DemuxConfig {
            idle_timeout: Duration::from_secs(5),
            ..config()
        };
        let mut sockets = serve(listener, config);
        let mut association = sockets.recv().await.unwrap();
        assert_eq!(next(&mut association).await, b"first");
        // Three idle timeouts past its start, never idle for one.
        for _ in 0..5 {
            tokio::time::advance(Duration::from_secs(3)).await;
            sender
                .send(SendDatagram::new(target, b"more"))
                .await
                .unwrap();
            assert_eq!(next(&mut association).await, b"more");
        }
        sockets.try_recv().unwrap_err();
    })
    .await
    .unwrap();
}

#[tokio::test(start_paused = true)]
async fn an_association_closes_one_idle_timeout_after_its_last_datagram() {
    timeout(LIMIT, async {
        let (client, listener) = listener();
        let mut sender = client.create_sender();
        let target = SocketAddress::local_ipv4(443);
        sender
            .send(SendDatagram::new(target, b"first"))
            .await
            .unwrap();
        let idle = Duration::from_secs(5);
        let config = DemuxConfig {
            idle_timeout: idle,
            ..config()
        };
        let mut sockets = serve(listener, config);
        let mut association = sockets.recv().await.unwrap();
        assert_eq!(next(&mut association).await, b"first");
        advance(Duration::from_secs(3)).await;
        sender
            .send(SendDatagram::new(target, b"more"))
            .await
            .unwrap();
        assert_eq!(next(&mut association).await, b"more");
        let last = Instant::now();
        let mut buffer = [0; 64];
        assert!(matches!(
            association.recv(&mut buffer).await,
            Err(DatagramError::Closed)
        ));
        assert_eq!(last.elapsed(), idle);
    })
    .await
    .unwrap();
}

#[tokio::test(start_paused = true)]
async fn an_unrepresentable_idle_timeout_restarts_without_panicking() {
    timeout(LIMIT, async {
        let (client, listener) = listener();
        let mut sender = client.create_sender();
        let target = SocketAddress::local_ipv4(443);
        sender
            .send(SendDatagram::new(target, b"first"))
            .await
            .unwrap();
        let config = DemuxConfig {
            idle_timeout: Duration::MAX,
            ..config()
        };
        let mut sockets = serve(listener, config);
        let mut association = sockets.recv().await.unwrap();
        assert_eq!(next(&mut association).await, b"first");
        sender
            .send(SendDatagram::new(target, b"more"))
            .await
            .unwrap();
        assert_eq!(next(&mut association).await, b"more");
    })
    .await
    .unwrap();
}

/// A wildcard listener answers from the address each client sent to, which a multi-homed
/// host would otherwise choose itself.
#[tokio::test]
async fn a_wildcard_listener_replies_from_the_address_the_client_sent_to() {
    timeout(LIMIT, async {
        let sent_to = SocketAddress::new(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 7)), 443);
        let (mut client, listener) = MemoryDatagramSocket::pair(
            peer(1),
            SocketAddress::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 443),
            NonZeroUsize::new(64).unwrap(),
        );
        let mut metadata = DatagramMetadata::empty();
        metadata.peer = peer(1);
        metadata.local = sent_to;
        listener
            .inject_received(b"hello".to_vec(), metadata)
            .unwrap();
        let mut sockets = serve(listener, config());
        let association = sockets.recv().await.unwrap();
        association
            .create_sender()
            .send(SendDatagram::new(peer(1), b"reply"))
            .await
            .unwrap();
        let mut buffer = [0; 64];
        let metadata = client.recv(&mut buffer).await.unwrap();
        assert_eq!(&buffer[..metadata.len], b"reply");
        assert_eq!(metadata.peer, sent_to);
    })
    .await
    .unwrap();
}

/// A socket that selects a reply's whole source answers every original destination: each is
/// an association of its own for the same peer, and its replies leave from that destination.
#[tokio::test]
async fn a_full_source_socket_answers_every_original_destination_from_it() {
    timeout(LIMIT, async {
        let (mut client, listener) = listener();
        listener.set_send_source_port(true);
        let client_address = client.local_addr().unwrap();
        let destinations = [
            SocketAddress::new(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 7)), 443),
            SocketAddress::new(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 7)), 8443),
        ];
        for destination in destinations {
            let mut metadata = DatagramMetadata::empty();
            metadata.peer = client_address;
            metadata.local = SocketAddress::local_ipv4(443);
            metadata.original_destination = Some(destination);
            listener
                .inject_received(b"hello".to_vec(), metadata)
                .unwrap();
        }
        let mut sockets = serve(listener, config());
        for destination in destinations {
            let mut association = sockets.recv().await.unwrap();
            assert_eq!(association.local_addr().unwrap(), destination);
            assert_eq!(next(&mut association).await, b"hello");
            association
                .create_sender()
                .send(SendDatagram::new(client_address, b"reply"))
                .await
                .unwrap();
            let mut buffer = [0; 64];
            let metadata = client.recv(&mut buffer).await.unwrap();
            assert_eq!(metadata.peer, destination);
        }
    })
    .await
    .unwrap();
}

/// A redirected association carries its original destination as its target; one sent to the
/// proxy itself has none.
#[tokio::test]
async fn only_a_redirected_association_carries_a_target() {
    timeout(LIMIT, async {
        let (client, listener) = listener();
        // Answerable from its original destination, as a transparent proxy flow is.
        listener.set_send_source_port(true);
        let client_address = client.local_addr().unwrap();
        let elsewhere = SocketAddress::new(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 7)), 443);
        let mut metadata = DatagramMetadata::empty();
        metadata.peer = client_address;
        metadata.local = SocketAddress::local_ipv4(443);
        metadata.original_destination = Some(elsewhere);
        listener
            .inject_received(b"hello".to_vec(), metadata)
            .unwrap();
        let mut sockets = serve(listener, config());
        let redirected = sockets.recv().await.unwrap();
        assert_eq!(
            redirected.extensions().get_ref::<ConnectorTarget>(),
            Some(&ConnectorTarget::Socket(elsewhere))
        );
    })
    .await
    .unwrap();

    timeout(LIMIT, async {
        let (client, listener) = listener();
        inject(&listener, client.local_addr().unwrap(), b"direct");
        let mut sockets = serve(listener, config());
        let direct = sockets.recv().await.unwrap();
        assert!(direct.extensions().get_ref::<ConnectorTarget>().is_none());
    })
    .await
    .unwrap();
}

/// A datagram sent to the listener itself is not bridged anywhere, so it cannot come back as
/// a new association and fill the table.
#[tokio::test]
async fn a_datagram_to_the_proxy_itself_is_not_bridged_back_to_it() {
    timeout(LIMIT, async {
        let listener = UdpPacketSocket::bind(SocketAddress::local_ipv4(0))
            .await
            .unwrap();
        let listening = listener.local_addr().unwrap();
        let demux = DatagramDemux::new(
            listener,
            DemuxConfig {
                associations: NonZeroUsize::new(16).unwrap(),
                ..config()
            },
        );
        let associations = Arc::new(AtomicUsize::new(0));
        let counted = associations.clone();
        let bridge = DatagramToProxyBridge::extension_connector_target(
            DatagramForwardService::new(NonZeroUsize::new(2048).unwrap(), EcnPolicy::Discard),
        );
        tokio::spawn(demux.serve(
            WeakScope::detached(),
            service_fn(move |association: DemuxedSocket<UdpPacketSender>| {
                counted.fetch_add(1, AtomicOrdering::SeqCst);
                let bridge = bridge.clone();
                async move { bridge.serve(association).await.map(drop) }
            }),
        ));
        let client = UdpPacketSocket::bind(SocketAddress::local_ipv4(0))
            .await
            .unwrap();
        client
            .create_sender()
            .send(SendDatagram::new(listening, b"loop?"))
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert_eq!(associations.load(AtomicOrdering::SeqCst), 1);
    })
    .await
    .unwrap();
}

/// The target an association gets when its first datagram was redirected from `destination`
/// to a listener at `listening`, on a host whose addresses `host` enumerates.
async fn target_for(
    listening: SocketAddress,
    destination: SocketAddress,
    host: fn() -> io::Result<Vec<SocketAddress>>,
) -> Option<ConnectorTarget> {
    let (client, listener) =
        MemoryDatagramSocket::pair(peer(1), listening, NonZeroUsize::new(64).unwrap());
    listener.set_send_source_port(true);
    let mut metadata = DatagramMetadata::empty();
    metadata.peer = client.local_addr().unwrap();
    metadata.local = destination;
    metadata.original_destination = Some(destination);
    listener
        .inject_received(b"hello".to_vec(), metadata)
        .unwrap();
    let mut demux = DatagramDemux::new(listener, config());
    demux.host = HostAddresses::with_source(host);
    let mut sockets = serve_demux(demux);
    let association = sockets.recv().await.unwrap();
    association
        .extensions()
        .get_ref::<ConnectorTarget>()
        .cloned()
}

const HOST_IP: IpAddr = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 9));
const OTHER_IP: IpAddr = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10));

fn host_addresses() -> io::Result<Vec<SocketAddress>> {
    Ok(vec![SocketAddress::new(HOST_IP, 0)])
}

fn unknown_host_addresses() -> io::Result<Vec<SocketAddress>> {
    Err(io::ErrorKind::Unsupported.into())
}

/// A datagram addressed to the listener itself gets no target, so a bridge cannot send it
/// back in as a new association; one redirected beyond this listener keeps its destination.
#[tokio::test]
async fn only_a_destination_beyond_this_listener_is_a_target() {
    timeout(LIMIT, async {
        let specific = SocketAddress::new(HOST_IP, 443);
        let wildcard = SocketAddress::default_ipv4(443);
        let wildcard_v6 = SocketAddress::default_ipv6(443);
        let mapped_host: SocketAddress = "[::ffff:203.0.113.9]:443".parse().unwrap();
        let own: [(
            SocketAddress,
            SocketAddress,
            fn() -> io::Result<Vec<SocketAddress>>,
        ); 7] = [
            (specific, specific, host_addresses),
            (wildcard_v6, mapped_host, host_addresses),
            (specific, SocketAddress::default_ipv4(443), host_addresses),
            (wildcard, SocketAddress::local_ipv4(443), host_addresses),
            (wildcard, SocketAddress::new(HOST_IP, 443), host_addresses),
            (wildcard_v6, SocketAddress::local_ipv6(443), host_addresses),
            // Unknown host addresses count as its own: a lost target beats a loop.
            (
                wildcard,
                SocketAddress::new(OTHER_IP, 443),
                unknown_host_addresses,
            ),
        ];
        for (listening, destination, host) in own {
            let target = target_for(listening, destination, host).await;
            assert_eq!(target, None, "{destination} to {listening}");
        }
        let beyond = [
            (specific, SocketAddress::new(OTHER_IP, 443)),
            (specific, SocketAddress::local_ipv4(443)),
            (wildcard, SocketAddress::new(OTHER_IP, 443)),
            (wildcard, SocketAddress::local_ipv4(8443)),
            (wildcard, SocketAddress::new(HOST_IP, 8443)),
        ];
        for (listening, destination) in beyond {
            let target = target_for(listening, destination, host_addresses).await;
            assert_eq!(
                target,
                Some(ConnectorTarget::Socket(destination)),
                "{destination} to {listening}"
            );
        }
    })
    .await
    .unwrap();
}

/// On a wildcard listener that reports original destinations, as a transparent one does, a
/// datagram sent straight to it is one association, not bridged back into the listener.
#[cfg(any(target_os = "linux", target_os = "android"))]
#[tokio::test]
async fn a_datagram_to_a_wildcard_listener_is_not_bridged_back_to_it() {
    timeout(LIMIT, async {
        let socket = crate::UdpSocketConfig::new().with_receive_original_destination(true);
        let listener = crate::UdpSocketFactory::new(socket)
            .bind(SocketAddress::default_ipv4(0))
            .await
            .unwrap();
        assert!(listener.capabilities().receive_original_destination);
        let port = listener.local_addr().unwrap().port();
        let demux = DatagramDemux::new(
            listener,
            DemuxConfig {
                associations: NonZeroUsize::new(16).unwrap(),
                ..config()
            },
        );
        let associations = Arc::new(AtomicUsize::new(0));
        let counted = associations.clone();
        let untargeted = Arc::new(AtomicUsize::new(0));
        let without_target = untargeted.clone();
        let bridge = DatagramToProxyBridge::extension_connector_target(
            DatagramForwardService::new(NonZeroUsize::new(2048).unwrap(), EcnPolicy::Discard),
        );
        tokio::spawn(demux.serve(
            WeakScope::detached(),
            service_fn(move |association: DemuxedSocket<UdpPacketSender>| {
                counted.fetch_add(1, AtomicOrdering::SeqCst);
                if association
                    .extensions()
                    .get_ref::<ConnectorTarget>()
                    .is_none()
                {
                    without_target.fetch_add(1, AtomicOrdering::SeqCst);
                }
                let bridge = bridge.clone();
                async move { bridge.serve(association).await.map(drop) }
            }),
        ));
        let client = UdpPacketSocket::bind(SocketAddress::local_ipv4(0))
            .await
            .unwrap();
        client
            .create_sender()
            .send(SendDatagram::new(SocketAddress::local_ipv4(port), b"loop?"))
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert_eq!(associations.load(AtomicOrdering::SeqCst), 1);
        assert_eq!(
            untargeted.load(AtomicOrdering::SeqCst),
            1,
            "addressed to the listener itself"
        );
    })
    .await
    .unwrap();
}

/// What all associations hold queued stays within the byte budget: a datagram beyond it is
/// dropped, and reading or ending an association frees its share.
#[tokio::test]
async fn queued_bytes_stay_within_the_budget() {
    timeout(LIMIT, async {
        let (client, listener) = listener();
        let listening = listener.local_addr().unwrap();
        for _ in 0..10 {
            for last in 1..=4 {
                inject(&listener, peer(last), &[7; 1000]);
            }
        }
        let held = gauge();
        let mut sockets = serve_demux(
            DatagramDemux::new(
                listener,
                DemuxConfig {
                    associations: NonZeroUsize::new(8).unwrap(),
                    queue: NonZeroUsize::new(64).unwrap(),
                    bytes: bytes(1000, 1000, 4096),
                    ..config()
                },
            )
            .with_shared_budget(held.clone()),
        );
        let mut associations = Vec::new();
        for _ in 0..4 {
            associations.push(sockets.recv().await.unwrap());
        }
        // Queued after all the others: 97 bytes are beyond the 96 the budget has left.
        let mut sender = client.create_sender();
        sender
            .send(SendDatagram::new(listening, &[0; 97]))
            .await
            .unwrap();
        sender
            .send(SendDatagram::new(listening, &[1; 96]))
            .await
            .unwrap();
        let mut last = sockets.recv().await.unwrap();
        assert_eq!(next(&mut last).await, [1; 96]);
        // Each association holds one datagram: its byte limit.
        assert_eq!(held.queued(), 4000);
        assert_eq!(next(&mut associations[0]).await, [7; 1000]);
        assert_eq!(queued(&mut associations[0]), None);
        assert_eq!(held.queued(), 3000);
        drop(associations.pop());
        assert_eq!(held.queued(), 2000);
    })
    .await
    .unwrap();
}

/// Binds memory sockets where the demux asks, each paired with `far`, the client side, which
/// the test keeps; refuses every bind when `refuse` is set.
#[derive(Clone)]
struct MemoryBinder {
    far: SocketAddress,
    refuse: bool,
    bound: Arc<Mutex<Vec<(SocketAddress, MemoryDatagramSocket)>>>,
}

impl MemoryBinder {
    fn new(far: SocketAddress) -> Self {
        Self {
            far,
            refuse: false,
            bound: Arc::default(),
        }
    }

    fn take(&self) -> Vec<(SocketAddress, MemoryDatagramSocket)> {
        std::mem::take(&mut *self.bound.lock())
    }
}

impl Service<SocketAddress> for MemoryBinder {
    type Output = MemoryDatagramSocket;
    type Error = BoxError;

    async fn serve(&self, local: SocketAddress) -> Result<Self::Output, Self::Error> {
        if self.refuse {
            return Err(BoxError::from_static_str("bind refused"));
        }
        let (socket, far) =
            MemoryDatagramSocket::pair(local, self.far, NonZeroUsize::new(64).unwrap());
        self.bound.lock().push((local, far));
        Ok(socket)
    }
}

/// Queue `payload` on `listener` as a datagram from `from` redirected from `destination`.
fn inject_redirected(
    listener: &MemoryDatagramSocket,
    from: SocketAddress,
    destination: SocketAddress,
    payload: &[u8],
) {
    let mut metadata = DatagramMetadata::empty();
    metadata.peer = from;
    metadata.local = destination;
    metadata.original_destination = Some(destination);
    listener
        .inject_received(payload.to_vec(), metadata)
        .unwrap();
}

#[tokio::test]
async fn reply_binds_in_each_observed_zone() {
    timeout(LIMIT, async {
        let (client, listener) = listener();
        let local: SocketAddress = "[fe80::abcd]:8443".parse().unwrap();
        let peer = client.local_addr().unwrap();

        for index in [1, 2] {
            let local = local.with_interface_zone(index);
            let metadata = DatagramMetadata {
                peer,
                local,
                original_destination: Some(local),
                interface_index: Some(index),
                ..DatagramMetadata::empty()
            };
            listener
                .inject_received(b"first".to_vec(), metadata)
                .unwrap();
        }
        let binder = MemoryBinder::new(peer);
        let mut demux = DatagramDemux::new(listener, config()).with_reply_sockets(binder.clone());
        demux.host = HostAddresses::with_source(|| Ok(Vec::new()));
        let mut sockets = serve_demux(demux);
        let mut first = sockets.recv().await.unwrap();
        let mut second = sockets.recv().await.unwrap();
        assert_eq!(next(&mut first).await, b"first");
        assert_eq!(next(&mut second).await, b"first");
        let mut bound: Vec<_> = binder
            .take()
            .into_iter()
            .map(|(address, _)| address)
            .collect();
        bound.sort_unstable();
        assert_eq!(
            bound.as_slice(),
            [local.with_interface_zone(1), local.with_interface_zone(2)],
        );
        assert_ne!(first.local_addr().unwrap(), second.local_addr().unwrap());
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn scoped_host_lookup_distinguishes_redirects_on_another_link() {
    fn addresses() -> io::Result<Vec<SocketAddress>> {
        Ok(vec!["[fe80::1%3]:0".parse::<SocketAddress>().unwrap()])
    }

    timeout(LIMIT, async {
        let (client, listener) = listener();
        let peer = client.local_addr().unwrap();
        let local: SocketAddress = "[fe80::1%3]:8443".parse().unwrap();
        let remote: SocketAddress = "[fe80::1%4]:8443".parse().unwrap();
        inject_redirected(&listener, peer, local, b"host");
        inject_redirected(&listener, peer, remote, b"remote");
        let binder = MemoryBinder::new(peer);
        let mut demux = DatagramDemux::new(listener, config()).with_reply_sockets(binder.clone());
        demux.host = HostAddresses::with_source(addresses);
        let (mut sockets, drops) = serve_counted(demux);
        let mut association = sockets.recv().await.unwrap();
        assert_eq!(association.local_addr().unwrap(), remote);
        assert_eq!(next(&mut association).await, b"remote");
        settle(&drops, 1).await;
        assert_eq!(drops.counts().redirected_from_host, 1);
        assert_eq!(binder.take()[0].0, remote);
    })
    .await
    .unwrap();

    let mut host = HostAddresses::with_source(addresses);
    let local: SocketAddress = "[fe80::1%3]:443".parse().unwrap();
    let remote: SocketAddress = "[fe80::1%4]:443".parse().unwrap();
    assert!(host.contains(local).unwrap_err().wait(local).await);
    assert_eq!(host.contains(local).ok(), Some(true));
    assert_eq!(host.contains(remote).ok(), Some(false));
}

#[tokio::test]
async fn different_flow_information_reuses_an_association() {
    timeout(LIMIT, async {
        let (_client, listener) = listener();
        let ip = "fe80::2".parse().unwrap();
        let peer = |flow_info| SocketAddress::from(SocketAddressV6::new(ip, 5000, flow_info, 3));
        inject(&listener, peer(7), b"first");
        inject(&listener, peer(8), b"second");
        let mut sockets = serve(
            listener,
            DemuxConfig {
                associations: NonZeroUsize::MIN,
                ..config()
            },
        );
        let mut socket = sockets.recv().await.unwrap();
        let mut buf = [0; 8];
        for (flow_info, payload) in [(7, b"first".as_slice()), (8, b"second".as_slice())] {
            let received = socket.recv(&mut buf).await.unwrap();
            assert_eq!(&buf[..received.len], payload);
            assert_eq!(received.peer.into_std(), peer(flow_info).into_std());
        }
    })
    .await
    .unwrap();
}

/// A redirected datagram the listener cannot answer is answered from a socket bound at its
/// destination, and what that socket receives joins the association.
#[tokio::test]
async fn a_redirected_association_replies_from_a_socket_bound_at_its_destination() {
    timeout(LIMIT, async {
        let (mut client, listener) = listener();
        let client_address = client.local_addr().unwrap();
        let destination = SocketAddress::new(OTHER_IP, 443);
        inject_redirected(&listener, client_address, destination, b"hello");
        let binder = MemoryBinder::new(client_address);
        let mut sockets =
            serve_demux(DatagramDemux::new(listener, config()).with_reply_sockets(binder.clone()));
        let mut association = sockets.recv().await.unwrap();
        assert_eq!(next(&mut association).await, b"hello");
        assert_eq!(association.local_addr().unwrap(), destination);
        association
            .create_sender()
            .send(SendDatagram::new(client_address, b"reply"))
            .await
            .unwrap();
        let mut bound = binder.take();
        assert_eq!(bound.len(), 1);
        let (bound_at, mut far) = bound.pop().unwrap();
        assert_eq!(bound_at, destination);
        let mut buffer = [0; 64];
        let metadata = far.recv(&mut buffer).await.unwrap();
        assert_eq!(&buffer[..metadata.len], b"reply");
        assert_eq!(
            metadata.peer, destination,
            "the reply leaves from the destination"
        );
        timeout(Duration::from_millis(50), client.recv(&mut buffer))
            .await
            .expect_err("nothing leaves from the listener");
        far.create_sender()
            .send(SendDatagram::new(destination, b"again"))
            .await
            .unwrap();
        assert_eq!(next(&mut association).await, b"again");
    })
    .await
    .unwrap();
}

/// A reply socket's datagrams belong to the destination it was requested for, wherever it is bound.
#[tokio::test]
async fn a_reply_socket_bound_elsewhere_still_serves_its_destination() {
    timeout(LIMIT, async {
        let (client, listener) = listener();
        let client_address = client.local_addr().unwrap();
        let destination = SocketAddress::new(OTHER_IP, 443);
        let bound_at = SocketAddress::local_ipv4(9);
        inject_redirected(&listener, client_address, destination, b"hello");
        let far = Arc::new(Mutex::new(None));
        let kept = far.clone();
        let binder = service_fn(move |_: SocketAddress| {
            let (socket, far) = MemoryDatagramSocket::pair(
                bound_at,
                client_address,
                NonZeroUsize::new(64).unwrap(),
            );
            *kept.lock() = Some(far);
            inject_redirected(&socket, client_address, bound_at, b"queued");
            async move { Ok::<_, BoxError>(socket) }
        });
        let mut sockets =
            serve_demux(DatagramDemux::new(listener, config()).with_reply_sockets(binder));
        let mut association = sockets.recv().await.unwrap();
        assert_eq!(next(&mut association).await, b"hello");
        association
            .create_sender()
            .send(SendDatagram::new(client_address, b"reply"))
            .await
            .unwrap();
        let mut far = far.lock().take().unwrap();
        let mut buffer = [0; 64];
        let metadata = far.recv(&mut buffer).await.unwrap();
        assert_eq!(&buffer[..metadata.len], b"reply");
        assert_eq!(next(&mut association).await, b"queued");
        far.create_sender()
            .send(SendDatagram::new(bound_at, b"again"))
            .await
            .unwrap();
        assert_eq!(next(&mut association).await, b"again");
        assert_eq!(association.local_addr().unwrap(), destination);
    })
    .await
    .unwrap();
}

/// Associations addressed to one destination share its socket, which closes with the last of
/// them; one opened by a datagram that socket received is a redirected association too.
#[tokio::test]
async fn associations_share_their_destinations_reply_socket_until_the_last_ends() {
    timeout(LIMIT, async {
        let (client, listener) = listener();
        let client_address = client.local_addr().unwrap();
        let first = SocketAddress::new(OTHER_IP, 443);
        inject_redirected(&listener, peer(1), first, b"one");
        let binder = MemoryBinder::new(client_address);
        let mut sockets = serve_demux(
            DatagramDemux::new(
                listener,
                DemuxConfig {
                    associations: NonZeroUsize::new(8).unwrap(),
                    ..config()
                },
            )
            .with_reply_sockets(binder.clone()),
        );
        let initial = sockets.recv().await.unwrap();
        let bound = binder.take();
        let bound_at: Vec<_> = bound.iter().map(|(local, _)| *local).collect();
        assert_eq!(bound_at, [first], "one socket per destination");
        let (_, far_first) = &bound[0];
        far_first
            .create_sender()
            .send(SendDatagram::new(first, b"from the socket"))
            .await
            .unwrap();
        let mut joined = sockets.recv().await.unwrap();
        assert_eq!(joined.peer_addr().unwrap(), client_address);
        assert_eq!(
            joined.extensions().get_ref::<ConnectorTarget>(),
            Some(&ConnectorTarget::Socket(first))
        );
        assert_eq!(next(&mut joined).await, b"from the socket");
        assert!(
            binder.take().is_empty(),
            "the socket at its destination is reused"
        );

        // One sharer ending leaves the socket to the others.
        drop(initial);
        // Long enough for a wrongly released socket's reader to have stopped.
        tokio::time::sleep(Duration::from_millis(50)).await;
        far_first
            .create_sender()
            .send(SendDatagram::new(first, b"still"))
            .await
            .unwrap();
        assert_eq!(next(&mut joined).await, b"still");

        drop(joined);
        let mut buffer = [0; 64];
        let (_, mut far_first) = bound.into_iter().next().unwrap();
        assert!(matches!(
            far_first.recv(&mut buffer).await,
            Err(DatagramError::Closed)
        ));
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn ordinary_packets_keep_their_interface_metadata_on_both_readers() {
    timeout(LIMIT, async {
        let (client, listener) = listener();
        let peer = client.local_addr().unwrap();
        let destination = SocketAddress::new(OTHER_IP, 8443);
        let metadata = DatagramMetadata {
            peer,
            local: destination,
            original_destination: Some(destination),
            interface_index: Some(0),
            ..DatagramMetadata::empty()
        };
        listener
            .inject_received(b"first".to_vec(), metadata)
            .unwrap();
        let binder = MemoryBinder::new(peer);
        let bind = service_fn({
            let binder = binder.clone();
            move |local| {
                let binder = binder.clone();
                async move {
                    let socket = binder.serve(local).await?;
                    socket.inject_received(
                        b"reply socket".to_vec(),
                        DatagramMetadata {
                            original_destination: None,
                            ..metadata
                        },
                    )?;
                    Ok::<_, BoxError>(socket)
                }
            }
        });
        let mut sockets =
            serve_demux(DatagramDemux::new(listener, config()).with_reply_sockets(bind));
        let mut association = sockets.recv().await.unwrap();
        let mut payload = [0; 32];
        for (expected, original) in [
            (b"first".as_slice(), Some(destination)),
            (b"reply socket", None),
        ] {
            let observed = association.recv(&mut payload).await.unwrap();
            assert_eq!(&payload[..observed.len], expected);
            assert_eq!(observed.interface_index, metadata.interface_index);
            assert_eq!(observed.local, destination);
            assert_eq!(observed.original_destination, original);
        }
    })
    .await
    .unwrap();
}

/// A datagram to a destination the demux cannot bind at is dropped, not answered from the
/// listener.
#[tokio::test]
async fn a_destination_without_a_reply_socket_is_dropped() {
    timeout(LIMIT, async {
        let (client, listener) = listener();
        let client_address = client.local_addr().unwrap();
        inject_redirected(
            &listener,
            client_address,
            SocketAddress::new(OTHER_IP, 443),
            b"hello",
        );
        inject(&listener, client_address, b"direct");
        let binder = MemoryBinder {
            refuse: true,
            ..MemoryBinder::new(client_address)
        };
        let (mut sockets, drops) =
            serve_counted(DatagramDemux::new(listener, config()).with_reply_sockets(binder));
        // The redirected datagram, queued first, opened no association.
        let mut direct = sockets.recv().await.unwrap();
        assert_eq!(direct.local_addr().unwrap(), SocketAddress::local_ipv4(443));
        assert_eq!(next(&mut direct).await, b"direct");
        sockets.try_recv().unwrap_err();
        settle(&drops, 1).await;
        let counts = drops.counts();
        assert_eq!((counts.no_reply_socket, counts.total()), (1, 1));
    })
    .await
    .unwrap();
}

/// Binds at addresses that need not be this host's own, as a transparent proxy's sockets must.
#[cfg(target_os = "linux")]
fn transparent_config() -> UdpSocketConfig {
    UdpSocketConfig::new().with_socket_options(SocketOptions {
        ip_transparent: Some(true),
        ip_transparent_v6: Some(true),
        reuse_address: Some(true),
        ..SocketOptions::default_udp()
    })
}

/// Whether the TPROXY redirect these tests need is in place; whoever installs it sets
/// `RAMA_UDP_TPROXY_TEST`, so an ignored-test sweep without it passes over them.
#[cfg(target_os = "linux")]
fn tproxy_redirect_installed() -> bool {
    std::env::var_os("RAMA_UDP_TPROXY_TEST").is_some()
}

/// Through a real TPROXY redirect of UDP/443 to port 15000, in a network namespace of its own:
/// replies leave from the original destination, and the client's next datagrams reach its
/// association whichever socket the host delivers them to.
#[cfg(target_os = "linux")]
#[tokio::test]
#[ignore = "needs CAP_NET_ADMIN, a TPROXY redirect of UDP/443 to port 15000 and RAMA_UDP_TPROXY_TEST"]
async fn a_tproxy_listener_answers_from_the_original_destination() {
    if !tproxy_redirect_installed() {
        return;
    }
    let listener =
        UdpSocketFactory::new(transparent_config().with_receive_original_destination(true))
            .serve(SocketAddress::default_ipv4(15000))
            .await
            .unwrap();
    let echoed = Arc::new(AtomicUsize::new(0));
    let counted = echoed.clone();
    let demux = DatagramDemux::new(listener, config())
        .with_reply_sockets(UdpSocketFactory::new(transparent_config()));
    tokio::spawn(demux.serve(
        WeakScope::detached(),
        service_fn(move |mut association: DemuxedSocket<UdpPacketSender>| {
            let counted = counted.clone();
            async move {
                let peer = association.peer_addr()?;
                let mut sender = association.create_sender();
                let mut buffer = [0; 2048];
                while let Ok(metadata) = association.recv(&mut buffer).await {
                    sender
                        .send(SendDatagram::new(peer, &buffer[..metadata.len]))
                        .await?;
                    counted.fetch_add(1, AtomicOrdering::SeqCst);
                }
                Ok::<_, BoxError>(())
            }
        }),
    ));
    timeout(Duration::from_secs(30), async {
        while echoed.load(AtomicOrdering::SeqCst) < 3 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("three datagrams echoed from the original destination");
}

/// A datagram redirected from this host itself gets no reply socket: one bound there would
/// catch the proxy's own forward to it, and every forward would open another association.
#[tokio::test]
async fn a_redirect_from_this_host_gets_no_reply_socket() {
    timeout(LIMIT, async {
        let (client, listener) = listener();
        let client_address = client.local_addr().unwrap();
        for destination in [
            SocketAddress::new(HOST_IP, 8443),
            SocketAddress::local_ipv4(8443),
            SocketAddress::default_ipv4(8443),
        ] {
            inject_redirected(&listener, client_address, destination, b"self");
        }
        let elsewhere = SocketAddress::new(OTHER_IP, 443);
        inject_redirected(&listener, client_address, elsewhere, b"elsewhere");
        let binder = MemoryBinder::new(client_address);
        let mut demux = DatagramDemux::new(listener, config()).with_reply_sockets(binder.clone());
        demux.host = HostAddresses::with_source(host_addresses);
        let (mut sockets, drops) = serve_counted(demux);
        // Those from this host, queued first, opened no association.
        let mut association = sockets.recv().await.unwrap();
        assert_eq!(association.local_addr().unwrap(), elsewhere);
        assert_eq!(next(&mut association).await, b"elsewhere");
        let bound_at: Vec<_> = binder.take().into_iter().map(|(local, _)| local).collect();
        assert_eq!(bound_at, [elsewhere]);
        sockets.try_recv().unwrap_err();
        let counts = drops.counts();
        assert_eq!((counts.redirected_from_host, counts.total()), (3, 3));
    })
    .await
    .unwrap();
}

/// What a reply socket receives is charged against the byte budget like what the listener does.
#[tokio::test]
async fn datagrams_through_a_reply_socket_stay_within_the_budget() {
    timeout(LIMIT, async {
        let (client, listener) = listener();
        let client_address = client.local_addr().unwrap();
        let destination = SocketAddress::new(OTHER_IP, 443);
        inject_redirected(&listener, client_address, destination, &[1; 100]);
        let binder = MemoryBinder::new(client_address);
        let held = gauge();
        let mut sockets = serve_demux(
            DatagramDemux::new(
                listener,
                DemuxConfig {
                    associations: NonZeroUsize::new(1).unwrap(),
                    queue: NonZeroUsize::new(64).unwrap(),
                    bytes: bytes(1000, 1000, 1000),
                    ..config()
                },
            )
            .with_reply_sockets(binder.clone())
            .with_shared_budget(held.clone()),
        );
        let mut association = sockets.recv().await.unwrap();
        let (_, far) = binder.take().pop().unwrap();
        let mut sender = far.create_sender();
        for _ in 0..3 {
            sender
                .send(SendDatagram::new(destination, &[2; 600]))
                .await
                .unwrap();
        }
        sender
            .send(SendDatagram::new(destination, &[3; 300]))
            .await
            .unwrap();
        // Only the last datagram fills the budget, so it was queued once the others were handled.
        while held.queued() < 1000 {
            tokio::task::yield_now().await;
        }
        assert_eq!(next(&mut association).await, [1; 100]);
        assert_eq!(next(&mut association).await, [2; 600]);
        assert_eq!(next(&mut association).await, [3; 300]);
        assert_eq!(queued(&mut association), None);
    })
    .await
    .unwrap();
}

/// A socket that counts the datagrams it receives, so a test sees one arrive that the demux drops.
#[cfg(target_os = "linux")]
#[derive(Debug)]
struct Counted {
    inner: UdpPacketSocket,
    received: Arc<AtomicUsize>,
}

#[cfg(target_os = "linux")]
impl Socket for Counted {
    fn local_addr(&self) -> io::Result<SocketAddress> {
        self.inner.local_addr()
    }

    fn peer_addr(&self) -> io::Result<SocketAddress> {
        self.inner.peer_addr()
    }
}

#[cfg(target_os = "linux")]
impl DatagramSocket for Counted {
    type Sender = UdpPacketSender;

    fn create_sender(&self) -> Self::Sender {
        self.inner.create_sender()
    }

    fn poll_recv(
        &mut self,
        cx: &mut Context<'_>,
        buffers: &mut [IoSliceMut<'_>],
        metadata: &mut [DatagramMetadata],
    ) -> Poll<Result<usize, DatagramError>> {
        let received = ready!(self.inner.poll_recv(cx, buffers, metadata));
        if let Ok(count) = &received {
            self.received.fetch_add(*count, AtomicOrdering::SeqCst);
        }
        Poll::Ready(received)
    }

    fn capabilities(&self) -> DatagramCapabilities {
        self.inner.capabilities()
    }
}

/// Through a real TPROXY redirect of UDP/443 to port 15000: a datagram sent to this host's own
/// address is refused, not bridged back into a reply socket of its own.
#[cfg(target_os = "linux")]
#[tokio::test]
#[ignore = "needs CAP_NET_ADMIN, a TPROXY redirect of UDP/443 to port 15000 and RAMA_UDP_TPROXY_TEST"]
async fn a_tproxy_redirect_to_this_host_is_not_bridged_back_into_it() {
    if !tproxy_redirect_installed() {
        return;
    }
    let received = Arc::new(AtomicUsize::new(0));
    let listener = Counted {
        inner: UdpSocketFactory::new(transparent_config().with_receive_original_destination(true))
            .serve(SocketAddress::default_ipv4(15000))
            .await
            .unwrap(),
        received: received.clone(),
    };
    let binds = Arc::new(AtomicUsize::new(0));
    let bound = binds.clone();
    let factory = UdpSocketFactory::new(transparent_config());
    let demux = DatagramDemux::new(
        listener,
        DemuxConfig {
            associations: NonZeroUsize::new(16).unwrap(),
            ..config()
        },
    )
    .with_reply_sockets(service_fn(move |local: SocketAddress| {
        bound.fetch_add(1, AtomicOrdering::SeqCst);
        let factory = factory.clone();
        async move {
            let inner = factory.serve(local).await?;
            Ok::<_, DatagramError>(Counted {
                inner,
                received: Arc::default(),
            })
        }
    }));
    let associations = Arc::new(AtomicUsize::new(0));
    let counted = associations.clone();
    let bridge = DatagramToProxyBridge::extension_connector_target(DatagramForwardService::new(
        NonZeroUsize::new(2048).unwrap(),
        EcnPolicy::Discard,
    ));
    tokio::spawn(demux.serve(
        WeakScope::detached(),
        service_fn(move |association: DemuxedSocket<UdpPacketSender>| {
            counted.fetch_add(1, AtomicOrdering::SeqCst);
            let bridge = bridge.clone();
            async move { bridge.serve(association).await.map(drop) }
        }),
    ));
    timeout(Duration::from_secs(30), async {
        while received.load(AtomicOrdering::SeqCst) == 0 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("a datagram to this host arrives");
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(associations.load(AtomicOrdering::SeqCst), 0);
    assert_eq!(
        binds.load(AtomicOrdering::SeqCst),
        0,
        "no reply socket at this host"
    );
}

/// A stalled association holds at most its byte limit, so another destination still gets its
/// association and its datagrams, up to the largest the demux receives.
#[tokio::test]
async fn a_held_association_leaves_room_for_the_others() {
    timeout(LIMIT, async {
        let (_client, listener) = listener();
        for _ in 0..10 {
            inject(&listener, peer(1), &[1; 900]);
        }
        inject(&listener, peer(2), &[2; 900]);
        inject(&listener, peer(3), &[3; 1500]);
        let queued_bytes = gauge();
        let mut sockets = serve_demux(
            DatagramDemux::new(
                listener,
                DemuxConfig {
                    associations: NonZeroUsize::new(4).unwrap(),
                    queue: NonZeroUsize::new(64).unwrap(),
                    bytes: bytes(1500, 1500, 4000),
                    ..config()
                },
            )
            .with_shared_budget(queued_bytes.clone()),
        );
        let mut held = sockets.recv().await.unwrap();
        let mut other = sockets.recv().await.unwrap();
        assert_eq!(other.peer_addr().unwrap(), peer(2));
        assert_eq!(next(&mut other).await, [2; 900]);
        let mut large = sockets.recv().await.unwrap();
        assert_eq!(next(&mut large).await, [3; 1500]);
        assert_eq!(queued_bytes.queued(), 900, "within its limit, one datagram");
        assert_eq!(next(&mut held).await, [1; 900]);
        assert_eq!(queued(&mut held), None);
    })
    .await
    .unwrap();
}

/// Demuxes sharing a budget hold no more than it together, however much each may hold alone.
#[tokio::test]
async fn demuxes_sharing_a_budget_stay_within_it_together() {
    timeout(LIMIT, async {
        let budget = SharedQueueBudget::new(NonZeroUsize::new(2000).unwrap());
        let mut demuxes = Vec::new();
        for _ in 0..2 {
            let (client, listener) = listener();
            let listening = listener.local_addr().unwrap();
            for last in 1..=3 {
                inject(&listener, peer(last), &[3; 900]);
            }
            let demux = DatagramDemux::new(
                listener,
                DemuxConfig {
                    associations: NonZeroUsize::new(4).unwrap(),
                    bytes: bytes(1000, 1000, 4000),
                    ..config()
                },
            )
            .with_shared_budget(budget.clone());
            let sockets = serve_demux(demux);
            // Queued after the others, so its association opens once they are all handled.
            client
                .create_sender()
                .send(SendDatagram::new(listening, &[4; 100]))
                .await
                .unwrap();
            demuxes.push((client, sockets));
        }
        let mut associations = Vec::new();
        for (client, sockets) in &mut demuxes {
            let client_address = client.local_addr().unwrap();
            loop {
                let association = sockets.recv().await.unwrap();
                let last = association.peer_addr().unwrap() == client_address;
                associations.push(association);
                if last {
                    break;
                }
            }
        }
        // Two of the six large datagrams fit the shared budget, besides both small ones.
        assert_eq!((associations.len(), budget.queued()), (4, 2000));
        // Ending the associations returns what they held.
        drop(associations);
        while budget.queued() != 0 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
}

/// Byte bounds that leave an association less than one datagram of the receive size, or the
/// demux less than one association's bytes, are rejected.
#[test]
fn byte_bounds_below_one_datagram_per_association_are_rejected() {
    let n = |bytes| NonZeroUsize::new(bytes).unwrap();
    assert_eq!(
        DemuxBytes::new(n(2048), n(2047), n(kib(64))).unwrap_err(),
        InvalidDemuxBytes::AssociationBelowReceive
    );
    assert_eq!(
        DemuxBytes::new(n(2048), n(4096), n(4095)).unwrap_err(),
        InvalidDemuxBytes::QueuedBelowAssociation
    );
    let tight = DemuxBytes::new(n(2048), n(2048), n(2048)).unwrap();
    assert_eq!(
        (tight.receive(), tight.association(), tight.queued()),
        (n(2048), n(2048), n(2048))
    );
}

/// With every association open and each bounded to one datagram of the receive size, each
/// still queues one such datagram, and a second one beyond that is dropped.
#[tokio::test]
async fn every_association_at_the_limit_queues_a_largest_datagram() {
    timeout(LIMIT, async {
        let (_client, listener) = listener();
        for last in 1..=4 {
            inject(&listener, peer(last), &[last; 2048]);
            inject(&listener, peer(last), &[0; 2048]);
        }
        let held = gauge();
        let demux = DatagramDemux::new(
            listener,
            DemuxConfig {
                associations: NonZeroUsize::new(4).unwrap(),
                queue: NonZeroUsize::new(64).unwrap(),
                // Room for one more datagram, so only the association bounds drop one.
                bytes: bytes(2048, 2048, 5 * 2048),
                ..config()
            },
        )
        .with_shared_budget(held.clone());
        let drops = demux.drops();
        let mut sockets = serve_demux(demux);
        let mut associations = Vec::new();
        for _ in 0..4 {
            associations.push(sockets.recv().await.unwrap());
        }
        settle(&drops, 4).await;
        assert_eq!(held.queued(), 4 * 2048);
        for association in &mut associations {
            let from = association.peer_addr().unwrap();
            let last = (1..=4).find(|last| peer(*last) == from).unwrap();
            assert_eq!(next(association).await, [last; 2048]);
            assert_eq!(queued(association), None);
        }
        let counts = drops.counts();
        assert_eq!((counts.association_bytes, counts.total()), (4, 4));
        assert_eq!(held.queued(), 0);
    })
    .await
    .unwrap();
}

/// Wait until `drops` counted `total` datagrams.
async fn settle(drops: &DemuxDrops, total: u64) {
    while drops.counts().total() < total {
        tokio::task::yield_now().await;
    }
}

/// Serve `demux` and hand back its drop counts too.
fn serve_counted(demux: DatagramDemux<MemoryDatagramSocket>) -> (Sockets, DemuxDrops) {
    let drops = demux.drops();
    (serve_demux(demux), drops)
}

/// The first association opened by `sockets`, with `payload` as its next datagram.
async fn expect_association(sockets: &mut Sockets, from: SocketAddress, payload: &[u8]) {
    let mut association = sockets.recv().await.unwrap();
    assert_eq!(association.peer_addr().unwrap(), from);
    assert_eq!(next(&mut association).await, payload);
}

#[tokio::test]
async fn a_peer_beyond_the_association_limit_counts_as_such() {
    timeout(LIMIT, async {
        let (_client, listener) = listener();
        inject(&listener, peer(1), b"open");
        inject(&listener, peer(2), b"beyond");
        inject(&listener, peer(1), b"more");
        let (mut sockets, drops) = serve_counted(DatagramDemux::new(
            listener,
            DemuxConfig {
                associations: NonZeroUsize::MIN,
                ..config()
            },
        ));
        let mut open = sockets.recv().await.unwrap();
        assert_eq!(next(&mut open).await, b"open");
        assert_eq!(next(&mut open).await, b"more");
        let counts = drops.counts();
        assert_eq!((counts.association_limit, counts.total()), (1, 1));
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn a_datagram_beyond_an_associations_bytes_counts_as_such() {
    timeout(LIMIT, async {
        let (_client, listener) = listener();
        inject(&listener, peer(1), &[1; 2048]);
        inject(&listener, peer(1), &[1; 1]);
        inject(&listener, peer(2), &[2; 2048]);
        let (mut sockets, drops) = serve_counted(DatagramDemux::new(
            listener,
            DemuxConfig {
                bytes: bytes(2048, 2048, kib(64)),
                ..config()
            },
        ));
        let mut full = sockets.recv().await.unwrap();
        expect_association(&mut sockets, peer(2), &[2; 2048]).await;
        assert_eq!(next(&mut full).await, [1; 2048]);
        assert_eq!(queued(&mut full), None);
        let counts = drops.counts();
        assert_eq!((counts.association_bytes, counts.total()), (1, 1));
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn a_datagram_beyond_an_associations_queue_counts_as_such() {
    timeout(LIMIT, async {
        let (_client, listener) = listener();
        for payload in [b"1", b"2", b"3"] {
            inject(&listener, peer(1), payload);
        }
        inject(&listener, peer(2), b"other");
        let (mut sockets, drops) = serve_counted(DatagramDemux::new(
            listener,
            DemuxConfig {
                queue: NonZeroUsize::new(2).unwrap(),
                ..config()
            },
        ));
        let mut full = sockets.recv().await.unwrap();
        expect_association(&mut sockets, peer(2), b"other").await;
        assert_eq!(next(&mut full).await, b"1");
        assert_eq!(next(&mut full).await, b"2");
        assert_eq!(queued(&mut full), None);
        let counts = drops.counts();
        assert_eq!((counts.association_queue, counts.total()), (1, 1));
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn a_datagram_beyond_the_demux_bytes_counts_as_such() {
    timeout(LIMIT, async {
        let (_client, listener) = listener();
        inject(&listener, peer(1), &[1; 1000]);
        inject(&listener, peer(2), &[2; 1000]);
        inject(&listener, peer(3), &[3; 1]);
        let (mut sockets, drops) = serve_counted(DatagramDemux::new(
            listener,
            DemuxConfig {
                bytes: bytes(1000, 1000, 2000),
                ..config()
            },
        ));
        let mut first = sockets.recv().await.unwrap();
        expect_association(&mut sockets, peer(2), &[2; 1000]).await;
        settle(&drops, 1).await;
        assert_eq!(next(&mut first).await, [1; 1000]);
        let counts = drops.counts();
        assert_eq!((counts.queued_bytes, counts.total()), (1, 1));
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn a_datagram_beyond_the_shared_budget_counts_as_such() {
    timeout(LIMIT, async {
        let (_client, listener) = listener();
        inject(&listener, peer(1), &[1; 999]);
        inject(&listener, peer(2), &[2; 2]);
        inject(&listener, peer(3), &[3; 1]);
        let (mut sockets, drops) = serve_counted(
            DatagramDemux::new(listener, config())
                .with_shared_budget(SharedQueueBudget::new(NonZeroUsize::new(1000).unwrap())),
        );
        let mut first = sockets.recv().await.unwrap();
        expect_association(&mut sockets, peer(3), &[3; 1]).await;
        assert_eq!(next(&mut first).await, [1; 999]);
        let counts = drops.counts();
        assert_eq!((counts.shared_budget, counts.total()), (1, 1));
    })
    .await
    .unwrap();
}

/// Datagrams that are invalid, or redirected where no socket answers, count per cause, and
/// demuxes that share their counts count together.
#[tokio::test]
async fn invalid_and_unanswerable_datagrams_count_as_such() {
    timeout(LIMIT, async {
        let drops = DemuxDrops::new();
        let (_client, cutting) = listener();
        let mut cut = DatagramMetadata::empty();
        cut.peer = peer(1);
        cut.local = SocketAddress::local_ipv4(443);
        cut.truncated = true;
        cut.original_len = 2;
        cutting.inject_received(b"x".to_vec(), cut).unwrap();
        inject(&cutting, peer(2), b"fine");
        let mut sockets =
            serve_demux(DatagramDemux::new(cutting, config()).with_drops(drops.clone()));
        expect_association(&mut sockets, peer(2), b"fine").await;
        let (_client, redirecting) = listener();
        inject_redirected(
            &redirecting,
            peer(3),
            SocketAddress::new(OTHER_IP, 8443),
            b"x",
        );
        inject(&redirecting, peer(4), b"fine");
        let mut sockets =
            serve_demux(DatagramDemux::new(redirecting, config()).with_drops(drops.clone()));
        expect_association(&mut sockets, peer(4), b"fine").await;
        let counts = drops.counts();
        assert_eq!(
            (counts.invalid, counts.unanswerable, counts.total()),
            (1, 1, 2)
        );
    })
    .await
    .unwrap();
}

/// The fields of one drop summary that a test reads.
#[derive(Debug, Default, Clone, Copy)]
struct Summary {
    invalid: u64,
    all_demuxes_since_last_summary: u64,
}

impl Visit for Summary {
    fn record_u64(&mut self, field: &Field, value: u64) {
        match field.name() {
            "invalid" => self.invalid = value,
            "all_demuxes_since_last_summary" => self.all_demuxes_since_last_summary = value,
            _ => {}
        }
    }

    fn record_debug(&mut self, _field: &Field, _value: &dyn fmt::Debug) {}
}

/// Collects the drop summaries logged on the thread it is the default of.
struct Summaries(Arc<Mutex<Vec<Summary>>>);

impl Summaries {
    /// A collector set as this thread's default, and the summaries it collects.
    fn capture() -> (tracing::subscriber::DefaultGuard, Arc<Mutex<Vec<Summary>>>) {
        prepare_for_captures();
        let summaries = Arc::default();
        let guard = tracing::subscriber::set_default(Self(Arc::clone(&summaries)));
        (guard, summaries)
    }
}

impl tracing::Subscriber for Summaries {
    fn register_callsite(&self, _metadata: &'static tracing::Metadata<'static>) -> Interest {
        Interest::sometimes()
    }

    fn enabled(&self, metadata: &tracing::Metadata<'_>) -> bool {
        metadata.target() == "rama_udp::demux::drops"
    }

    fn new_span(&self, _span: &span::Attributes<'_>) -> span::Id {
        span::Id::from_u64(1)
    }

    fn record(&self, _span: &span::Id, _values: &span::Record<'_>) {}

    fn record_follows_from(&self, _span: &span::Id, _follows: &span::Id) {}

    fn event(&self, event: &tracing::Event<'_>) {
        if *event.metadata().level() == tracing::Level::WARN {
            let mut summary = Summary::default();
            event.record(&mut summary);
            self.0.lock().push(summary);
        }
    }

    fn enter(&self, _span: &span::Id) {}

    fn exit(&self, _span: &span::Id) {}
}

/// A gate of its own, so that drops of tests running alongside do not use up its interval.
fn gate() -> &'static SummaryGate {
    Box::leak(Box::new(SummaryGate::new()))
}

/// A burst of drops logs one summary per interval, however many datagrams it drops.
#[tokio::test(start_paused = true)]
async fn a_burst_of_drops_logs_one_summary_per_interval() {
    let (_capture, summaries) = Summaries::capture();
    let (client, listener) = listener();
    let listening = listener.local_addr().unwrap();
    inject(&listener, peer(1), b"open");
    let mut sender = client.create_sender();
    let (mut sockets, drops) = serve_counted(
        DatagramDemux::new(
            listener,
            DemuxConfig {
                associations: NonZeroUsize::MIN,
                ..config()
            },
        )
        .with_drops(DemuxDrops::with_gate(gate())),
    );
    let _open = sockets.recv().await.unwrap();
    let mut burst = async |total| {
        for _ in 0..50 {
            sender
                .send(SendDatagram::new(listening, b"beyond"))
                .await
                .unwrap();
        }
        settle(&drops, total).await;
        summaries.lock().len()
    };
    assert_eq!(burst(50).await, 1);
    advance(Duration::from_secs(30)).await;
    assert_eq!(burst(100).await, 1, "within the interval");
    advance(Duration::from_secs(30)).await;
    assert_eq!(burst(150).await, 2, "once the interval passed");
    assert_eq!(drops.counts().association_limit, 150);
}

/// A truncated receive from `from`, which every demux drops as invalid.
fn inject_invalid(listener: &MemoryDatagramSocket, from: SocketAddress) {
    let mut metadata = DatagramMetadata::empty();
    metadata.peer = from;
    metadata.local = SocketAddress::local_ipv4(443);
    metadata.truncated = true;
    listener.inject_received(b"x".to_vec(), metadata).unwrap();
}

/// Demuxes opened one per flow, each counting on its own, log one summary per interval
/// between them, which tells how many datagrams all of them dropped since the last.
#[tokio::test(start_paused = true)]
async fn demuxes_opened_per_flow_log_one_summary_per_interval_between_them() {
    let (_capture, summaries) = Summaries::capture();
    let gate = gate();
    let mut flows = Vec::new();
    let mut drop_one = async || {
        let (client, listener) = listener();
        inject_invalid(&listener, peer(1));
        let demux = DatagramDemux::new(listener, config()).with_drops(DemuxDrops::with_gate(gate));
        let (sockets, drops) = serve_counted(demux);
        settle(&drops, 1).await;
        assert_eq!(drops.counts().invalid, 1, "each demux counts its own");
        flows.push((client, sockets));
    };
    for _ in 0..20 {
        drop_one().await;
    }
    assert_eq!(summaries.lock().len(), 1, "within the interval");
    advance(SUMMARY_INTERVAL).await;
    drop_one().await;
    let summaries = summaries.lock();
    assert_eq!(summaries.len(), 2, "once the interval passed");
    assert_eq!(summaries[0].all_demuxes_since_last_summary, 1);
    assert_eq!(
        (
            summaries[1].invalid,
            summaries[1].all_demuxes_since_last_summary
        ),
        (1, 20),
        "this demux's count, and every drop since the first summary"
    );
}

/// A coalesced receive dropped whole counts each of its datagrams; an invalid one counts once.
#[tokio::test]
async fn a_dropped_coalesced_receive_counts_each_datagram() {
    timeout(LIMIT, async {
        let (_client, listener) = listener();
        let group = |from: SocketAddress, len: usize| {
            let mut metadata = DatagramMetadata::empty();
            metadata.peer = from;
            metadata.local = SocketAddress::local_ipv4(443);
            metadata.segment_size = NonZeroUsize::new(10);
            listener.inject_received(vec![0; len], metadata).unwrap();
        };
        inject(&listener, peer(1), b"open");
        group(peer(1), 30);
        group(peer(2), 25);
        let mut cut = DatagramMetadata::empty();
        cut.peer = peer(3);
        cut.local = SocketAddress::local_ipv4(443);
        cut.segment_size = NonZeroUsize::new(10);
        cut.truncated = true;
        listener.inject_received(vec![0; 30], cut).unwrap();
        let (mut sockets, drops) = serve_counted(DatagramDemux::new(
            listener,
            DemuxConfig {
                associations: NonZeroUsize::MIN,
                queue: NonZeroUsize::MIN,
                ..config()
            },
        ));
        let _open = sockets.recv().await.unwrap();
        settle(&drops, 7).await;
        let counts = drops.counts();
        assert_eq!(
            (
                counts.association_queue,
                counts.association_limit,
                counts.invalid,
                counts.total()
            ),
            (3, 3, 1, 7)
        );
    })
    .await
    .unwrap();
}

/// A link-local address means nothing without its zone, so the same one on two links is two
/// associations; any other address arriving over another interface is still the same peer.
#[test]
fn only_a_link_local_association_is_keyed_by_its_interface() {
    let at = |address: &str| address.parse::<SocketAddress>().unwrap();
    let on = |address: SocketAddress, interface| address.with_interface_zone(interface);
    let (local, peer) = (at("[fe80::1]:443"), at("[fe80::10]:5000"));
    assert_ne!(
        Addresses::new(on(local, 4), on(peer, 4)),
        Addresses::new(on(local, 7), on(peer, 7))
    );
    assert_eq!(
        Addresses::new(on(local, 4), on(peer, 4)).interface(),
        Some(4)
    );
    let multicast = on(at("[ff02::fb]:5353"), 7);
    assert_eq!(
        Addresses::new(multicast, at("[2001:db8::10]:5000")).interface(),
        Some(7)
    );

    for (local, peer) in [
        ("[2001:db8::1]:443", "[2001:db8::10]:5000"),
        ("192.0.2.1:443", "192.0.2.10:5000"),
        ("[::ffff:192.0.2.1]:443", "192.0.2.10:5000"),
    ] {
        let (local, peer) = (at(local), at(peer));
        assert_eq!(
            Addresses::new(on(local, 4), on(peer, 4)),
            Addresses::new(on(local, 7), on(peer, 7)),
            "{local} {peer}"
        );
        assert_eq!(Addresses::new(on(local, 4), on(peer, 4)).interface(), None);
    }
}

#[derive(Debug, Clone, Default)]
struct RecordingSender(Arc<parking_lot::Mutex<Vec<(SocketAddress, Option<IpAddr>, Option<u32>)>>>);

impl DatagramSender for RecordingSender {
    fn poll_send(
        &mut self,
        _cx: &mut std::task::Context<'_>,
        datagram: &SendDatagram<'_>,
    ) -> std::task::Poll<Result<(), DatagramError>> {
        self.0.lock().push((
            datagram.destination(),
            datagram.source_ip(),
            datagram.source_interface(),
        ));
        std::task::Poll::Ready(Ok(()))
    }

    fn capabilities(&self) -> DatagramCapabilities {
        DatagramCapabilities::portable()
    }
}

#[tokio::test]
async fn a_reply_carries_its_associations_zone() {
    let peer: SocketAddress = "[fe80::10]:5000".parse().unwrap();
    let scoped_peer = peer.with_interface_zone(4);
    let recorded = RecordingSender::default();
    let mut sender = DemuxedSender {
        inner: recorded.clone(),
        peer: scoped_peer,
        source: Some("[fe80::1%4]:443".parse().unwrap()),
        full_source: true,
        source_interface: Some(4),
    };
    sender
        .send(SendDatagram::new(scoped_peer, b"one"))
        .await
        .unwrap();
    let error = sender
        .send(SendDatagram::new(peer, b"unresolved"))
        .await
        .unwrap_err();
    assert!(matches!(error, DatagramError::ForeignDestination(address) if address == peer));
    sender
        .send(SendDatagram::new(scoped_peer, b"two").with_source_interface(4))
        .await
        .unwrap();
    let recorded = recorded.0.lock();
    assert_eq!(recorded.len(), 2);
    for (peer, ip, interface) in recorded.iter() {
        assert_eq!(*peer, scoped_peer);
        assert_eq!(*ip, Some("fe80::1".parse().unwrap()));
        assert_eq!(*interface, Some(4));
    }
}

/// A reply on an ordinary association leaves by its interface, unless it names one itself.
#[tokio::test]
async fn a_reply_can_name_another_interface_than_its_associations() {
    let peer: SocketAddress = "[2001:db8::10]:5000".parse().unwrap();
    let source: SocketAddress = "[2001:db8::1]:443".parse().unwrap();
    let recorded = RecordingSender::default();
    let mut sender = DemuxedSender {
        inner: recorded.clone(),
        peer,
        source: Some(source),
        full_source: true,
        source_interface: Some(4),
    };
    sender.send(SendDatagram::new(peer, b"one")).await.unwrap();
    sender
        .send(SendDatagram::new(peer, b"two").with_source_interface(9))
        .await
        .unwrap();
    assert_eq!(
        *recorded.0.lock(),
        [
            (peer, Some(source.ip_addr()), Some(4)),
            (peer, Some(source.ip_addr()), Some(9)),
        ]
    );
}

#[tokio::test]
async fn a_served_association_ends_at_the_hard_phase() {
    let (_client, listener) = listener();
    inject(&listener, peer(1), b"held");
    let scope = Scope::new();
    let weak = scope.clone_weak();
    let (accepted, mut accepted_rx) = tokio::sync::mpsc::unbounded_channel();
    let serving = tokio::spawn(DatagramDemux::new(listener, config()).serve(
        scope.clone_weak(),
        service_fn(move |socket: DemuxedSocket<_>| {
            accepted.send(()).unwrap();
            async move {
                std::future::pending::<()>().await;
                drop(socket);
                Ok::<_, BoxError>(())
            }
        }),
    ));
    timeout(LIMIT, accepted_rx.recv()).await.unwrap().unwrap();

    scope.cancel(Cause::Owner);
    timeout(LIMIT, serving).await.unwrap().unwrap().unwrap();
    assert!(
        timeout(Duration::from_millis(100), weak.drained())
            .await
            .is_err(),
        "the served association drains in the graceful phase"
    );
    scope.abort(Cause::Owner);
    drop(scope);
    timeout(LIMIT, weak.drained())
        .await
        .expect("the served task ends at the hard phase");
}

#[tokio::test]
async fn demux_slow_peer_and_pending_bind() {
    timeout(LIMIT, async {
        let (client, listener) = listener();
        let healthy = client.local_addr().unwrap();
        let stalled = peer(2);
        let cold = peer(3);
        let destination = SocketAddress::new(OTHER_IP, 8443);
        let (started_tx, mut started) = mpsc::unbounded_channel();
        let (stopped_tx, mut stopped) = mpsc::unbounded_channel();
        let binder = service_fn(move |local| {
            let tx = started_tx.clone();
            let stopped = stopped_tx.clone();
            async move {
                struct NotifyOnDrop(mpsc::UnboundedSender<()>);
                impl Drop for NotifyOnDrop {
                    fn drop(&mut self) {
                        let _stopped = self.0.send(());
                    }
                }
                let _stop = NotifyOnDrop(stopped);
                tx.send(local).unwrap();
                std::future::pending::<Result<MemoryDatagramSocket, BoxError>>().await
            }
        });
        for _ in 0..5 {
            inject(&listener, stalled, b"slow");
        }
        inject_redirected(&listener, cold, destination, b"opening");
        inject_redirected(&listener, peer(4), destination, b"pending");
        let queued = gauge();
        let demux = DatagramDemux::new(listener, config())
            .with_shared_budget(queued.clone())
            .with_reply_sockets(binder);
        let drops = demux.drops();
        let (shutdown, cancelled) = oneshot::channel::<()>();
        let scope = Scope::new().with_signal(async move {
            let _cancelled = cancelled.await;
        });
        let (accepted, mut sockets) = mpsc::unbounded_channel();
        let serving = tokio::spawn(demux.serve(
            scope.clone_weak(),
            service_fn(move |socket| {
                let accepted = accepted.clone();
                async move {
                    accepted.send(socket).unwrap();
                    Ok::<_, BoxError>(())
                }
            }),
        ));
        let slow = sockets.recv().await.unwrap();
        assert_eq!(slow.peer_addr().unwrap(), stalled);
        assert_eq!(started.recv().await.unwrap(), destination);
        let mut sender = client.create_sender();
        sender
            .send(SendDatagram::new(
                SocketAddress::local_ipv4(443),
                b"healthy",
            ))
            .await
            .unwrap();
        let mut open = sockets.recv().await.unwrap();
        assert_eq!(open.peer_addr().unwrap(), healthy);
        assert_eq!(next(&mut open).await, b"healthy");
        settle(&drops, 2).await;
        assert_eq!(drops.counts().association_queue, 1);
        assert_eq!(drops.counts().reply_pending, 1);
        assert_eq!(queued.queued(), 4 * b"slow".len() + b"opening".len());
        assert_eq!(
            started.try_recv().unwrap_err(),
            mpsc::error::TryRecvError::Empty
        );

        drop(shutdown);
        serving.await.unwrap().unwrap();
        stopped.recv().await.unwrap();
        assert_eq!(queued.queued(), 4 * b"slow".len());
        assert!(matches!(
            open.recv(&mut [0; 8]).await,
            Err(DatagramError::Closed)
        ));
        drop(slow);
        assert_eq!(queued.queued(), 0);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn receive_scratch_pressure_preserves_one_slot_and_batching_resumes_afterward() {
    timeout(LIMIT, async {
        let (_client, mut listener) = listener();
        inject(&listener, peer(1), b"a");
        inject(&listener, peer(2), b"bc");
        inject(&listener, peer(3), b"def");
        let stride = 4;
        let scratch = SharedQueueBudget::new(NonZeroUsize::new(stride).unwrap());
        let held = scratch.try_reserve(stride).unwrap();

        let mut single = ReceiveBatch::new(stride, 2, &scratch);
        let received = single.recv(&mut listener).await.unwrap();
        assert_eq!(received, 1);
        let (metadata, slot, _) = single.entries(received).next().unwrap();
        assert_eq!(metadata.peer, peer(1));
        assert_eq!(&slot[..metadata.len], b"a");
        drop(held);

        let mut batch = ReceiveBatch::new(stride, 2, &scratch);
        assert_eq!(scratch.queued(), stride);
        let received = batch.recv(&mut listener).await.unwrap();
        assert_eq!(received, 2);
        assert!(
            batch
                .entries(received)
                .map(|(metadata, slot, _)| (metadata.peer, &slot[..metadata.len]))
                .eq([(peer(2), b"bc".as_slice()), (peer(3), b"def")])
        );
        drop(batch);
        assert_eq!(scratch.queued(), 0);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn reply_staging_drops_a_full_batch_without_waiting() {
    timeout(LIMIT, async {
        let local = SocketAddress::new(OTHER_IP, 8443);
        let (socket, far) = MemoryDatagramSocket::pair(local, peer(1), config().queue);
        let (incoming, mut incoming_rx) = mpsc::unbounded_channel();
        let held = gauge();
        let reader = Reader {
            incoming,
            budgets: QueueBudgets { demux: None, shared: Some(held.clone()) },
            slots: SharedQueueBudget::new(NonZeroUsize::MIN),
            drops: DemuxDrops::new(),
            receive_bytes: 64,
            scratch: scratch_budget(),
        };
        let reply = DatagramDemux::new(listener().1, config())
            .with_reply_sockets(MemoryBinder::new(peer(1))).reply_sockets.take().unwrap();
        let mut replies = ReplySockets { bind: reply, bound: HashMap::default(), reader };
        let mut metadata = DatagramMetadata::empty();
        metadata.peer = peer(1);
        metadata.local = local;
        socket.inject_received(b"staged".to_vec(), metadata).unwrap();
        metadata.segment_size = NonZeroUsize::new(2);
        socket.inject_received(b"group".to_vec(), metadata).unwrap();
        let address = local;
        let lease = replies.install(address, socket, &Scope::detached());
        let mut sender = far.create_sender();
        settle(&replies.reader.drops, 3).await;
        assert_eq!(replies.reader.drops.counts().reply_queue, 3);
        assert_eq!(held.queued(), 6);

        let Some(ReplyEvent::Datagram(packet, slot)) = incoming_rx.recv().await else {
            panic!("missing staged reply");
        };
        assert_eq!(&packet.datagram.payload[..], b"staged");
        drop((packet, slot));
        sender.send(SendDatagram::new(local, b"next")).await.unwrap();
        assert!(matches!(incoming_rx.recv().await, Some(ReplyEvent::Datagram(..))));
        assert_eq!(held.queued(), 0);
        drop(lease);
        assert!(matches!(incoming_rx.recv().await, Some(ReplyEvent::Retired(retired)) if retired == address));
    }).await.unwrap();
}

#[tokio::test]
async fn host_refresh_bounds_pending_opens_without_blocking_unrelated_associations() {
    use std::sync::atomic::AtomicBool;
    use tokio::sync::Notify;

    static ENTERED: Notify = Notify::const_new();
    static RELEASE: AtomicBool = AtomicBool::new(false);

    fn slow_addresses() -> io::Result<Vec<SocketAddress>> {
        ENTERED.notify_one();
        let start = std::time::Instant::now();
        while !RELEASE.load(AtomicOrdering::Relaxed) && start.elapsed() < Duration::from_secs(3) {
            std::thread::sleep(Duration::from_millis(1));
        }
        Ok(vec![SocketAddress::new(HOST_IP, 0)])
    }

    timeout(LIMIT, async {
        let (client, listener) = listener();
        let destination = SocketAddress::new(HOST_IP, 8443);
        inject_redirected(&listener, peer(1), destination, b"local");
        inject_redirected(
            &listener,
            peer(2),
            SocketAddress::new(OTHER_IP, destination.port()),
            b"excess",
        );
        let binder = MemoryBinder::new(client.local_addr().unwrap());
        let config = DemuxConfig {
            associations: NonZeroUsize::MIN,
            ..config()
        };
        let mut demux = DatagramDemux::new(listener, config).with_reply_sockets(binder.clone());
        demux.host = HostAddresses::with_source(slow_addresses);
        let (mut sockets, drops) = serve_counted(demux);
        ENTERED.notified().await;
        client
            .create_sender()
            .send(SendDatagram::new(SocketAddress::local_ipv4(443), b"ready"))
            .await
            .unwrap();
        let ready = timeout(Duration::from_secs(1), sockets.recv()).await;
        RELEASE.store(true, AtomicOrdering::Relaxed);
        let mut ready = ready.unwrap().unwrap();
        assert_eq!(next(&mut ready).await, b"ready");
        assert_eq!(drops.counts().reply_pending, 1);
        settle(&drops, 2).await;
        assert_eq!(drops.counts().redirected_from_host, 1);
        assert!(binder.take().is_empty());
    })
    .await
    .unwrap();
}

#[tokio::test(start_paused = true)]
async fn host_addresses_reuse_the_snapshot_until_its_refresh_deadline() {
    let mut host = HostAddresses::with_source(host_addresses);
    for local in ["0.0.0.0:0", "127.0.0.1:0", "[::]:0", "[::1]:0"] {
        assert!(matches!(host.contains(local.parse().unwrap()), Ok(true)));
    }

    let host_ip = SocketAddress::new(HOST_IP, 443);
    let other_ip = SocketAddress::new(OTHER_IP, 443);
    let first = host.contains(host_ip).unwrap_err();
    assert!(first.wait(host_ip).await);
    assert!(!first.wait(other_ip).await);
    advance(Duration::from_secs(4)).await;
    assert!(matches!(host.contains(host_ip), Ok(true)));
    assert!(matches!(host.contains(other_ip), Ok(false)));

    advance(Duration::from_secs(1)).await;
    let refreshed = host.contains(other_ip).unwrap_err();
    assert!(!Arc::ptr_eq(&first, &refreshed));
    assert!(!refreshed.wait(other_ip).await);
}

#[tokio::test]
async fn a_busy_registry_drops_without_waiting() {
    timeout(LIMIT, async {
        let (client, listener) = listener();
        let budget = gauge();
        let demux = DatagramDemux::new(listener, config()).with_shared_budget(budget.clone());
        let registry = demux.registry.clone();
        let (entered, entered_rx) = oneshot::channel();
        let (release, release_rx) = oneshot::channel();
        let blocker = tokio::task::spawn_blocking(move || {
            let _registry = registry.lock();
            entered.send(()).unwrap();
            release_rx.blocking_recv().unwrap();
        });
        entered_rx.await.unwrap();

        let local = SocketAddress::local_ipv4(443);
        let mut sender = client.create_sender();
        let (mut sockets, drops) = serve_counted(demux);
        sender
            .send(SendDatagram::new(local, b"busy"))
            .await
            .unwrap();
        settle(&drops, 1).await;
        assert_eq!(drops.counts().registry_busy, 1);
        assert_eq!(budget.queued(), 0);

        release.send(()).unwrap();
        blocker.await.unwrap();
        sender
            .send(SendDatagram::new(local, b"ready"))
            .await
            .unwrap();
        let mut socket = sockets.recv().await.unwrap();
        assert_eq!(next(&mut socket).await, b"ready");
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn a_full_source_demux_reply_keeps_the_native_destination_flow() {
    Box::pin(timeout(LIMIT, async {
        let bound = SocketAddress::local_ipv6(443);
        let source = SocketAddress::from(SocketAddressV6::new(
            "2001:db8::1".parse().unwrap(),
            8443,
            79,
            0,
        ));
        let peer = SocketAddress::local_ipv6(5000);
        let (mut client, listener) =
            MemoryDatagramSocket::pair(peer, bound, NonZeroUsize::new(2).unwrap());
        listener.set_send_source_port(true);
        listener
            .inject_received(
                b"request".to_vec(),
                DatagramMetadata {
                    local: bound,
                    peer,
                    original_destination: Some(source),
                    ..DatagramMetadata::empty()
                },
            )
            .unwrap();
        let mut sockets = serve(listener, config());
        let association = sockets.recv().await.unwrap();
        association
            .create_sender()
            .send(SendDatagram::new(peer, b"reply"))
            .await
            .unwrap();
        let received = client.recv(&mut [0; 8]).await.unwrap();
        assert!(received.peer.eq_exact(&source));
    }))
    .await
    .unwrap();
}
