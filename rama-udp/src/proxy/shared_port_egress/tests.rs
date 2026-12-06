use std::{
    assert_matches,
    sync::atomic::{AtomicU16, Ordering},
    time::Duration,
};

use rama_core::graceful::{Cause, Scope};
use rama_net::stream::Socket as _;
use tokio::{net::UdpSocket, sync::mpsc, time::timeout};

use super::*;
use crate::{
    DatagramChannelConfig, DatagramChannelSocket, DatagramIngress, DatagramSocketExt as _,
};

#[derive(Debug, Clone)]
struct App {
    pending: Arc<AtomicU16>,
    replies: mpsc::UnboundedSender<(SocketAddress, SocketAddr, Vec<u8>)>,
}

impl DatagramSender for App {
    fn poll_send(
        &mut self,
        _: &mut Context<'_>,
        packet: &SendDatagram<'_>,
    ) -> Poll<Result<(), DatagramError>> {
        let ip = packet.source_ip().unwrap();
        let port = packet.source_port().unwrap();
        if self.pending.load(Ordering::Relaxed) == port {
            return Poll::Pending;
        }
        let source = match ip {
            std::net::IpAddr::V6(ip) => {
                SocketAddrV6::new(ip, port, 0, packet.source_interface().unwrap_or(0)).into()
            }
            std::net::IpAddr::V4(_) => SocketAddr::new(ip, port),
        };
        self.replies
            .send((packet.destination(), source, packet.payload().to_vec()))
            .unwrap();
        Poll::Ready(Ok(()))
    }

    fn capabilities(&self) -> DatagramCapabilities {
        DatagramCapabilities {
            send_source_port: true,
            send_source_ip: true,
            ..DatagramCapabilities::portable()
        }
    }
}

fn association(
    egress: &Arc<SharedPortEgress>,
    peer: SocketAddr,
    app_addr: SocketAddress,
    app: App,
) -> (
    DatagramIngress,
    tokio::task::JoinHandle<Result<(), DatagramError>>,
) {
    let (ingress, produce) = DatagramChannelSocket::new(
        peer.into(),
        app_addr,
        app,
        DatagramChannelConfig::new(
            NonZeroUsize::new(8).unwrap(),
            NonZeroUsize::new(SLOT_BYTES).unwrap(),
        )
        .with_receive_coalescing(std::num::NonZeroU8::new(8).unwrap()),
    );
    let egress = egress.clone();
    (
        produce,
        tokio::spawn(async move { egress.relay(ingress, peer, None).await }),
    )
}

fn app_send(produce: &DatagramIngress, app: SocketAddress, payload: &[u8]) {
    produce
        .try_deliver_copy(
            DatagramMetadata {
                peer: app,
                len: payload.len(),
                original_len: payload.len(),
                ..DatagramMetadata::empty()
            },
            payload,
        )
        .unwrap();
}

#[tokio::test]
async fn unmatched_replies_expose_metadata_only_to_the_filter() {
    let origin = UdpPacketSocket::bind(([127, 0, 0, 1], 0)).await.unwrap();
    let bound = origin.local_addr().unwrap();
    let registered = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let peer = registered.local_addr().unwrap();
    let other = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let other_address = other.local_addr().unwrap();
    let app = SocketAddress::local_ipv4(23);
    let (replies, mut rx) = mpsc::unbounded_channel();
    let sender = App {
        pending: Arc::default(),
        replies,
    };
    let (observed, mut metadata) = mpsc::unbounded_channel();
    let egress = Arc::new(
        SharedPortEgress::new(
            origin,
            sender.clone(),
            WeakScope::detached(),
            SharedPortEgressConfig::default().with_reply_filter(app, move |packet| {
                observed.send(*packet).unwrap();
                packet.peer == other_address
            }),
        )
        .unwrap(),
    );
    let (ingress, relay) = association(&egress, peer, app, sender);
    app_send(&ingress, app, b"open");
    timeout(Duration::from_secs(3), async {
        registered.recv_from(&mut [0; 4]).await.unwrap();
        registered
            .send_to(b"known", SocketAddr::from(bound))
            .await
            .unwrap();
        assert_eq!(rx.recv().await.unwrap(), (app, peer, b"known".to_vec()));
        assert_matches!(metadata.try_recv(), Err(mpsc::error::TryRecvError::Empty));

        other
            .send_to(b"other", SocketAddr::from(bound))
            .await
            .unwrap();
        let packet = metadata.recv().await.unwrap();
        assert_eq!(packet.local, bound);
        assert_eq!(packet.peer, other_address);
        assert_eq!((packet.len, packet.original_len), (5, 5));
        assert_eq!(
            rx.recv().await.unwrap(),
            (app, other_address, b"other".to_vec())
        );
        drop(ingress);
        relay.await.unwrap().unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn ingress_prefix_from_another_app_is_not_forwarded() {
    use crate::{PrefixedDatagramSocket, RetainedDatagram};
    use rama_core::bytes::Bytes;

    let origin = UdpPacketSocket::bind(([127, 0, 0, 1], 0)).await.unwrap();
    let upstream = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let peer = upstream.local_addr().unwrap();
    let app = SocketAddress::local_ipv4(23);
    let (replies, _rx) = mpsc::unbounded_channel();
    let sender = App {
        pending: Arc::default(),
        replies,
    };
    let egress = SharedPortEgress::new(
        origin,
        sender.clone(),
        WeakScope::detached(),
        SharedPortEgressConfig::default(),
    )
    .unwrap();
    let (ingress, produce) = DatagramChannelSocket::new(
        peer.into(),
        app,
        sender,
        DatagramChannelConfig::new(NonZeroUsize::MIN, NonZeroUsize::new(SLOT_BYTES).unwrap()),
    );
    let prefix = RetainedDatagram {
        payload: Bytes::from_static(b"foreign"),
        metadata: DatagramMetadata {
            peer: SocketAddress::local_ipv4(24),
            len: 7,
            original_len: 7,
            ..DatagramMetadata::empty()
        },
    };
    app_send(&produce, app, b"authorized");
    drop(produce);
    let ingress = PrefixedDatagramSocket::new(ingress, [prefix]);
    egress.relay(ingress, peer, None).await.unwrap();
    let mut bytes = [0; 32];
    let len = timeout(Duration::from_secs(3), upstream.recv(&mut bytes))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&bytes[..len], b"authorized");
    assert_eq!(
        upstream.try_recv(&mut bytes).unwrap_err().kind(),
        io::ErrorKind::WouldBlock
    );
}

#[cfg(target_os = "linux")]
#[test]
fn shared_receive_errors_distinguish_queued_feedback_from_a_broken_socket() {
    for code in [libc::EACCES, libc::EMSGSIZE, libc::ECONNREFUSED] {
        assert!(sys::is_datagram_receive_error(
            &io::Error::from_raw_os_error(code).into()
        ));
    }
    for code in [libc::EBADF, libc::ENOTSOCK, libc::EINVAL] {
        assert!(!sys::is_datagram_receive_error(
            &io::Error::from_raw_os_error(code).into()
        ));
    }
}

#[tokio::test]
async fn shared_reply_pressure_keeps_draining_and_scope_releases_port() {
    timeout(Duration::from_secs(8), async {
        let scope = Scope::new();
        let origin = UdpPacketSocket::bind(([127, 0, 0, 1], 0)).await.unwrap();
        let local: SocketAddr = origin.local_addr().unwrap().into();
        let hot = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let cold = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let hot_peer = hot.local_addr().unwrap();
        let cold_peer = cold.local_addr().unwrap();
        let hot_app = SocketAddress::from(([127, 0, 0, 1], 23));
        let cold_app = SocketAddress::from(([127, 0, 0, 1], 24));
        let (replies, mut rx) = mpsc::unbounded_channel();
        let app = App {
            pending: Arc::new(AtomicU16::new(hot_peer.port())),
            replies,
        };
        let egress = Arc::new(
            SharedPortEgress::new(
                origin,
                app.clone(),
                scope.clone_weak(),
                SharedPortEgressConfig::default(),
            )
            .unwrap(),
        );
        let (hot_tx, hot_task) = association(&egress, hot_peer, hot_app, app.clone());
        let (cold_tx, cold_task) = association(&egress, cold_peer, cold_app, app.clone());

        app_send(&hot_tx, hot_app, b"hot");
        app_send(&cold_tx, cold_app, b"");
        app_send(&cold_tx, cold_app, b"twelve bytes");
        let mut data = [0; 32];
        assert_eq!(hot.recv_from(&mut data).await.unwrap(), (3, local));
        assert_eq!(cold.recv_from(&mut data).await.unwrap(), (0, local));
        assert_eq!(cold.recv_from(&mut data).await.unwrap(), (12, local));

        for sequence in 0u32..256 {
            hot.send_to(&sequence.to_ne_bytes(), local).await.unwrap();
            cold.send_to(&sequence.to_ne_bytes(), local).await.unwrap();
            assert_eq!(
                rx.recv().await.unwrap(),
                (cold_app, cold_peer, sequence.to_ne_bytes().to_vec())
            );
        }
        app.pending.store(0, Ordering::Relaxed);
        hot.send_to(&[], local).await.unwrap();
        assert_eq!(rx.recv().await.unwrap(), (hot_app, hot_peer, vec![]));

        scope.cancel(Cause::Owner);
        assert_matches!(hot_task.await.unwrap(), Err(DatagramError::Closed));
        assert_matches!(cold_task.await.unwrap(), Err(DatagramError::Closed));
        assert!(!egress.is_live());
        UdpSocket::bind(local).await.unwrap();
    })
    .await
    .unwrap();
}

#[test]
fn scoped_registration_churn_and_filter_are_generation_safe() {
    let routes = Mutex::new(Routes::default());
    let app = SocketAddress::from(([127, 0, 0, 1], 23));
    let (tx, mut rx) = mpsc::unbounded_channel();
    let mut sender = App {
        pending: Arc::default(),
        replies: tx,
    };
    let v4: SocketAddr = "127.0.0.1:90".parse().unwrap();
    let mapped: SocketAddr = "[::ffff:127.0.0.1%5]:90".parse().unwrap();
    assert_eq!(scoped_peer(mapped, None), v4);
    let global: SocketAddr = "[2001:db8::1%5]:90".parse().unwrap();
    assert_eq!(
        scoped_peer(global, Some(9)),
        "[2001:db8::1]:90".parse::<SocketAddr>().unwrap()
    );
    let filter: Option<(SocketAddress, Box<ReplyFilter>)> =
        Some((app, Box::new(|meta| meta.len == 1)));
    let metadata = DatagramMetadata {
        len: 1,
        original_len: 1,
        ..DatagramMetadata::empty()
    };
    let unmatched = || {
        let (app, filter) = filter.as_ref()?;
        filter(&metadata).then_some(*app)
    };
    let first = Registration::new(&routes, v4, app, None);
    let second = Registration::new(&routes, v4, app, None);
    assert!(first.replaced.is_cancelled());
    let old = first.generation;
    drop(first);
    dispatch(&routes, unmatched, &mut sender, v4, Some(old), None, b"x");
    assert_matches!(rx.try_recv(), Err(mpsc::error::TryRecvError::Empty));

    for i in 1..128 {
        let zone = scoped_peer("[fe80::1]:90".parse().unwrap(), Some(i));
        assert_eq!(
            zone,
            scoped_peer(format!("[fe80::1%{i}]:90").parse().unwrap(), Some(i + 1))
        );
        assert_ne!(
            zone,
            scoped_peer("[fe80::1]:90".parse().unwrap(), Some(i + 1))
        );
        let registration = Registration::new(&routes, zone, app, None);
        dispatch(
            &routes,
            || None,
            &mut sender,
            zone,
            Some(registration.generation),
            None,
            b"x",
        );
        assert_eq!(rx.try_recv().unwrap(), (app, zone, b"x".to_vec()));
    }

    let guard = routes.lock();
    dispatch(&routes, unmatched, &mut sender, v4, None, None, b"x");
    drop(guard);
    assert_matches!(rx.try_recv(), Err(mpsc::error::TryRecvError::Empty));
    dispatch(&routes, unmatched, &mut sender, global, None, None, b"x");
    assert_eq!(rx.try_recv().unwrap(), (app, global, b"x".to_vec()));
    drop(second);
    dispatch(&routes, unmatched, &mut sender, global, None, None, b"x");
    assert_matches!(rx.try_recv(), Err(mpsc::error::TryRecvError::Empty));
}

#[derive(Debug)]
struct RejectSegmentation(App);

impl DatagramSender for RejectSegmentation {
    fn poll_send(
        &mut self,
        cx: &mut Context<'_>,
        packet: &SendDatagram<'_>,
    ) -> Poll<Result<(), DatagramError>> {
        if packet.segment_size().is_some() {
            return Poll::Ready(Err(DatagramError::SegmentationRejected(
                io::ErrorKind::InvalidInput.into(),
            )));
        }
        self.0.poll_send(cx, packet)
    }

    fn capabilities(&self) -> DatagramCapabilities {
        let mut caps = self.0.capabilities();
        caps.max_send_segments = 8;
        caps
    }
}

#[tokio::test]
async fn shared_segments_keep_empty_datagrams_and_short_tails() {
    let mut server = UdpPacketSocket::bind(([127, 0, 0, 1], 0)).await.unwrap();
    let origin = UdpPacketSocket::bind(([127, 0, 0, 1], 0)).await.unwrap();
    let peer = server.local_addr().unwrap();
    let app = SocketAddress::from(([127, 0, 0, 1], 2345));
    let (replies, mut rx) = mpsc::unbounded_channel();
    let sender = App {
        pending: Arc::default(),
        replies,
    };
    let metadata = DatagramMetadata {
        len: 7,
        original_len: 7,
        segment_size: NonZeroUsize::new(3),
        ..DatagramMetadata::empty()
    };
    send_to_origin(&origin.create_sender(), peer.into(), &metadata, b"abcdefg").unwrap();
    assert!(send_to_app(
        &mut RejectSegmentation(sender.clone()),
        app,
        peer.into(),
        metadata.segment_size,
        b"abcdefg"
    ));
    assert!(send_to_app(
        &mut sender.clone(),
        app,
        peer.into(),
        None,
        b""
    ));
    timeout(Duration::from_secs(3), async {
        let mut payload = [0; 64];
        let mut received = Vec::new();
        while received.len() < 3 {
            let metadata = server.recv(&mut payload).await.unwrap();
            received.extend(
                metadata
                    .segments(&payload[..metadata.len])
                    .map(<[u8]>::to_vec),
            );
        }
        assert_eq!(received, [b"abc".to_vec(), b"def".to_vec(), b"g".to_vec()]);
        for packet in [b"abc".as_slice(), b"def", b"g", b""] {
            assert_eq!(
                rx.recv().await.unwrap(),
                (app, peer.into(), packet.to_vec())
            );
        }
    })
    .await
    .unwrap();
}

#[cfg(target_vendor = "apple")]
#[tokio::test]
async fn darwin_connected_cap_and_primary_fallback_in_both_families() {
    use crate::UdpSocketFactory;
    use rama_net::socket::SocketOptions;

    timeout(Duration::from_secs(8), async {
        for wildcard in ["0.0.0.0:0", "[::]:0"] {
            let options = SocketOptions {
                reuse_address: Some(true),
                reuse_port: Some(true),
                only_v6: Some(true),
                ..SocketOptions::default_udp()
            };
            let config = UdpSocketConfig::new().with_socket_options(options);
            let origin = UdpSocketFactory::new(config.clone())
                .bind(wildcard)
                .await
                .unwrap();
            let bind = if wildcard.starts_with('[') {
                "[::1]:0"
            } else {
                "127.0.0.1:0"
            };
            let server = UdpSocket::bind(bind).await.unwrap();
            let peer = server.local_addr().unwrap();
            let (replies, mut rx) = mpsc::unbounded_channel();
            let sender = App {
                pending: Arc::default(),
                replies,
            };
            let (opener, mut readers) = connected::start(
                Some(connected::Config {
                    socket: config.clone(),
                    limit: NonZeroUsize::MIN,
                }),
                origin.shared_port_addr().unwrap(),
            );
            let opener = opener.unwrap();
            let mut readers = readers.take().unwrap();
            let routes = Mutex::new(Routes::default());
            let app = SocketAddress::from(([127, 0, 0, 1], 23));
            let registration = Registration::new(&routes, peer, app, None);
            let leg = opener
                .open(peer, &registration)
                .await
                .expect("same-port connected socket");
            assert!(opener.open(peer, &registration).await.is_none());
            let metadata = DatagramMetadata {
                len: 1,
                original_len: 1,
                ..DatagramMetadata::empty()
            };
            assert!(leg.send(peer, &metadata, b"x"));
            let (_, source) = server.recv_from(&mut [0; 1]).await.unwrap();
            assert_eq!(source.port(), origin.local_addr().unwrap().port);
            server.send_to(b"x", source).await.unwrap();
            let mut bytes = [0; 1];
            poll_fn(|cx| {
                let mut delivered = false;
                let progressed = readers.poll(cx, |peer, generation, stride, payload| {
                    dispatch(
                        &routes,
                        || None,
                        &mut sender.clone(),
                        peer,
                        Some(generation),
                        stride,
                        payload,
                    );
                    delivered = true;
                });
                if delivered {
                    Poll::Ready(())
                } else {
                    if progressed {
                        cx.waker().wake_by_ref();
                    }
                    Poll::Pending
                }
            })
            .await;
            assert_eq!(rx.recv().await.unwrap(), (app, peer, b"x".to_vec()));
            drop(leg);
            poll_fn(|cx| {
                readers.poll(cx, |_, _, _, _| panic!("unexpected reply"));
                Poll::Ready(())
            })
            .await;
            server.send_to(b"x", source).await.unwrap();
            let mut origin = origin;
            assert_eq!(origin.recv(&mut bytes).await.unwrap().peer, peer);
        }
    })
    .await
    .unwrap();
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn linux_sendmmsg_reports_only_the_accepted_prefix() {
    use crate::DatagramSenderExt as _;

    let mut receiver = UdpPacketSocket::bind(([127, 0, 0, 1], 0)).await.unwrap();
    let socket = UdpPacketSocket::bind(([127, 0, 0, 1], 0)).await.unwrap();
    let mut sender = socket.create_sender();
    let dest = receiver.local_addr().unwrap();
    // Port zero passes descriptor validation, but sendmmsg stops here in the kernel.
    let bad = SendDatagram::new(([127, 0, 0, 1], 0), b"bad");
    let packets = [
        SendDatagram::new(dest, b"one"),
        SendDatagram::new(dest, b""),
        bad,
        SendDatagram::new(dest, b"last"),
    ];
    assert_eq!(sender.send_batch(&packets).await.unwrap(), 2);
    assert_matches!(
        sender.send_batch(&packets[2..]).await,
        Err(DatagramError::Io(_))
    );
    assert_eq!(sender.send_batch(&packets[3..]).await.unwrap(), 1);
    let mut payload = [0; 8];
    timeout(Duration::from_secs(3), async {
        for expected in [b"one".as_slice(), b"", b"last"] {
            let metadata = receiver.recv(&mut payload).await.unwrap();
            assert_eq!(&payload[..metadata.len], expected);
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn immediate_send_works_before_the_readiness_cache_is_populated() {
    let source = UdpPacketSocket::bind(([127, 0, 0, 1], 0)).await.unwrap();
    let mut receiver = UdpPacketSocket::bind(([127, 0, 0, 1], 0)).await.unwrap();
    let sender = source.create_sender();
    let dest = receiver.local_addr().unwrap();
    sender.try_send(&SendDatagram::new(dest, b"")).unwrap();
    let metadata = timeout(Duration::from_secs(3), receiver.recv(&mut [0]))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(metadata.len, 0);
}

#[cfg(target_os = "linux")]
#[tokio::test]
#[ignore = "requires an echo peer across a veth pair (RAMA_SHARED_EGRESS_VETH_PEER)"]
async fn linux_veth_opaque_round_trip() {
    let peer: SocketAddr = match std::env::var("RAMA_SHARED_EGRESS_VETH_PEER") {
        Ok(value) => value
            .parse()
            .expect("expected a veth echo peer socket address"),
        Err(std::env::VarError::NotPresent) => return,
        Err(std::env::VarError::NotUnicode(_)) => panic!("expected a UTF-8 veth echo peer address"),
    };
    let origin = UdpPacketSocket::bind(([0, 0, 0, 0], 0)).await.unwrap();
    let app = SocketAddress::from(([127, 0, 0, 1], 23));
    let (replies, mut rx) = mpsc::unbounded_channel();
    let sender = App {
        pending: Arc::default(),
        replies,
    };
    let egress = Arc::new(
        SharedPortEgress::new(
            origin,
            sender.clone(),
            WeakScope::detached(),
            SharedPortEgressConfig::default(),
        )
        .unwrap(),
    );
    let (tx, task) = association(&egress, peer, app, sender);
    let packets: [&[u8]; 4] = [&[1; 1200], &[2; 1200], &[3; 17], &[]];
    for packet in packets {
        app_send(&tx, app, packet);
    }
    timeout(Duration::from_secs(3), async {
        for packet in packets {
            assert_eq!(rx.recv().await.unwrap(), (app, peer, packet.to_vec()));
        }
    })
    .await
    .unwrap();
    drop(tx);
    task.await.unwrap().unwrap();
}
