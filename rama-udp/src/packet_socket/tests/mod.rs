use std::assert_matches;
use std::{
    future::Future,
    io::IoSliceMut,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    num::NonZeroUsize,
    sync::atomic::{AtomicBool, Ordering},
    task::{Wake, Waker},
    time::Duration,
};

use super::*;
use crate::{DatagramSenderExt as _, DatagramSocketExt as _, EcnCodepoint};
use rama_net::socket::SocketOptions;

async fn bind_pair(ipv6: bool) -> (UdpPacketSocket, UdpPacketSocket) {
    let address: SocketAddr = if ipv6 {
        "[::1]:0".parse().unwrap()
    } else {
        "127.0.0.1:0".parse().unwrap()
    };
    let receiver = UdpPacketSocket::bind(address).await.unwrap();
    let sender = UdpPacketSocket::bind(address).await.unwrap();
    (receiver, sender)
}

#[tokio::test]
async fn native_discard_consumes_empty_and_truncated_entries_and_rearms_readiness() {
    tokio::time::timeout(Duration::from_secs(5), async {
        for ipv6 in [false, true] {
            let (mut receiver, source) = bind_pair(ipv6).await;
            let destination = receiver.local_addr().unwrap();
            let mut sender = source.create_sender();
            for payload in [b"".as_slice(), &[1; 1400]] {
                sender
                    .send(SendDatagram::new(destination, payload))
                    .await
                    .unwrap();
                let discarded =
                    std::future::poll_fn(|cx| receiver.poll_discard(cx, NonZeroUsize::MIN))
                        .await
                        .unwrap();
                assert_eq!(discarded, 1);
            }

            let mut discard = std::pin::pin!(std::future::poll_fn(|cx| {
                receiver.poll_discard(cx, NonZeroUsize::MIN)
            }));
            assert!(
                rama_core::futures::poll(discard.as_mut())
                    .await
                    .is_pending()
            );
            sender
                .send(SendDatagram::new(destination, b"next"))
                .await
                .unwrap();
            assert_eq!(discard.await.unwrap(), 1);
        }
    })
    .await
    .unwrap();
}

async fn loopback_batch(ipv6: bool) {
    let (mut receiver, sender_socket) = bind_pair(ipv6).await;
    let destination = receiver.local_addr().unwrap();
    let mut sender = sender_socket.create_sender();
    let packets = [
        SendDatagram::new(destination, b"first"),
        SendDatagram::new(destination, b"second"),
    ];
    assert_eq!(sender.send_batch(&packets).await.unwrap(), 2);

    let mut first = [0; 8];
    let mut second = [0; 8];
    let mut buffers = [IoSliceMut::new(&mut first), IoSliceMut::new(&mut second)];
    let mut metadata = [DatagramMetadata::empty(); 2];
    let received = receiver
        .recv_batch(&mut buffers, &mut metadata)
        .await
        .unwrap();
    assert!((1..=receiver.capabilities().max_receive_batch.min(2)).contains(&received));
    assert_eq!(&first[..metadata[0].len], b"first");
    if received == 2 {
        assert_eq!(&second[..metadata[1].len], b"second");
    } else {
        let metadata = receiver.recv(&mut second).await.unwrap();
        assert_eq!(&second[..metadata.len], b"second");
    }
}

#[tokio::test]
async fn ipv4_single_and_batch_loopback() {
    loopback_batch(false).await;
}

#[tokio::test]
async fn ipv6_single_and_batch_loopback() {
    loopback_batch(true).await;
}

#[tokio::test]
async fn factory_cache_preserves_bound_and_wildcard_receive_metadata() {
    for address in ["127.0.0.1:0", "[::1]:0", "0.0.0.0:0", "[::]:0"] {
        let mut receiver = UdpPacketSocket::bind(address).await.unwrap();
        let bound = receiver.primary.io.local_addr().unwrap();
        assert_eq!(
            receiver
                .primary
                .cached_bound_address
                .map(|receive| receive.bound.into_std()),
            Some(bound)
        );
        assert_ne!(bound.port(), 0);
        let sender_address = if bound.is_ipv6() {
            "[::1]:0"
        } else {
            "127.0.0.1:0"
        };
        let sender_socket = UdpPacketSocket::bind(sender_address).await.unwrap();
        let destination =
            SocketAddress::new(sender_socket.local_addr().unwrap().ip_addr(), bound.port());
        tokio::time::timeout(Duration::from_secs(5), async {
            sender_socket
                .create_sender()
                .send(SendDatagram::new(destination, b"cached"))
                .await
                .unwrap();
            let mut buffer = [0; 8];
            let metadata = receiver.recv(&mut buffer).await.unwrap();
            assert_eq!(&buffer[..metadata.len], b"cached");
            assert_eq!(metadata.local.port(), bound.port());
            if receiver.capabilities().receive_local_ip {
                assert_eq!(metadata.local, destination);
            } else {
                // Best-effort ancillary data can still provide an address even when the
                // platform does not advertise this capability for every address family.
                assert!(
                    metadata.local == destination
                        || metadata.local == receiver.local_addr().unwrap()
                );
            }
        })
        .await
        .unwrap();
    }
}

#[tokio::test]
async fn wrapped_socket_can_cache_a_stable_bind() {
    let underlying = UdpSocket::bind("0.0.0.0:0").await.unwrap();
    let bound = underlying.local_addr().unwrap();
    let mut wrapped = UdpPacketSocket::from_socket(underlying).unwrap();
    wrapped.cache_bound_address().unwrap();
    assert_eq!(
        wrapped
            .primary
            .cached_bound_address
            .map(|receive| receive.bound.into_std()),
        Some(bound)
    );

    let sender = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let destination = SocketAddr::from(([127, 0, 0, 1], bound.port()));
    sender.send_to(b"cached", destination).await.unwrap();
    let mut buffer = [0; 8];
    let metadata = wrapped.recv(&mut buffer).await.unwrap();
    assert_eq!(&buffer[..metadata.len], b"cached");
    assert_eq!(metadata.local.port(), bound.port());
    if wrapped.capabilities().receive_local_ip {
        assert_eq!(metadata.local, SocketAddress::from(destination));
    }
}

#[tokio::test]
async fn wrapped_socket_alias_updates_receive_address_fallback() {
    for wrap_tokio in [false, true] {
        let original = std::net::UdpSocket::bind("0.0.0.0:0").unwrap();
        let alias = original.try_clone().unwrap();
        let socket = if wrap_tokio {
            original.set_nonblocking(true).unwrap();
            UdpPacketSocket::from_socket(UdpSocket::from_std(original).unwrap()).unwrap()
        } else {
            crate::UdpSocketConfig::default()
                .wrap_std(original)
                .unwrap()
        };
        assert!(socket.primary.cached_bound_address.is_none());
        assert!(
            socket
                .primary
                .receive_bound_address()
                .unwrap()
                .ip()
                .is_unspecified()
        );
        let peer = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        alias.connect(peer.local_addr().unwrap()).unwrap();
        let changed = alias.local_addr().unwrap();
        assert!(changed.ip().is_loopback());
        assert_eq!(SocketAddr::from(socket.local_addr().unwrap()), changed);

        // Exercise the same fallback construction used when a receive supplies no dst_ip.
        // Kernels with destination ancillary data would otherwise hide a stale bound IP.
        let fallback = receive_metadata(
            socket.primary.receive_bound_address().unwrap(),
            &sys::RecvMeta::default(),
        );
        assert_eq!(fallback.local, SocketAddress::from(changed));
    }
}

/// A fresh socket supports ordinary sends even when it also supports segmentation.
/// Check the receive stride so coalescing cannot hide unexpected segmentation.
#[tokio::test]
async fn gso_probe_preserves_ordinary_datagrams() {
    let (mut receiver, sender_socket) = bind_pair(false).await;
    let destination = receiver.local_addr().unwrap();
    let payload = vec![0x5a; 2_000];
    sender_socket
        .create_sender()
        .send(SendDatagram::new(destination, &payload))
        .await
        .unwrap();

    let mut buffer = vec![0; payload.len()];
    let metadata = receiver.recv(&mut buffer).await.unwrap();
    assert_eq!(metadata.len, payload.len());
    assert_eq!(metadata.segment_size, None);
    assert!(!metadata.truncated);
    assert_eq!(buffer, payload);
}

#[cfg(any(unix, windows))]
#[tokio::test]
async fn exposes_detected_socket_capabilities_to_senders() {
    let (socket, _peer) = bind_pair(false).await;
    let capabilities = socket.capabilities();
    assert!(capabilities.receive_truncation);
    assert_eq!(socket.create_sender().capabilities(), capabilities);
}

#[test]
fn retries_only_would_block_errors() {
    assert!(is_would_block(&io::Error::from(io::ErrorKind::WouldBlock)));
    assert!(!is_would_block(&io::Error::from(io::ErrorKind::BrokenPipe)));
}

/// Only a refusal of the segmentation request itself may be reported as
/// [`DatagramError::SegmentationRejected`], which invites the caller to
/// retry without segmentation. An ordinary send failure must not be, or a
/// datagram that could never be delivered would be retried pointlessly.
///
/// Windows leans on this hardest: its backend drops the offload capability
/// after any failed segmented send, so this classification alone decides
/// whether the error is reported as a rejection.
#[cfg(any(target_os = "linux", target_os = "android", windows))]
#[test]
fn only_segmentation_refusals_are_reported_as_rejections() {
    let raw = |code| is_segmentation_rejection(&io::Error::from_raw_os_error(code));

    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        assert!(raw(libc::EIO));
        assert!(raw(libc::EINVAL));
        assert!(!raw(libc::EMSGSIZE));
        assert!(!raw(libc::ENETUNREACH));
        assert!(!raw(libc::ENOBUFS));
        assert!(!raw(libc::EPERM));
    }

    #[cfg(windows)]
    {
        use windows_sys::Win32::Networking::WinSock::{
            WSAEINVAL, WSAEMSGSIZE, WSAENETUNREACH, WSAENOBUFS, WSAENOPROTOOPT, WSAEOPNOTSUPP,
            WSAEWOULDBLOCK,
        };

        assert!(raw(WSAEINVAL));
        assert!(raw(WSAENOPROTOOPT));
        assert!(raw(WSAEOPNOTSUPP));
        assert!(!raw(WSAEMSGSIZE));
        assert!(!raw(WSAENETUNREACH));
        assert!(!raw(WSAENOBUFS));
        assert!(!raw(WSAEWOULDBLOCK));
    }

    // A synthetic error carries no native code and is never a rejection.
    assert!(!is_segmentation_rejection(&io::Error::other("x")));
}

/// The retry timer is allocated only once the state is reached, holds attempts back for
/// its delay, and is reused when armed again.
#[tokio::test(start_paused = true)]
async fn the_closed_retry_waits_its_delay_and_reuses_its_timer() {
    let mut cx = Context::from_waker(Waker::noop());
    let mut retry = ClosedRetry::default();
    assert!(retry.poll_elapsed(&mut cx).is_ready());
    assert_matches!(
        retry,
        ClosedRetry::Unused,
        "nothing is allocated before it is armed"
    );

    retry.arm();
    let ClosedRetry::Armed(sleep) = &retry else {
        panic!("armed: {retry:?}");
    };
    let timer = std::ptr::from_ref::<Sleep>(sleep);
    assert!(retry.poll_elapsed(&mut cx).is_pending());
    tokio::time::advance(Duration::from_micros(999)).await;
    assert!(retry.poll_elapsed(&mut cx).is_pending());
    tokio::time::advance(Duration::from_micros(1)).await;
    assert!(retry.poll_elapsed(&mut cx).is_ready());
    assert!(
        retry.poll_elapsed(&mut cx).is_ready(),
        "an elapsed timer stays out of the way"
    );

    retry.arm();
    let ClosedRetry::Armed(sleep) = &retry else {
        panic!("armed again: {retry:?}");
    };
    assert_eq!(
        std::ptr::from_ref::<Sleep>(sleep),
        timer,
        "the timer is reused"
    );
    assert!(retry.poll_elapsed(&mut cx).is_pending());
}

#[tokio::test]
async fn zero_length_truncation_and_following_packet() {
    let (mut receiver, sender_socket) = bind_pair(false).await;
    let destination = receiver.local_addr().unwrap();
    let mut sender = sender_socket.create_sender();
    sender
        .send(SendDatagram::new(destination, b""))
        .await
        .unwrap();
    sender
        .send(SendDatagram::new(destination, b"oversize"))
        .await
        .unwrap();
    sender
        .send(SendDatagram::new(destination, b"ok"))
        .await
        .unwrap();

    let mut buffer = [0; 16];
    let zero = receiver.recv(&mut buffer).await.unwrap();
    assert_eq!(zero.len, 0);
    assert_eq!(zero.segment_size, None);
    assert!(!zero.truncated);

    let mut small = [0; 2];
    let truncated = receiver.recv(&mut small).await.unwrap();
    assert_eq!(&small, b"ov");
    assert!(truncated.truncated);
    assert_eq!(truncated.segment_size, None);
    if cfg!(any(target_os = "linux", target_os = "android")) {
        assert_eq!(truncated.original_len, 8);
    }

    let following = receiver.recv(&mut small).await.unwrap();
    assert_eq!(&small[..following.len], b"ok");
    assert!(!following.truncated);
}

#[test]
fn ordinary_truncation_is_not_coalescing() {
    let truncated = sys::RecvMeta {
        len: 2,
        original_len: 8,
        stride: 8,
        truncated: true,
        ..sys::RecvMeta::default()
    };
    assert_eq!(truncated.segment_size(), None);

    let coalesced = sys::RecvMeta {
        len: 8,
        original_len: 8,
        stride: 3,
        ..sys::RecvMeta::default()
    };
    assert_eq!(coalesced.segment_size(), NonZeroUsize::new(3));
}

#[tokio::test]
async fn cancellation_does_not_consume_a_packet() {
    let (mut receiver, sender_socket) = bind_pair(false).await;
    let destination = receiver.local_addr().unwrap();
    let mut buffer = [0; 8];
    {
        let mut future = std::pin::pin!(receiver.recv(&mut buffer));
        assert_matches!(
            future
                .as_mut()
                .poll(&mut Context::from_waker(std::task::Waker::noop())),
            Poll::Pending,
        );
    }

    let mut sender = sender_socket.create_sender();
    sender
        .send(SendDatagram::new(destination, b"after"))
        .await
        .unwrap();
    let metadata = receiver.recv(&mut buffer).await.unwrap();
    assert_eq!(&buffer[..metadata.len], b"after");
}

#[derive(Default)]
struct SendWake {
    woken: AtomicBool,
    notification: tokio::sync::Notify,
}

impl Wake for SendWake {
    fn wake(self: Arc<Self>) {
        self.wake_by_ref();
    }

    fn wake_by_ref(self: &Arc<Self>) {
        self.woken.store(true, Ordering::Relaxed);
        self.notification.notify_one();
    }
}

#[tokio::test(flavor = "current_thread")]
async fn pending_senders_wake_independently_after_other_senders_are_dropped() {
    // Register synchronously, then poll every sender before the reactor can publish readiness.
    let mut receiver = UdpPacketSocket::from_std(
        std::net::UdpSocket::bind("127.0.0.1:0").unwrap(),
        sys::SocketSetup::default(),
    )
    .unwrap();
    let socket = UdpPacketSocket::from_std(
        std::net::UdpSocket::bind("127.0.0.1:0").unwrap(),
        sys::SocketSetup::default(),
    )
    .unwrap();
    let destination = receiver.local_addr().unwrap();
    let mut senders: Vec<_> = (0_u8..32)
        .map(|payload| {
            (
                payload,
                Some(socket.create_sender()),
                Arc::new(SendWake::default()),
            )
        })
        .collect();

    for (_, sender, wake) in &mut senders {
        let sender = sender.as_mut().unwrap();
        assert!(sender.primary.writable.is_none());
        let waker = Waker::from(wake.clone());
        assert!(
            sender
                .primary
                .poll_transmit(&mut Context::from_waker(&waker), |_| Err::<(), _>(
                    io::ErrorKind::WouldBlock.into()
                ),)
                .is_pending()
        );
        assert!(sender.primary.writable.is_some());
    }
    for (payload, sender, _) in &mut senders {
        if *payload % 3 == 0 {
            *sender = None;
        }
    }

    tokio::time::timeout(Duration::from_secs(5), async {
        for (payload, sender, wake) in &mut senders {
            let Some(sender) = sender else {
                continue;
            };
            // The notification must come from this handle's registered waker.
            wake.notification.notified().await;
            sender
                .send(SendDatagram::new(destination, &[*payload]))
                .await
                .unwrap();
            let mut buffer = [0; 1];
            let metadata = receiver.recv(&mut buffer).await.unwrap();
            assert_eq!(metadata.len, 1);
            assert_eq!(buffer, [*payload]);
        }
    })
    .await
    .unwrap();
}

#[tokio::test(flavor = "current_thread")]
async fn cancelled_pending_send_uses_replacement_payload_and_waker() {
    let mut receiver = UdpPacketSocket::from_std(
        std::net::UdpSocket::bind("127.0.0.1:0").unwrap(),
        sys::SocketSetup::default(),
    )
    .unwrap();
    let socket = UdpPacketSocket::from_std(
        std::net::UdpSocket::bind("127.0.0.1:0").unwrap(),
        sys::SocketSetup::default(),
    )
    .unwrap();
    let destination = receiver.local_addr().unwrap();
    let mut sender = socket.create_sender();
    let cancelled_wake = Arc::new(SendWake::default());
    let replacement_wake = Arc::new(SendWake::default());
    {
        let waker = Waker::from(cancelled_wake.clone());
        let mut cancelled = std::pin::pin!(std::future::poll_fn(|cx| {
            sender
                .primary
                .poll_transmit(cx, |_| Err::<(), _>(io::ErrorKind::WouldBlock.into()))
        }));
        assert!(
            cancelled
                .as_mut()
                .poll(&mut Context::from_waker(&waker))
                .is_pending()
        );
    }

    // Moving the handle must preserve the pinned registration, and repolling must update it.
    let mut sender = sender;
    {
        let waker = Waker::from(replacement_wake.clone());
        let mut replacement =
            std::pin::pin!(sender.send(SendDatagram::new(destination, b"replacement")));
        assert!(
            replacement
                .as_mut()
                .poll(&mut Context::from_waker(&waker))
                .is_pending()
        );
        tokio::time::timeout(Duration::from_secs(5), async {
            replacement_wake.notification.notified().await;
            assert!(!cancelled_wake.woken.load(Ordering::Relaxed));
            replacement.await.unwrap();
        })
        .await
        .unwrap();
    }

    tokio::time::timeout(Duration::from_secs(5), async {
        // A subsequent send exercises resetting the completed reusable future too.
        sender
            .send(SendDatagram::new(destination, b"following"))
            .await
            .unwrap();
        for expected in [b"replacement".as_slice(), b"following".as_slice()] {
            let mut buffer = [0; 16];
            let metadata = receiver.recv(&mut buffer).await.unwrap();
            assert_eq!(&buffer[..metadata.len], expected);
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn writable_send_does_not_create_a_waiter() {
    let (mut receiver, source) = bind_pair(false).await;
    let mut sender = source.create_sender();
    let destination = receiver.local_addr().unwrap();
    sender
        .send(SendDatagram::new(destination, b"ready"))
        .await
        .unwrap();
    assert!(sender.primary.writable.is_none());
    let mut buffer = [0; 5];
    assert_eq!(receiver.recv(&mut buffer).await.unwrap().len, buffer.len());
    assert_eq!(&buffer, b"ready");
}

async fn roundtrip_ancillary_metadata(ipv6: bool) {
    let (mut receiver, sender_socket) = bind_pair(ipv6).await;
    let receive_capabilities = receiver.capabilities();
    let destination = receiver.local_addr().unwrap();
    let mut sender = sender_socket.create_sender();
    let send_capabilities = sender.capabilities();
    let mut datagram = SendDatagram::new(destination, b"ecn");
    if send_capabilities.send_ecn {
        datagram.set_ecn(EcnCodepoint::Ect0);
    }
    if send_capabilities.send_source_ip {
        datagram.set_source_ip(if ipv6 {
            IpAddr::V6(std::net::Ipv6Addr::LOCALHOST)
        } else {
            IpAddr::V4(Ipv4Addr::LOCALHOST)
        });
    }
    sender.send(datagram).await.unwrap();

    let mut buffer = [0; 8];
    let metadata = receiver.recv(&mut buffer).await.unwrap();
    if send_capabilities.send_ecn && receive_capabilities.receive_ecn {
        assert_eq!(metadata.ecn, Some(EcnCodepoint::Ect0));
    }
    if receive_capabilities.receive_local_ip {
        assert_eq!(metadata.local, destination);
    }
    if receive_capabilities.receive_interface {
        assert!(metadata.interface_index.is_some());
    }
    assert_eq!(metadata.peer.ip_addr(), destination.ip_addr());
}

#[tokio::test]
async fn roundtrips_ecn_and_destination_metadata_when_supported() {
    roundtrip_ancillary_metadata(false).await;
    roundtrip_ancillary_metadata(true).await;
}

#[tokio::test]
async fn dual_stack_reports_ipv4_traffic_canonically() {
    let mut options = SocketOptions::default_udp();
    options.only_v6 = Some(false);
    let config = crate::UdpSocketConfig::new().with_socket_options(options);
    let factory = crate::UdpSocketFactory::new(config);
    let mut receiver = factory.bind("[::]:0").await.unwrap();
    let sender_socket = UdpPacketSocket::bind("127.0.0.1:0").await.unwrap();
    let destination = SocketAddress::new(
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        receiver.local_addr().unwrap().port(),
    );
    let capabilities = receiver.capabilities();
    let mut sender = sender_socket.create_sender();
    sender
        .send(SendDatagram::new(destination, b"mapped"))
        .await
        .unwrap();

    let mut buffer = [0; 16];
    let metadata = receiver.recv(&mut buffer).await.unwrap();
    assert_eq!(metadata.peer, sender_socket.local_addr().unwrap());
    if capabilities.receive_local_ip {
        assert_eq!(metadata.local, destination);
    }

    let mut reply_sender = receiver.create_sender();
    reply_sender
        .send(SendDatagram::new(metadata.peer, b"reply"))
        .await
        .unwrap();
    let mut sender_socket = sender_socket;
    let reply = sender_socket.recv(&mut buffer).await.unwrap();
    assert_eq!(&buffer[..reply.len], b"reply");
}

#[cfg(any(target_os = "linux", target_os = "android", windows))]
#[tokio::test]
async fn segmented_loopback_preserves_each_datagram_boundary() {
    let (mut receiver, sender_socket) = bind_pair(false).await;
    let destination = receiver.local_addr().unwrap();
    let mut sender = sender_socket.create_sender();
    if sender.capabilities().max_send_segments == 1 {
        return;
    }

    let expected = [vec![b'a'; 128], vec![b'b'; 128], vec![b'c'; 64]];
    let payload = expected.concat();
    let datagram =
        SendDatagram::new(destination, &payload).with_segment_size(NonZeroUsize::new(128).unwrap());
    if let Err(error) = sender.send(datagram).await {
        assert_matches!(error, DatagramError::Io(_));
        assert_eq!(sender.capabilities().max_send_segments, 1);
        return;
    }

    let mut segments = Vec::new();
    while segments.len() < 3 {
        let mut buffer = vec![0; payload.len()];
        let metadata = receiver.recv(&mut buffer).await.unwrap();
        assert!(!metadata.truncated);
        if let Some(size) = metadata.segment_size {
            let chunks: Vec<_> = buffer[..metadata.len].chunks(size.get()).collect();
            assert!(chunks.iter().all(|chunk| !chunk.is_empty()));
            assert!(
                chunks
                    .iter()
                    .take(chunks.len().saturating_sub(1))
                    .all(|chunk| chunk.len() == size.get())
            );
            segments.extend(chunks.into_iter().map(<[u8]>::to_vec));
        } else {
            segments.push(buffer[..metadata.len].to_vec());
        }
    }
    assert_eq!(segments, expected);
}

#[cfg(target_vendor = "apple")]
mod apple;

#[cfg(any(target_os = "linux", target_os = "android"))]
mod linux;

#[test]
fn receive_metadata_preserves_packet_info_and_original_destination() {
    let bound = "[::]:443".parse().unwrap();
    let original = "[fe80::1%3]:443".parse().unwrap();
    let raw = sys::RecvMeta {
        addr: "[fe80::1]:5000".parse().unwrap(),
        dst_ip: Some("fe80::1".parse().unwrap()),
        interface_index: Some(4),
        original_destination: Some(original),
        ..Default::default()
    };
    let metadata = receive_metadata(bound, &raw);
    assert_eq!(
        metadata.local,
        "[fe80::1%4]:443".parse::<SocketAddress>().unwrap()
    );
    assert_eq!(
        metadata.peer,
        "[fe80::1%4]:5000".parse::<SocketAddress>().unwrap()
    );
    assert_eq!(metadata.original_destination, Some(original.into()));
    assert_eq!(metadata.interface_index, Some(4));

    let unzoned = sys::RecvMeta {
        original_destination: Some("[fe80::2]:443".parse().unwrap()),
        ..raw
    };
    let expected = "[fe80::2%4]:443".parse::<SocketAddress>().unwrap();
    assert_eq!(
        receive_metadata(bound, &unzoned).original_destination,
        Some(expected)
    );

    let mut bound: SocketAddrV6 = "[fe80::1%5]:443".parse().unwrap();
    bound.set_flowinfo(7);
    let no_pktinfo_index = sys::RecvMeta {
        interface_index: None,
        ..raw
    };
    let metadata = receive_metadata(bound.into(), &no_pktinfo_index);
    assert!(metadata.local.eq_exact(&"[fe80::1%5]:443".parse().unwrap()));
    assert_eq!(
        metadata.peer,
        "[fe80::1]:5000".parse::<SocketAddress>().unwrap()
    );
}

#[test]
fn transmit_preparation_applies_the_bound_interface_and_checks_it() {
    let scoped: SocketAddr = "[fe80::1%3]:5000".parse().unwrap();
    let packet = SendDatagram::new("[fe80::1]:5000".parse::<SocketAddress>().unwrap(), b"test");
    let caps = DatagramCapabilities::portable();
    let error = PacketSender::prepare_transmit(&packet, packet.destination(), true, 0, None, &caps)
        .unwrap_err();
    assert_matches!(error, DatagramError::Io(error) if error.kind() == io::ErrorKind::InvalidInput);
    let (transmit, resolved) =
        PacketSender::prepare_transmit(&packet, packet.destination(), true, 3, None, &caps)
            .unwrap();
    assert_eq!(transmit.destination, scoped);
    assert!(resolved.eq_exact(&SocketAddress::from_std(scoped)));
    let explicit = "[fe80::1%4]:5000".parse::<SocketAddress>().unwrap();
    let (transmit, _) =
        PacketSender::prepare_transmit(&packet, explicit, true, 3, None, &caps).unwrap();
    assert_eq!(transmit.destination, explicit.into_std());
}

#[cfg(target_vendor = "apple")]
#[tokio::test]
async fn empty_receive_slot_does_not_invent_packets_on_stale_readiness() {
    let (mut receiver, socket) = bind_pair(false).await;
    let destination = receiver.local_addr().unwrap();
    let mut sender = socket.create_sender();
    for data in [b"".as_slice(), b"x", b"oversize", b""] {
        sender
            .send(SendDatagram::new(destination, data))
            .await
            .unwrap();
        let meta = receiver.recv(&mut []).await.unwrap();
        assert_eq!(meta.len, 0);
        assert_eq!(meta.truncated, !data.is_empty());
        assert_eq!(meta.peer, socket.local_addr().unwrap());
        let mut cx = Context::from_waker(Waker::noop());
        assert!(
            receiver
                .poll_recv(
                    &mut cx,
                    &mut [IoSliceMut::new(&mut [])],
                    &mut [DatagramMetadata::empty()]
                )
                .is_pending()
        );
    }
}
