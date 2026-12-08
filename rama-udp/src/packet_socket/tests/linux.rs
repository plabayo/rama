use super::*;
use std::os::fd::AsRawFd as _;

#[cfg(target_os = "linux")]
#[tokio::test]
async fn wrapped_connected_socket_sends_to_the_explicit_peer_after_reconnect() {
    let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let retained = socket.try_clone().unwrap();
    let first = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let second = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    second.set_nonblocking(true).unwrap();
    let destination = first.local_addr().unwrap();
    socket.connect(destination).unwrap();
    let socket = crate::UdpSocketConfig::new().wrap_std(socket).unwrap();
    retained.connect(second.local_addr().unwrap()).unwrap();

    let mut sender = socket.create_sender();
    let packet = |payload| SendDatagram::new(destination, payload);
    sender.send(packet(b"plain")).await.unwrap();
    let batch = [packet(b"one"), packet(b"two")];
    assert_eq!(sender.send_batch(&batch).await.unwrap(), batch.len());

    let mut buffer = [0; 8];
    assert_matches!(second.recv_from(&mut buffer), Err(err) if err.kind() == io::ErrorKind::WouldBlock);
    tokio::time::timeout(Duration::from_secs(3), async {
        for expected in [b"plain".as_slice(), b"one", b"two"] {
            let len = first.recv(&mut buffer).await.unwrap();
            assert_eq!(&buffer[..len], expected);
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn wrapping_preserves_the_callers_default_gso_and_plain_rama_sends() {
    let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let retained = socket.try_clone().unwrap();
    let receiver = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let destination = receiver.local_addr().unwrap();
    let segment = 100;
    sys::set_socket_option(&socket, libc::SOL_UDP, libc::UDP_SEGMENT, segment).unwrap();
    let socket = crate::UdpSocketConfig::new().wrap_std(socket).unwrap();
    let payload = [0xa5; 250];
    let mut sender = socket.create_sender();
    sender
        .send(SendDatagram::new(destination, &payload))
        .await
        .unwrap();
    let mut buffer = [0; 250];
    tokio::time::timeout(Duration::from_secs(3), async {
        assert_eq!(receiver.recv(&mut buffer).await.unwrap(), payload.len());
        assert_eq!(buffer, payload);
        retained.send_to(&payload, destination).unwrap();
        for len in [100, 100, 50] {
            assert_eq!(receiver.recv(&mut buffer).await.unwrap(), len);
        }
    })
    .await
    .unwrap();
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn batch_descriptor_errors_leave_the_suffix_unsent() {
    tokio::time::timeout(Duration::from_secs(3), async {
        let (mut receiver, source) = bind_pair(false).await;
        let destination = receiver.local_addr().unwrap();
        let mut sender = source.create_sender();
        let prefix = SendDatagram::new(destination, b"prefix");
        let invalid = prefix.with_source_port(destination.port());
        let suffix = SendDatagram::new(destination, b"suffix");

        assert_eq!(
            sender.send_batch(&[prefix, invalid, suffix]).await.unwrap(),
            1
        );
        assert_matches!(
            sender.send_batch(&[invalid, suffix]).await,
            Err(DatagramError::Unsupported(
                crate::DatagramFeature::SendSourcePort
            ))
        );

        let overridden = SendDatagram::new(SocketAddress::local_ipv4(0), b"override");
        assert_eq!(
            sender
                .try_send_batch_to(&[overridden, invalid], destination.into())
                .unwrap(),
            1
        );
        let mut buffer = [0; 8];
        for expected in [b"prefix".as_slice(), b"override"] {
            let metadata = receiver.recv(&mut buffer).await.unwrap();
            assert_eq!(&buffer[..metadata.len], expected);
        }
    })
    .await
    .unwrap();
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn wrapping_with_gro_disabled_clears_the_option_and_reports_one_segment() {
    let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    sys::set_socket_option(&socket, libc::SOL_UDP, libc::UDP_GRO, 1).unwrap();

    let receiver = crate::UdpSocketConfig::new()
        .with_receive_gro(false)
        .wrap_std(socket)
        .unwrap();
    assert_eq!(receiver.capabilities().max_receive_segments, 1);
    assert_eq!(
        sys::get_socket_option(&*receiver.socket_ref(), libc::SOL_UDP, libc::UDP_GRO).unwrap(),
        0
    );
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn native_discard_respects_the_batch_limit_on_a_ready_socket() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let (mut receiver, source) = bind_pair(false).await;
        let destination = receiver.local_addr().unwrap();
        let mut sender = source.create_sender();
        for _ in 0..39 {
            sender
                .send(SendDatagram::new(destination, b"packet"))
                .await
                .unwrap();
        }
        let limit = NonZeroUsize::new(32).unwrap();
        for expected in [32, 7] {
            let count = std::future::poll_fn(|cx| receiver.poll_discard(cx, limit))
                .await
                .unwrap();
            assert_eq!(count, expected);
        }
    })
    .await
    .unwrap();
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn native_discard_counts_gro_groups_as_one_receive_entry() {
    tokio::time::timeout(Duration::from_secs(5), async {
        for ipv6 in [false, true] {
            let (mut receiver, source) = bind_pair(ipv6).await;
            let destination = receiver.local_addr().unwrap();
            let mut sender = source.create_sender();
            let payload = [0; 3600];
            let grouped = SendDatagram::new(destination, &payload)
                .with_segment_size(NonZeroUsize::new(1200).unwrap());
            sender.send(grouped).await.unwrap();
            let meta = receiver.recv(&mut [0; 3600]).await.unwrap();
            assert_eq!(meta.segment_count(), 3);

            sender.send(grouped).await.unwrap();
            assert_eq!(
                std::future::poll_fn(|cx| receiver.poll_discard(cx, NonZeroUsize::MIN))
                    .await
                    .unwrap(),
                1
            );
            sender
                .send(SendDatagram::new(destination, b"next"))
                .await
                .unwrap();
            assert_eq!(receiver.recv(&mut [0; 4]).await.unwrap().len, 4);

            sys::set_socket_option(&**receiver.primary.io, libc::SOL_UDP, libc::UDP_GRO, 0)
                .unwrap();
            sender.send(grouped).await.unwrap();
            for _ in 0..3 {
                assert_eq!(
                    std::future::poll_fn(|cx| receiver.poll_discard(cx, NonZeroUsize::MIN))
                        .await
                        .unwrap(),
                    1,
                );
            }
        }
    })
    .await
    .unwrap();
}

/// A socket Tokio holds write-closed after an ICMP error, with a full send buffer, tries
/// again once per retry delay instead of on every poll. The full buffer is simulated: no
/// unprivileged loopback setup keeps a UDP send buffer full.
#[tokio::test(start_paused = true)]
async fn a_write_closed_socket_with_a_full_buffer_retries_on_a_timer() {
    let closed: SocketAddr = std::net::UdpSocket::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap();
    let socket = crate::UdpSocketConfig::default().connect(closed).unwrap();
    let mut sender = socket.create_sender();
    sender
        .send(SendDatagram::new(closed, b"void"))
        .await
        .unwrap();
    let mut poll = libc::pollfd {
        fd: socket.socket_ref().as_raw_fd(),
        events: 0,
        revents: 0,
    };
    // SAFETY: `poll(2)` reads and writes the one live `pollfd` it is given.
    let ready = unsafe { libc::poll(&raw mut poll, 1, 5_000) };
    assert_eq!(ready, 1, "the ICMP error");
    let mut observed = false;
    for _ in 0..10_000 {
        let ready = socket.primary.io.ready(Interest::WRITABLE).await.unwrap();
        if ready.is_write_closed() {
            observed = true;
            break;
        }
        tokio::task::yield_now().await;
    }
    assert!(observed, "Tokio reports the errored socket write-closed");

    let attempts = std::cell::Cell::new(0);
    let full = |_: &sys::PairedSocket| {
        attempts.set(attempts.get() + 1);
        Err::<(), _>(io::ErrorKind::WouldBlock.into())
    };
    let mut cx = Context::from_waker(Waker::noop());
    let primary = &mut sender.primary;
    assert!(primary.poll_transmit(&mut cx, full).is_pending());
    assert_eq!(
        attempts.get(),
        2,
        "optimistic attempt and readiness recheck"
    );
    assert!(primary.poll_transmit(&mut cx, full).is_pending());
    assert_eq!(attempts.get(), 2, "no attempt before the delay");
    tokio::time::advance(ClosedRetry::DELAY).await;
    assert!(primary.poll_transmit(&mut cx, full).is_pending());
    assert_eq!(attempts.get(), 3);
    tokio::time::advance(ClosedRetry::DELAY).await;
    assert_matches!(
        primary.poll_transmit(&mut cx, |_| Ok(())),
        Poll::Ready(Ok(()))
    );
}

/// The transparent-proxy option is requested with a numeric constant this
/// crate defines itself rather than one `libc` exposes, so only a running
/// kernel can confirm it is the right one. Enabling it has to be accepted,
/// reported as a capability, and deliver the address the datagram was
/// actually addressed to.
#[tokio::test]
async fn original_destination_metadata_arrives_from_the_kernel() {
    for address in ["127.0.0.1:0", "[::1]:0"] {
        let config = crate::UdpSocketConfig::new().with_receive_original_destination(true);
        let mut receiver = crate::UdpSocketFactory::new(config)
            .bind(address)
            .await
            .unwrap();
        assert!(
            receiver.capabilities().receive_original_destination,
            "the kernel accepted the option for {address}"
        );

        let destination = receiver.local_addr().unwrap();
        let sender_socket = UdpPacketSocket::bind(address).await.unwrap();
        let mut sender = sender_socket.create_sender();
        sender
            .send(SendDatagram::new(destination, b"origdst"))
            .await
            .unwrap();

        let mut buffer = [0; 8];
        let metadata = receiver.recv(&mut buffer).await.unwrap();
        assert_eq!(&buffer[..metadata.len], b"origdst", "{address}");
        assert_eq!(
            metadata.original_destination,
            Some(destination),
            "{address}"
        );
    }
}

/// Linux turns on `SO_TIMESTAMPNS` for every packet socket, so each receive
/// carries a kernel receive time on the Unix-epoch timeline. A control
/// message decoded on the wrong timeline, or with its seconds and
/// nanoseconds swapped, lands far outside the interval around the send.
#[tokio::test]
async fn a_kernel_receive_timestamp_accompanies_each_datagram() {
    let (mut receiver, sender_socket) = bind_pair(false).await;
    assert!(receiver.capabilities().receive_timestamp);

    let epoch = std::time::UNIX_EPOCH;
    let before = std::time::SystemTime::now().duration_since(epoch).unwrap();
    let destination = receiver.local_addr().unwrap();
    let mut sender = sender_socket.create_sender();
    sender
        .send(SendDatagram::new(destination, b"stamped"))
        .await
        .unwrap();

    let mut buffer = [0; 8];
    let metadata = receiver.recv(&mut buffer).await.unwrap();
    let after = std::time::SystemTime::now().duration_since(epoch).unwrap();

    let Some(ReceiveTimestamp::UnixEpoch(stamp)) = metadata.timestamp else {
        panic!(
            "a Linux receive reports a Unix-epoch timestamp, got {:?}",
            metadata.timestamp
        );
    };
    assert!(
        (before..=after).contains(&stamp),
        "{stamp:?} is outside {before:?}..={after:?}"
    );
}

#[tokio::test]
async fn gro_receives_preserve_ecn_and_timestamps() {
    const SEGMENT_SIZE: usize = 128;
    const PAYLOAD_LEN: usize = 3 * SEGMENT_SIZE;

    tokio::time::timeout(Duration::from_secs(5), async {
        for ipv6 in [false, true] {
            let (mut receiver, source) = bind_pair(ipv6).await;
            let destination = receiver.local_addr().unwrap();
            let peer = source.local_addr().unwrap();
            let mut sender = source.create_sender();
            let segment_size = NonZeroUsize::new(SEGMENT_SIZE).unwrap();
            let payload = [0xab; PAYLOAD_LEN];
            let datagram = SendDatagram::new(destination, &payload)
                .with_segment_size(segment_size)
                .with_ecn(EcnCodepoint::Ect0);

            for count in [1, 2] {
                sender.send(datagram).await.unwrap();
                let mut bytes = [[0; PAYLOAD_LEN]; 2];
                let mut buffers = bytes.each_mut().map(|bytes| IoSliceMut::new(bytes));
                let mut metadata = [DatagramMetadata::empty(); 2];
                let received = receiver
                    .recv_batch(&mut buffers[..count], &mut metadata[..count])
                    .await
                    .unwrap();
                assert_eq!(received, 1);
                let meta = metadata[0];
                assert!(!meta.truncated);
                assert_eq!(meta.segment_size, Some(segment_size));
                assert_eq!(meta.ecn, Some(EcnCodepoint::Ect0));
                assert!(matches!(
                    meta.timestamp,
                    Some(ReceiveTimestamp::UnixEpoch(_))
                ));
                assert_eq!(meta.local, destination);
                assert!(meta.interface_index.is_some());
                assert_eq!(meta.peer, peer);
                assert_eq!(&bytes[0][..meta.len], &payload);
            }
        }
    })
    .await
    .unwrap();
}

/// Linux is the platform whose offload and path-MTU controls Rama actually
/// turns on, and each one reaches callers only through this snapshot. A
/// kernel that quietly refuses one degrades every segmented send or
/// coalesced receive to the portable fallback, and nothing else in the
/// suite would notice: the loopback tests pass either way.
#[tokio::test]
async fn the_offload_capabilities_linux_enables_are_all_reported() {
    let socket = UdpPacketSocket::bind("127.0.0.1:0").await.unwrap();
    let capabilities = socket.capabilities();

    assert!(
        capabilities.max_send_segments > 1,
        "UDP_SEGMENT has been available since kernel 4.18, got {}",
        capabilities.max_send_segments
    );
    assert!(
        capabilities.max_receive_segments > 1,
        "UDP_GRO has been available since kernel 5.0, got {}",
        capabilities.max_receive_segments
    );
    assert!(
        !capabilities.may_fragment,
        "IP_MTU_DISCOVER forbids fragmenting an outgoing datagram on Linux"
    );
    assert!(capabilities.receive_ecn, "IP_RECVTOS");
    assert!(capabilities.receive_local_ip, "IP_PKTINFO");
    assert!(capabilities.receive_interface, "IP_PKTINFO");
    assert!(capabilities.receive_timestamp, "SO_TIMESTAMPNS");
}
