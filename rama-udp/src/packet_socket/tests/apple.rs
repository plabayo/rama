use super::*;
use std::os::fd::AsRawFd as _;

use rama_net::socket::core::SockRef;

#[tokio::test]
async fn native_discard_on_connected_darwin_udp() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let source = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let connected = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        source
            .connect(connected.local_addr().unwrap())
            .await
            .unwrap();
        connected
            .connect(source.local_addr().unwrap())
            .await
            .unwrap();
        let mut socket = crate::UdpSocketConfig::default()
            .wrap_tokio(connected)
            .unwrap();
        source.send(&[4; 1200]).await.unwrap();
        assert_eq!(
            std::future::poll_fn(|cx| socket.poll_discard(cx, NonZeroUsize::MIN))
                .await
                .unwrap(),
            1
        );
        let mut discard = std::pin::pin!(std::future::poll_fn(|cx| {
            socket.poll_discard(cx, NonZeroUsize::MIN)
        }));
        assert!(
            rama_core::futures::poll(discard.as_mut())
                .await
                .is_pending()
        );
        source.send(&[]).await.unwrap();
        assert_eq!(discard.await.unwrap(), 1);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn dual_stack_receive_rotates_between_ready_families() {
    let mut options = SocketOptions::default_udp();
    options.only_v6 = Some(false);
    options.unicast_hops_v6 = Some(42);
    options.multicast_loop_v6 = Some(false);
    options.recv_hoplimit_v6 = Some(true);
    let mut socket =
        crate::UdpSocketFactory::new(crate::UdpSocketConfig::new().with_socket_options(options))
            .bind(SocketAddress::default_ipv6(0))
            .await
            .unwrap();
    assert_eq!(
        SockRef::from(&**socket.primary.io)
            .unicast_hops_v6()
            .unwrap(),
        42,
    );
    assert!(
        !SockRef::from(&**socket.primary.io)
            .multicast_loop_v6()
            .unwrap()
    );
    let port = socket.local_addr().unwrap().port;
    let ipv4 = socket.ipv4.as_ref().unwrap().io.clone();
    assert_eq!(queued_datagrams(&socket.primary.io), 0);
    assert_eq!(queued_datagrams(&ipv4), 0);
    for address in [
        SocketAddress::local_ipv4(port),
        SocketAddress::local_ipv6(port),
    ] {
        let peer = UdpPacketSocket::bind(SocketAddress::new(address.ip_addr, 0))
            .await
            .unwrap();
        for _ in 0..4 {
            peer.create_sender()
                .send(SendDatagram::new(address, b"queued"))
                .await
                .unwrap();
        }
    }
    tokio::time::timeout(Duration::from_secs(2), async {
        // Loopback delivery is asynchronous: an emptied queue would clear its readiness
        // mid-loop, so both must hold every datagram and be known readable first.
        while queued_datagrams(&socket.primary.io) < 4 || queued_datagrams(&ipv4) < 4 {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        socket.primary.io.readable().await.unwrap();
        ipv4.readable().await.unwrap();
        let mut buffer = [0; 8];
        for _ in 0..2 {
            let first = socket.recv(&mut buffer).await.unwrap();
            let second = socket.recv(&mut buffer).await.unwrap();
            assert_ne!(first.peer.ip_addr.is_ipv4(), second.peer.ip_addr.is_ipv4());
        }
        for remaining in [1, 0] {
            for _ in 0..2 {
                assert_eq!(
                    std::future::poll_fn(|cx| socket.poll_discard(cx, NonZeroUsize::MIN))
                        .await
                        .unwrap(),
                    1
                );
            }
            assert_eq!(queued_datagrams(&socket.primary.io), remaining);
            assert_eq!(queued_datagrams(&ipv4), remaining);
        }
    })
    .await
    .unwrap();
}

/// Datagrams waiting in a socket's receive buffer (Darwin's `SO_NUMRCVPKT`, not in libc).
fn queued_datagrams(socket: &UdpSocket) -> libc::c_int {
    const SO_NUMRCVPKT: libc::c_int = 0x1112;
    let mut count: libc::c_int = 0;
    let mut len = size_of::<libc::c_int>() as libc::socklen_t;
    // SAFETY: `getsockopt(2)` writes at most `*option_len` bytes at `option_value` and the
    // written size to `option_len`: the live locals `count` (an integer, valid for any
    // bytes) and `len`, its size. The descriptor is open for the borrow of `socket`.
    let result = unsafe {
        libc::getsockopt(
            socket.as_raw_fd(),
            libc::SOL_SOCKET,
            SO_NUMRCVPKT,
            (&raw mut count).cast(),
            &raw mut len,
        )
    };
    assert_eq!(result, 0, "{}", std::io::Error::last_os_error());
    count
}

#[test]
fn dual_stack_capabilities_do_not_overpromise_either_family() {
    let mut ipv6 = DatagramCapabilities::portable();
    ipv6.send_ecn = true;
    ipv6.max_send_segments = 8;
    ipv6.may_fragment = false;
    let ipv4 = DatagramCapabilities::portable();
    assert_eq!(common_capabilities(ipv6, ipv4), ipv4);
    assert_eq!(common_capabilities(ipv4, ipv6), ipv4);
    assert_eq!(common_capabilities(ipv6, ipv6), ipv6);
}

/// An unscoped link-local destination is only reachable over a named interface: the
/// source's zone picks it. macOS gives loopback the link-local fe80::1%lo0.
#[tokio::test]
async fn a_link_local_send_goes_out_over_its_source_interface() {
    // SAFETY: `if_nametoindex(3)` reads a NUL-terminated name: a static C string literal.
    let lo0 = unsafe { libc::if_nametoindex(c"lo0".as_ptr()) };
    assert_ne!(lo0, 0, "lo0 has an index");
    let wildcard: SocketAddr = "[::]:0".parse().unwrap();
    let mut receiver = UdpPacketSocket::bind(wildcard).await.unwrap();
    let sender = UdpPacketSocket::bind(wildcard).await.unwrap();
    let port = receiver.local_addr().unwrap().port;
    let link_local: IpAddr = "fe80::1".parse().unwrap();
    let destination = SocketAddress::new(link_local, port);
    sender
        .create_sender()
        .send(
            SendDatagram::new(destination, b"over lo0")
                .with_source_ip(link_local)
                .with_source_interface(lo0),
        )
        .await
        .unwrap();
    let mut buffer = [0; 64];
    let metadata = tokio::time::timeout(Duration::from_secs(2), receiver.recv(&mut buffer))
        .await
        .expect("the datagram must arrive over lo0")
        .unwrap();
    assert_eq!(&buffer[..metadata.len], b"over lo0");
    assert_eq!(metadata.interface_index, Some(lo0));
}
