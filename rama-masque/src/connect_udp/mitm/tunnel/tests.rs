use super::*;
use rama_core::{ServiceInput, bytes::Bytes, io::AbortIo, service::service_fn};
use rama_net::address::SocketAddress;
use rama_net::stream::Socket as _;
use rama_udp::{
    DatagramSenderExt as _, DatagramSocketExt as _, PrefixedDatagramSocket, RetainedDatagram,
    SendDatagram,
};
use std::{
    io,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _, DuplexStream};

type Legs = BridgeIo<ServiceInput<DuplexStream>, ServiceInput<DuplexStream>>;
type Sockets = Bridge<DatagramIo<TunnelDatagramSocket>, DatagramIo<TunnelDatagramSocket>>;

fn legs() -> (Legs, DuplexStream, DuplexStream) {
    let (left, client) = tokio::io::duplex(128);
    let (right, proxy) = tokio::io::duplex(128);
    (
        Bridge::io(ServiceInput::new(left), ServiceInput::new(right)),
        client,
        proxy,
    )
}

fn count_aborts(legs: &Legs) -> Arc<AtomicUsize> {
    let aborted = Arc::new(AtomicUsize::new(0));
    for leg in [&legs.ingress, &legs.egress] {
        let count = aborted.clone();
        leg.extensions().insert(AbortIo::new(move || {
            count.fetch_add(1, Ordering::SeqCst);
        }));
    }
    aborted
}

async fn read_bytes(io: &mut DuplexStream, expected: &[u8]) {
    let mut buffer = vec![0; expected.len()];
    io.read_exact(&mut buffer).await.unwrap();
    assert_eq!(buffer, expected);
}

#[tokio::test]
async fn tunnel_sockets_report_observed_client_and_requested_target() {
    let client_peer = SocketAddress::local_ipv6(51234);
    for (host, expected_peer) in [
        ("::1", SocketAddress::local_ipv6(8443)),
        ("127.0.0.1", SocketAddress::local_ipv4(8443)),
        (
            "origin.example",
            SocketAddress::new(crate::connect_udp::NAME_TARGET_PEER.into(), 8443),
        ),
    ] {
        let target = ConnectUdpTarget::from_template_values(host, "8443").unwrap();
        let (legs, mut client, mut proxy) = legs();
        legs.ingress
            .extensions()
            .insert(SocketInfo::new(None, client_peer));
        legs.ingress.extensions().insert(target.clone());
        // This is the outer proxy connection, never the encapsulated target.
        legs.egress
            .extensions()
            .insert(SocketInfo::new(None, SocketAddress::local_ipv4(443)));

        let relay = ConnectUdpMitmRelay::routed(service_fn(move |tunnel: ConnectUdpTunnel| {
            assert_eq!(tunnel.target(), Some(&target));
            let sockets = tunnel.into_datagrams();
            async move {
                assert_eq!(sockets.ingress.peer_addr()?, client_peer);
                assert_eq!(sockets.egress.peer_addr()?, expected_peer);
                assert_eq!(
                    sockets.egress.local_addr()?.ip_addr.is_ipv6(),
                    expected_peer.ip_addr.is_ipv6()
                );
                assert_eq!(
                    sockets
                        .ingress
                        .extensions()
                        .self_get_ref::<ConnectUdpTarget>(),
                    sockets
                        .egress
                        .extensions()
                        .self_get_ref::<ConnectUdpTarget>()
                );
                Ok::<_, BoxError>(())
            }
        }));
        client.shutdown().await.unwrap();
        proxy.shutdown().await.unwrap();
        relay.serve(legs).await.unwrap();
    }
}

#[tokio::test]
async fn nested_tunnel_cannot_inherit_the_outer_requested_target() {
    let outer = rama_core::extensions::Extensions::new();
    outer.insert(ConnectUdpTarget::from_template_values("outer.example", "443").unwrap());
    let (mut bridge, mut client, mut proxy) = legs();
    bridge.ingress.extensions = outer.fork();

    let relay = ConnectUdpMitmRelay::routed(service_fn(async |tunnel: ConnectUdpTunnel| {
        assert!(tunnel.target().is_none());
        let sockets = tunnel.into_datagrams();
        for socket in [&sockets.ingress, &sockets.egress] {
            assert!(!socket.extensions().contains::<ConnectUdpTarget>());
        }
        assert_eq!(sockets.egress.peer_addr()?, SocketAddress::default_ipv4(0));
        Ok::<_, BoxError>(())
    }));

    client.shutdown().await.unwrap();
    proxy.shutdown().await.unwrap();
    relay.serve(bridge).await.unwrap();
}

#[tokio::test]
async fn each_udp_socket_transfers_only_metadata_from_its_own_leg() {
    use rama_core::extensions::{Extension, Extensions};

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Extension)]
    #[extension(scope(connection))]
    struct Leg(u8);

    for transfer in [false, true] {
        let (bridge, mut client, mut proxy) = legs();
        bridge.ingress.extensions().insert(Leg(1));
        bridge.egress.extensions().insert(Leg(2));

        let mut relay = ConnectUdpMitmRelay::new(service_fn(move |sockets: Sockets| async move {
            for (socket, id) in [(&sockets.ingress, 1), (&sockets.egress, 2)] {
                assert_eq!(
                    socket.extensions().get_ref::<Leg>().copied(),
                    transfer.then_some(Leg(id))
                );
            }
            Ok::<_, BoxError>(())
        }));
        if transfer {
            relay.set_extensions_transfer(DefaultExtensionsTransfer::new().and(
                |parent: &Extensions, child: &Extensions| {
                    if let Some(leg) = parent.get_ref::<Leg>() {
                        child.insert(*leg);
                    }
                },
            ));
        }
        client.shutdown().await.unwrap();
        proxy.shutdown().await.unwrap();
        relay.serve(bridge).await.unwrap();
    }
}

#[tokio::test]
async fn configured_queue_depth_bounds_sends_and_receives_independently() {
    let ext = rama_core::extensions::Extensions::new();
    let (mut socket, mut queues) = TunnelDatagramSocket::channel(
        None,
        &ext,
        &DefaultExtensionsTransfer::new(),
        nonzero!(1),
        None,
    );

    let mut sender = socket.create_sender();
    let packet = SendDatagram::new(socket.peer_addr().unwrap(), b"x");
    sender.send(packet).await.unwrap();
    let next = SendDatagram::new(socket.peer_addr().unwrap(), b"y");
    let mut blocked = std::pin::pin!(sender.send(next));
    assert!(rama_core::futures::poll!(&mut blocked).is_pending());

    queues.to_socket.try_send(Bytes::from_static(b"a")).unwrap();
    assert!(matches!(
        queues.to_socket.try_send(Bytes::from_static(b"b")),
        Err(tokio::sync::mpsc::error::TrySendError::Full(_))
    ));
    assert_eq!(socket.recv(&mut [0]).await.unwrap().len, 1);
    assert!(rama_core::futures::poll!(&mut blocked).is_pending());
    assert_eq!(queues.from_socket.recv().await.unwrap().as_ref(), b"\0x");
    blocked.await.unwrap();
    assert_eq!(queues.from_socket.recv().await.unwrap().as_ref(), b"\0y");
}

#[tokio::test(start_paused = true)]
async fn relay_honours_idle_and_half_close_timeouts() {
    for half_close in [false, true] {
        let (legs, mut client, _proxy) = legs();
        if half_close {
            client.shutdown().await.unwrap();
        }
        let relay = ConnectUdpMitmRelay::new(service_fn(async |_: Sockets| Ok::<_, BoxError>(())))
            .with_idle_timeout(Duration::from_secs(10))
            .with_close_timeout(Duration::from_secs(2));

        let now = tokio::time::Instant::now();
        let error = relay.serve(legs).await.unwrap_err();
        assert!(
            matches!(error.downcast_ref::<rama_http::datagram::SessionError>(),
            Some(rama_http::datagram::SessionError::Io(err)) if err.kind() == io::ErrorKind::TimedOut)
        );
        assert_eq!(
            now.elapsed(),
            Duration::from_secs(if half_close { 2 } else { 10 })
        );
    }
}

#[tokio::test]
async fn forwarding_replays_original_context_encodings_and_private_capsules_once() {
    let service = ConnectUdpMitmRelay::routed(service_fn(async |mut tunnel: ConnectUdpTunnel| {
        let mut buffer = [0; 8];
        for expected in [b"hi".as_slice(), b""] {
            let packet = tunnel.peek_socket_mut().recv(&mut buffer).await?;
            assert_eq!(&buffer[..packet.len], expected);
        }
        tunnel.forward();
        Ok::<_, BoxError>(())
    }));
    let (legs, mut client, mut proxy) = legs();
    // Private capsule, non-minimal context zero, nonzero context, empty UDP packet.
    let up = [
        0x23, 3, 5, 6, 7, 0, 4, 0x40, 0, b'h', b'i', 0, 2, 1, 4, 0, 1, 0,
    ];
    let down = [0, 2, 0, 3, 0x24, 2, 0, 1];
    let peers = async {
        proxy.write_all(&down).await.unwrap();
        client.write_all(&up).await.unwrap();
        client.shutdown().await.unwrap();
        let mut received = Vec::new();
        proxy.read_to_end(&mut received).await.unwrap();
        assert_eq!(received, up);
        // The opposite half remains usable after receiving FIN.
        proxy.write_all(&up).await.unwrap();
        proxy.shutdown().await.unwrap();
        received.clear();
        client.read_to_end(&mut received).await.unwrap();
        assert_eq!(received, [down.as_slice(), &up].concat());
    };
    let (result, ()) = tokio::time::timeout(Duration::from_secs(3), async {
        tokio::join!(service.serve(legs), peers)
    })
    .await
    .unwrap();
    result.unwrap();
}

#[tokio::test]
async fn inspected_prefix_reaches_udp_service_once_and_controls_bypass_it() {
    let service = ConnectUdpMitmRelay::routed(service_fn(async |mut tunnel: ConnectUdpTunnel| {
        let mut buffer = [0; 16];
        let metadata = tunnel.peek_socket_mut().recv(&mut buffer).await?;
        let first = RetainedDatagram {
            payload: Bytes::copy_from_slice(&buffer[..metadata.len]),
            metadata,
        };
        let mut sockets = tunnel
            .map_peek_socket(|socket| PrefixedDatagramSocket::new(socket, [first]))
            .into_datagrams();
        for &expected in b"ab" {
            let packet = sockets.ingress.recv(&mut buffer).await?;
            assert_eq!(&buffer[..packet.len], &[expected]);
            sockets
                .egress
                .create_sender()
                .send(SendDatagram::new(
                    sockets.egress.peer_addr()?,
                    &[expected.to_ascii_uppercase()],
                ))
                .await?;
        }
        let packet = sockets.egress.recv(&mut buffer).await?;
        assert_eq!(&buffer[..packet.len], b"r");
        sockets
            .ingress
            .create_sender()
            .send(SendDatagram::new(sockets.ingress.peer_addr()?, b"R"))
            .await?;
        Ok::<_, BoxError>(())
    }));
    let (legs, mut client, mut proxy) = legs();
    let controls = [0x23, 3, 5, 6, 7, 0, 3, 0x40, 1, 4];
    let peers = async {
        for peer in [&mut client, &mut proxy] {
            peer.write_all(&controls).await.unwrap();
        }
        client
            .write_all(&[0, 3, 0x40, 0, b'a', 0, 2, 0, b'b'])
            .await
            .unwrap();
        read_bytes(&mut proxy, &controls).await;
        read_bytes(&mut proxy, &[0, 2, 0, b'A', 0, 2, 0, b'B']).await;
        read_bytes(&mut client, &controls).await;
        proxy.write_all(&[0, 2, 0, b'r']).await.unwrap();
        read_bytes(&mut client, &[0, 2, 0, b'R']).await;

        // After the UDP handler releases both sockets, the upstream is still
        // entitled to send a final private message following the client's FIN.
        client.shutdown().await.unwrap();
        assert_eq!(proxy.read(&mut [0]).await.unwrap(), 0);
        proxy.write_all(&[0, 2, 0, 9]).await.unwrap();
        proxy.write_all(&controls).await.unwrap();
        proxy.shutdown().await.unwrap();
        let mut tail = Vec::new();
        client.read_to_end(&mut tail).await.unwrap();
        assert_eq!(tail, controls);
    };
    let (result, ()) = tokio::time::timeout(Duration::from_secs(3), async {
        tokio::join!(service.serve(legs), peers)
    })
    .await
    .unwrap();
    result.unwrap();
}

#[tokio::test]
async fn generated_datagrams_wait_for_the_end_of_a_streamed_control_capsule() {
    let service = ConnectUdpMitmRelay::new(service_fn(async |mut sockets: Sockets| {
        let mut buf = [0; 4];
        sockets.egress.recv(&mut buf).await?;
        sockets
            .egress
            .create_sender()
            .send(SendDatagram::new(sockets.egress.peer_addr()?, b"q"))
            .await?;
        Ok::<_, BoxError>(())
    }));
    let (legs, mut client, mut proxy) = legs();
    let peers = async {
        client.write_all(&[0x23, 0x41, 0x2c, 7]).await.unwrap();
        read_bytes(&mut proxy, &[0x23, 0x41, 0x2c, 7]).await;
        proxy.write_all(&[0, 1, 0]).await.unwrap();
        let rest = [9; 299];
        let (written, ()) = tokio::join!(client.write_all(&rest), read_bytes(&mut proxy, &rest));
        written.unwrap();
        read_bytes(&mut proxy, &[0, 2, 0, b'q']).await;
        client.shutdown().await.unwrap();
        proxy.shutdown().await.unwrap();
    };
    let (result, ()) = tokio::time::timeout(Duration::from_secs(3), async {
        tokio::join!(service.serve(legs), peers)
    })
    .await
    .unwrap();
    result.unwrap();
}

#[tokio::test]
async fn dropping_a_peeked_tunnel_closes_both_legs_without_forwarding() {
    let service = ConnectUdpMitmRelay::routed(service_fn(async |mut tunnel: ConnectUdpTunnel| {
        tunnel.peek_socket_mut().recv(&mut [0; 1]).await?;
        Ok::<_, BoxError>(())
    }));
    let (legs, mut client, mut proxy) = legs();
    client.write_all(&[0x23, 1, 9, 0, 1, 0]).await.unwrap();
    tokio::time::timeout(Duration::from_secs(2), service.serve(legs))
        .await
        .unwrap()
        .unwrap();
    for peer in [&mut client, &mut proxy] {
        assert_eq!(peer.read(&mut [0; 1]).await.unwrap(), 0);
    }
}

#[tokio::test]
async fn malformed_context_and_truncated_capsule_abort_both_legs() {
    for input in [&[0, 1, 0x40][..], &[0x23, 2, 1]] {
        let (legs, mut client, _proxy) = legs();
        let aborted = count_aborts(&legs);
        client.write_all(input).await.unwrap();
        client.shutdown().await.unwrap();
        let service = ConnectUdpMitmRelay::new(service_fn(async |sockets: Sockets| {
            let _sockets = sockets;
            std::future::pending::<io::Result<()>>().await
        }));
        let error = tokio::time::timeout(Duration::from_secs(2), service.serve(legs))
            .await
            .unwrap()
            .unwrap_err();
        assert!(error.is::<rama_http::datagram::SessionError>());
        assert_eq!(aborted.load(Ordering::SeqCst), 2);
    }
}

#[test]
fn cancelling_before_the_first_poll_aborts_both_streams() {
    let (legs, _client, _proxy) = legs();
    let aborted = count_aborts(&legs);
    let service = ConnectUdpMitmRelay::routed(service_fn(async |input: ConnectUdpTunnel| {
        input.forward();
        Ok::<_, BoxError>(())
    }));
    drop(service.serve(legs));
    assert_eq!(aborted.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn ingress_remains_readable_when_the_udp_service_drops_egress() {
    let service = ConnectUdpMitmRelay::routed(service_fn(async |tunnel: ConnectUdpTunnel| {
        let mut ingress = tunnel.into_peek_socket();
        let mut byte = [0];
        let packet = ingress.recv(&mut byte).await?;
        assert_eq!(packet.len, 1);
        assert_eq!(&byte, b"x");
        Ok::<_, BoxError>(())
    }));
    let (legs, mut client, mut proxy) = legs();
    let peers = async {
        tokio::task::yield_now().await;
        client.write_all(&[0, 2, 0, b'x']).await.unwrap();
        client.shutdown().await.unwrap();
        proxy.shutdown().await.unwrap();
    };
    let (result, ()) = tokio::time::timeout(Duration::from_secs(2), async {
        tokio::join!(service.serve(legs), peers)
    })
    .await
    .unwrap();
    result.unwrap();
}

#[tokio::test(start_paused = true)]
async fn forwarding_after_peek_backpressure_drains_the_unread_tail() {
    // Limit events with empty controls and bytes with one streamed private value.
    // The tiny duplex buffers make each writer wait for the corresponding reader.
    use rama_http::proto::capsule::{CapsuleHeader, CapsuleType};
    let events = ConnectUdpRelayBuffers {
        peek_events: nonzero!(32),
        ..Default::default()
    };
    let bytes = ConnectUdpRelayBuffers {
        peek_bytes: nonzero!(4096),
        ..Default::default()
    };
    for (limits, wire) in [
        (events, [0x23, 0].repeat(events.peek_events.get() + 300)),
        (bytes, {
            let len = bytes.peek_bytes.get() + 32 * 1024;
            let mut wire = Vec::new();
            CapsuleHeader::new(CapsuleType::new(0x23).unwrap(), len as u64)
                .unwrap()
                .encode(&mut wire);
            wire.resize(wire.len() + len, 7);
            wire
        }),
    ] {
        let resume = Arc::new(tokio::sync::Notify::new());
        let release = resume.clone();
        let relay = ConnectUdpMitmRelay::routed(service_fn(move |tunnel: ConnectUdpTunnel| {
            let release = release.clone();
            async move {
                release.notified().await;
                tunnel.forward();
                Ok::<_, BoxError>(())
            }
        }))
        .with_buffers(limits);
        let (legs, mut client, mut proxy) = legs();
        let peers = async {
            let mut write = std::pin::pin!(client.write_all(&wire));
            tokio::select! {
                result = &mut write => panic!("read past undecided prefix: {result:?}"),
                () = tokio::time::sleep(Duration::from_millis(50)) => (),
            }
            resume.notify_one();
            let (sent, ()) = tokio::join!(write, read_bytes(&mut proxy, &wire));
            sent.unwrap();
            client.shutdown().await.unwrap();
            proxy.shutdown().await.unwrap();
        };
        let (result, ()) = tokio::time::timeout(Duration::from_secs(8), async {
            tokio::join!(relay.serve(legs), peers)
        })
        .await
        .unwrap();
        result.unwrap();
    }
}

#[tokio::test]
async fn udp_socket_reports_truncation_and_refuses_invalid_sends() {
    use crate::connect_udp::MAX_UDP_PAYLOAD;
    use rama_udp::DatagramError;
    let service = ConnectUdpMitmRelay::new(service_fn(async |mut sockets: Sockets| {
        let mut buf = [0; 2];
        let packet = sockets.ingress.recv(&mut buf).await?;
        assert_eq!(&buf, b"ab");
        assert!(packet.truncated);
        assert_eq!((packet.original_len, packet.len), (3, 2));
        assert_eq!(sockets.ingress.peer_addr()?, SocketAddress::default_ipv4(0));
        assert_eq!(sockets.egress.peer_addr()?, SocketAddress::default_ipv4(0));
        assert_eq!(packet.local, sockets.ingress.local_addr()?);
        assert_eq!(packet.peer, sockets.ingress.peer_addr()?);
        let mut sender = sockets.ingress.create_sender();
        assert!(matches!(
            sender
                .send(SendDatagram::new(SocketAddress::local_ipv4(1234), b"x"))
                .await,
            Err(DatagramError::ForeignDestination(_))
        ));
        let too_big = vec![0; MAX_UDP_PAYLOAD + 1];
        assert!(
            matches!(sender.send(SendDatagram::new(packet.peer, &too_big)).await, Err(DatagramError::PayloadTooLarge{len, max}) if len == too_big.len() && max == MAX_UDP_PAYLOAD)
        );
        sender.send(SendDatagram::new(packet.peer, b"")).await?;
        Ok::<_, BoxError>(())
    }));
    let (legs, mut client, mut proxy) = legs();
    client
        .write_all(&[0, 4, 0, b'a', b'b', b'c'])
        .await
        .unwrap();
    client.shutdown().await.unwrap();
    proxy.shutdown().await.unwrap();
    tokio::time::timeout(Duration::from_secs(2), service.serve(legs))
        .await
        .unwrap()
        .unwrap();
    read_bytes(&mut client, &[0, 1, 0]).await;
}

#[tokio::test]
async fn application_error_after_peek_aborts_the_established_tunnel() {
    let service = ConnectUdpMitmRelay::routed(service_fn(async |mut tunnel: ConnectUdpTunnel| {
        tunnel.peek_socket_mut().recv(&mut [0]).await?;
        Err::<(), BoxError>(io::Error::other("policy error").into())
    }));
    let (legs, mut client, mut proxy) = legs();
    let aborted = count_aborts(&legs);
    client.write_all(&[0, 1, 0]).await.unwrap();
    let result = tokio::time::timeout(Duration::from_secs(2), service.serve(legs))
        .await
        .unwrap();
    assert_eq!(result.unwrap_err().to_string(), "policy error");
    assert_eq!(aborted.load(Ordering::SeqCst), 2);
    assert_eq!(proxy.read(&mut [0]).await.unwrap(), 0);
}

#[tokio::test(start_paused = true)]
async fn locally_consumed_input_keeps_the_tunnel_active() {
    // Drop every ordinary UDP packet, so all recorded activity is local delivery.
    let relay = ConnectUdpMitmRelay::new(service_fn(async |mut sockets: Sockets| {
        for _ in 0..4 {
            sockets.ingress.recv(&mut [0]).await?;
        }
        Ok::<_, BoxError>(())
    }));
    let (legs, mut client, mut proxy) = legs();
    let packets = async {
        for _ in 0..4 {
            tokio::time::sleep(Duration::from_secs(50)).await;
            client.write_all(&[0, 1, 0]).await.unwrap();
        }
        client.shutdown().await.unwrap();
        proxy.shutdown().await.unwrap();
    };
    let (result, ()) = tokio::join!(relay.serve(legs), packets);
    result.unwrap();
}

#[tokio::test]
async fn retained_sender_observes_the_tunnel_ownership_decision() {
    use rama_udp::DatagramError;
    for inspect in [false, true] {
        let relay = ConnectUdpMitmRelay::routed(service_fn(
            move |mut tunnel: ConnectUdpTunnel| async move {
                let ingress = tunnel.peek_socket_mut();
                let peer = ingress.peer_addr()?;
                let mut retained = ingress.create_sender();
                let send = SendDatagram::new(peer, b"x");
                assert!(
                    matches!(retained.send(send).await, Err(DatagramError::Io(error)) if error.kind() == io::ErrorKind::NotConnected)
                );

                if inspect {
                    let _bridge = tunnel.into_datagrams();
                    retained.send(SendDatagram::new(peer, b"x")).await?;
                } else {
                    tunnel.forward();
                    assert!(matches!(
                        retained.send(SendDatagram::new(peer, b"x")).await,
                        Err(DatagramError::Closed)
                    ));
                }
                Ok::<_, BoxError>(())
            },
        ));
        let (legs, mut client, mut proxy) = legs();
        client.shutdown().await.unwrap();
        proxy.shutdown().await.unwrap();
        tokio::time::timeout(Duration::from_secs(2), relay.serve(legs))
            .await
            .unwrap()
            .unwrap();
        let mut received = Vec::new();
        client.read_to_end(&mut received).await.unwrap();
        assert_eq!(
            received,
            if inspect {
                &[0, 2, 0, b'x'][..]
            } else {
                &[][..]
            }
        );
    }
}

#[tokio::test]
async fn oversized_udp_aborts_as_soon_as_the_capsule_context_is_known() {
    use rama_http::proto::capsule::{CapsuleHeader, CapsuleType};
    let (legs, mut client, _proxy) = legs();
    let aborted = count_aborts(&legs);
    let mut prefix = Vec::new();
    CapsuleHeader::new(CapsuleType::DATAGRAM, 1_000_000)
        .unwrap()
        .encode(&mut prefix);
    prefix.extend_from_slice(&[0x40, 0, 0, 0, 0, 0, 0, 0]);
    client.write_all(&prefix).await.unwrap();

    let relay = ConnectUdpMitmRelay::new(service_fn(async |sockets: Sockets| {
        let _sockets = sockets;
        std::future::pending::<io::Result<()>>().await
    }));
    let error = tokio::time::timeout(Duration::from_secs(2), relay.serve(legs))
        .await
        .unwrap()
        .unwrap_err();
    assert!(
        matches!(error.downcast_ref::<rama_http::datagram::SessionError>(), Some(rama_http::datagram::SessionError::Io(error)) if error.kind() == io::ErrorKind::InvalidData)
    );
    assert_eq!(aborted.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn stock_udp_relay_preserves_both_packet_sequences_under_backpressure() {
    use crate::connect_udp::ConnectUdpRelay;
    let relay = ConnectUdpMitmRelay::new(ConnectUdpRelay::new());
    let (legs, client, proxy) = legs();
    let (mut client_read, mut client_write) = tokio::io::split(client);
    let (mut proxy_read, mut proxy_write) = tokio::io::split(proxy);
    let peers = async {
        // Each burst exceeds both the virtual socket queues and the duplex buffers.
        let up: Vec<_> = (0..=255).flat_map(|byte| [0, 3, 0, byte, 1]).collect();
        let down: Vec<_> = (0..=255).flat_map(|byte| [0, 3, 0, byte, 2]).collect();
        let mut at_client = vec![0; down.len()];
        let mut at_proxy = vec![0; up.len()];
        tokio::try_join!(
            client_write.write_all(&up),
            proxy_write.write_all(&down),
            client_read.read_exact(&mut at_client),
            proxy_read.read_exact(&mut at_proxy),
        )
        .unwrap();
        assert_eq!(at_client, down);
        assert_eq!(at_proxy, up);
        tokio::try_join!(client_write.shutdown(), proxy_write.shutdown()).unwrap();
    };

    let (result, ()) = tokio::time::timeout(Duration::from_secs(3), async {
        tokio::join!(relay.serve(legs), peers)
    })
    .await
    .unwrap();
    result.unwrap();
}

#[tokio::test]
async fn hard_shutdown_cancels_both_a_pending_route_and_an_active_udp_service() {
    use rama_core::graceful::{Cause, Scope};
    async fn hold<T: Send>(input: T) -> io::Result<()> {
        std::future::pending::<()>().await;
        drop(input);
        Ok(())
    }

    let scope = Scope::new();
    let pending = ConnectUdpMitmRelay::routed(service_fn(hold::<ConnectUdpTunnel>))
        .with_scope(scope.clone_weak());
    let active =
        ConnectUdpMitmRelay::new(service_fn(hold::<Sockets>)).with_scope(scope.clone_weak());
    let (left, _client1, _proxy1) = legs();
    let (right, _client2, _proxy2) = legs();
    let aborted = [count_aborts(&left), count_aborts(&right)];
    let both = async { tokio::join!(pending.serve(left), active.serve(right)) };
    let mut both = std::pin::pin!(both);

    assert!(rama_core::futures::poll!(&mut both).is_pending());
    scope.cancel(Cause::Owner);
    assert!(rama_core::futures::poll!(&mut both).is_pending());
    scope.abort(Cause::Owner);

    let (pending, active) = tokio::time::timeout(Duration::from_secs(1), both)
        .await
        .unwrap();
    for result in [pending, active] {
        assert!(
            matches!(result.unwrap_err().downcast_ref::<rama_http::datagram::SessionError>(), Some(rama_http::datagram::SessionError::Io(error)) if error.kind() == io::ErrorKind::Interrupted)
        );
    }
    assert!(
        aborted
            .iter()
            .all(|count| count.load(Ordering::SeqCst) == 2)
    );
}
