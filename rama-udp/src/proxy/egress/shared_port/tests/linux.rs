use super::*;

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
async fn a_supported_group_uses_udp_gso() {
    let origin = UdpPacketSocket::bind(([127, 0, 0, 1], 0)).await.unwrap();
    let sender = origin.create_sender();
    let mut upstream = UdpPacketSocket::bind(([127, 0, 0, 1], 0)).await.unwrap();
    let peer = upstream.local_addr().unwrap();
    let payload = [1; 1201];
    let metadata = DatagramMetadata {
        len: payload.len(),
        original_len: payload.len(),
        segment_size: NonZeroUsize::new(1200),
        ..DatagramMetadata::empty()
    };

    send_to_origin(&sender, peer.into(), &metadata, &payload).unwrap();
    let mut buffer = [0; 1201];
    let received = timeout(Duration::from_secs(3), upstream.recv(&mut buffer))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(received.segment_size, metadata.segment_size);
    assert_eq!(&buffer[..received.len], &payload);
}

#[tokio::test]
async fn splitting_an_oversized_gso_group_forwards_every_batch_and_the_short_tail() {
    let origin = UdpPacketSocket::bind(([127, 0, 0, 1], 0)).await.unwrap();
    let sender = origin.create_sender();
    let upstream = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    // Exceed both the GSO and sendmmsg limits.
    let count = sender.capabilities().max_send_segments.max(sys::BATCH_SIZE) + 1;
    let payload = (0..count)
        .flat_map(|index| (index as u16).to_be_bytes())
        .collect::<Vec<_>>();
    let payload = &payload[..payload.len() - 1];
    let metadata = DatagramMetadata {
        len: payload.len(),
        original_len: payload.len(),
        segment_size: NonZeroUsize::new(2),
        ..DatagramMetadata::empty()
    };
    send_to_origin(&sender, upstream.local_addr().unwrap(), &metadata, payload).unwrap();
    let local: SocketAddr = origin.local_addr().unwrap().into();
    timeout(Duration::from_secs(3), async {
        let mut buffer = [0; 8];
        for expected in payload.chunks(2) {
            let (len, source) = upstream.recv_from(&mut buffer).await.unwrap();
            assert_eq!(source, local);
            assert_eq!(&buffer[..len], expected);
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn an_oversized_segment_does_not_drop_the_sendable_tail() {
    let origin = UdpPacketSocket::bind(([127, 0, 0, 1], 0)).await.unwrap();
    let sender = origin.create_sender();
    let upstream = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let peer = upstream.local_addr().unwrap();
    let stride = sender.capabilities().max_payload_for(peer.into()) + 1;
    let tail = b"tail";
    let mut payload = vec![0; stride];
    payload.extend_from_slice(tail);
    let metadata = DatagramMetadata {
        len: payload.len(),
        original_len: payload.len(),
        segment_size: NonZeroUsize::new(stride),
        ..DatagramMetadata::empty()
    };

    send_to_origin(&sender, peer, &metadata, &payload).unwrap();
    let mut buffer = [0; 8];
    let len = timeout(Duration::from_secs(3), upstream.recv(&mut buffer))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&buffer[..len], tail);
}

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
