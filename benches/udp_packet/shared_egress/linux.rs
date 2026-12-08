use super::*;

/// Time the ready peer's reply with a backpressured peer's GRO group ahead of it.
#[divan::bench(args = [1, 64])]
fn shared_port_gro_pressure(bencher: divan::Bencher, segments: usize) {
    const BYTES: usize = 64;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let receiver = Arc::new(Receiver::default());
    let (destination, blocked, ready) = runtime.block_on(async {
        let origin = UdpPacketSocket::bind(([127, 0, 0, 1], 0)).await.unwrap();
        let blocked = UdpPacketSocket::bind(([127, 0, 0, 1], 0)).await.unwrap();
        let ready = UdpPacketSocket::bind(([127, 0, 0, 1], 0)).await.unwrap();
        let destination = origin.local_addr().unwrap();
        let blocked_addr = blocked.local_addr().unwrap();
        assert!(origin.capabilities().max_receive_segments >= segments);
        assert!(blocked.capabilities().max_send_segments >= segments);
        let sink = ReplySink {
            receiver: receiver.clone(),
            payload_bytes: BYTES,
            blocked: Some(blocked_addr.port()),
        };
        direct_replies(
            origin,
            SocketAddress::local_ipv4(42),
            sink,
            &[blocked_addr.into(), ready.local_addr().unwrap().into()],
            SharedPortEgressConfig::default(),
        )
        .await;
        (destination, blocked.create_sender(), ready.create_sender())
    });
    let blocked_payload = vec![0xa5; segments * BYTES];
    let ready_payload = [0xa5; BYTES];
    let blocked_packet = SendDatagram::new(destination, &blocked_payload)
        .maybe_with_segment_size(NonZeroUsize::new(BYTES).filter(|_| segments > 1));
    let ready_packet = SendDatagram::new(destination, &ready_payload);
    let mut round = || {
        runtime.block_on(async {
            let started = Instant::now();
            receiver.replies.store(0, Ordering::Relaxed);
            tokio::time::timeout(Duration::from_secs(5), async {
                blocked.try_send(&blocked_packet).unwrap();
                ready.try_send(&ready_packet).unwrap();
                while receiver.replies.load(Ordering::Relaxed) == 0 {
                    receiver.notify.notified().await;
                }
            })
            .await
            .unwrap();
            started.elapsed()
        })
    };
    round();
    if std::env::var_os("RAMA_UDP_PACKET_LATENCY").is_some() {
        latency(
            &format!("shared GRO pressure segments={segments}"),
            &mut round,
        );
    }
    bencher.bench_local(round);
}
