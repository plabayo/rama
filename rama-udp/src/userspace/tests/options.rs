use super::*;
use wire::{Mrds, Report};

fn enabled() -> SocketOptions {
    SocketOptions {
        udp_options: true,
        ..Default::default()
    }
}

fn fragmented() -> TransportOptions {
    TransportOptions {
        fragment: true,
        ..Default::default()
    }
}

fn take(stack: &Stack) -> Vec<Vec<u8>> {
    let mut state = stack.0.state.lock();
    state.bytes = 0;
    state.outgoing.drain(..).collect()
}

async fn read(rx: &mut Socket, data: &[u8]) -> Report {
    let mut buf = vec![0; data.len()];
    let mut obs = [None];
    let mut meta = [DatagramMetadata::empty()];
    assert_eq!(
        rx.recv_observed(&mut [IoSliceMut::new(&mut buf)], &mut meta, &mut obs)
            .await
            .unwrap(),
        1
    );
    assert_eq!(meta[0].original_len, data.len());
    assert_eq!(buf, data);
    let observation = obs[0].as_ref().unwrap();
    assert_eq!(observation.udp_len, data.len() + 8);
    let Surplus::Processed(options) = &observation.options else {
        panic!("missing report")
    };
    options.effective()
}

#[tokio::test(start_paused = true)]
async fn mandatory_options_and_explicit_response() {
    let (a, b) = link();
    let (client, x) = Stack::new(a, Policy::default()).unwrap();
    let (server, y) = Stack::new(b, Policy::default()).unwrap();
    let mut left = client.bind_with(addr(1), enabled()).unwrap();
    let mut right = server.bind_with(addr(2), enabled()).unwrap();
    let mut tx = left.create_sender();
    let mut echo = right.create_sender();
    let exchange = async {
        let limits = Mrds {
            size: 8500,
            segments: 8,
        };
        let opts = TransportOptions {
            apc: true,
            mds: Some(800),
            mrds: Some(limits),
            request: Some(0),
            ..Default::default()
        };
        let res = TransportOptions {
            response: Some(0),
            ..fragmented()
        };
        let body: Vec<u8> = (0..8001).map(|i| (i % 251) as u8).collect();
        let reply = SendDatagram::new(addr(1), &body);
        echo.send_options(&reply, SendOptions::default(), res)
            .await
            .unwrap_err();
        tx.send_options(
            &SendDatagram::new(addr(2), b"123456789"),
            SendOptions::default(),
            opts,
        )
        .await
        .unwrap();
        assert_eq!(
            read(&mut right, b"123456789").await,
            Report {
                apc_valid: Some(true),
                request: Some(0),
                mds: Some(800),
                mrds: Some(limits),
                response: None
            }
        );
        assert!(server.0.state.lock().outgoing.is_empty());
        echo.send_options(
            &reply,
            SendOptions::default(),
            TransportOptions {
                response: Some(1),
                ..res
            },
        )
        .await
        .unwrap_err();
        let report = echo
            .send_options(&reply, SendOptions::default(), res)
            .await
            .unwrap();
        assert_eq!(report.packets, 6);
        assert_eq!(read(&mut left, &body).await.response, Some(0));
        tokio::time::advance(Duration::from_secs(121)).await;
        echo.send_options(&reply, SendOptions::default(), res)
            .await
            .unwrap_err();
    };
    tokio::select! {
        result=x.run()=>panic!("{result:?}"),
        result=y.run()=>panic!("{result:?}"),
        result = tokio::time::timeout(Duration::from_secs(150),exchange) => result.unwrap()
    }
}

#[tokio::test(start_paused = true)]
async fn both_families_exact_mrds_reverse_order_and_odd_payload() {
    for (from, to, max) in [
        (addr(1), addr(2), 2918),
        (
            "[2001:db8::1]:42".parse().unwrap(),
            "[2001:db8::2]:43".parse().unwrap(),
            2878,
        ),
    ] {
        let (a, _b) = link();
        let (stack, _driver) = Stack::new(a, Policy::default()).unwrap();
        let client = stack.bind_with(from, enabled()).unwrap();
        let mut server = stack.bind_with(to, enabled()).unwrap();
        let mut sender = client.create_sender();
        let body: Vec<u8> = (0..=max).map(|n| (n % 233) as u8).collect();
        sender
            .send(SendDatagram::new(to, &body[..max]))
            .await
            .unwrap_err();
        sender
            .send_options(
                &SendDatagram::new(to, &body),
                SendOptions::default(),
                fragmented(),
            )
            .await
            .unwrap_err();
        for len in [max, max - 13] {
            let payload = &body[..len];
            let opts = TransportOptions {
                apc: len != max,
                ..fragmented()
            };
            let report = sender
                .send_options(
                    &SendDatagram::new(to, payload),
                    SendOptions::default(),
                    opts,
                )
                .await
                .unwrap();
            let packets = take(&stack);
            assert_eq!(packets.len(), 2);
            assert_eq!(
                packets.iter().map(Vec::len).sum::<usize>(),
                report.packet_len
            );
            for packet in packets.iter().rev() {
                assert!(packet.len() <= 1500);
                assert!(route(&stack, packet));
            }
            assert_eq!(
                read(&mut server, payload).await.apc_valid,
                opts.apc.then_some(true)
            );
        }
    }
}

#[tokio::test(start_paused = true)]
async fn fragments_expire_and_do_not_survive_rebind_or_overlap() {
    let (a, _b) = link();
    let (stack, _driver) = Stack::new(a, Policy::default()).unwrap();
    let client = stack.bind_with(addr(1), enabled()).unwrap();
    let mut tx = client.create_sender();
    let rx = stack.bind_with(addr(2), enabled()).unwrap();
    let data = vec![9; 1600];
    tx.send_options(
        &SendDatagram::new(addr(2), &data),
        SendOptions::default(),
        fragmented(),
    )
    .await
    .unwrap();
    let packets = take(&stack);
    assert!(route(&stack, &packets[0]));
    assert!(!route(&stack, &packets[0]));
    assert!(route(&stack, &packets[1]));
    assert!(stack.0.state.lock().sockets[&addr(2)].queue.is_empty());
    tokio::time::advance(Duration::from_secs(120)).await;
    assert!(route(&stack, &packets[0]));
    assert!(stack.0.state.lock().sockets[&addr(2)].queue.is_empty());
    drop(rx);
    let _new = stack.bind_with(addr(2), enabled()).unwrap();
    assert!(route(&stack, &packets[1]));
    assert!(stack.0.state.lock().sockets[&addr(2)].queue.is_empty());
}

#[tokio::test(start_paused = true)]
async fn atomic_send_respects_backpressure_and_opt_in() {
    let (a, _b) = link();
    let (stack, _driver) = Stack::new(
        a,
        Policy {
            send_queue: 2,
            ..Default::default()
        },
    )
    .unwrap();
    let plain = stack.bind(addr(1)).unwrap();
    let enabled = stack.bind_with(addr(2), enabled()).unwrap();
    let mut tx = enabled.create_sender();
    let payload = vec![9; 2000];
    let datagram = SendDatagram::new(addr(3), &payload);
    plain
        .create_sender()
        .send_options(&datagram, SendOptions::default(), fragmented())
        .await
        .unwrap_err();
    tx.send(SendDatagram::new(addr(3), b"")).await.unwrap();
    tokio::time::timeout(
        Duration::from_millis(10),
        tx.send_options(&datagram, SendOptions::default(), fragmented()),
    )
    .await
    .unwrap_err();
    assert_eq!(take(&stack).len(), 1);
}

#[test]
fn advisory_crc_and_duplicate_options() {
    assert_eq!(wire::crc(b"123456789"), 0xe3069283);
    let raw = [
        2, 6, 0, 0, 0, 0, 4, 4, 0, 42, 4, 4, 0, 43, 6, 6, 0, 0, 0, 9, 0,
    ];
    let report = wire::report(&raw, b"x").unwrap();
    assert_eq!(report.apc_valid, Some(false));
    assert_eq!(report.mds, Some(42));
    assert_eq!(report.request, Some(9));
    assert_eq!(wire::report(&raw, b"").unwrap().apc_valid, Some(true));
    assert_eq!(
        wire::report(&[2, 7, 0, 0, 0, 0, 0], b"").unwrap().apc_valid,
        Some(false)
    );
}

#[test]
fn cache_isolation_pressure_and_fragment_metadata() {
    let path = Path {
        local: addr(2),
        peer: addr(1),
        interface: None,
    };
    let now = tokio::time::Instant::now();
    let mut cache = fragment::Cache::default();
    let first = wire::Fragment {
        id: 1,
        offset: 8,
        rdos: None,
        data: b"abc",
        report: Report {
            mds: Some(1400),
            mrds: Some(Mrds {
                size: 4000,
                segments: 3,
            }),
            request: Some(1),
            ..Default::default()
        },
    };
    let last = wire::Fragment {
        id: 1,
        offset: 11,
        rdos: Some(12),
        data: b"d",
        report: Report {
            mds: Some(1300),
            mrds: Some(Mrds {
                size: 5000,
                segments: 2,
            }),
            request: Some(0),
            ..Default::default()
        },
    };
    let mut add = |path, f, budget| cache.accept(path, f, now, Duration::from_secs(30), budget);
    assert!(add(path, first, 128).unwrap().is_none());
    assert!(matches!(add(path, last, 128), Err(())));
    let complete = add(path, last, 256).unwrap().unwrap();
    assert_eq!(complete.data, b"abcd");
    assert!(add(path, last, 1024).unwrap().is_none());
    assert!(
        add(
            Path {
                interface: Some(1),
                ..path
            },
            first,
            1024
        )
        .unwrap()
        .is_none()
    );
    let complete = add(path, first, 1024).unwrap().unwrap();
    assert_eq!(complete.data, b"abcd");
    assert_eq!(complete.report.mds, Some(1300));
    assert_eq!(
        complete.report.mrds,
        Some(Mrds {
            size: 4000,
            segments: 2
        })
    );
    assert_eq!(complete.report.request, Some(1));
    assert!(add(path, first, 1024).unwrap().is_none());
    assert!(matches!(
        add(
            path,
            wire::Fragment {
                offset: 10,
                data: b"cd",
                ..last
            },
            1024
        ),
        Err(())
    ));
    for id in 2..9 {
        assert!(
            add(path, wire::Fragment { id, ..first }, 1024)
                .unwrap()
                .is_none()
        );
    }
    for id in 9..65 {
        assert!(matches!(
            add(path, wire::Fragment { id, ..first }, 1024),
            Err(())
        ));
    }
    let other = Path {
        peer: addr(3),
        ..path
    };
    assert!(add(other, first, 1024).unwrap().is_none());
    assert_eq!(add(other, last, 1024).unwrap().unwrap().data, b"abcd");
}

#[test]
fn options_can_cross_the_fragment_boundary() {
    let (a, _b) = link();
    let (stack, _driver) = Stack::new(a, Policy::default()).unwrap();
    let _socket = stack.bind_with(addr(2), enabled()).unwrap();
    let header = wire::Header {
        source: addr(1),
        destination: addr(2),
        traffic_class: 0,
        hop_limit: 64,
        ip: wire::IpFields::V4 {
            dont_fragment: true,
            identification: 0,
        },
    };
    let mut out = [0; 128];
    // Odd length, alignment, original OCS zero, then a REQ across the split.
    for (offset, rdos, data) in [
        (8, None, &b"x\0\0\0\x06\x06"[..]),
        (14, Some(9), &[1, 2, 3, 4, 0][..]),
    ] {
        let n = header
            .encode_fragment(
                wire::Fragment {
                    id: 9,
                    offset,
                    rdos,
                    data,
                    report: Report::default(),
                },
                &[],
                &mut out,
            )
            .unwrap();
        assert!(route(&stack, &out[..n]));
    }
    let state = stack.0.state.lock();
    let Entry::Packet(obs, data) = &state.sockets[&addr(2)].queue[0] else {
        panic!("missing packet")
    };
    assert_eq!(data, b"x");
    let Surplus::Processed(report) = &obs.options else {
        panic!("missing REQ")
    };
    assert_eq!(report.datagram.request, Some(0x01020304));
}

#[tokio::test]
async fn per_fragment_requirements_and_datagram_crc() {
    let (a, _b) = link();
    let (stack, _driver) = Stack::new(a, Policy::default()).unwrap();
    let client = stack.bind_with(addr(1), enabled()).unwrap();
    let mut tx = client.create_sender();
    let required = ReceivePolicy::Require {
        datagram: Requirements::default().with(Required::Apc),
        fragment: Requirements::default()
            .with(Required::Request)
            .with(Required::Mds),
    };
    stack
        .bind_with(
            addr(2),
            SocketOptions {
                receive_policy: required,
                ..Default::default()
            },
        )
        .unwrap_err();
    let mut server = stack
        .bind_with(
            addr(2),
            SocketOptions {
                receive_policy: required,
                ..enabled()
            },
        )
        .unwrap();
    assert!(!inject(&stack, addr(1), addr(2), b"plain"));
    let data = vec![42; 2701];
    let datagram = SendDatagram::new(addr(2), &data);
    for repeat in [false, true] {
        let sent = tx
            .send_options(
                &datagram,
                SendOptions::default(),
                TransportOptions {
                    apc: true,
                    mds: Some(900),
                    request: Some(7),
                    per_fragment: repeat,
                    ..fragmented()
                },
            )
            .await
            .unwrap();
        let packets = take(&stack);
        assert_eq!(sent.packet_len, packets.iter().map(Vec::len).sum::<usize>());
        assert_eq!(sent.packets, 2);
        for packet in packets {
            assert!(packet.len() <= 1500);
            assert_eq!(route(&stack, &packet), repeat);
        }
    }
    let report = read(&mut server, &data).await;
    assert_eq!(report.apc_valid, Some(true));
    assert_eq!(report.request, Some(7));
    assert_eq!(report.mds, Some(900));
}

#[tokio::test]
async fn checksum_failure_is_advisory_unless_required() {
    let (a, _b) = link();
    let (stack, _driver) = Stack::new(a, Policy::default()).unwrap();
    let client = stack.bind_with(addr(1), enabled()).unwrap();
    let mut tx = client.create_sender();
    let options = TransportOptions {
        apc: true,
        ..Default::default()
    };
    tx.send_options(
        &SendDatagram::new(addr(2), b"data"),
        SendOptions {
            checksum: Some(wire::Checksum::OmitIpv4),
            ..Default::default()
        },
        options,
    )
    .await
    .unwrap();
    let mut packet = take(&stack).pop().unwrap();
    packet[28] = b'D';
    for policy in [
        ReceivePolicy::RejectSurplus,
        ReceivePolicy::Require {
            datagram: Requirements::default().with(Required::Apc),
            fragment: Requirements::default(),
        },
        ReceivePolicy::Optional,
    ] {
        let mut server = stack
            .bind_with(
                addr(2),
                SocketOptions {
                    receive_policy: policy,
                    receive_checksum: wire::Checksum::OmitIpv4,
                    ..enabled()
                },
            )
            .unwrap();
        if policy == ReceivePolicy::Optional {
            assert!(route(&stack, &packet));
            assert_eq!(read(&mut server, b"Data").await.apc_valid, Some(false));
        } else {
            assert!(!route(&stack, &packet));
        }
    }
}

#[test]
fn oldest_set_yields_under_global_pressure() {
    let mut cache = fragment::Cache::default();
    let now = tokio::time::Instant::now();
    let first = wire::Fragment {
        id: 1,
        offset: 8,
        rdos: None,
        data: b"abc",
        report: Report::default(),
    };
    let path = |n| Path {
        local: addr(2),
        peer: addr(n),
        interface: None,
    };
    for n in 3..=67 {
        assert!(
            cache
                .accept(
                    path(n),
                    first,
                    now + Duration::from_millis(n.into()),
                    Duration::from_secs(30),
                    65536
                )
                .unwrap()
                .is_none()
        );
    }
    let last = wire::Fragment {
        offset: 11,
        rdos: Some(12),
        data: b"d",
        ..first
    };
    let later = now + Duration::from_secs(1);
    assert_eq!(
        cache
            .accept(path(67), last, later, Duration::from_secs(30), 65536)
            .unwrap()
            .unwrap()
            .data,
        b"abcd"
    );
    assert!(
        cache
            .accept(path(3), last, later, Duration::from_secs(30), 65536)
            .unwrap()
            .is_none()
    );
}

#[test]
fn byte_pressure_allows_late_datagram_to_finish() {
    let mut cache = fragment::Cache::default();
    let now = tokio::time::Instant::now();
    let ttl = Duration::from_secs(120);
    let path = |n| Path {
        local: addr(2),
        peer: addr(n),
        interface: None,
    };
    let data = vec![7; 60000];
    let first = wire::Fragment {
        id: 1,
        offset: 8,
        rdos: None,
        data: &data,
        report: Report::default(),
    };
    for n in 3..=19 {
        assert!(
            cache
                .accept(path(n), first, now, ttl, 1 << 20)
                .unwrap()
                .is_none()
        );
    }
    for i in 0..24 {
        let f = wire::Fragment {
            offset: 8 + i * 1400,
            data: &data[..1400],
            rdos: (i == 23).then_some(33608),
            ..first
        };
        let packet = cache
            .accept(path(200), f, now + Duration::from_secs(1), ttl, 1 << 20)
            .unwrap();
        if i == 23 {
            assert_eq!(packet.unwrap().data, &data[..33600]);
        } else {
            assert!(packet.is_none());
        }
    }
}

#[test]
fn ipv6_privacy_addresses_share_source_quota() {
    let mut cache = fragment::Cache::default();
    let now = tokio::time::Instant::now();
    let mut path = Path {
        local: "[2001:db8:1::1]:80".parse().unwrap(),
        peer: "[2001:db8::1]:80".parse().unwrap(),
        interface: None,
    };
    let first = wire::Fragment {
        id: 1,
        offset: 8,
        rdos: None,
        data: b"x",
        report: Report::default(),
    };
    for i in 1..=9 {
        path.peer = format!("[2001:db8::{i}]:80").parse().unwrap();
        assert_eq!(
            cache
                .accept(path, first, now, Duration::from_secs(120), 65536)
                .is_ok(),
            i <= 8
        );
    }
    path.peer = "[2001:db8:0:1::1]:80".parse().unwrap();
    assert!(
        cache
            .accept(path, first, now, Duration::from_secs(120), 65536)
            .unwrap()
            .is_none()
    );
}
