use super::*;
use crate::DatagramMetadata;
use crate::{
    DatagramDemux, DatagramError, DatagramSender, DatagramSenderExt, DatagramSenderOwnedExt,
    DatagramSocket, DatagramSocketExt, DatagramSocketOwnedExt, DemuxBytes, DemuxConfig,
    DemuxedSocket, OwnedSendDatagram, SendDatagram,
    fingerprint::{FingerprintError, UdpFingerprint},
    proxy::{DatagramForwardService, EcnPolicy, Peer},
};
use rama_core::{Service, error::BoxError, graceful::WeakScope, io::Bridge, service::service_fn};
use rama_net::{
    ip::{
        IpPacket, IpProtocol, Ipv4Header,
        dispatch::Dispatcher,
        internet_checksum,
        io::{
            PacketCapabilities, PacketMetadata, PacketReceiver, PacketSender, PacketSenderExt,
            memory::linked_pair,
        },
    },
    stream::Socket as _,
};
use std::{
    io::{IoSlice, IoSliceMut},
    sync::atomic::{AtomicUsize, Ordering},
    task::{Context, Poll, Wake},
};

mod options;

fn addr(n: u8) -> SocketAddr {
    SocketAddr::from(([192, 0, 2, n], 443))
}

fn inject(stack: &Stack, from: SocketAddr, to: SocketAddr, data: &[u8]) -> bool {
    route(stack, &packet(from, to, data))
}

fn packet(from: SocketAddr, to: SocketAddr, data: &[u8]) -> Vec<u8> {
    let mut out = vec![0; 28 + data.len()];
    let len = wire::Header {
        source: from,
        destination: to,
        hop_limit: 64,
        traffic_class: 2,
        ip: wire::IpFields::V4 {
            dont_fragment: true,
            identification: 42,
        },
    }
    .encode(data, &[], wire::Checksum::Required, &mut out)
    .unwrap();
    assert_eq!(len, out.len());
    out
}

fn route(stack: &Stack, bytes: &[u8]) -> bool {
    Dispatcher::default()
        .dispatch(bytes, |p, i| (p == IpProtocol::UDP).then(|| stack.input(i)))
        .unwrap()
}

fn link() -> (
    rama_net::ip::io::memory::MemoryPacketEndpoint,
    rama_net::ip::io::memory::MemoryPacketEndpoint,
) {
    linked_pair(2.try_into().unwrap(), 1500.try_into().unwrap())
}

#[tokio::test(start_paused = true)]
async fn interleaving_expiry_and_rebind() {
    let (a, _b) = link();
    let (stack, _driver) = Stack::new(
        a,
        Policy {
            max_paths: 2,
            max_sockets: 2,
            receive_queue: 2,
            receive_bytes: 2,
            ..Default::default()
        },
    )
    .unwrap();
    let any = wildcard(addr(1));
    let mut socket = stack.bind(any).unwrap();
    let exact = stack
        .bind_with(
            addr(2),
            SocketOptions {
                peer: Some(addr(9)),
                ..Default::default()
            },
        )
        .unwrap();
    stack.bind(addr(3)).unwrap_err();
    assert!(!inject(&stack, addr(8), addr(2), b""));
    assert!(inject(&stack, addr(9), addr(2), b"x"));
    assert!(inject(&stack, addr(8), addr(1), b"ab"));
    assert!(!inject(&stack, addr(8), addr(1), b"c"));
    assert!(inject(&stack, addr(8), addr(3), b""));
    assert!(!inject(&stack, addr(8), addr(3), b""));
    let mut obs = [None, None];
    let mut meta = [DatagramMetadata::empty(); 2];
    let (count, buf) = recv_owned_observed(
        &mut socket,
        [Vec::<u8>::with_capacity(1), Vec::new()],
        &mut meta,
        &mut obs,
    )
    .await;
    assert_eq!(count.unwrap(), 2);
    assert_eq!(buf[0], b"a");
    assert!(meta[0].truncated);
    assert_eq!(meta[1].len, 0);
    let first = obs[0].as_ref().unwrap();
    let last = obs[1].as_ref().unwrap();
    assert_eq!(first.source, ObservationSource::Dispatcher);
    assert_eq!(first.ip_options.as_deref(), Some(b"".as_slice()));
    assert_eq!(first.path.local, addr(1));
    assert_eq!(last.path.local, addr(3));
    let mut sender = socket.create_sender();
    tokio::time::advance(Duration::from_secs(60)).await;
    sender.reply(last, b"ok").await.unwrap();
    assert!(inject(&stack, addr(7), addr(3), b""));
    assert!(socket.path(first.path).is_none());
    assert_eq!(socket.path(last.path).unwrap().sent, 1);
    tokio::time::advance(Duration::from_secs(120)).await;
    assert!(socket.path(last.path).is_none());
    assert!(inject(&stack, addr(8), addr(3), b""));
    assert!(matches!(
        sender.reply(last, b"").await,
        Err(DatagramError::Io(error)) if error.kind()==io::ErrorKind::AddrNotAvailable
    ));
    drop(socket);
    let new = stack.bind(any).unwrap();
    assert!(matches!(
        new.create_sender().reply(last, b"").await,
        Err(DatagramError::Io(error)) if error.kind()==io::ErrorKind::AddrNotAvailable
    ));
    drop(exact);
    let ephemeral = stack.bind("192.0.2.1:0".parse().unwrap()).unwrap();
    assert!(ephemeral.local_addr().unwrap().port() >= 49152);
}

#[tokio::test]
async fn bounded_sends_cancel_and_close() {
    let (a, _b) = link();
    let (stack, driver) = Stack::new(
        a,
        Policy {
            send_queue: 2,
            send_bytes: 56,
            ..Default::default()
        },
    )
    .unwrap();
    let mut socket = stack
        .bind_with(
            addr(1),
            SocketOptions {
                peer: Some(addr(2)),
                ..Default::default()
            },
        )
        .unwrap();
    let mut sender = socket.create_sender();
    let d = SendDatagram::new(addr(2), b"");
    assert_eq!(sender.send_batch(&[d, d, d]).await.unwrap(), 2);
    let mut cx = Context::from_waker(Waker::noop());
    assert!(sender.poll_send(&mut cx, &d).is_pending());
    let mut other = socket.create_sender();
    assert!(other.poll_send(&mut cx, &d).is_pending());
    assert_eq!(stack.0.state.lock().writers.len(), 2);
    drop(other);
    assert_eq!(stack.0.state.lock().writers.len(), 1);
    assert!(
        socket
            .poll_recv(
                &mut cx,
                &mut [IoSliceMut::new(&mut [])],
                &mut [DatagramMetadata::empty()]
            )
            .is_pending()
    );
    drop(socket);
    let _new = stack.bind(addr(1)).unwrap();
    assert!(matches!(
        sender.poll_send(&mut cx, &d),
        Poll::Ready(Err(DatagramError::Closed))
    ));
    drop(driver);
    stack.bind(addr(2)).unwrap_err();
}

#[tokio::test]
async fn matched_icmp_only() {
    let (a, _b) = link();
    let (stack, _driver) = Stack::new(a, Policy::default()).unwrap();
    let mut socket = stack
        .bind_with(
            addr(1),
            SocketOptions {
                peer: Some(addr(2)),
                ..Default::default()
            },
        )
        .unwrap();
    let mut sender = socket.create_sender();
    sender
        .send(SendDatagram::new(addr(2), &[7; 1400]))
        .await
        .unwrap();
    let sent = stack.0.state.lock().outgoing[0].clone();
    let report = |code: u8, flip: u8| {
        let mut msg = vec![3, code, 0, 0, 0, 0, 5, 0];
        msg.extend_from_slice(&sent[..28]);
        msg[35] ^= flip;
        let sum = internet_checksum(&msg);
        msg[2..4].copy_from_slice(&sum.to_be_bytes());
        let mut out = [0; 56];
        Ipv4Header::new(
            [192, 0, 2, 254].into(),
            [192, 0, 2, 1].into(),
            IpProtocol::ICMP,
        )
        .encode(&[], &msg, &mut out)
        .unwrap();
        route(&stack, &out)
    };
    assert!(!report(4, 1));
    assert!(report(4, 0));
    assert!(!report(4, 0));
    assert!(matches!(
        socket.recv(&mut []).await,
        Err(DatagramError::Io(error)) if crate::is_datagram_too_large(&error)
    ));
    sender
        .send(SendDatagram::new(addr(2), &[0; 1253]))
        .await
        .unwrap_err();
    let split = sender
        .send_ip_fragmented(
            &SendDatagram::new(addr(2), &[0; 1400]),
            SendOptions {
                dont_fragment: Some(false),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(split.effective_mtu, 1280);
    assert_eq!(split.packets, 2);
    sender.send(SendDatagram::new(addr(2), &[])).await.unwrap();
    assert!(!report(3, 0));
    assert_eq!(
        IpPacket::parse(&sent).unwrap().protocol(),
        Some(IpProtocol::UDP)
    );
}

#[tokio::test]
async fn relay_and_demux_over_packet_endpoints() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let (a, b) = link();
        let (left, rx) = Stack::new(a, Policy::default()).unwrap();
        let (right, tx) = Stack::new(b, Policy::default()).unwrap();
        let mut client = left.bind(addr(1)).unwrap();
        let server = left.bind(addr(4)).unwrap();
        let ingress = right
            .bind_with(
                addr(2),
                SocketOptions {
                    peer: Some(addr(1)),
                    ..Default::default()
                },
            )
            .unwrap();
        let egress = right
            .bind_with(
                addr(3),
                SocketOptions {
                    peer: Some(addr(4)),
                    ..Default::default()
                },
            )
            .unwrap();
        let service = DatagramForwardService::new(1500.try_into().unwrap(), EcnPolicy::Preserve);
        let relay = service.serve(Bridge::datagrams(
            Peer::connected(ingress).unwrap(),
            Peer::connected(egress).unwrap(),
        ));
        let n = |x: usize| x.try_into().unwrap();
        let demux = DatagramDemux::new(
            server,
            DemuxConfig {
                associations: n(4),
                queue: n(4),
                idle_timeout: Duration::from_secs(10),
                bytes: DemuxBytes::new(n(1500), n(4096), n(8192)).unwrap(),
            },
        );
        let serve = demux.serve(
            WeakScope::detached(),
            service_fn(|mut socket: DemuxedSocket<Sender>| async move {
                let mut sender = socket.create_sender();
                for expected in [b"".as_slice(), b"hello"] {
                    let mut obs = [None];
                    let mut meta = [DatagramMetadata::empty()];
                    let (n, buf) = recv_owned_observed(
                        &mut socket,
                        [Vec::<u8>::with_capacity(64)],
                        &mut meta,
                        &mut obs,
                    )
                    .await;
                    assert_eq!(n.unwrap(), 1);
                    assert_eq!(
                        obs[0].as_ref().unwrap().source,
                        ObservationSource::PacketLink
                    );
                    assert_eq!(obs[0].as_ref().unwrap().path.peer, addr(3));
                    assert_eq!(buf[0], expected);
                    sender
                        .send(SendDatagram::new(meta[0].peer, expected))
                        .await
                        .unwrap();
                }
                Ok::<_, BoxError>(())
            }),
        );
        let exchange = async {
            let mut sender = client.create_sender();
            for data in [b"".as_slice(), b"hello"] {
                let (sent, _batch) = sender
                    .send_owned([OwnedSendDatagram::new(addr(2), data.to_vec())])
                    .await;
                assert_eq!(sent.unwrap(), 1);
                let mut meta = [DatagramMetadata::empty()];
                let (received, buf) = client
                    .recv_owned([Vec::<u8>::with_capacity(64)], &mut meta)
                    .await;
                assert_eq!(received.unwrap(), 1);
                assert_eq!(buf[0], data);
                assert_eq!(meta[0].peer, addr(2));
            }
        };
        tokio::select! {
            ()=exchange=>{},
            r=serve=>panic!("demux stopped {r:?}"),
            r=relay=>panic!("relay stopped {r:?}"),
            r=rx.run()=>panic!("client driver stopped {r:?}"),
            r=tx.run()=>panic!("relay driver stopped {r:?}"),
        }
    })
    .await
    .unwrap();
}

fn feedback(stack: &Stack, kind: rama_net::ip::icmp::IcmpErrorKind) -> bool {
    let packet = stack.0.state.lock().outgoing.back().unwrap().clone();
    let ip = IpPacket::parse(&packet).unwrap();
    let mut out = [0; 1600];
    let len = rama_net::ip::icmp::encode_icmp_error(ip, ip.destination(), kind, &mut out)
        .unwrap()
        .unwrap();
    route(stack, &out[..len])
}

#[tokio::test]
async fn path_feedback_respects_floors_and_shared_listeners() {
    use rama_net::ip::icmp::IcmpErrorKind::{PacketTooBig, PortUnreachable};
    for (local, peer, floor) in [
        (addr(1), addr(2), 68),
        (
            "[2001:db8::1]:443".parse().unwrap(),
            "[2001:db8::2]:443".parse().unwrap(),
            1280,
        ),
    ] {
        let (a, _b) = link();
        let (stack, _driver) = Stack::new(a, Policy::default()).unwrap();
        let socket = stack.bind(local).unwrap();
        let mut tx = socket.create_sender();
        tx.send(SendDatagram::new(peer, &[0; 1400])).await.unwrap();
        assert!(!feedback(&stack, PacketTooBig { mtu: floor - 1 }));
        assert!(feedback(&stack, PacketTooBig { mtu: 1280 }));
        let path = Path {
            local,
            peer,
            interface: None,
        };
        assert_eq!(socket.path(path).unwrap().mtu, Some(1280));
        tx.send(SendDatagram::new(peer, b"")).await.unwrap();
        assert!(feedback(&stack, PortUnreachable));
        assert_eq!(socket.path(path).unwrap().last_error, Some(PortUnreachable));
        assert!(stack.0.state.lock().sockets[&local].queue.is_empty());
        drop(socket);
        let mut connected = stack
            .bind_with(
                local,
                SocketOptions {
                    peer: Some(peer),
                    ..Default::default()
                },
            )
            .unwrap();
        connected
            .create_sender()
            .send(SendDatagram::new(peer, b""))
            .await
            .unwrap();
        assert!(feedback(&stack, PortUnreachable));
        assert!(
            connected
                .recv(&mut [])
                .await
                .unwrap_err()
                .is_destination_unreachable()
        );
    }
}

#[tokio::test]
async fn observed_datagrams_survive_wrappers() {
    let (a, _b) = link();
    let (stack, _driver) = Stack::new(a, Policy::default()).unwrap();
    let socket = stack
        .bind(addr(1))
        .unwrap()
        .with_idle_timeout(Duration::from_secs(60));
    let mut wrapped = crate::PrefixedDatagramSocket::new(socket, []);
    assert!(inject(&stack, addr(2), addr(1), b""));
    assert!(inject(&stack, addr(3), addr(1), b"hi"));
    let mut observations = [None, None];
    let mut metadata = [DatagramMetadata::empty(); 2];
    let (count, buf) = recv_owned_observed(
        &mut wrapped,
        [vec![0u8; 2], vec![0u8; 2]],
        &mut metadata,
        &mut observations,
    )
    .await;
    assert_eq!(count.unwrap(), 2);
    assert!(buf[0].is_empty());
    assert_eq!(buf[1], b"hi");
    for (i, obs) in observations.into_iter().enumerate() {
        let obs = obs.unwrap();
        assert_eq!(obs.path.peer, addr(i as u8 + 2));
        assert_eq!(obs.udp_len, 8 + metadata[i].len);
    }
}

#[tokio::test(start_paused = true)]
async fn overrides_scopes_ids_and_budgets() {
    let (a, _b) = link();
    let (stack, _driver) = Stack::new(
        a,
        Policy {
            interface: Some(7),
            source_ipv4: Some([192, 0, 2, 1].into()),
            ..Default::default()
        },
    )
    .unwrap();
    let local = wildcard(addr(1));
    let socket = stack
        .bind_with(
            local,
            SocketOptions {
                send: SendOptions {
                    hop_limit: Some(20),
                    traffic_class: Some(TrafficClass::from_bits(0x20)),
                    ..Default::default()
                },
                udp_options: true,
                ..Default::default()
            },
        )
        .unwrap();
    stack.bind(local).unwrap_err();
    stack.bind("[fe80::1%5]:44".parse().unwrap()).unwrap_err();
    let mut sender = socket.create_sender();
    let d = SendDatagram::new(addr(2), b"abc").with_ecn(crate::EcnCodepoint::Ect1);
    let options = SendOptions {
        dont_fragment: Some(false),
        hop_limit: Some(50),
        max_packet_size: Some(9000),
        ..Default::default()
    };
    let report = sender.send_with(&d, options, &[1, 0]).await.unwrap();
    assert_eq!(report.header.source, addr(1));
    assert_eq!(report.header.hop_limit, 50);
    assert_eq!(report.header.traffic_class, 0x21);
    assert!(report.size_clamped);
    let second = sender.send_with(&d, options, &[0]).await.unwrap();
    assert_ne!(second.header.ip, report.header.ip);
    let manual = SendOptions {
        identification: Some(7),
        ..options
    };
    sender.send_with(&d, manual, &[]).await.unwrap();
    let repeated = sender.send_with(&d, manual, &[]).await.unwrap();
    assert!(repeated.forced_df);
    assert_eq!(
        repeated.header.ip,
        wire::IpFields::V4 {
            dont_fragment: true,
            identification: 7
        }
    );
    tokio::time::advance(Duration::from_secs(120)).await;
    sender.send_with(&d, manual, &[]).await.unwrap();
    sender.send(d.with_source_interface(8)).await.unwrap_err();
    sender
        .send(SendDatagram::new(addr(2), &[0; 1473]))
        .await
        .unwrap_err();
    let v6 = stack.bind("[fe80::1%7]:44".parse().unwrap()).unwrap();
    let peer: SocketAddr = "[fe80::2%7]:44".parse().unwrap();
    let report = v6
        .create_sender()
        .send_with(
            &SendDatagram::new(peer, b"hi"),
            SendOptions {
                flow_label: Some(997),
                ..Default::default()
            },
            &[],
        )
        .await
        .unwrap();
    assert_eq!(report.header.ip, wire::IpFields::V6 { flow_label: 997 });
}

#[test]
fn rejects_broken_capabilities() {
    let small = linked_pair(1.try_into().unwrap(), 27.try_into().unwrap());
    assert!(matches!(
        Stack::new(small.0, Policy::default()),
        Err(PacketIoError::Io(_))
    ));
}

#[tokio::test(start_paused = true)]
async fn id_pressure_isolated_across_paths() {
    let now = tokio::time::Instant::now();
    let mut ids = Identification::default();
    for _ in 0..70000 {
        for n in 2..6 {
            let _reservation = ids.reserve(addr(1).ip(), addr(n).ip(), None, now);
        }
    }
    assert!(ids.reserve(addr(1).ip(), addr(2).ip(), None, now).is_none());
    assert!((6..=255).any(|n| ids.reserve(addr(1).ip(), addr(n).ip(), None, now).is_some()));
    assert!(
        ids.reserve(
            addr(1).ip(),
            addr(2).ip(),
            None,
            now + Duration::from_secs(120)
        )
        .is_some()
    );
}

#[test]
fn ephemeral_search_visits_occupied_ports() {
    let (a, _b) = link();
    let (stack, _driver) = Stack::with_entropy(a, Policy::default(), || (0, 2)).unwrap();
    let _occupied = stack.bind("192.0.2.1:49152".parse().unwrap()).unwrap();
    let socket = stack.bind("0.0.0.0:0".parse().unwrap()).unwrap();
    assert_eq!(socket.local_addr().unwrap().port(), 49155);
}

#[tokio::test]
async fn wire_options_stay_with_their_own_batch_entry() {
    let (a, _b) = link();
    let (stack, _driver) = Stack::new(
        a,
        Policy {
            receive_bytes: 7,
            ..Default::default()
        },
    )
    .unwrap();
    let mut socket = stack
        .bind_with(
            addr(2),
            SocketOptions {
                udp_options: true,
                ..Default::default()
            },
        )
        .unwrap();
    let mut bytes = [0; 64];
    let len = wire::Header {
        source: addr(1),
        destination: addr(2),
        hop_limit: 42,
        traffic_class: 3,
        ip: wire::IpFields::V4 {
            dont_fragment: true,
            identification: 17,
        },
    }
    .encode(b"x", &[1, 0, 0], wire::Checksum::Required, &mut bytes)
    .unwrap();
    let mut out = [0; 80];
    let n = Ipv4Header::new(
        [192, 0, 2, 1].into(),
        [192, 0, 2, 2].into(),
        IpProtocol::UDP,
    )
    .encode(&[1, 1, 0, 0], &bytes[20..len], &mut out)
    .unwrap();
    for _ in 0..2 {
        assert!(route(&stack, &out[..n]));
        assert!(!inject(&stack, addr(4), addr(2), b"x"));
        assert!(inject(&stack, addr(3), addr(2), b""));
        let mut metadata = [DatagramMetadata::empty(); 2];
        let mut obs = [None, None];
        let mut data = [0; 1];
        let count = socket
            .recv_observed(
                &mut [IoSliceMut::new(&mut data), IoSliceMut::new(&mut [])],
                &mut metadata,
                &mut obs,
            )
            .await
            .unwrap();
        assert_eq!(count, 2);
        let first = obs[0].as_ref().unwrap();
        let second = obs[1].as_ref().unwrap();
        assert_eq!(first.ip_options.as_deref(), Some([1, 1, 0, 0].as_slice()));
        assert_eq!(first.options, Surplus::Present(Box::new([1, 0])));
        assert!(first.binding_id().is_some());
        assert_eq!(first.binding_id(), second.binding_id());
        assert!(first.path_generation().is_some());
        assert_ne!(first.path_generation(), second.path_generation());
        assert_eq!(second.options, Surplus::Absent);
        assert_eq!(second.path.peer, addr(3));
        assert_eq!(second.udp_len, 8);
        assert_eq!(&data, b"x");
    }
    assert_eq!(stack.counters().bytes_full, 2);
}

#[test]
fn single_path_capacity_reuses_the_slot_without_reviving_old_replies() {
    let (a, _b) = link();
    let (stack, _driver) = Stack::new(
        a,
        Policy {
            max_paths: 1,
            ..Default::default()
        },
    )
    .unwrap();
    let socket = stack.bind(addr(1)).unwrap();
    let key = Path {
        local: addr(1),
        peer: addr(2),
        interface: None,
    };
    assert!(inject(&stack, addr(2), addr(1), b"a"));
    let first = socket.path(key).unwrap();
    assert!(inject(&stack, addr(2), addr(1), b"b"));
    assert_eq!(socket.path(key).unwrap().received, 2);
    assert!(inject(&stack, addr(3), addr(1), b"c"));
    assert!(socket.path(key).is_none());
    assert!(inject(&stack, addr(2), addr(1), b"d"));
    let fresh = socket.path(key).unwrap();
    assert_ne!(fresh.generation, first.generation);
    assert_eq!(fresh.received, 1);
}

#[tokio::test]
async fn burst_wakes_each_reader_after_enqueue_and_survives_drops() {
    struct Reader {
        stack: Stack,
        local: SocketAddr,
        queued: AtomicUsize,
    }

    impl Wake for Reader {
        fn wake(self: Arc<Self>) {
            let state = self
                .stack
                .0
                .state
                .try_lock()
                .expect("wake outside the stack lock");
            let count = state.sockets[&self.local].queue.len();
            assert_eq!(self.queued.swap(count, Ordering::Relaxed), 0);
        }
    }

    let (a, b) = linked_pair(8.try_into().unwrap(), 1500.try_into().unwrap());
    let mut tx = a.create_sender().unwrap();
    let (stack, driver) = Stack::new(
        b,
        Policy {
            receive_queue: 4,
            ..Default::default()
        },
    )
    .unwrap();
    let mut driver = std::pin::pin!(driver.run());
    let mut sockets = [stack.bind(addr(1)).unwrap(), stack.bind(addr(2)).unwrap()];
    let readers = sockets.each_mut().map(|socket| {
        let reader = Arc::new(Reader {
            stack: stack.clone(),
            local: socket.local,
            queued: AtomicUsize::new(0),
        });
        let waker = Waker::from(reader.clone());
        assert!(
            socket
                .poll_recv(
                    &mut Context::from_waker(&waker),
                    &mut [IoSliceMut::new(&mut [0])],
                    &mut [DatagramMetadata::empty()]
                )
                .is_pending()
        );
        reader
    });
    // Two interleaved bursts. The first must wake both readers with two
    // packets each. The second fills the queues before either reader polls.
    for byte in 0..4 {
        for dst in [1, 2] {
            tx.send(&packet(addr(3), addr(dst), &[byte])).await.unwrap();
        }
    }
    assert!(
        driver
            .as_mut()
            .poll(&mut Context::from_waker(Waker::noop()))
            .is_pending()
    );
    for dst in [1, 2] {
        assert!(!inject(&stack, addr(3), addr(dst), &[4]));
    }
    assert_eq!(stack.counters().queue_full, 2);
    for (socket, reader) in sockets.iter_mut().zip(readers) {
        assert_eq!(reader.queued.load(Ordering::Relaxed), 2);
        for byte in 0..4 {
            let mut buf = [0];
            socket.recv(&mut buf).await.unwrap();
            assert_eq!(buf, [byte]);
        }
    }
    tx.send(&packet(addr(3), addr(1), &[42])).await.unwrap();
    assert!(
        driver
            .as_mut()
            .poll(&mut Context::from_waker(Waker::noop()))
            .is_pending()
    );
    let mut buf = [0];
    sockets[0].recv(&mut buf).await.unwrap();
    assert_eq!(buf, [42]);
}

#[tokio::test(start_paused = true)]
async fn reversed_ip_fragments_reach_udp_once() {
    use rama_net::ip::io::PacketReceiverExt;

    for (local, dst) in [
        (addr(1), addr(2)),
        (
            "[2001:db8::1]:4000".parse().unwrap(),
            "[2001:db8::2]:7000".parse().unwrap(),
        ),
    ] {
        let (a, mut capture) = link();
        let (inject, b) = link();
        let (client, tx) = Stack::new(a, Policy::default()).unwrap();
        let (server, rx) =
            Stack::with_ip_reassembly(b, Policy::default(), Default::default()).unwrap();

        let socket = client.bind(local).unwrap();
        let mut sender = socket.create_sender();
        let mut listener = server.bind(dst).unwrap();
        let mut wire = inject.create_sender().unwrap();

        let payload: Vec<_> = (0..4003).map(|i| (i % 251) as u8).collect();
        let datagram = SendDatagram::new(dst, &payload);
        sender.send(datagram).await.unwrap_err();
        if local.is_ipv4() {
            sender
                .send_ip_fragmented(&datagram, SendOptions::default())
                .await
                .unwrap_err();
        }

        let opts = SendOptions {
            dont_fragment: Some(false),
            max_packet_size: Some(1280),
            ..Default::default()
        };

        let exercise = async {
            let mut last_id = None;
            for reverse in [true, false] {
                let report = sender.send_ip_fragmented(&datagram, opts).await.unwrap();
                assert_eq!(report.packets, 4);

                let mut packets = Vec::new();
                for _ in 0..report.packets {
                    let mut buf = vec![0; 1500];
                    let n = capture.recv(&mut buf).await.unwrap().len;
                    assert!(n <= 1280);
                    buf.truncate(n);
                    packets.push(buf);
                }

                let id = IpPacket::parse(&packets[0])
                    .unwrap()
                    .fragment()
                    .unwrap()
                    .identification;
                assert_ne!(last_id, Some(id));
                last_id = Some(id);
                assert_eq!(
                    report.packet_len,
                    packets.iter().map(Vec::len).sum::<usize>()
                );

                let mut out = [0; 4096];
                if reverse {
                    packets.reverse();
                }
                let last = packets.pop().unwrap();
                for b in &packets {
                    wire.send(b).await.unwrap();
                }
                tokio::time::timeout(Duration::from_millis(1), listener.recv(&mut out))
                    .await
                    .unwrap_err();

                wire.send(&last).await.unwrap();
                let mut observations = [None];
                let mut metadata = [DatagramMetadata::empty()];
                listener
                    .recv_observed(
                        &mut [IoSliceMut::new(&mut out)],
                        &mut metadata,
                        &mut observations,
                    )
                    .await
                    .unwrap();
                let meta = metadata[0];
                let observation = observations[0].as_ref().unwrap();
                assert!(observation.ip_reassembled);
                assert_eq!(
                    UdpFingerprint::compute_from_observation(observation),
                    Err(FingerprintError::Reassembled)
                );
                assert_eq!(&out[..meta.len], payload);
                assert_eq!(meta.peer, local);
                tokio::time::timeout(Duration::from_millis(1), listener.recv(&mut out))
                    .await
                    .unwrap_err();
            }
        };

        tokio::select! {
            r=tx.run()=>panic!("sender stopped {r:?}"),
            r=rx.run()=>panic!("receiver stopped {r:?}"),
            r=tokio::time::timeout(Duration::from_secs(2),exercise)=>r.unwrap()
        }
    }
}

#[tokio::test(start_paused = true)]
async fn ip_fragmentation_respects_the_original_packet_length_limit() {
    for (local, dst, max) in [
        (addr(1), addr(2), crate::MAX_UDP_PAYLOAD_IPV4),
        (
            "[2001:db8::1]:4000".parse().unwrap(),
            "[2001:db8::2]:7000".parse().unwrap(),
            crate::MAX_UDP_PAYLOAD_IPV6,
        ),
    ] {
        // A link large enough for a maximum IPv6 packet also fits lengths
        // that are unrepresentable in the IPv4 Total Length field.
        let (a, _peer) = linked_pair(2.try_into().unwrap(), 65575.try_into().unwrap());
        let (stack, _driver) = Stack::new(a, Policy::default()).unwrap();
        let socket = stack.bind(local).unwrap();
        let mut sender = socket.create_sender();
        let payload = vec![42; max + 1];

        for mtu in [65575, 1500] {
            let options = SendOptions {
                dont_fragment: Some(false),
                max_packet_size: Some(mtu),
                ..Default::default()
            };
            let too_long = SendDatagram::new(dst, &payload);
            assert!(matches!(
                sender.send_ip_fragmented(&too_long,options).await,
                Err(DatagramError::PayloadTooLarge{len,max:limit}) if len==max+1 && limit==max
            ));

            let exact = SendDatagram::new(dst, &payload[..max]);
            let sent = sender.send_ip_fragmented(&exact, options).await.unwrap();
            assert_eq!(sent.packets > 1, mtu == 1500);
        }
    }
}

#[tokio::test(start_paused = true)]
async fn reserved_fragment_id_refuses_only_the_current_send() {
    let (a, _peer) = link();
    let (stack, _driver) = Stack::new(a, Policy::default()).unwrap();
    let socket = stack.bind(addr(1)).unwrap();
    let mut sender = socket.create_sender();
    let options = SendOptions {
        dont_fragment: Some(false),
        identification: Some(7),
        ..Default::default()
    };
    let datagram = SendDatagram::new(addr(2), &[42; 2000]);
    let first = sender.send_ip_fragmented(&datagram, options).await.unwrap();
    let err = sender
        .send_ip_fragmented(&datagram, options)
        .await
        .unwrap_err();
    assert_eq!(err.send_failure(), crate::SendFailure::Datagram);
    assert!(matches!(err,DatagramError::Io(e) if e.kind()==std::io::ErrorKind::AddrNotAvailable));

    {
        let state = stack.0.state.lock();
        assert_eq!(state.outgoing.len(), first.packets);
        assert_eq!(state.bytes, first.packet_len);
        assert!(state.writers.is_empty());
    }

    tokio::time::advance(Duration::from_secs(120)).await;
    sender.send_ip_fragmented(&datagram, options).await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn cancelled_ip_send_never_queues_a_prefix() {
    let (a, _peer) = link();
    let (stack, driver) = Stack::new(
        a,
        Policy {
            send_queue: 2,
            ..Default::default()
        },
    )
    .unwrap();
    let socket = stack.bind(addr(1)).unwrap();
    let mut sender = socket.create_sender();
    sender
        .send(SendDatagram::new(addr(2), b"first"))
        .await
        .unwrap();

    let opts = SendOptions {
        dont_fragment: Some(false),
        ..Default::default()
    };
    let d = SendDatagram::new(addr(2), &[0; 2000]);
    tokio::time::timeout(Duration::from_secs(1), sender.send_ip_fragmented(&d, opts))
        .await
        .unwrap_err();
    assert_eq!(stack.0.state.lock().outgoing.len(), 1);

    let huge = SendDatagram::new(addr(2), &[0; 4000]);
    sender.send_ip_fragmented(&huge, opts).await.unwrap_err();

    drop(driver);
    assert!(stack.0.state.lock().outgoing.is_empty());
    sender.send_ip_fragmented(&d, opts).await.unwrap_err();
}

#[tokio::test(start_paused = true)]
async fn idle_ip_expiry_releases_capacity_without_cancelling_receive() {
    use rama_net::ip::fragment::{Fragmenter, Limits};

    let (a, b) = link();
    let mut tx = a.create_sender().unwrap();
    let limits = Limits {
        datagrams: 1,
        ..Default::default()
    };
    let (stack, driver) = Stack::with_ip_reassembly(b, Policy::default(), limits).unwrap();
    let mut listener = stack.bind(addr(2)).unwrap();
    let task = tokio::spawn(driver.run());

    let mut wire = [0; 1500];
    for id in [1, 2] {
        let mut bytes = packet(addr(1), addr(2), &[id; 128]);
        bytes[4..6].copy_from_slice(&u16::from(id).to_be_bytes());
        bytes[6] = 0;
        bytes[10..12].fill(0);
        let sum = internet_checksum(&bytes[..20]);
        bytes[10..12].copy_from_slice(&sum.to_be_bytes());
        let mut plan = Fragmenter::new(IpPacket::parse(&bytes).unwrap(), 100, 0).unwrap();
        let n = plan.write_next(&mut wire).unwrap();
        tx.send(&wire[..n]).await.unwrap();
        if id == 1 {
            // The second ID can enter a one-slot cache only if the timer
            // drained the first queue while no receive was ready.
            tokio::time::sleep(Duration::from_secs(61)).await;
        } else {
            let n = plan.write_next(&mut wire).unwrap();
            tx.send(&wire[..n]).await.unwrap();
        }
    }

    let mut out = [0; 128];
    let meta = tokio::time::timeout(Duration::from_secs(1), listener.recv(&mut out))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(meta.len, 128);
    assert_eq!(out, [2; 128]);

    task.abort();
    assert!(task.await.unwrap_err().is_cancelled());
}

#[tokio::test(start_paused = true)]
async fn fragment_rejection_is_packet_local() {
    for enabled in [false, true] {
        let (a, b) = link();
        let mut sender = a.create_sender().unwrap();
        let (stack, driver) = if enabled {
            Stack::with_ip_reassembly(b, Policy::default(), Default::default()).unwrap()
        } else {
            Stack::new(b, Policy::default()).unwrap()
        };
        let mut socket = stack.bind(addr(2)).unwrap();
        let task = tokio::spawn(driver.run());

        let mut first = [0; 36];
        Ipv4Header::new(
            [192, 0, 2, 1].into(),
            [192, 0, 2, 2].into(),
            IpProtocol::UDP,
        )
        .try_with_fragment(0, true)
        .unwrap()
        .encode(&[], &[42; 16], &mut first)
        .unwrap();
        sender.send(&first).await.unwrap();

        // Same offset with different bytes invalidates the queued set.
        first[35] ^= 1;
        sender.send(&first).await.unwrap();
        sender.send(&packet(addr(1), addr(2), b"ok")).await.unwrap();

        let mut data = [0; 2];
        tokio::time::timeout(Duration::from_secs(1), socket.recv(&mut data))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&data, b"ok");
        assert_eq!(
            stack.counters().rejected_fragments,
            if enabled { 1 } else { 2 }
        );
        task.abort();
        assert!(task.await.unwrap_err().is_cancelled());
    }
}

#[tokio::test]
async fn zero_fragment_id_depends_on_sender_capability() {
    // Exercise admission through the owned adapter before polling the driver.
    // Only the transmit side advertises ID rewriting.
    #[derive(Debug, Clone, Copy)]
    struct Link(bool);

    impl PacketReceiver for Link {
        type Sender = Self;

        fn create_sender(&self) -> Result<Self, PacketIoError> {
            Ok(*self)
        }

        fn capabilities(&self) -> PacketCapabilities {
            PacketCapabilities::new(1500, 1, 1)
        }

        fn poll_recv(
            &mut self,
            _: &mut Context<'_>,
            _: &mut [IoSliceMut<'_>],
            _: &mut [PacketMetadata],
        ) -> Poll<Result<usize, PacketIoError>> {
            Poll::Pending
        }
    }

    impl PacketSender for Link {
        fn capabilities(&self) -> PacketCapabilities {
            let mut caps = PacketReceiver::capabilities(self);
            caps.rewrites_zero_ipv4_id = self.0;
            caps
        }

        fn poll_send(
            &mut self,
            _: &mut Context<'_>,
            _: &[IoSlice<'_>],
        ) -> Poll<Result<usize, PacketIoError>> {
            Poll::Pending
        }

        fn poll_close(&mut self, _: &mut Context<'_>) -> Poll<Result<(), PacketIoError>> {
            Poll::Ready(Ok(()))
        }
    }

    for rewrites in [false, true] {
        let (stack, _driver) = Stack::new(Link(rewrites), Policy::default()).unwrap();
        let socket = stack.bind(addr(1)).unwrap();
        let mut tx = socket.create_sender();
        let result = tx
            .send_ip_fragmented(
                &SendDatagram::new(addr(2), &[0; 2000]),
                SendOptions {
                    dont_fragment: Some(false),
                    identification: Some(0),
                    ..Default::default()
                },
            )
            .await;
        if rewrites {
            assert!(
                matches!(result,Err(DatagramError::Io(e)) if e.kind()==std::io::ErrorKind::InvalidInput)
            );
            assert!(stack.0.state.lock().outgoing.is_empty());
        } else {
            assert_eq!(result.unwrap().packets, 2);
        }
        tx.send(SendDatagram::new(addr(2), b"next")).await.unwrap();
    }
}
