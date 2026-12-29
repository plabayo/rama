use super::*;
#[cfg(any(
    feature = "boring",
    all(feature = "rustls", any(feature = "aws-lc", feature = "ring"))
))]
use crate::{ConnectionError, test_helpers};
use crate::{ConnectionIdGenerator as _, proxy::backend::destination};
use rama_core::graceful::WeakScope;
#[cfg(windows)]
use rama_net::socket::core::{Domain, Socket, Type};
use rama_net::socket::handoff::{Owned, send_sockets};
use rama_udp::{DatagramMetadata, EcnCodepoint};
use std::{
    future::poll_fn,
    io::{IoSliceMut, Write as _},
    net::{SocketAddrV6, UdpSocket as StdUdpSocket},
    num::NonZeroUsize,
    slice,
    sync::atomic::{AtomicUsize, Ordering},
    task::{Context, Poll, Wake},
};
use tokio::{sync::Notify, time::timeout};

#[test]
fn route_record_preserves_v1_limits_and_lease() {
    let record = wire::RouteRecord {
        format: wire::FrameVersion::V1,
        group_limit: 4096,
        key: RoutingKey([0xab; RoutingKey::SIZE]),
        lease: Duration::from_millis(1234),
    };
    let mut bytes = record.encode();
    let mut expected = [0xab; 41];
    expected[..5].copy_from_slice(&[1, 0, 0, 16, 0]);
    expected[37..].copy_from_slice(&[0, 0, 4, 0xd2]);
    assert_eq!(bytes, expected);
    let decoded = wire::RouteRecord::decode(&expected).unwrap();
    assert_eq!(decoded.group_limit, record.group_limit);
    assert_eq!(decoded.key.0, record.key.0);
    assert_eq!(decoded.lease, record.lease);
    bytes[1] = 0xff;
    assert!(wire::RouteRecord::decode(&bytes).is_none());
    bytes = expected;
    bytes[37] = 0xff;
    assert!(wire::RouteRecord::decode(&bytes).is_none());
}

#[test]
fn forwarding_preserves_path_and_rejects_truncation() {
    let mut meta = DatagramMetadata::empty();
    meta.peer = SocketAddrV6::new("fe80::1".parse().unwrap(), 8754, 17, 8).into();
    meta.local = SocketAddress::local_ipv4(443);
    meta.interface_index = Some(8);
    meta.ecn = Some(EcnCodepoint::Ce);
    meta.len = wire::PAYLOAD;
    meta.original_len = meta.len;
    let mut header = wire::encode_header(&meta);
    // A replacement may be talking to a worker built from older sources.
    // Pin both address families independently of our decoder.
    assert_eq!(
        header,
        [
            1, 0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0x22, 0x32, 0, 0, 0, 17, 0, 0,
            0, 8, // port, flow, scope
            0, 127, 0, 0, 1, 1, 0xbb, // IPv4 and port
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 8, 0, 0,
            3, // interface, single datagram, CE
        ]
    );
    let len = header.len() + meta.len;
    let unpacked = wire::decode_header(&header, len, meta.len).unwrap();
    assert_eq!(unpacked, meta);
    assert_eq!(unpacked.peer.into_std(), meta.peer.into_std());
    assert!(wire::decode_header(&header, len, meta.len - 1).is_none());
    assert!(wire::decode_header(&header, wire::HEADER - 1, meta.len).is_none());
    assert!(wire::decode_header(&header, len + 1, meta.len + 1).is_none());
    header[2 * wire::ADDRESS - 1] = 1; // Nonzero IPv4 padding
    assert!(wire::decode_header(&header, len, meta.len).is_none());
    header[2 * wire::ADDRESS - 1] = 0;
    header[wire::HEADER - 1] = 4;
    assert!(wire::decode_header(&header, len, meta.len).is_none());
    header[wire::HEADER - 1] = 0;
    header[0] = 2;
    assert!(wire::decode_header(&header, len, meta.len).is_none());
}

#[test]
fn private_groups_enforce_the_endpoint_receive_limits() {
    let mut meta = DatagramMetadata::empty();
    let mut decode = |stride, len| {
        meta.segment_size = NonZeroUsize::new(stride);
        wire::decode_header(&wire::encode_header(&meta), wire::HEADER + len, len)
    };
    let max = crate::driver::MAX_RECEIVE_SEGMENTS;
    assert_eq!(
        decode(wire::PAYLOAD, wire::PAYLOAD * max)
            .unwrap()
            .segment_count(),
        max
    );
    assert!(decode(wire::PAYLOAD, wire::PAYLOAD).is_none());
    assert!(decode(wire::PAYLOAD + 1, 2 * wire::PAYLOAD).is_none());
    assert!(decode(1, max + 1).is_none());
}

#[cfg(windows)]
#[test]
fn private_loopback_rejects_other_senders_and_port_reuse() -> io::Result<()> {
    let (forward, receive) = datagrams()?;
    for socket in [&forward, &receive] {
        let other = Socket::new(Domain::IPV4, Type::DGRAM, None)?;
        other.set_reuse_address(true)?;
        other.bind(&socket.local_addr()?.into()).unwrap_err();
    }
    let unrelated = Datagram::bind("127.0.0.1:0")?;
    unrelated.send_to(b"foreign", receive.local_addr()?)?;
    forward.send(b"private")?;
    receive.set_read_timeout(Some(Duration::from_secs(2)))?;
    let mut buffer = [0; 8];
    let len = receive.recv(&mut buffer)?;
    assert_eq!(&buffer[..len], b"private");
    Ok(())
}

fn worker(addr: SocketAddress, previous: Vec<routes::Route>) -> (Worker, (Datagram, Lifetime)) {
    let (forward, receive) = datagrams().unwrap();
    forward.set_nonblocking(true).unwrap();
    let (owner, reader) = lifetime().unwrap();
    owner.set_nonblocking(true).unwrap();
    (
        Worker {
            addr,
            key: RoutingKey::generate().unwrap(),
            forward,
            group_limit: wire::PAYLOAD * crate::driver::MAX_RECEIVE_SEGMENTS,
            owner,
            state: Arc::new(Mutex::new(State {
                phase: Phase::Staged,
                reader: None,
                previous,
                router: None,
                shutdown: None,
                stats: Stats::default(),
            })),
        },
        (receive, reader),
    )
}

fn transfer(workers: &[Worker]) -> io::Result<Routes> {
    let (old, next) = Control::pair()?;
    Routes::send(&old, workers)?;
    drop(old);
    Routes::receive(&next)
}

#[test]
fn routes_follow_addresses_and_skip_dead_generations() {
    let a = SocketAddress::local_ipv4(443);
    let b = SocketAddress::local_ipv6(443);
    let (first, rx) = worker(a, Vec::new());
    let (other, _other_rx) = worker(b, Vec::new());
    let mut incoming = transfer(&[first, other]).unwrap();
    assert_eq!(incoming.take(b).len(), 1);
    let mut generation = incoming.take(a);
    assert!(incoming.is_empty());
    let mut receivers = vec![rx];
    for count in 2..=MAX_DRAINING_GENERATIONS {
        let (next, receive) = worker(a, generation);
        receivers.push(receive);
        generation = transfer(&[next]).unwrap().take(a);
        assert_eq!(generation.len(), count);
    }
    let (next, _rx) = worker(a, generation);
    assert!(transfer(slice::from_ref(&next)).is_err());
    drop(receivers);
    assert_eq!(transfer(&[next]).unwrap().take(a).len(), 1);
}

#[tokio::test]
async fn staged_socket_never_reads_and_rollback_resumes() {
    let public = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = public.local_addr().unwrap();
    let probe = public.into_std().unwrap();
    let duplicate = probe.try_clone().unwrap();
    let socket = UdpSocket::from_std(duplicate).unwrap();
    let (worker, endpoint) = Worker::prepare(
        socket,
        Endpoint::build(WeakScope::detached()),
        &mut Routes::default(),
    )
    .unwrap();
    let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    for _ in 0..2 {
        peer.send_to(b"probe", addr).await.unwrap();
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert_eq!(probe.recv(&mut [0; 8]).unwrap(), 5);
        worker.activate();
        worker.switch(Phase::Quiesced);
    }
    peer.send_to(b"active", addr).await.unwrap();
    timeout(Duration::from_secs(5), async {
        loop {
            match probe.peek_from(&mut [0; 8]) {
                Ok((len, _)) => {
                    assert_eq!(len, 6);
                    break;
                }
                Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                    tokio::task::yield_now().await
                }
                Err(err) => panic!("peek failed: {err}"),
            }
        }
    })
    .await
    .unwrap();
    worker.activate();
    timeout(Duration::from_secs(5), async {
        while probe.peek_from(&mut [0; 8]).is_ok() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    assert!(!endpoint.is_closed());
    worker.drain();
    drop(worker);
    // Loss of the last reader must stop even an idle endpoint.
    timeout(Duration::from_secs(5), async {
        while !endpoint.is_closed() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    endpoint.shutdown().await;
}

#[test]
fn routed_retry_and_rotated_cids_do_not_pin_unknown_packets() {
    let mut current = RoutedConnectionIdGenerator::from_key(&[1; 32]);
    let mut old = RoutedConnectionIdGenerator::from_key(&[2; 32]);
    let mut router = IssuedCids::new(1);
    router.register(Owner::Previous(0), old.clone());
    router.register(Owner::Current, current.clone());
    let mut initial = [0; 1200];
    initial[..6].copy_from_slice(&[0xc0, 0, 0, 0, 1, 20]);
    initial[28..30].copy_from_slice(&[0x44, 0x92]);
    let owner = |r: &mut IssuedCids<Owner>, packet: &[u8]| {
        let (cid, _) = destination(packet).unwrap();
        r.lookup(cid)
    };
    assert_eq!(owner(&mut router, &initial), None);
    initial[6..26].copy_from_slice(&old.generate_cid());
    assert_eq!(owner(&mut router, &initial), Some(Owner::Previous(0)));
    let mut short = [0x40; 40];
    for _ in 0..3 {
        short[1..21].copy_from_slice(&current.generate_cid());
        assert_eq!(owner(&mut router, &short), Some(Owner::Current));
        short[1..21].copy_from_slice(&old.generate_cid());
        assert_eq!(owner(&mut router, &short), Some(Owner::Previous(0)));
    }
    router.retire(Owner::Previous(0));
    assert_eq!(owner(&mut router, &short), None);
}

#[test]
fn mixed_batch_forwards_old_and_compacts_local_in_order() {
    let addr = SocketAddress::local_ipv4(443);
    let (old, (rx, _reader)) = worker(addr, Vec::new());
    let mut issuer = old.key.issuer();
    let mut router = IssuedCids::new(1);
    router.register(Owner::Previous(0), issuer.clone());
    let (current, _) = worker(addr, transfer(&[old]).unwrap().take(addr));
    let mut packets = [[0x40; 40]; 4];
    let mut metadata = [DatagramMetadata::empty(); 4];
    for (i, packet) in packets.iter_mut().enumerate() {
        if i % 2 == 0 {
            packet[1..21].copy_from_slice(&issuer.generate_cid());
        }
        packet[21] = i as u8;
        metadata[i].len = packet.len();
        metadata[i].original_len = packet.len();
        metadata[i].local = addr;
        metadata[i].peer = SocketAddress::local_ipv4(8000 + i as u16);
    }
    let expected = packets;
    let paths = metadata;
    current.state.lock().router = Some(router);
    let mut frame = [0; wire::HEADER + wire::PAYLOAD];
    let mut buffers = packets.each_mut().map(|b| IoSliceMut::new(b));
    let kept = current.state.lock().dispatch(&mut buffers, &mut metadata);
    assert_eq!(kept, 2);
    assert_eq!(packets[..2], [expected[1], expected[3]]);
    assert_eq!(metadata[..2], [paths[1], paths[3]]);
    assert_eq!(current.stats().forwarded, 2);
    assert_eq!(current.stats().dropped, 0);
    rx.set_nonblocking(true).unwrap();
    for i in [0, 2] {
        let n = rx.recv(&mut frame).unwrap();
        let (header, bytes) = frame[..n].split_first_chunk::<{ wire::HEADER }>().unwrap();
        assert_eq!(wire::decode_header(header, n, bytes.len()), Some(paths[i]));
        assert_eq!(bytes, expected[i]);
    }
}

#[cfg(any(
    feature = "boring",
    all(feature = "rustls", any(feature = "aws-lc", feature = "ring"))
))]
#[tokio::test]
async fn losing_the_reader_closes_two_generations_and_releases_the_port() {
    let identity = test_helpers::identity();
    let client = Endpoint::build(WeakScope::detached())
        .bind_client_address(SocketAddress::local_ipv4(0))
        .await
        .unwrap();
    let public = StdUdpSocket::bind("127.0.0.1:0").unwrap();
    public.set_nonblocking(true).unwrap();
    let addr = public.local_addr().unwrap();
    let mut routes = Routes::default();
    let mut owners = Vec::new();
    for _ in 0..2 {
        let (worker, endpoint) = Worker::prepare(
            UdpSocket::from_std(public.try_clone().unwrap()).unwrap(),
            Endpoint::build(WeakScope::detached())
                .with_server_config(test_helpers::server(&identity)),
            &mut routes,
        )
        .unwrap();
        worker.activate();
        let connect = client
            .connect_with(test_helpers::client(&identity), addr, "localhost")
            .unwrap();
        let (peer, server) = timeout(Duration::from_secs(10), async {
            tokio::join!(connect, async { endpoint.accept().await.unwrap().await })
        })
        .await
        .unwrap();
        owners.push((endpoint, server.unwrap(), peer.unwrap()));
        routes = transfer(slice::from_ref(&worker)).unwrap();
        worker.drain();
    }
    // The first owner must survive the second handoff. Otherwise its
    // earlier shutdown could also satisfy the closure checks below.
    let (first, _, _) = &owners[0];
    assert!(!first.is_closed());

    // Simulate the last reader exiting with its entire descriptor table.
    drop((public, routes));
    timeout(Duration::from_secs(5), async {
        for (endpoint, _connection, peer) in owners {
            assert!(matches!(
                peer.closed().await,
                ConnectionError::ApplicationClosed(_)
            ));
            assert!(endpoint.is_closed());
            endpoint.shutdown().await;
        }
    })
    .await
    .unwrap();
    UdpSocket::bind(addr).await.unwrap();
    client.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn another_upgrade_does_not_renew_a_draining_owners_lease() {
    let addr = SocketAddress::local_ipv4(443);
    let (first, _first_rx) = worker(addr, Vec::new());
    let (second, _second_rx) = worker(addr, transfer(&[first]).unwrap().take(addr));
    // Preparation time belongs to the readiness budget.
    tokio::time::advance(Duration::from_secs(10)).await;
    second.activate();
    tokio::time::advance(MAX_DRAIN.saturating_sub(Duration::from_secs(1))).await;
    let (third, _third_rx) = worker(addr, transfer(&[second]).unwrap().take(addr));
    third.activate();
    let live = || transfer(slice::from_ref(&third)).unwrap().take(addr).len();
    assert_eq!(live(), 3);
    tokio::time::advance(Duration::from_secs(1)).await;
    assert_eq!(live(), 2);
    tokio::time::advance(MAX_DRAIN).await;
    assert_eq!(live(), 1);
}

#[test]
fn rejects_an_unpaired_route_descriptor() {
    let (mut control, next) = Control::pair().unwrap();
    let (socket, _rx) = datagrams().unwrap();
    control.write_all(&[1, 1]).unwrap();
    send_sockets(&control, b'L', &[socket]).unwrap();
    drop(control);
    assert!(matches!(Routes::receive(&next), Err(err) if err.kind() == io::ErrorKind::InvalidData));
}

#[test]
fn rejects_an_unknown_owners_frame_format() {
    let (mut control, next) = Control::pair().unwrap();
    let addr = SocketAddress::local_ipv4(443);
    let (worker, _rx) = worker(addr, Vec::new());
    control.write_all(&[1, 1]).unwrap();
    send_sockets(
        &control,
        b'L',
        &[Owned::from(worker.forward), worker.owner.into()],
    )
    .unwrap();
    control.write_all(&wire::encode_address(addr)).unwrap();
    let mut record = [0; wire::ROUTE];
    record[0] = u8::MAX;
    control.write_all(&record).unwrap();
    drop(control);
    assert!(matches!(Routes::receive(&next), Err(err) if err.kind() == io::ErrorKind::InvalidData));
}

#[tokio::test]
async fn private_queue_batches_frames_and_rejects_truncation() {
    let (tx, rx) = forwarding_pair().unwrap();
    let addr = SocketAddress::local_ipv4(443);
    let (mut worker, _other) = worker(addr, Vec::new());
    worker.forward = tx;
    let route = transfer(slice::from_ref(&worker))
        .unwrap()
        .take(addr)
        .pop()
        .unwrap();
    let mut meta = DatagramMetadata::empty();
    meta.local = addr;
    meta.peer = SocketAddress::local_ipv6(7777);

    // One undersized header, a body one byte too large, then two good frames.
    worker.forward.send(b"short").unwrap();
    assert!(route.forward(&meta, &[1; 65]));
    assert!(route.forward(&meta, &[2; 64]));
    assert!(route.forward(&meta, &[3; 64]));
    let mut bodies = [[0; 64]; 4];
    let mut slots = bodies.each_mut().map(|b| IoSliceMut::new(b));
    let mut paths = [DatagramMetadata::empty(); 4];
    let mut rejected = 0;
    let read = poll_fn(|cx| Receiver::poll_private(&rx, &mut rejected, cx, &mut slots, &mut paths));
    assert_eq!(
        timeout(Duration::from_secs(2), read)
            .await
            .unwrap()
            .unwrap(),
        2
    );
    assert_eq!(rejected, 2);
    assert_eq!(bodies[..2], [[2; 64], [3; 64]]);
    assert_eq!(paths[0].peer, meta.peer);

    #[cfg(unix)]
    {
        // A duplicate can change O_NONBLOCK at any time. Neither route probe
        // nor burst overflow may wait on the peer, even on a full queue.
        let bound = Duration::from_secs(2);
        worker.owner.set_read_timeout(Some(bound)).unwrap();
        worker.forward.set_write_timeout(Some(bound)).unwrap();
        worker.owner.set_nonblocking(false).unwrap();
        worker.forward.set_nonblocking(false).unwrap();
        let start = std::time::Instant::now();
        assert!(route.live(tokio::time::Instant::now()));
        let burst = (0..65536)
            .take_while(|_| route.forward(&meta, &[4; wire::PAYLOAD]))
            .count();
        assert!(
            (4..65536).contains(&burst),
            "unexpected queue depth {burst}"
        );
        let mut stats = Stats::default();
        meta.len = 2 * wire::PAYLOAD;
        meta.original_len = meta.len;
        meta.segment_size = NonZeroUsize::new(wire::PAYLOAD);
        route.forward_group(&meta, &[4; 2 * wire::PAYLOAD], &mut stats);
        assert_eq!(
            (stats.forwarded, stats.forwarded_frames, stats.dropped),
            (0, 0, 2)
        );
        assert!(start.elapsed() < bound);
    }
}

#[test]
fn coalesced_datagrams_route_independently_on_the_same_path() {
    let addr = SocketAddress::local_ipv4(443);
    let (old, (rx, _reader)) = worker(addr, Vec::new());
    let mut issuer = old.key.issuer();
    let mut router = IssuedCids::new(1);
    router.register(Owner::Previous(0), issuer.clone());
    let (current, _) = worker(addr, transfer(&[old]).unwrap().take(addr));
    let mut state = current.state.lock();
    state.router = Some(router);
    const STRIDE: usize = 40;
    const SEGMENTS: usize = 4;
    let cid = issuer.generate_cid();
    rx.set_nonblocking(true).unwrap();
    // Try all placements, including a short last segment being the only
    // retained packet, the only forwarded packet, or part of either group.
    for mask in 0..(1 << SEGMENTS) {
        let mut group = [0x40; (SEGMENTS - 1) * STRIDE + 25];
        let mut expected = Vec::new();
        let mut forwarded = Vec::new();
        for (i, packet) in group.chunks_mut(STRIDE).enumerate() {
            packet[1 + cid.len()] = i as u8;
            if mask & (1 << i) != 0 {
                packet[1..=cid.len()].copy_from_slice(&cid);
                forwarded.push(packet.to_vec());
            } else {
                expected.push(packet.to_vec());
            }
        }
        let mut path = DatagramMetadata::empty();
        path.peer = SocketAddress::local_ipv4(8080);
        path.local = addr;
        path.len = group.len();
        path.original_len = group.len();
        path.segment_size = NonZeroUsize::new(STRIDE);
        // A preceding all-foreign entry forces the shrunken local group
        // into an earlier receive slot, exercising both levels of compaction.
        let mut first = [0x40; (SEGMENTS - 1) * STRIDE + 25];
        first[1..=cid.len()].copy_from_slice(&cid);
        let mut previous = path;
        previous.len = STRIDE;
        previous.original_len = STRIDE;
        previous.segment_size = None;
        let mut paths = [previous, path];
        let mut buffers = [IoSliceMut::new(&mut first), IoSliceMut::new(&mut group)];
        let kept = state.dispatch(&mut buffers, &mut paths);
        assert_eq!(kept, usize::from(!expected.is_empty()));
        if kept != 0 {
            let local = paths[0];
            local.validate(first.len()).unwrap();
            let received: Vec<_> = local.segments(&first[..local.len]).collect();
            assert_eq!(received, expected);
        }
        let mut frame = [0; wire::HEADER + STRIDE];
        assert_eq!(rx.recv(&mut frame).unwrap(), frame.len());
        assert_eq!(&frame[wire::HEADER + 1..][..cid.len()], &cid[..]);
        let mut received = Vec::new();
        let mut frames = 0;
        while received.len() < forwarded.len() {
            let mut frame = [0; wire::HEADER + SEGMENTS * STRIDE];
            let n = rx.recv(&mut frame).unwrap();
            let (header, bytes) = frame[..n].split_first_chunk::<{ wire::HEADER }>().unwrap();
            let decoded = wire::decode_header(header, n, bytes.len()).unwrap();
            received.extend(decoded.segments(bytes).map(<[u8]>::to_vec));
            frames += 1;
        }
        assert_eq!(received, forwarded);
        if forwarded.len() == SEGMENTS {
            assert_eq!(frames, 1);
        }
    }
    assert_eq!(state.stats.forwarded, 48);
    assert_eq!(state.stats.dropped, 0);
}

#[tokio::test]
async fn private_groups_respect_original_slot_across_two_replacements() {
    let addr = SocketAddress::local_ipv4(443);
    let mut meta = DatagramMetadata::empty();
    meta.peer = SocketAddress::local_ipv6(7777);
    meta.local = addr;
    meta.len = 63;
    meta.original_len = meta.len;
    meta.segment_size = NonZeroUsize::new(32);
    let mut group = [1; 63];
    group[32..].fill(2);
    for limit in [0, group.len() - 1, group.len()] {
        let (mut first, (_unused, _reader)) = worker(addr, Vec::new());
        let (tx, rx) = forwarding_pair().unwrap();
        first.forward = tx;
        first.group_limit = limit;
        let (second, _second_rx) = worker(addr, transfer(&[first]).unwrap().take(addr));
        let routes = transfer(&[second]).unwrap().take(addr);
        let mut stats = Stats::default();
        routes[1].forward_group(&meta, &group, &mut stats);
        assert_eq!(stats.forwarded, 2);
        assert_eq!(stats.dropped, 0);

        let mut bodies = [[0; 63]; 3];
        let mut slots = bodies.each_mut().map(|b| IoSliceMut::new(b));
        let mut paths = [DatagramMetadata::empty(); 3];
        let mut rejected = 0;
        let read =
            poll_fn(|cx| Receiver::poll_private(&rx, &mut rejected, cx, &mut slots, &mut paths));
        let count = timeout(Duration::from_secs(2), read)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(rejected, 0);
        assert_eq!(count as u64, stats.forwarded_frames);
        assert_eq!(count, if limit == group.len() { 1 } else { 2 });
        let packets = paths[..count]
            .iter()
            .zip(&bodies)
            .flat_map(|(path, body)| path.segments(&body[..path.len]));
        assert!(packets.eq(meta.segments(&group)));
    }
}

#[test]
fn same_path_can_reach_two_different_draining_workers() {
    let addr = SocketAddress::local_ipv4(443);
    let (first, (first_rx, _a)) = worker(addr, Vec::new());
    let first_cid = first.key.issuer().generate_cid();
    let (second, (second_rx, _b)) = worker(addr, transfer(&[first]).unwrap().take(addr));
    let second_cid = second.key.issuer().generate_cid();
    let (current, _) = worker(addr, transfer(&[second]).unwrap().take(addr));
    let mut state = current.state.lock();
    let mut router = IssuedCids::new(1);
    for route in &state.previous {
        router.register(route.id, route.key.issuer());
    }
    state.router = Some(router);
    let mut group = [0x40; 80];
    group[1..=first_cid.len()].copy_from_slice(&first_cid);
    group[41..=40 + second_cid.len()].copy_from_slice(&second_cid);
    let mut meta = DatagramMetadata::empty();
    meta.peer = SocketAddress::local_ipv4(1234);
    meta.local = addr;
    meta.len = group.len();
    meta.original_len = group.len();
    meta.segment_size = NonZeroUsize::new(40);
    assert_eq!(
        state.dispatch(&mut [IoSliceMut::new(&mut group)], &mut [meta]),
        0
    );
    for (rx, packet) in [first_rx, second_rx].iter().zip(group.chunks(40)) {
        rx.set_nonblocking(true).unwrap();
        let mut frame = [0; wire::HEADER + 80];
        let n = rx.recv(&mut frame).unwrap();
        assert_eq!(&frame[wire::HEADER..n], packet);
        assert_eq!(
            rx.recv(&mut frame).unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
    }
    assert_eq!(state.stats.forwarded, 2);
    assert_eq!(state.stats.dropped, 0);
}

#[tokio::test]
async fn forwarded_reads_rearm_inline_but_yield_at_the_batch_limit() {
    #[derive(Default)]
    struct Signal(AtomicUsize, Notify);

    impl Wake for Signal {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, Ordering::Relaxed);
            self.1.notify_one();
        }
    }

    let udp = StdUdpSocket::bind("127.0.0.1:0").unwrap();
    let addr = udp.local_addr().unwrap();
    let public = default_socket_config().wrap_shared(udp).unwrap();
    let (old, _old_ends) = worker(addr.into(), Vec::new());
    let mut issuer = old.key.issuer();
    let mut router = IssuedCids::new(1);
    router.register(Owner::Previous(0), issuer.clone());
    let (active, (_rx, reader)) = worker(addr.into(), transfer(&[old]).unwrap().take(addr.into()));
    active.state.lock().router = Some(router);
    active.activate();
    reader.set_nonblocking(true).unwrap();
    let (_tx, receive) = forwarding_pair().unwrap();
    let mut receiver = Receiver::new(
        public,
        Monitor::from_std(reader).unwrap(),
        receive,
        active.state.clone(),
    )
    .unwrap();
    let peer = StdUdpSocket::bind("127.0.0.1:0").unwrap();
    let cid = issuer.generate_cid();
    let mut foreign = [0x40; 40];
    foreign[1..=cid.len()].copy_from_slice(&cid);

    let signal = Arc::new(Signal::default());
    let waker = Waker::from(signal.clone());
    let mut poll = || {
        let mut packets = [[0; 64]; 2];
        let mut slots = packets.each_mut().map(|b| IoSliceMut::new(b));
        let mut paths = [DatagramMetadata::empty(); 2];
        receiver
            .poll_recv(&mut Context::from_waker(&waker), &mut slots, &mut paths)
            .map(|result| {
                assert_eq!(result.unwrap(), 1);
                packets[0][..paths[0].len].to_vec()
            })
    };
    let wait = || timeout(Duration::from_secs(3), signal.1.notified());
    assert!(poll().is_pending());
    peer.send_to(&foreign, addr).unwrap();
    wait().await.unwrap();
    let before = signal.0.load(Ordering::Relaxed);
    assert!(poll().is_pending());
    assert_eq!(active.stats().forwarded, 1);
    assert_eq!(
        signal.0.load(Ordering::Relaxed),
        before,
        "unnecessary self-wake"
    );

    // A loopback wake guarantees neither the number of queued datagrams
    // nor that a second send has arrived. Supply one ready slot per read
    // to exercise the exact yield boundary and inline re-poll deterministically.
    let mut sparse = true;
    let mut poll_queued = |queue: &mut std::collections::VecDeque<&[u8]>| {
        let mut packets = [[0; 64]; 2];
        let mut slots = packets.each_mut().map(|b| IoSliceMut::new(b));
        let mut paths = [DatagramMetadata::empty(); 2];
        active
            .state
            .lock()
            .poll_batch(
                &mut Context::from_waker(&waker),
                &mut slots,
                &mut paths,
                &mut sparse,
                |_, slots, paths| {
                    let packet = queue.pop_front().unwrap();
                    slots[0][..packet.len()].copy_from_slice(packet);
                    paths[0].peer = peer.local_addr().unwrap().into();
                    paths[0].local = addr.into();
                    paths[0].len = packet.len();
                    paths[0].original_len = packet.len();
                    Poll::Ready(Ok(1))
                },
            )
            .map(|result| {
                assert_eq!(result.unwrap(), 1);
                packets[0][..paths[0].len].to_vec()
            })
    };
    let mut queued = std::collections::VecDeque::from([foreign.as_slice(), &foreign, b"local"]);
    assert!(poll_queued(&mut queued).is_pending());
    assert_eq!(active.stats().forwarded, 3);
    assert_eq!(signal.0.load(Ordering::Relaxed), before + 1);
    assert_eq!(poll_queued(&mut queued), Poll::Ready(b"local".to_vec()));

    queued.extend([foreign.as_slice(), b"next"]);
    assert_eq!(poll_queued(&mut queued), Poll::Ready(b"next".to_vec()));
    assert_eq!(active.stats().forwarded, 4);
    assert_eq!(active.stats().dropped, 0);
}
