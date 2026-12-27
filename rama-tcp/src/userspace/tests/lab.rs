//! A deterministic test link. Every send stalls once and accepts only a
//! single packet, even when the driver has queued several flows.

use crate::{
    fingerprint::{FingerprintError, Ja4T, Ja4TS, P0f, TcpFingerprint},
    userspace::{Handshake, Layout, Policy, Role, Stack, capture, wire::Flags},
};
use parking_lot::Mutex;
use rama_core::extensions::{Extensions, ExtensionsRef, Ingress};
use rama_net::ip::io::{
    PacketCapabilities, PacketIoError, PacketMetadata, PacketReceiver, PacketSender,
    memory::{MemoryPacketEndpoint, MemoryPacketSender, linked_pair},
};
use std::{
    collections::VecDeque,
    io::{IoSlice, IoSliceMut},
    sync::Arc,
    task::{Context, Poll},
    time::Duration,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

type Capture = Arc<Mutex<Vec<Vec<u8>>>>;

#[derive(Debug)]
struct Link {
    rx: MemoryPacketEndpoint,
    trace: Capture,
    width: Arc<Mutex<usize>>,
    server: bool,
}

#[derive(Debug)]
struct Tx {
    tx: MemoryPacketSender,
    trace: Capture,
    width: Arc<Mutex<usize>>,
    pending: bool,
    loss: VecDeque<Flags>,
}

impl PacketReceiver for Link {
    type Sender = Tx;

    fn create_sender(&self) -> Result<Tx, PacketIoError> {
        let mut loss = VecDeque::from([Flags::PSH, Flags::FIN]);
        if self.server {
            loss.push_front(Flags::SYN)
        }
        Ok(Tx {
            tx: self.rx.create_sender()?,
            trace: self.trace.clone(),
            width: self.width.clone(),
            pending: true,
            loss,
        })
    }

    fn capabilities(&self) -> PacketCapabilities {
        self.rx.capabilities()
    }

    fn poll_recv(
        &mut self,
        cx: &mut Context<'_>,
        buf: &mut [IoSliceMut<'_>],
        meta: &mut [PacketMetadata],
    ) -> Poll<Result<usize, PacketIoError>> {
        self.rx.poll_recv(cx, buf, meta)
    }
}

impl PacketSender for Tx {
    fn capabilities(&self) -> PacketCapabilities {
        self.tx.capabilities()
    }

    fn poll_close(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), PacketIoError>> {
        self.tx.poll_close(cx)
    }

    fn poll_send(
        &mut self,
        cx: &mut Context<'_>,
        packets: &[IoSlice<'_>],
    ) -> Poll<Result<usize, PacketIoError>> {
        let Some(first) = packets.first() else {
            return Poll::Ready(Ok(0));
        };
        {
            let mut w = self.width.lock();
            *w = (*w).max(packets.len())
        }
        if self.pending {
            self.pending = false;
            cx.waker().wake_by_ref();
            return Poll::Pending;
        }
        let flags = super::tcp(first).header.flags;
        if self
            .loss
            .front()
            .is_some_and(|mask| flags.intersects(*mask))
        {
            self.loss.pop_front();
        } else {
            let n = std::task::ready!(self.tx.poll_send(cx, &packets[..1]))?;
            assert_eq!(n, 1)
        }
        self.trace.lock().push(first.to_vec());
        self.pending = true;
        Poll::Ready(Ok(1))
    }
}

fn verify_checksum(packet: &[u8]) {
    // Independent of the checked packet view and InternetChecksum.
    fn valid(bytes: &[u8]) -> bool {
        let sum: u32 = bytes
            .chunks(2)
            .map(|p| u32::from(p[0]) * 256 + u32::from(*p.get(1).unwrap_or(&0)))
            .sum();
        sum != 0 && sum.is_multiple_of(65535)
    }
    let mut bytes = Vec::new();
    if packet[0] >> 4 == 4 {
        assert!(valid(&packet[..20]));
        bytes.extend(&packet[12..20]);
        bytes.extend([0, 6]);
        bytes.extend(((packet.len() - 20) as u16).to_be_bytes());
        bytes.extend(&packet[20..]);
    } else {
        bytes.extend(&packet[8..40]);
        bytes.extend(((packet.len() - 40) as u32).to_be_bytes());
        bytes.extend([0, 0, 0, 6]);
        bytes.extend(&packet[40..]);
    }
    assert!(valid(&bytes))
}

async fn replay(v6: bool, alternate: bool) -> [Vec<Vec<u8>>; 2] {
    let (x, y) = linked_pair(4.try_into().unwrap(), 1500.try_into().unwrap());
    let init = |rx, server| {
        let trace = Capture::default();
        let p = Policy {
            timestamp_offset: Some(0),
            ..Default::default()
        };
        let (stack, driver) = Stack::new(
            Link {
                rx,
                trace: trace.clone(),
                width: Default::default(),
                server,
            },
            p,
        )
        .unwrap();
        stack.set_test_isn(if server { 700 } else { u32::MAX - 5 });
        (stack, tokio::spawn(driver.run()), trace, p)
    };
    let (a, ad, at, mut p) = init(x, false);
    let (b, bd, bt, _) = init(y, true);
    let (src, dst) = if v6 {
        ("[2001:db8::1]:4000", "[2001:db8::2]:80")
    } else {
        ("192.0.2.1:4000", "192.0.2.2:80")
    };
    let dst = dst.parse().unwrap();
    let mut listener = b.listen(dst, None).unwrap();
    if alternate {
        p.syn.options = Layout::new(
            Flags::SYN,
            &[
                1, 3, 3, 2, 2, 4, 5, 180, 4, 2, 8, 10, 0, 0, 0, 0, 0, 0, 0, 0,
            ],
        )
        .unwrap()
    }
    let (mut client, mut server) = tokio::try_join!(
        a.connect(src.parse().unwrap(), dst, Some(p)),
        listener.accept()
    )
    .unwrap();
    let original = Handshake::extract(&server).unwrap().clone();
    let outbound = Handshake::extract(&client).unwrap().local;
    let wrapped = Extensions::new();
    wrapped.insert(Ingress(server.extensions().clone()));
    assert!(Handshake::extract(&wrapped).is_none());
    assert_eq!(Ja4T::compute(&wrapped), Err(FingerprintError::Missing));
    assert_eq!(
        Ja4T::compute(server.extensions()),
        Ja4T::compute_from_observation(&original.peer)
    );
    assert_eq!(
        Ja4TS::compute(client.extensions()),
        Ja4TS::compute_from_observation(&original.local)
    );
    assert_eq!(
        Ja4T::compute(client.extensions()),
        Err(FingerprintError::NotApplicable)
    );
    assert_eq!(
        Ja4TS::compute(server.extensions()),
        Err(FingerprintError::NotApplicable)
    );
    assert_eq!(
        P0f::compute(server.extensions()).unwrap(),
        P0f::compute_from_observation(&outbound).unwrap()
    );
    assert_eq!(
        TcpFingerprint::compute(server.extensions()).unwrap(),
        TcpFingerprint::compute_from_observation(&outbound).unwrap()
    );
    assert_eq!(
        original.peer.options.bytes()[0],
        if alternate { 1 } else { 2 }
    );
    client.write_all(b"ping").await.unwrap();
    server.write_all(b"pong").await.unwrap();
    let mut x = Vec::new();
    let mut y = Vec::new();
    tokio::try_join!(client.shutdown(), server.shutdown()).unwrap();
    tokio::try_join!(client.read_to_end(&mut x), server.read_to_end(&mut y)).unwrap();
    assert_eq!(x, b"pong");
    assert_eq!(y, b"ping");
    assert_eq!(Handshake::extract(&server), Some(&original));
    a.shutdown();
    b.shutdown();
    ad.await.unwrap().unwrap();
    bd.await.unwrap().unwrap();
    let traces = [at.lock().clone(), bt.lock().clone()];
    for (bytes, receiver, snapshot) in [
        (&traces[0][0], Role::Passive, outbound),
        (&traces[1][0], Role::Active, original.local),
    ] {
        let wire = capture::syn(bytes, receiver).unwrap();
        assert_eq!(wire.header, snapshot.header);
        assert_eq!(wire.options, snapshot.options);
        assert_eq!(wire.hop_limit, snapshot.hop_limit);
        assert_eq!(
            TcpFingerprint::compute_from_observation(&wire).unwrap(),
            TcpFingerprint::compute_from_observation(&snapshot).unwrap()
        );
    }
    for trace in &traces {
        for packet in trace {
            verify_checksum(packet)
        }
        for flag in [Flags::PSH, Flags::FIN] {
            let sent: Vec<_> = trace
                .iter()
                .filter(|b| super::tcp(b).header.flags.contains(flag))
                .collect();
            assert!(sent.len() >= 2);
            assert_eq!(
                super::tcp(sent[0]).header.seq,
                super::tcp(sent[1]).header.seq
            );
        }
    }
    traces
}

#[tokio::test(start_paused = true)]
async fn replay_memory_loss_in_both_directions() {
    for v6 in [false, true] {
        for alternate in [false, true] {
            let once = tokio::time::timeout(Duration::from_secs(30), replay(v6, alternate))
                .await
                .unwrap();
            let again = tokio::time::timeout(Duration::from_secs(30), replay(v6, alternate))
                .await
                .unwrap();
            assert_eq!(once, again);
            // Frozen IPv4 trace, grouped by sender, including dropped packets.
            if !v6 && !alternate {
                let mut lines = include_str!("loss.txt").lines();
                for packet in once.iter().flatten() {
                    let line = lines.next().unwrap();
                    assert_eq!(line.len(), packet.len() * 2);
                    for (i, &byte) in packet.iter().enumerate() {
                        assert_eq!(
                            byte,
                            u8::from_str_radix(&line[2 * i..2 * i + 2], 16).unwrap()
                        );
                    }
                }
                assert_eq!(lines.next(), None);
            }
        }
    }
}

#[tokio::test(start_paused = true)]
async fn pending_and_partial_prefixes_preserve_flow_order() {
    let (x, y) = linked_pair(8.try_into().unwrap(), 1500.try_into().unwrap());
    let width = Arc::new(Mutex::new(0));
    let trace = Capture::default();
    let (a, ad) = Stack::new(
        Link {
            rx: x,
            trace: trace.clone(),
            width: width.clone(),
            server: false,
        },
        Policy::default(),
    )
    .unwrap();
    let (b, bd) = Stack::new(y, Policy::default()).unwrap();
    let dst = "192.0.2.2:80".parse().unwrap();
    let mut listener = b.listen(dst, None).unwrap();
    let clients = (0..8)
        .map(|i| {
            let a = a.clone();
            tokio::spawn(async move {
                a.connect(([192, 0, 2, 1], 4000 + i).into(), dst, None)
                    .await
                    .unwrap()
            })
        })
        .collect::<Vec<_>>();
    tokio::task::yield_now().await;
    let ad = tokio::spawn(ad.run());
    let bd = tokio::spawn(bd.run());
    let mut keep = Vec::new();
    for h in clients {
        keep.push(h.await.unwrap());
        keep.push(listener.accept().await.unwrap())
    }
    assert_eq!(*width.lock(), 8);
    let ports: Vec<_> = trace
        .lock()
        .iter()
        .map(|b| super::tcp(b).header)
        .filter(|h| h.flags.contains(Flags::SYN))
        .map(|h| h.source)
        .collect();
    assert_eq!(ports, (4000..4008).collect::<Vec<_>>());
    assert_eq!(a.counters().output_errors, 0);
    a.shutdown();
    b.shutdown();
    ad.await.unwrap().unwrap();
    bd.await.unwrap().unwrap();
}

#[tokio::test(start_paused = true)]
async fn shutdown_reports_a_stalled_drain_and_closes_the_link() {
    use rama_net::ip::io::PacketReceiverExt as _;
    let (x, mut y) = linked_pair(1.try_into().unwrap(), 1500.try_into().unwrap());
    let (stack, driver) = Stack::new(x, Policy::default()).unwrap();
    let dst = "192.0.2.2:80".parse().unwrap();
    let mut clients = Vec::new();
    for port in [4000, 4001] {
        let stack = stack.clone();
        clients.push(tokio::spawn(async move {
            stack
                .connect(([192, 0, 2, 1], port).into(), dst, None)
                .await
        }));
    }
    tokio::task::yield_now().await;
    let task = tokio::spawn(driver.run());
    // The first SYN occupies the ring and the second remains pending.
    for _ in 0..3 {
        tokio::task::yield_now().await;
    }
    stack.shutdown();
    assert_eq!(
        task.await.unwrap().unwrap_err().kind(),
        std::io::ErrorKind::TimedOut
    );
    let mut buf = [0; 1500];
    y.recv(&mut buf).await.unwrap();
    assert!(matches!(y.recv(&mut buf).await, Err(PacketIoError::Closed)));
    for client in clients {
        client.await.unwrap().unwrap_err();
    }
}

#[tokio::test(start_paused = true)]
async fn lost_data_does_not_block_another_stream_on_the_same_driver() {
    let (x, y) = linked_pair(8.try_into().unwrap(), 1500.try_into().unwrap());
    let trace = Capture::default();
    let (a, ad) = Stack::new(
        Link {
            rx: x,
            trace: trace.clone(),
            width: Default::default(),
            server: false,
        },
        Policy::default(),
    )
    .unwrap();
    let (b, bd) = Stack::new(y, Policy::default()).unwrap();
    let dst = "192.0.2.2:80".parse().unwrap();
    let mut listener = b.listen(dst, None).unwrap();
    let ad = tokio::spawn(ad.run());
    let bd = tokio::spawn(bd.run());

    let connect = |port| a.connect(([192, 0, 2, 1], port).into(), dst, None);
    let (mut lossy, mut peer) = tokio::try_join!(connect(4000), listener.accept()).unwrap();
    let (mut healthy, mut other) = tokio::try_join!(connect(4001), listener.accept()).unwrap();

    // Link drops the first PSH. The other stream should transfer more
    // than one congestion window before the first retransmission.
    let start = tokio::time::Instant::now();
    lossy.write_all(b"lost").await.unwrap();
    let transmissions = || {
        trace
            .lock()
            .iter()
            .filter(|packet| {
                let header = super::tcp(packet).header;
                header.source == 4000 && header.flags.contains(Flags::PSH)
            })
            .count()
    };
    for _ in 0..64 {
        if transmissions() != 0 {
            break;
        }
        tokio::task::yield_now().await;
    }
    assert_eq!(transmissions(), 1);
    let data = vec![0x5a; 64 * 1024];
    let mut out = vec![0; data.len()];
    tokio::try_join!(healthy.write_all(&data), other.read_exact(&mut out)).unwrap();
    assert_eq!(out, data);
    assert!(
        start.elapsed() < Duration::from_secs(1),
        "healthy transfer exceeded the minimum retransmission timeout"
    );
    assert_eq!(
        transmissions(),
        1,
        "loss probe or retransmission during healthy transfer after {:?}",
        start.elapsed()
    );

    let mut retry = [0; 4];
    tokio::time::timeout(Duration::from_secs(5), peer.read_exact(&mut retry))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&retry, b"lost");
    assert_eq!(transmissions(), 2);
    out.fill(0);
    tokio::try_join!(lossy.write_all(&data), peer.read_exact(&mut out)).unwrap();
    assert_eq!(out, data);
    for stream in [&mut lossy, &mut peer, &mut healthy, &mut other] {
        stream.abort();
    }
    a.shutdown();
    b.shutdown();
    ad.await.unwrap().unwrap();
    bd.await.unwrap().unwrap();
}
