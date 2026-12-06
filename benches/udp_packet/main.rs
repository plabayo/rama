//! Datagram contract and native transfer benchmarks.
//! Transfer cases exclude socket setup and warmup and verify all delivered payloads.
#![expect(
    clippy::unwrap_used,
    reason = "benchmark setup and packet delivery must succeed"
)]

use divan::{black_box, counter::ItemsCount};
use rama::{
    Service,
    error::BoxError,
    graceful::WeakScope,
    io::Bridge,
    net::client::ConnectRequest,
    net::{availability::NetworkChanges, socket::SocketOptions, stream::Socket as _},
    service::service_fn,
    udp::proxy::{
        DatagramForwardService, DatagramRecovery, DatagramRecoveryConfig,
        DatagramRecoveryFailureAction, EcnPolicy, Peer, UdpConnector,
    },
    udp::{
        DatagramCapabilities, DatagramDemux, DatagramError, DatagramSender, DatagramSenderExt as _,
        DatagramSocket, DatagramSocketExt as _, DemuxBytes, DemuxConfig, DemuxedSocket,
        SendDatagram, UdpPacketSender, UdpPacketSocket, UdpSocketConfig, UdpSocketFactory,
    },
    utils::octets,
};
use std::assert_matches;
use std::{
    task::{Context, Poll, Waker},
    time::Duration,
};

#[path = "../bench_alloc.rs"]
mod bench_alloc;
mod channel_admission;
mod packet_batch;
mod send_options;

mod shared_egress;

fn main() {
    if std::env::var_os("RAMA_UDP_PACKET_LATENCY").is_some() {
        eprintln!(
            "SendDatagram={}B DatagramMetadata={}B DatagramCapabilities={}B",
            size_of::<SendDatagram<'_>>(),
            size_of::<rama::udp::DatagramMetadata>(),
            size_of::<DatagramCapabilities>(),
        );
    }
    if std::env::var_os("RAMA_DRAIN_P99").is_some() {
        drain::competing_p99();
    } else if let Ok(mode) = std::env::var("RAMA_DRAIN_RSS") {
        drain::resident_associations(&mode);
    } else {
        divan::main();
    }
}

#[derive(Debug, Default, Clone)]
struct ReadySender {
    bytes: usize,
}

impl DatagramSender for ReadySender {
    #[inline(always)]
    fn poll_send(
        &mut self,
        _: &mut Context<'_>,
        datagram: &SendDatagram<'_>,
    ) -> Poll<Result<(), DatagramError>> {
        self.bytes += black_box(datagram.payload()).len();
        Poll::Ready(Ok(()))
    }

    #[inline(always)]
    fn capabilities(&self) -> DatagramCapabilities {
        DatagramCapabilities::portable()
    }
}

#[divan::bench(args = [1, 16, 64])]
fn generic_batch(bencher: divan::Bencher, count: usize) {
    let payload = [0xa5; 1200];
    let datagrams: Vec<_> = (0..count)
        .map(|_| SendDatagram::new(([127, 0, 0, 1], 4433), &payload))
        .collect();
    let mut sender = ReadySender::default();
    let mut cx = Context::from_waker(Waker::noop());
    bencher.counter(ItemsCount::new(count)).bench_local(|| {
        assert_matches!(sender.poll_send_batch(&mut cx, black_box(&datagrams)), Poll::Ready(Ok(n)) if n == count);
        black_box(sender.bytes);
    });
}

struct NativePair {
    receiver: UdpPacketSocket,
    senders: Vec<UdpPacketSender>,
    destination: rama::net::address::SocketAddress,
    payload: Vec<u8>,
    received: Vec<u8>,
}

impl NativePair {
    async fn new(handles: usize, bytes: usize) -> Self {
        let mut options = SocketOptions::default_udp();
        options.recv_buffer_size = Some(octets::mib(2));
        let factory = UdpSocketFactory::new(UdpSocketConfig::new().with_socket_options(options));
        let receiver = factory.bind(([127, 0, 0, 1], 0)).await.unwrap();
        let source = UdpPacketSocket::bind(([127, 0, 0, 1], 0)).await.unwrap();
        let destination = receiver.local_addr().unwrap();
        Self {
            receiver,
            senders: (0..handles).map(|_| source.create_sender()).collect(),
            destination,
            payload: vec![0xa5; bytes],
            // Includes possible coalesced receives, while keeping setup allocation unmeasured.
            received: vec![0; bytes * 64],
        }
    }

    async fn transfer(&mut self) {
        let expected = self.senders.len();
        let transmit = async {
            for sender in &mut self.senders {
                sender
                    .send(SendDatagram::new(self.destination, &self.payload))
                    .await
                    .unwrap();
            }
        };
        let receive = async {
            let mut count = 0;
            while count < expected {
                let meta = self.receiver.recv(&mut self.received).await.unwrap();
                assert!(!meta.truncated);
                for packet in self.received[..meta.len]
                    .chunks(meta.segment_size.map_or(meta.len, |n| n.get()))
                {
                    assert_eq!(packet, self.payload);
                    count += 1;
                }
            }
            assert_eq!(count, expected);
        };
        tokio::time::timeout(Duration::from_secs(5), async {
            tokio::join!(transmit, receive);
        })
        .await
        .unwrap();
    }
}

fn native(bencher: divan::Bencher, handles: usize, bytes: usize) {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let mut pair = runtime.block_on(NativePair::new(handles, bytes));
    runtime.block_on(pair.transfer());
    bencher
        .counter(ItemsCount::new(handles))
        .bench_local(|| runtime.block_on(pair.transfer()));
}

#[divan::bench(args = [1, 16, 64])]
fn native_64_bytes(bencher: divan::Bencher, handles: usize) {
    native(bencher, handles, 64);
}

#[divan::bench(args = [1, 16, 64])]
fn native_1200_bytes(bencher: divan::Bencher, handles: usize) {
    native(bencher, handles, 1200);
}

#[divan::bench(args = [1, 16, 64])]
fn sender_creation(bencher: divan::Bencher, handles: usize) {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let socket = runtime
        .block_on(UdpPacketSocket::bind(([127, 0, 0, 1], 0)))
        .unwrap();
    bencher.counter(ItemsCount::new(handles)).bench_local(|| {
        for _ in 0..handles {
            black_box(socket.create_sender());
        }
    });
}

/// Isolate the steady-state path lookup and independently cached sender cost. There are no
/// tasks, network operations or payload allocations in the measured round; one sender models
/// each QUIC connection. Path creation and the first sender lookup are warmed up beforehand.
#[divan::bench(args = [1, 16, 64])]
fn grouped_ready_senders(bencher: divan::Bencher, paths: usize) {
    use rama::{
        net::address::SocketAddress,
        udp::{DatagramMetadata, DatagramSocketGroup},
    };
    use std::{io, io::IoSliceMut, num::NonZeroUsize};
    #[derive(Debug)]
    struct ReadySocket {
        peer: SocketAddress,
    }

    impl rama::net::stream::Socket for ReadySocket {
        #[inline(always)]
        fn local_addr(&self) -> io::Result<SocketAddress> {
            Ok(([127, 0, 0, 1], 443).into())
        }

        #[inline(always)]
        fn peer_addr(&self) -> io::Result<SocketAddress> {
            Ok(self.peer)
        }
    }

    impl DatagramSocket for ReadySocket {
        type Sender = ReadySender;
        #[inline(always)]
        fn create_sender(&self) -> ReadySender {
            ReadySender::default()
        }

        #[inline(always)]
        fn capabilities(&self) -> DatagramCapabilities {
            DatagramCapabilities::portable()
        }

        #[inline(always)]
        fn poll_recv(
            &mut self,
            _: &mut Context<'_>,
            _: &mut [IoSliceMut<'_>],
            _: &mut [DatagramMetadata],
        ) -> Poll<Result<usize, DatagramError>> {
            Poll::Pending
        }
    }
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let _entered = runtime.enter();
    let (socket, group) = DatagramSocketGroup::new(
        ([127, 0, 0, 1], 443).into(),
        rama::udp::DatagramSocketGroupConfig {
            max_paths: NonZeroUsize::new(paths).unwrap(),
            capabilities: rama::udp::DatagramCapabilities::portable(),
        },
    );
    let payload = [0xa5; 1200];
    let attachments: Vec<_> = (0..paths)
        .map(|i| {
            group
                .attach(ReadySocket {
                    peer: ([127, 0, 0, 1], u16::try_from(i + 1000).unwrap()).into(),
                })
                .unwrap()
        })
        .collect();
    let mut senders: Vec<_> = attachments.iter().map(|_| socket.create_sender()).collect();
    let packets: Vec<_> = attachments
        .iter()
        .map(|a| SendDatagram::new(a.peer_addr(), &payload))
        .collect();
    let mut cx = Context::from_waker(Waker::noop());
    for (sender, packet) in senders.iter_mut().zip(&packets) {
        assert_matches!(sender.poll_send(&mut cx, packet), Poll::Ready(Ok(())));
    }
    bencher.counter(ItemsCount::new(paths)).bench_local(|| {
        for (sender, packet) in senders.iter_mut().zip(&packets) {
            assert_matches!(
                sender.poll_send(&mut cx, black_box(packet)),
                Poll::Ready(Ok(()))
            );
        }
    });
}

/// Native forwarding baseline versus opt-in recovery with no network changes.
/// Setup is excluded; every measured batch verifies delivery. No telemetry recorder is enabled.
#[divan::bench(args = [false, true])]
fn forwarding_recovery_idle(bencher: divan::Bencher, enabled: bool) {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let (mut pair, forwarding) = runtime.block_on(async {
        let mut pair = NativePair::new(32, 1200).await;
        let destination = pair.receiver.local_addr().unwrap();
        let ingress = UdpPacketSocket::bind(([127, 0, 0, 1], 0)).await.unwrap();
        pair.destination = ingress.local_addr().unwrap();
        let client = UdpPacketSocket::bind(([127, 0, 0, 1], 0)).await.unwrap();
        let client_address = client.local_addr().unwrap();
        pair.senders = (0..32).map(|_| client.create_sender()).collect();
        let egress = UdpConnector::new()
            .serve(ConnectRequest::new(destination.into()))
            .await
            .unwrap()
            .conn;
        let peers = Bridge::datagrams(
            Peer {
                socket: ingress,
                address: client_address,
                source_ip: None,
            },
            Peer::connected(egress).unwrap(),
        );
        let forward =
            DatagramForwardService::new(rama::utils::macros::nonzero!(65536), EcnPolicy::Discard);
        let task = tokio::spawn(async move {
            // Retain the client receive owner for the entire association.
            let _client = client;
            if enabled {
                let recovery = DatagramRecovery::new(
                    NetworkChanges::new(),
                    DatagramRecoveryConfig {
                        preparation_timeout: Duration::from_secs(5),
                        unavailable_timeout: Duration::from_secs(5),
                        failure_action: DatagramRecoveryFailureAction::Close,
                    },
                );
                let factory = service_fn(move |()| async move {
                    Ok::<_, BoxError>(
                        UdpConnector::new()
                            .serve(ConnectRequest::new(destination.into()))
                            .await?
                            .conn,
                    )
                });
                forward
                    .forward_with_recovery(peers, &recovery, factory)
                    .await
                    .unwrap();
            } else {
                forward.serve(peers).await.unwrap();
            }
        });
        pair.transfer().await;
        (pair, task)
    });
    bencher
        .counter(ItemsCount::new(32usize))
        .bench_local(|| runtime.block_on(pair.transfer()));
    forwarding.abort();
    let _cancelled = runtime.block_on(forwarding);
}

#[divan::bench_group]
mod drain {
    use super::*;
    use rama::{
        bytes::Bytes,
        graceful::WeakScope,
        net::address::SocketAddress,
        udp::{
            DatagramDemux, DatagramMetadata, DemuxBytes, DemuxConfig, PrefixedDatagramSocket,
            RetainedDatagram, SharedQueueBudget, proxy::drain_until_idle,
        },
    };
    use std::{
        future::{Future, poll_fn},
        io::{self, IoSliceMut},
        num::NonZeroUsize,
    };
    use tokio::{runtime::Runtime, time::timeout};

    const IDLE: Duration = Duration::from_secs(120);
    const BATCH: usize = 32;
    #[cfg(target_os = "linux")]
    const NATIVE_SIZES: &[usize] = &[0, 1200, 4096, 3600];
    #[cfg(not(target_os = "linux"))]
    const NATIVE_SIZES: &[usize] = &[0, 1200, 4096];

    fn runtime() -> Runtime {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
    }

    async fn legacy(
        mut socket: impl DatagramSocket,
        idle: Duration,
        scope: &WeakScope,
    ) -> Result<u64, DatagramError> {
        let mut buffer = vec![0; 64 * 1024];
        let mut count = 0;
        loop {
            tokio::select! {
                _ = scope.cancelled() => return Ok(count),
                received = timeout(idle, socket.recv(&mut buffer)) => match received {
                    Ok(Ok(_)) => count += 1,
                    Ok(Err(DatagramError::Closed)) | Err(_) => return Ok(count),
                    Ok(Err(error)) => return Err(error),
                }
            }
        }
    }

    #[derive(Debug)]
    struct Queue {
        remaining: usize,
        pending: bool,
    }

    impl rama::net::stream::Socket for Queue {
        #[inline(always)]
        fn local_addr(&self) -> io::Result<SocketAddress> {
            Ok(SocketAddress::local_ipv4(4433))
        }
        #[inline(always)]
        fn peer_addr(&self) -> io::Result<SocketAddress> {
            Ok(SocketAddress::local_ipv4(443))
        }
    }

    impl DatagramSocket for Queue {
        type Sender = ReadySender;
        #[inline(always)]
        fn create_sender(&self) -> Self::Sender {
            ReadySender::default()
        }
        #[inline(always)]
        fn capabilities(&self) -> DatagramCapabilities {
            DatagramCapabilities::portable()
        }
        fn poll_recv(
            &mut self,
            _: &mut Context<'_>,
            buffers: &mut [IoSliceMut<'_>],
            metadata: &mut [DatagramMetadata],
        ) -> Poll<Result<usize, DatagramError>> {
            match self.remaining {
                0 if self.pending => Poll::Pending,
                0 => Poll::Ready(Err(DatagramError::Closed)),
                _ => {
                    self.remaining -= 1;
                    buffers[0][0] = 7;
                    metadata[0] = DatagramMetadata::empty();
                    metadata[0].len = 1;
                    metadata[0].original_len = 1;
                    Poll::Ready(Ok(1))
                }
            }
        }

        fn poll_discard(
            &mut self,
            _: &mut Context<'_>,
            limit: NonZeroUsize,
        ) -> Poll<Result<usize, DatagramError>> {
            let count = self.remaining.min(limit.get());
            self.remaining -= count;
            match count {
                0 if self.pending => Poll::Pending,
                0 => Poll::Ready(Err(DatagramError::Closed)),
                _ => Poll::Ready(Ok(count)),
            }
        }
    }

    #[divan::bench(consts = [false, true], args = [1000, 10000], sample_size = 1, sample_count = 30)]
    fn drain_blocked_many<const DISCARD: bool>(bencher: divan::Bencher, associations: usize) {
        let rt = runtime();
        let _entered = rt.enter();
        let scope = WeakScope::detached();
        bencher
            .counter(ItemsCount::new(associations))
            .bench_local(|| {
                hold_associations(DISCARD, associations, &scope);
            });
    }

    fn hold_associations(discard: bool, associations: usize, scope: &WeakScope) {
        if discard {
            hold_pending(associations, |socket| drain_until_idle(socket, IDLE, scope));
        } else {
            hold_pending(associations, |socket| legacy(socket, IDLE, scope));
        }
    }

    fn hold_pending<F: Future>(associations: usize, drain: impl Fn(Queue) -> F) {
        let mut cx = Context::from_waker(Waker::noop());
        let mut pending = Vec::with_capacity(associations);
        for _ in 0..associations {
            let mut work = Box::pin(drain(Queue {
                remaining: 0,
                pending: true,
            }));
            assert!(work.as_mut().poll(&mut cx).is_pending());
            pending.push(work);
        }
        black_box(pending);
    }

    pub(super) fn resident_associations(mode: &str) {
        let rt = runtime();
        let _entered = rt.enter();
        let count = std::env::var("RAMA_DRAIN_ASSOCIATIONS")
            .unwrap()
            .parse()
            .unwrap();
        hold_associations(mode == "discard", count, &WeakScope::detached());
    }

    #[divan::bench(consts = [false, true], args = [0, 1200, 32_000], sample_size = 8)]
    fn drain_prefix<const DISCARD: bool>(bencher: divan::Bencher, bytes: usize) {
        let rt = runtime();
        let scope = WeakScope::detached();
        let payload = Bytes::from(vec![7; bytes]);
        bencher
            .counter(ItemsCount::new(BATCH))
            .with_inputs(|| {
                PrefixedDatagramSocket::new(
                    Queue {
                        remaining: 0,
                        pending: false,
                    },
                    (0..BATCH).map(|_| {
                        let mut metadata = DatagramMetadata::empty();
                        metadata.len = bytes;
                        metadata.original_len = bytes;
                        RetainedDatagram {
                            payload: payload.clone(),
                            metadata,
                        }
                    }),
                )
            })
            .bench_local_values(|socket| {
                let count = rt
                    .block_on(async {
                        if DISCARD {
                            drain_until_idle(socket, IDLE, &scope).await
                        } else {
                            legacy(socket, IDLE, &scope).await
                        }
                    })
                    .unwrap();
                assert_eq!(count, BATCH as u64);
            });
    }

    #[divan::bench(consts = [false, true], sample_size = 1)]
    fn drain_demux<const DISCARD: bool>(bencher: divan::Bencher) {
        const PAYLOAD: usize = 1200;
        let rt = runtime();
        let scope = WeakScope::detached();
        bencher
            .counter(ItemsCount::new(BATCH))
            .with_inputs(|| {
                rt.block_on(async {
                    timeout(Duration::from_secs(3), async {
                        let mut pair = NativePair::new(1, PAYLOAD).await;
                        let n = |value| NonZeroUsize::new(value).unwrap();
                        let budget = SharedQueueBudget::new(n(BATCH * PAYLOAD));
                        let demux = DatagramDemux::new(
                            pair.receiver,
                            DemuxConfig {
                                associations: NonZeroUsize::MIN,
                                queue: n(BATCH),
                                idle_timeout: IDLE,
                                bytes: DemuxBytes::new(
                                    n(PAYLOAD),
                                    n(BATCH * PAYLOAD),
                                    n(BATCH * PAYLOAD),
                                )
                                .unwrap(),
                            },
                        )
                        .with_shared_budget(budget.clone());
                        let (send, mut received) = tokio::sync::mpsc::unbounded_channel();
                        let listener = tokio::spawn(demux.serve(
                            scope.clone(),
                            service_fn(move |socket| {
                                let send = send.clone();
                                async move {
                                    send.send(socket).unwrap();
                                    Ok::<_, BoxError>(())
                                }
                            }),
                        ));
                        for _ in 0..BATCH {
                            pair.senders[0]
                                .send(SendDatagram::new(pair.destination, &pair.payload))
                                .await
                                .unwrap();
                        }
                        let association = received.recv().await.unwrap();
                        while budget.queued() < BATCH * PAYLOAD {
                            tokio::task::yield_now().await;
                        }
                        listener.abort();
                        assert!(listener.await.unwrap_err().is_cancelled());
                        (association, budget)
                    })
                    .await
                    .unwrap()
                })
            })
            .bench_local_values(|(mut socket, budget)| {
                timeout_entry(&rt, async {
                    if DISCARD {
                        let mut remaining = BATCH;
                        while let Some(limit) = NonZeroUsize::new(remaining) {
                            remaining -=
                                poll_fn(|cx| socket.poll_discard(cx, limit)).await.unwrap();
                        }
                    } else {
                        let mut buffer = vec![0; 64 * 1024];
                        for _ in 0..BATCH {
                            socket.recv(&mut buffer).await.unwrap();
                        }
                    }
                    assert_eq!(budget.queued(), 0);
                });
            });
    }

    // 0 is the former single full-buffer receive, 1 uses the default one-byte
    // batch, and 2 uses the production discard implementation.
    #[divan::bench(consts = [0, 1, 2], args = NATIVE_SIZES, sample_size = 1)]
    fn drain_native_batch<const MODE: u8>(bencher: divan::Bencher, bytes: usize) {
        let rt = runtime();
        let mut tiny = [[0]; BATCH];
        let mut metadata = [DatagramMetadata::empty(); BATCH];
        let mut full = vec![0; 64 * 1024];
        bencher
            .counter(ItemsCount::new(BATCH))
            .with_inputs(|| {
                let mut pair = rt.block_on(NativePair::new(1, bytes));
                // Populate the kernel queue outside the timed iteration.
                rt.block_on(async {
                    pair.senders[0]
                        .send(SendDatagram::new(pair.destination, b"ready"))
                        .await
                        .unwrap();
                    for _ in 0..BATCH {
                        let mut datagram = SendDatagram::new(pair.destination, &pair.payload);
                        if cfg!(target_os = "linux") && bytes == 3600 {
                            datagram = datagram.with_segment_size(NonZeroUsize::new(1200).unwrap());
                        }
                        pair.senders[0].send(datagram).await.unwrap();
                    }
                    let mut probe = [0; 5];
                    assert_eq!(pair.receiver.recv(&mut probe).await.unwrap().len, 5);
                    assert_eq!(&probe, b"ready");
                });
                pair
            })
            .bench_local_values(|mut pair| {
                let batched = pair.receiver.capabilities().max_receive_batch.min(BATCH);
                timeout_entry(&rt, async {
                    let mut count = 0;
                    while count < BATCH {
                        count += match MODE {
                            0 => {
                                pair.receiver.recv(&mut full).await.unwrap();
                                1
                            }
                            1 => {
                                let mut slots = tiny.each_mut().map(|one| IoSliceMut::new(one));
                                pair.receiver
                                    .recv_batch(&mut slots[..batched], &mut metadata[..batched])
                                    .await
                                    .unwrap()
                            }
                            _ => poll_fn(|cx| {
                                pair.receiver
                                    .poll_discard(cx, NonZeroUsize::new(BATCH).unwrap())
                            })
                            .await
                            .unwrap(),
                        };
                    }
                    assert_eq!(count, BATCH);
                });
            });
    }

    fn timeout_entry(rt: &Runtime, work: impl Future<Output = ()>) {
        rt.block_on(async { timeout(Duration::from_secs(3), work).await.unwrap() });
    }

    #[expect(clippy::print_stdout, reason = "report the benchmark latency")]
    pub(super) fn competing_p99() {
        let rt = runtime();
        rt.block_on(async {
            let mut pair = NativePair::new(1, 64).await;
            for discard in [false, true] {
                let mut measurements = Vec::with_capacity(1000);
                for _ in 0..1000 {
                    let start = std::time::Instant::now();
                    let flooded = tokio::spawn(async move {
                        let socket = Queue {
                            remaining: 4096,
                            pending: false,
                        };
                        let scope = WeakScope::detached();
                        let count = if discard {
                            drain_until_idle(socket, IDLE, &scope).await
                        } else {
                            legacy(socket, IDLE, &scope).await
                        };
                        assert_eq!(count.unwrap(), 4096);
                    });
                    tokio::task::yield_now().await;
                    pair.senders[0]
                        .send(SendDatagram::new(pair.destination, &[1; 64]))
                        .await
                        .unwrap();
                    assert_eq!(pair.receiver.recv(&mut [0; 64]).await.unwrap().len, 64);
                    measurements.push(start.elapsed());
                    flooded.await.unwrap();
                }
                measurements.sort_unstable();
                println!(
                    "discard={discard} competing UDP p99={:?}",
                    measurements[989]
                );
            }
        });
    }
}

fn report_rtt(label: &str, transfer: &mut impl FnMut()) {
    if std::env::var_os("RAMA_UDP_BENCH_P99").is_none() {
        return;
    }
    let mut rounds = [Duration::ZERO; 2048];
    for round in &mut rounds {
        let start = std::time::Instant::now();
        transfer();
        *round = start.elapsed();
    }
    rounds.sort_unstable();
    eprintln!(
        "{label} p50={}ns p99={}ns",
        rounds[rounds.len() / 2].as_nanos(),
        rounds[rounds.len() * 99 / 100].as_nanos(),
    );
}

fn demux_config(associations: usize) -> DemuxConfig {
    use std::num::NonZeroUsize;

    let n = |value| NonZeroUsize::new(value).unwrap();
    DemuxConfig {
        associations: n(associations),
        queue: n(64),
        idle_timeout: Duration::from_secs(60),
        bytes: DemuxBytes::new(n(65536), n(128 * 1024), n(256 * 1024)).unwrap(),
    }
}

async fn echo<S>(mut socket: DemuxedSocket<S>) -> Result<(), BoxError>
where
    S: DatagramSender + Clone,
{
    let peer = socket.peer_addr()?;
    let mut sender = socket.create_sender();
    let mut buffer = vec![0; 65536];
    loop {
        let metadata = socket.recv(&mut buffer).await?;
        for payload in metadata.segments(&buffer[..metadata.len]) {
            sender.send(SendDatagram::new(peer, payload)).await?;
        }
    }
}

/// Loopback echo with an optional saturated association or sparse fan-out.
#[divan::bench(args = [(64, 1, false, 1), (1200, 16, false, 1), (1200, 16, true, 1), (1200, 1, false, 64)])]
fn demux_ingress(
    bencher: divan::Bencher,
    (bytes, count, stalled, peers): (usize, usize, bool, usize),
) {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let (mut pairs, mut slow) = runtime.block_on(async {
        let listener = UdpPacketSocket::bind(([127, 0, 0, 1], 0)).await.unwrap();
        let destination = listener.local_addr().unwrap();
        let slow = UdpPacketSocket::bind(([127, 0, 0, 1], 0)).await.unwrap();
        let slow_peer = slow.local_addr().unwrap();
        tokio::spawn(DatagramDemux::new(listener, demux_config(peers + 1)).serve(
            WeakScope::detached(),
            service_fn(move |socket: DemuxedSocket<UdpPacketSender>| async move {
                if socket.peer_addr()? == slow_peer {
                    return std::future::pending::<Result<(), BoxError>>().await;
                }
                echo(socket).await
            }),
        ));
        let mut pairs = Vec::with_capacity(peers);
        for _ in 0..peers {
            let mut pair = NativePair::new(count, bytes).await;
            pair.destination = destination;
            pair.senders = (0..count).map(|_| pair.receiver.create_sender()).collect();
            pair.transfer().await;
            if stalled {
                for _ in 0..(64 / count + 1) {
                    for _ in 0..count {
                        slow.create_sender()
                            .send(SendDatagram::new(pair.destination, &pair.payload))
                            .await
                            .unwrap();
                    }
                    pair.transfer().await;
                }
            }
            pairs.push(pair);
        }
        (pairs, slow.create_sender())
    });
    let mut next = 0;
    let mut transfer = || {
        let pair = &mut pairs[next];
        next = (next + 1) % peers;
        runtime.block_on(async {
            if stalled {
                for _ in 0..count {
                    slow.send(SendDatagram::new(pair.destination, &pair.payload))
                        .await
                        .unwrap();
                }
            }
            pair.transfer().await;
        })
    };
    report_rtt(
        &format!("demux_ingress ({bytes}, {count}, {stalled}, {peers})"),
        &mut transfer,
    );
    bencher
        .counter(ItemsCount::new(count))
        .bench_local(&mut transfer);
}

#[divan::bench(args = [1, 16])]
fn demux_reply_ingress(bencher: divan::Bencher, count: usize) {
    use parking_lot::Mutex;
    use rama::net::{address::SocketAddress, stream::Socket};
    use rama::udp::DatagramMetadata;
    use std::io::{self, IoSliceMut};

    #[derive(Debug)]
    struct Redirected {
        socket: UdpPacketSocket,
        original_destination: Option<SocketAddress>,
    }

    impl Socket for Redirected {
        #[inline(always)]
        fn local_addr(&self) -> io::Result<SocketAddress> {
            self.socket.local_addr()
        }

        #[inline(always)]
        fn peer_addr(&self) -> io::Result<SocketAddress> {
            self.socket.peer_addr()
        }
    }

    impl DatagramSocket for Redirected {
        type Sender = UdpPacketSender;

        #[inline(always)]
        fn create_sender(&self) -> Self::Sender {
            self.socket.create_sender()
        }

        #[inline(always)]
        fn poll_recv(
            &mut self,
            cx: &mut Context<'_>,
            buffers: &mut [IoSliceMut<'_>],
            metadata: &mut [DatagramMetadata],
        ) -> Poll<Result<usize, DatagramError>> {
            let count = std::task::ready!(self.socket.poll_recv(cx, buffers, metadata))?;
            for entry in &mut metadata[..count] {
                entry.original_destination = self.original_destination;
            }
            Poll::Ready(Ok(count))
        }

        #[inline(always)]
        fn capabilities(&self) -> DatagramCapabilities {
            self.socket.capabilities()
        }
    }

    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let mut pair = runtime.block_on(async {
        let listener = Redirected {
            socket: UdpPacketSocket::bind(([127, 0, 0, 1], 0)).await.unwrap(),
            original_destination: Some(([192, 0, 2, 1], 443).into()),
        };
        let reply = Redirected {
            socket: UdpPacketSocket::bind(([127, 0, 0, 1], 0)).await.unwrap(),
            original_destination: None,
        };
        let mut pair = NativePair::new(count, 1200).await;
        pair.senders = (0..count).map(|_| pair.receiver.create_sender()).collect();
        pair.destination = listener.local_addr().unwrap();
        let reply_addr = reply.local_addr().unwrap();
        let bind = Mutex::new(Some(reply));
        tokio::spawn(
            DatagramDemux::new(listener, demux_config(1))
                .with_reply_sockets(service_fn(move |_| {
                    let reply = bind.lock().take().unwrap();
                    async move { Ok::<_, BoxError>(reply) }
                }))
                .serve(WeakScope::detached(), service_fn(echo)),
        );
        pair.senders[0]
            .send(SendDatagram::new(pair.destination, &pair.payload))
            .await
            .unwrap();
        tokio::time::timeout(
            Duration::from_secs(5),
            pair.receiver.recv(&mut pair.received),
        )
        .await
        .unwrap()
        .unwrap();
        pair.destination = reply_addr;
        pair
    });
    let mut transfer = || runtime.block_on(pair.transfer());
    report_rtt(&format!("demux_reply_ingress {count}"), &mut transfer);
    bencher
        .counter(ItemsCount::new(count))
        .bench_local(&mut transfer);
}

#[divan::bench(args = [(64, 1, false, 1), (1200, 16, false, 1), (1200, 16, true, 1), (1200, 16, true, 4)])]
fn udp_channel_ingress(
    bencher: divan::Bencher,
    (bytes, count, owned, coalesce): (usize, usize, bool, u8),
) {
    use rama::{
        bytes::Bytes,
        udp::{DatagramChannelConfig, DatagramChannelSocket, DatagramMetadata, SharedQueueBudget},
    };
    use std::{
        io::IoSliceMut,
        num::{NonZeroU8, NonZeroUsize},
    };

    static PAYLOAD: [u8; 1200] = [0xa5; 1200];
    let payload = &PAYLOAD[..bytes];
    let peer = ([192, 0, 2, 1], 5000).into();
    let local = ([127, 0, 0, 1], 443).into();
    let mut metadata = DatagramMetadata::empty();
    metadata.peer = peer;
    metadata.local = local;
    metadata.len = bytes;
    metadata.original_len = bytes;
    let n = |value| NonZeroUsize::new(value).unwrap();
    let config = DatagramChannelConfig::new(n(64), n(128 * 1024))
        .with_shared_budget(SharedQueueBudget::new(n(256 * 1024)))
        .with_receive_coalescing(NonZeroU8::new(coalesce).unwrap());
    let (mut socket, ingress) =
        DatagramChannelSocket::new(local, peer, ReadySender::default(), config);
    let mut buffer = [0; 4800];
    let mut slot = [DatagramMetadata::empty()];
    let mut cx = Context::from_waker(Waker::noop());
    bencher.counter(ItemsCount::new(count)).bench_local(|| {
        for _ in 0..count {
            if owned {
                ingress
                    .try_deliver(metadata, || Bytes::from_static(black_box(payload)))
                    .unwrap();
            } else {
                ingress
                    .try_deliver_copy(metadata, black_box(payload))
                    .unwrap();
            }
        }
        let mut received = 0;
        while received < count {
            let result = socket.poll_recv(&mut cx, &mut [IoSliceMut::new(&mut buffer)], &mut slot);
            assert_matches!(result, Poll::Ready(Ok(1)));
            black_box(&buffer[..slot[0].len]);
            received += slot[0].segment_count();
        }
        assert_eq!(received, count);
    });
}
