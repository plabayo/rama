use std::{
    io::{self, IoSliceMut},
    net::SocketAddr,
    num::NonZeroUsize,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Instant,
};

use rama::{
    net::{address::SocketAddress, stream::Socket},
    udp::{
        DatagramMetadata, UdpSocket,
        proxy::{SharedPortEgress, SharedPortEgressConfig},
    },
};
use tokio::sync::{Notify, mpsc};

use super::*;

#[divan::bench(consts = [false, true], args = [64, 1200])]
fn immediate_send<const IMMEDIATE: bool>(bencher: divan::Bencher, len: usize) {
    send_rounds(bencher, len, IMMEDIATE, false);
}

#[divan::bench(args = [64, 1200])]
fn fresh_poll_send(bencher: divan::Bencher, len: usize) {
    send_rounds(bencher, len, false, true);
}

fn send_rounds(bencher: divan::Bencher, len: usize, immediate: bool, fresh: bool) {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let mut pair = runtime.block_on(NativePair::new(1, len));
    let packet = SendDatagram::new(pair.destination, &pair.payload);
    let record_latency = std::env::var_os("RAMA_UDP_PACKET_LATENCY").is_some();
    let mut single = || {
        runtime.block_on(async {
            let start = record_latency.then(Instant::now);
            if immediate {
                pair.senders[0].try_send(&packet).unwrap();
            } else if fresh {
                pair.senders[0].clone().send(packet).await.unwrap();
            } else {
                pair.senders[0].send(packet).await.unwrap();
            }
            let sent = start.map(|start| start.elapsed()).unwrap_or_default();
            let received = pair.receiver.recv(&mut pair.received).await.unwrap();
            assert_eq!(received.len, len);
            black_box(&pair.received[..len]);
            sent
        })
    };
    single();
    if record_latency {
        latency(
            &format!("immediate={immediate} fresh={fresh} bytes={len} send"),
            &mut single,
        );
    }
    bencher.bench_local(single);
}

#[derive(Clone, Debug)]
struct ReplySink {
    receiver: Arc<Receiver>,
    payload_bytes: usize,
    blocked: Option<u16>,
}

#[derive(Debug, Default)]
struct Receiver {
    replies: AtomicUsize,
    notify: Notify,
}

impl DatagramSender for ReplySink {
    fn poll_send(
        &mut self,
        _: &mut Context<'_>,
        packet: &SendDatagram<'_>,
    ) -> Poll<Result<(), DatagramError>> {
        let port = packet.source_port().unwrap();
        if self.blocked == Some(port) {
            return Poll::Pending;
        }
        assert_eq!(packet.payload().len(), self.payload_bytes);
        assert!(packet.payload().iter().all(|&b| b == 0xa5));
        self.receiver.replies.fetch_add(1, Ordering::Relaxed);
        self.receiver.notify.notify_one();
        Poll::Ready(Ok(()))
    }

    #[inline(always)]
    fn capabilities(&self) -> DatagramCapabilities {
        let mut caps = DatagramCapabilities::portable();
        caps.send_source_port = true;
        caps.send_source_ip = true;
        caps
    }
}

#[derive(Debug)]
struct ParkedIngress(SocketAddress, ReplySink);

impl Socket for ParkedIngress {
    #[inline(always)]
    fn local_addr(&self) -> io::Result<SocketAddress> {
        Ok(self.0)
    }

    #[inline(always)]
    fn peer_addr(&self) -> io::Result<SocketAddress> {
        Ok(self.0)
    }
}

impl DatagramSocket for ParkedIngress {
    type Sender = ReplySink;

    #[inline(always)]
    fn create_sender(&self) -> ReplySink {
        self.1.clone()
    }

    #[inline(always)]
    fn poll_recv(
        &mut self,
        _cx: &mut Context<'_>,
        _buffers: &mut [IoSliceMut<'_>],
        _metadata: &mut [DatagramMetadata],
    ) -> Poll<Result<usize, DatagramError>> {
        Poll::Pending
    }

    #[inline(always)]
    fn capabilities(&self) -> DatagramCapabilities {
        DatagramCapabilities::portable()
    }
}

// Model a shared port with an owned reply queue and worker for each peer.
fn queued_replies(
    mut socket: UdpPacketSocket,
    app: SocketAddress,
    sender: &ReplySink,
    peers: &[SocketAddr],
) {
    #[expect(
        clippy::disallowed_types,
        reason = "matches the reference queue router"
    )]
    let mut routes = std::collections::HashMap::with_capacity(peers.len());
    for peer in peers {
        let (tx, mut rx) = mpsc::channel::<Vec<u8>>(64);
        routes.insert(SocketAddress::from(*peer), tx);
        let mut sender = sender.clone();
        let peer = *peer;
        tokio::spawn(async move {
            while let Some(payload) = rx.recv().await {
                let packet = SendDatagram::new(app, &payload)
                    .with_source_ip(peer.ip())
                    .with_source_port(peer.port());
                std::future::poll_fn(|cx| sender.poll_send(cx, &packet))
                    .await
                    .unwrap();
            }
        });
    }
    tokio::spawn(async move {
        let slots = socket.capabilities().max_receive_batch.min(32);
        let mut bytes = vec![0; slots * 65536];
        let mut buffers: Vec<_> = bytes
            .as_chunks_mut::<65536>()
            .0
            .iter_mut()
            .map(|buffer| IoSliceMut::new(buffer))
            .collect();
        let mut metadata = vec![DatagramMetadata::empty(); slots];
        loop {
            let count = socket
                .recv_batch(&mut buffers, &mut metadata)
                .await
                .unwrap();
            for (meta, data) in metadata[..count].iter().zip(&buffers) {
                if let Some(tx) = routes.get(&meta.peer) {
                    for segment in meta.segments(&data[..meta.len]) {
                        if let Ok(permit) = tx.try_reserve() {
                            permit.send(segment.to_vec());
                        }
                    }
                }
            }
        }
    });
}

async fn direct_replies(
    socket: UdpPacketSocket,
    app: SocketAddress,
    sender: ReplySink,
    peers: &[SocketAddr],
    config: SharedPortEgressConfig,
) {
    let port = Arc::new(
        SharedPortEgress::new(socket, sender.clone(), WeakScope::detached(), config).unwrap(),
    );
    for peer in peers.iter().copied() {
        let port = port.clone();
        let ingress = ParkedIngress(app, sender.clone());
        tokio::spawn(async move {
            drop(port.relay(ingress, peer, None).await);
        });
    }
    tokio::task::yield_now().await;
}

#[divan::bench(consts = [false, true], args = [(1, 64, false), (16, 1200, false), (128, 1200, false), (16, 1200, true)])]
fn shared_port_relay<const DIRECT: bool>(bencher: divan::Bencher, scenario: (usize, usize, bool)) {
    reply_rounds(bencher, scenario, DIRECT, false, false);
}

#[divan::bench(consts = [false, true])]
fn shared_port_single_peer<const DIRECT: bool>(bencher: divan::Bencher) {
    reply_rounds(bencher, (1, 1200, false), DIRECT, false, false);
}

#[divan::bench]
fn shared_port_ingress(bencher: divan::Bencher) {
    use rama::{
        bytes::Bytes,
        udp::{DatagramChannelConfig, DatagramChannelSocket},
    };

    static PAYLOAD: &[u8] = &[0xa5; 64];
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let app = SocketAddress::local_ipv4(42);
    let (produce, upstream) = runtime.block_on(async {
        let socket = UdpPacketSocket::bind(([127, 0, 0, 1], 0)).await.unwrap();
        let upstream = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let peer = upstream.local_addr().unwrap();
        let sender = ReplySink {
            receiver: Arc::default(),
            payload_bytes: PAYLOAD.len(),
            blocked: None,
        };
        let egress = SharedPortEgress::new(
            socket,
            sender.clone(),
            WeakScope::detached(),
            Default::default(),
        )
        .unwrap();
        let (ingress, produce) = DatagramChannelSocket::new(
            peer.into(),
            app,
            sender,
            DatagramChannelConfig::new(
                NonZeroUsize::MIN,
                NonZeroUsize::new(PAYLOAD.len()).unwrap(),
            ),
        );
        tokio::spawn(async move { egress.relay(ingress, peer, None).await.unwrap() });
        (produce, upstream)
    });
    let mut metadata = DatagramMetadata::empty();
    metadata.peer = app;
    metadata.len = PAYLOAD.len();
    metadata.original_len = PAYLOAD.len();
    let mut buffer = [0; 64];
    let mut round = || {
        runtime.block_on(async {
            produce
                .try_deliver(metadata, || Bytes::from_static(PAYLOAD))
                .unwrap();
            let len = tokio::time::timeout(Duration::from_secs(3), upstream.recv(&mut buffer))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(&buffer[..len], PAYLOAD);
        })
    };
    round();
    bencher.bench_local(round);
}

#[cfg(target_vendor = "apple")]
#[divan::bench(consts = [false, true], args = [(1, 64, false), (16, 1200, false)])]
fn darwin_connected_egress<const CONNECTED: bool>(
    bencher: divan::Bencher,
    scenario: (usize, usize, bool),
) {
    reply_rounds(bencher, scenario, true, CONNECTED, false);
}

#[cfg(target_vendor = "apple")]
#[divan::bench(consts = [false, true])]
fn darwin_sparse_egress<const CONNECTED: bool>(bencher: divan::Bencher) {
    reply_rounds(bencher, (128, 64, false), true, CONNECTED, true);
}

fn reply_rounds(
    bencher: divan::Bencher,
    (count, len, pressure): (usize, usize, bool),
    direct: bool,
    connected: bool,
    sparse: bool,
) {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let receiver = Arc::new(Receiver::default());
    let app = SocketAddress::from(([127, 0, 0, 1], 42));
    let (destination, peers, unmatched) = runtime.block_on(async {
        let mut config = UdpSocketConfig::new().with_min_buffer_size(2 * 1024 * 1024);
        #[cfg(unix)]
        if connected {
            config.set_socket_options(SocketOptions {
                reuse_address: Some(true),
                reuse_port: Some(true),
                ..SocketOptions::default_udp()
            });
        }
        let socket = UdpSocketFactory::new(config.clone())
            .bind(([127, 0, 0, 1], 0))
            .await
            .unwrap();
        let destination = SocketAddr::from(socket.local_addr().unwrap());
        let mut peers = Vec::new();
        for _ in 0..count {
            peers.push(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        }
        let addresses: Vec<_> = peers.iter().map(|s| s.local_addr().unwrap()).collect();
        let sender = ReplySink {
            receiver: receiver.clone(),
            payload_bytes: len,
            blocked: pressure.then(|| addresses[0].port()),
        };
        #[cfg(target_os = "macos")]
        let sparse_fds = sparse.then(|| std::fs::read_dir("/dev/fd").unwrap().count());
        if direct {
            let mut egress = SharedPortEgressConfig::default();
            if connected {
                egress = egress.with_connected_peers(config, NonZeroUsize::new(count).unwrap());
            }
            if sparse {
                egress = egress.with_reply_filter(app, |_| true);
            }
            direct_replies(socket, app, sender, &addresses, egress).await;
        } else {
            queued_replies(socket, app, &sender, &addresses);
        }
        #[cfg(target_os = "macos")]
        if let Some(before) = sparse_fds {
            let expected = before + if connected { count } else { 0 };
            // Wait for installation before timing; a fallback must never pass
            // this case as 128 successfully opened connected legs.
            tokio::time::timeout(Duration::from_secs(3), async {
                while std::fs::read_dir("/dev/fd").unwrap().count() != expected {
                    tokio::task::yield_now().await;
                }
            })
            .await
            .unwrap();
        }
        let unmatched = if sparse {
            Some(UdpSocket::bind("127.0.0.1:0").await.unwrap())
        } else {
            None
        };
        (destination, peers, unmatched)
    });
    let payload = vec![0xa5; len];
    let sources = unmatched
        .as_ref()
        .map_or(peers.as_slice(), std::slice::from_ref);
    let expected = sources.len() - usize::from(pressure);
    let mut round = || {
        runtime.block_on(async {
            let started = Instant::now();
            receiver.replies.store(0, Ordering::Relaxed);
            tokio::time::timeout(Duration::from_secs(5), async {
                for peer in sources {
                    peer.send_to(&payload, destination).await.unwrap();
                }
                while receiver.replies.load(Ordering::Relaxed) < expected {
                    receiver.notify.notified().await;
                }
            })
            .await
            .unwrap();
            started.elapsed()
        })
    };
    for _ in 0..8 {
        round();
    }
    if std::env::var_os("RAMA_UDP_PACKET_LATENCY").is_some() {
        latency(
            &format!(
                "shared direct={direct} connected={connected} peers={count} sparse={sparse} bytes={len} pressure={pressure} round"
            ),
            &mut round,
        );
    }
    bencher
        .counter(ItemsCount::new(expected))
        .bench_local(round);
}

fn latency(label: &str, round: &mut impl FnMut() -> Duration) {
    const SAMPLES: usize = 4096;
    let mut samples = vec![0; SAMPLES];
    for sample in &mut samples {
        *sample = round().as_nanos();
    }
    samples.sort_unstable();
    eprintln!(
        "{label} p50={}ns p99={}ns",
        samples[SAMPLES / 2],
        samples[SAMPLES * 99 / 100],
    );
}

#[cfg(all(target_vendor = "apple", feature = "net-apple-networkextension"))]
mod ne_reply {
    use std::{convert::Infallible, future, sync::mpsc};

    use rama::{
        graceful::WeakScope,
        net::apple::networkextension::{
            UdpFlow, UdpFlowSender, UdpFlowSocket,
            tproxy::{
                BoxedTransparentProxyEngine, FlowAction, SessionFlowAction, TransparentProxyConfig,
                TransparentProxyEngineBuilder, TransparentProxyFlowMeta,
                TransparentProxyFlowProtocol, TransparentProxyHandler,
            },
        },
    };

    use super::*;

    #[derive(Clone)]
    struct Capture(mpsc::SyncSender<UdpFlowSender>);

    impl TransparentProxyHandler for Capture {
        fn transparent_proxy_config(&self) -> TransparentProxyConfig {
            TransparentProxyConfig::new()
        }

        async fn match_udp_flow(
            &self,
            _: WeakScope,
            meta: TransparentProxyFlowMeta,
        ) -> FlowAction<impl Service<UdpFlow, Output = (), Error = Infallible>> {
            let tx = self.0.clone();
            FlowAction::Intercept {
                meta,
                service: service_fn(move |flow: UdpFlow| {
                    let tx = tx.clone();
                    async move {
                        let socket = UdpFlowSocket::new(flow);
                        tx.send(socket.create_sender()).unwrap();
                        let result = future::pending::<Result<(), Infallible>>().await;
                        drop(socket);
                        result
                    }
                }),
            }
        }
    }

    #[divan::bench(args = [64, 1200])]
    fn ne_boxed_reply(bencher: divan::Bencher, len: usize) {
        let (tx, rx) = mpsc::sync_channel(1);
        let engine = TransparentProxyEngineBuilder::new(move |_| {
            future::ready(Ok::<_, Infallible>(Capture(tx.clone())))
        })
        .without_udp_idle_timeout()
        .build()
        .unwrap();
        let engine = BoxedTransparentProxyEngine::from(engine);
        let payload = vec![0xa5; len];
        let count = Arc::new(AtomicUsize::new(0));
        let delivered = count.clone();
        let action = engine.new_udp_session(
            TransparentProxyFlowMeta::new(TransparentProxyFlowProtocol::Udp),
            Arc::new(move |payload, peer| {
                assert_eq!(black_box(payload).len(), len);
                assert!(peer.is_some());
                delivered.fetch_add(1, Ordering::Relaxed);
            }),
            Arc::new(|_| {}),
            Arc::new(|| {}),
        );
        assert!(
            matches!(&action, SessionFlowAction::Intercept(_)),
            "expected intercepted flow"
        );
        let SessionFlowAction::Intercept(mut session) = action else {
            return;
        };
        session.activate();
        let mut sender = rx.recv_timeout(Duration::from_secs(3)).unwrap();
        let packet = SendDatagram::new(([0, 0, 0, 0], 0), &payload)
            .with_source_ip([127, 0, 0, 1].into())
            .with_source_port(53);
        let mut cx = Context::from_waker(Waker::noop());
        let mut send = || assert_matches!(sender.poll_send(&mut cx, &packet), Poll::Ready(Ok(())));
        send();
        assert_eq!(count.load(Ordering::Relaxed), 1);
        if std::env::var_os("RAMA_UDP_PACKET_LATENCY").is_some() {
            latency(&format!("NE boxed bytes={len} send"), &mut || {
                let started = Instant::now();
                send();
                started.elapsed()
            });
        }
        bencher.bench_local(send);
    }
}
