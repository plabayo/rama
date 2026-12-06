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
const NATIVE_SIZES: &[usize] = &[0, 1200, octets::kib(4), 3600];
#[cfg(not(target_os = "linux"))]
const NATIVE_SIZES: &[usize] = &[0, 1200, octets::kib(4)];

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
    let mut buffer = vec![0; octets::kib(64)];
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
                        remaining -= poll_fn(|cx| socket.poll_discard(cx, limit)).await.unwrap();
                    }
                } else {
                    let mut buffer = vec![0; octets::kib(64)];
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
    let mut full = vec![0; octets::kib(64)];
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
