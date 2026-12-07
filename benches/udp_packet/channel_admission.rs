//! Aikido-style admission with a shared byte budget and optionally a stalled peer.

use std::{
    num::{NonZeroU8, NonZeroUsize},
    sync::Arc,
    time::Instant,
};

use rama::{
    bytes::Bytes,
    udp::{
        DatagramChannelConfig, DatagramChannelSocket, DatagramIngressError, DatagramMetadata,
        SharedQueueBudget,
    },
};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc};

use super::*;

const PAYLOAD: &[u8] = &[0xa5; 1200];
const ENTRIES: NonZeroUsize = NonZeroUsize::new(512).unwrap();
const ASSOC_BYTES: NonZeroUsize = rama::utils::macros::nonzero!(octets::mib(1));
const GROUP_BYTES: NonZeroUsize = rama::utils::macros::nonzero!(octets::mib(16));
const SEGMENTS: NonZeroU8 = NonZeroU8::new(4).unwrap();

type LegacyPacket = (Vec<u8>, OwnedSemaphorePermit);

fn legacy_enqueue(
    tx: &mpsc::Sender<LegacyPacket>,
    budget: &Arc<Semaphore>,
    payload: impl FnOnce() -> Vec<u8>,
) -> Option<()> {
    let slot = tx.try_reserve().ok()?;
    let charge = budget
        .clone()
        .try_acquire_many_owned(u32::try_from(PAYLOAD.len()).unwrap())
        .ok()?;
    slot.send((payload(), charge));
    Some(())
}

#[divan::bench(args = [(false, false), (true, false), (false, true)])]
fn legacy_queue(bencher: divan::Bencher, (pressure, coalesce): (bool, bool)) {
    let budget = Arc::new(Semaphore::new(GROUP_BYTES.get()));
    let (stalled, _stalled_rx) = mpsc::channel(ENTRIES.get());
    for _ in 0..ENTRIES.get() {
        legacy_enqueue(&stalled, &budget, || PAYLOAD.to_vec()).unwrap();
    }
    let (tx, mut rx) = mpsc::channel(ENTRIES.get());
    let mut buffer = [0; PAYLOAD.len() * SEGMENTS.get() as usize];
    measure(bencher, "legacy", pressure, coalesce, |input| {
        if pressure {
            assert!(legacy_enqueue(&stalled, &budget, || PAYLOAD.to_vec()).is_none());
        }
        if coalesce {
            for packet in input {
                legacy_enqueue(&tx, &budget, || packet).unwrap();
            }
        } else {
            legacy_enqueue(&tx, &budget, || PAYLOAD.to_vec()).unwrap();
        }
        let mut cx = Context::from_waker(Waker::noop());
        let first = match rx.poll_recv(&mut cx) {
            Poll::Ready(packet) => packet,
            Poll::Pending => None,
        };
        let (first, _charge) = first.unwrap();
        let mut len = first.len();
        buffer[..len].copy_from_slice(&first);
        if coalesce {
            for _ in 1..SEGMENTS.get() {
                let (next, _charge) = rx.try_recv().unwrap();
                let end = len + next.len();
                buffer[len..end].copy_from_slice(&next);
                len = end;
            }
        }
        black_box(&buffer[..len]);
    });
}

#[divan::bench(args = [(false, false), (true, false), (false, true)])]
fn channel_queue(bencher: divan::Bencher, (pressure, coalesce): (bool, bool)) {
    let peer = ([127, 0, 0, 1], 1200).into();
    let local = ([127, 0, 0, 1], 1201).into();
    let mut config = DatagramChannelConfig::new(ENTRIES, ASSOC_BYTES)
        .with_shared_budget(SharedQueueBudget::new(GROUP_BYTES));
    if coalesce {
        config = config.with_receive_coalescing(SEGMENTS);
    }
    let (mut channel, ingress) =
        DatagramChannelSocket::new(local, peer, ReadySender::default(), config.clone());
    let (_stalled_rx, stalled) =
        DatagramChannelSocket::new(local, peer, ReadySender::default(), config);
    let mut metadata = DatagramMetadata::empty();
    metadata.peer = peer;
    metadata.local = local;
    metadata.original_destination = Some(local);
    metadata.len = PAYLOAD.len();
    metadata.original_len = PAYLOAD.len();
    for _ in 0..ENTRIES.get() {
        stalled.try_deliver_copy(metadata, PAYLOAD).unwrap();
    }
    let mut buffer = [0; PAYLOAD.len() * SEGMENTS.get() as usize];
    measure(bencher, "channel", pressure, coalesce, |input| {
        if pressure {
            assert_eq!(
                stalled.try_deliver_copy(metadata, PAYLOAD),
                Err(DatagramIngressError::Full),
            );
        }
        if coalesce {
            for packet in input {
                ingress
                    .try_deliver(metadata, || Bytes::from(packet))
                    .unwrap();
            }
        } else {
            ingress.try_deliver_copy(metadata, PAYLOAD).unwrap();
        }
        let meta = {
            let mut receive = std::pin::pin!(channel.recv(&mut buffer));
            match receive
                .as_mut()
                .poll(&mut Context::from_waker(Waker::noop()))
            {
                Poll::Ready(result) => Some(result.unwrap()),
                Poll::Pending => None,
            }
        };
        black_box(&buffer[..meta.unwrap().len]);
    });
}

fn measure(
    bencher: divan::Bencher,
    label: &str,
    pressure: bool,
    coalesce: bool,
    mut run: impl FnMut([Vec<u8>; 4]),
) {
    let inputs = || {
        std::array::from_fn(|_| {
            if coalesce {
                PAYLOAD.to_vec()
            } else {
                Vec::new()
            }
        })
    };
    let runtime = tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap();
    if std::env::var_os("RAMA_UDP_PACKET_LATENCY").is_some() {
        const SAMPLES: usize = 20_000;
        for _ in 0..1024 {
            let input = inputs();
            runtime.block_on(async { run(input) });
        }
        let mut samples = Vec::with_capacity(SAMPLES);
        for _ in 0..SAMPLES {
            let input = inputs();
            let elapsed = runtime.block_on(async {
                let start = Instant::now();
                run(input);
                start.elapsed().as_nanos()
            });
            samples.push(elapsed);
        }
        samples.sort_unstable();
        eprintln!(
            "{label} pressure={pressure} coalesce={coalesce} p50={}ns p99={}ns",
            samples[SAMPLES / 2],
            samples[SAMPLES * 99 / 100]
        );
    }
    bencher
        .with_inputs(inputs)
        .bench_local_values(|input| runtime.block_on(async { run(input) }));
}
