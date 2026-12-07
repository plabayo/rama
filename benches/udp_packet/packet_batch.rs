use std::{io::IoSliceMut, num::NonZeroUsize, time::Instant};

use super::*;
use rama::udp::DatagramMetadata;

#[derive(Clone, Copy, Default)]
struct Options {
    receive_mark: bool,
    send_mark: Option<u32>,
    gso: bool,
    gro: bool,
}

#[divan::bench(consts = [64, 1200], args = [1, 4, 8, 16, 32])]
fn native_batch<const BYTES: usize>(bencher: divan::Bencher, depth: usize) {
    measure::<BYTES>(bencher, depth, Options::default());
}

#[cfg(target_os = "linux")]
#[divan::bench(consts = [64, 1200], args = [4, 8, 16, 32])]
fn native_batch_gso_gro<const BYTES: usize>(bencher: divan::Bencher, depth: usize) {
    measure::<BYTES>(
        bencher,
        depth,
        Options {
            gso: true,
            gro: true,
            ..Options::default()
        },
    );
}

#[cfg(target_os = "linux")]
#[divan::bench(consts = [64, 1200], args = [1, 4, 8, 16, 32])]
fn native_batch_receive_mark<const BYTES: usize>(bencher: divan::Bencher, depth: usize) {
    measure::<BYTES>(
        bencher,
        depth,
        Options {
            receive_mark: true,
            ..Options::default()
        },
    );
}

#[cfg(target_os = "linux")]
#[divan::bench(consts = [64, 1200], args = [1, 4, 8, 16, 32])]
fn native_batch_send_mark<const BYTES: usize>(bencher: divan::Bencher, depth: usize) {
    measure::<BYTES>(
        bencher,
        depth,
        Options {
            receive_mark: true,
            send_mark: Some(0x5432),
            ..Options::default()
        },
    );
}

#[cfg(target_os = "linux")]
#[divan::bench(consts = [64, 1200], args = [4, 8, 16, 32])]
fn native_batch_mark_gso<const BYTES: usize>(bencher: divan::Bencher, depth: usize) {
    measure::<BYTES>(
        bencher,
        depth,
        Options {
            receive_mark: true,
            send_mark: Some(0x5432),
            gso: true,
            gro: false,
        },
    );
}

#[cfg(target_os = "linux")]
#[divan::bench(consts = [64, 1200], args = [4, 8, 16, 32])]
fn native_batch_mark_gso_gro<const BYTES: usize>(bencher: divan::Bencher, depth: usize) {
    measure::<BYTES>(
        bencher,
        depth,
        Options {
            receive_mark: true,
            send_mark: Some(0x5432),
            gso: true,
            gro: true,
        },
    );
}

fn measure<const BYTES: usize>(bencher: divan::Bencher, depth: usize, options: Options) {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let Some((mut receiver, mut sender)) = runtime.block_on(async {
        let receiver = UdpSocketFactory::new(
            UdpSocketConfig::new()
                .with_receive_mark(options.receive_mark)
                .with_receive_gro(options.gro || !options.receive_mark),
        )
        .bind(([127, 0, 0, 1], 0))
        .await
        .unwrap();
        let source = UdpSocketFactory::new(
            UdpSocketConfig::new().with_send_mark(options.send_mark.is_some()),
        )
        .bind(([127, 0, 0, 1], 0))
        .await
        .unwrap();
        let send_caps = source.capabilities();
        let recv_caps = receiver.capabilities();
        if (options.send_mark.is_some() && !send_caps.send_mark)
            || (options.receive_mark && !recv_caps.receive_mark)
            || (options.gso && send_caps.max_send_segments < depth)
            || (options.gro && recv_caps.max_receive_segments < depth)
        {
            return None;
        }
        Some((receiver, source.create_sender()))
    }) else {
        return;
    };

    let payload = vec![0xa5; BYTES * depth];
    let destination = receiver.local_addr().unwrap();
    let packets: Vec<_> = if options.gso {
        vec![
            SendDatagram::new(destination, &payload)
                .maybe_with_mark(options.send_mark)
                .with_segment_size(NonZeroUsize::new(BYTES).unwrap()),
        ]
    } else {
        payload
            .as_chunks::<BYTES>()
            .0
            .iter()
            .map(|bytes| SendDatagram::new(destination, bytes).maybe_with_mark(options.send_mark))
            .collect()
    };
    let mut storage: Vec<_> = (0..depth)
        .map(|index| {
            vec![
                0;
                if options.gro && index == 0 {
                    BYTES * depth
                } else {
                    BYTES
                }
            ]
        })
        .collect();
    let mut buffers: Vec<_> = storage
        .iter_mut()
        .map(|slot| IoSliceMut::new(slot))
        .collect();
    let mut metadata = vec![DatagramMetadata::default(); depth];
    let expected_mark = options
        .receive_mark
        .then(|| options.send_mark.unwrap_or_default());
    let record_latency = std::env::var_os("RAMA_UDP_PACKET_LATENCY").is_some();
    let mut round = || {
        runtime.block_on(async {
            tokio::time::timeout(Duration::from_secs(5), async {
                let started = record_latency.then(Instant::now);
                let mut unsent = &packets[..];
                while !unsent.is_empty() {
                    let accepted = sender.send_batch(unsent).await.unwrap();
                    unsent = &unsent[accepted..];
                }
                let sent = started.map(|start| start.elapsed());
                let receiving = record_latency.then(Instant::now);
                let mut remaining = depth;
                let mut receive_calls = 0;
                while remaining != 0 {
                    let count = receiver
                        .recv_batch(&mut buffers, &mut metadata)
                        .await
                        .unwrap();
                    receive_calls += 1;
                    for (meta, data) in metadata[..count].iter().zip(&buffers) {
                        assert!(!meta.truncated);
                        if let Some(mark) = expected_mark {
                            assert_eq!(meta.mark, Some(mark));
                        }
                        assert!(data[..meta.len].iter().all(|&byte| byte == 0xa5));
                        assert_eq!(meta.segment_size.is_some(), options.gro);
                        let segments = if let Some(size) = meta.segment_size {
                            assert_eq!(size.get(), BYTES);
                            meta.len / BYTES
                        } else {
                            assert_eq!(meta.len, BYTES);
                            1
                        };
                        remaining -= segments;
                    }
                }
                (sent, receiving.map(|start| start.elapsed()), receive_calls)
            })
            .await
            .unwrap()
        })
    };

    // Warm up readiness and the sender's reusable future before measuring allocations.
    round();
    if record_latency {
        const SAMPLES: usize = 2000;
        let mut tx = Vec::with_capacity(SAMPLES);
        let mut rx = Vec::with_capacity(SAMPLES);
        let mut rx_calls = 0;
        for _ in 0..SAMPLES {
            let (send, receive, calls) = round();
            tx.push(send.unwrap().as_nanos());
            rx.push(receive.unwrap().as_nanos());
            rx_calls += calls;
        }
        tx.sort_unstable();
        rx.sort_unstable();
        let p99 = SAMPLES * 99 / 100 - 1;
        eprintln!(
            "\n{BYTES}B x {depth} RX-mark={} TX-mark={:?} GSO={} GRO={}\nTX p50/p99={}/{}ns RX p50/p99={}/{}ns RX calls/round={:.2}",
            options.receive_mark,
            options.send_mark,
            options.gso,
            options.gro || !options.receive_mark,
            tx[SAMPLES / 2],
            tx[p99],
            rx[SAMPLES / 2],
            rx[p99],
            rx_calls as f64 / SAMPLES as f64,
        );
    }
    bencher
        .counter(ItemsCount::new(depth))
        .bench_local(|| black_box(round()));
}
