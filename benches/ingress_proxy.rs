//! Measure selection, CID lookup and framing separately from socket I/O.
//! Run with cargo bench --bench ingress_proxy --features quic,haproxy,ring.

#![expect(
    clippy::unwrap_used,
    reason = "invalid benchmark setup should fail immediately"
)]

use rama::{
    net::{
        address::SocketAddress,
        proxy::backend::{Backend, BackendId, BackendPool, ProbePolicy},
        transport::TransportProtocol::Udp,
    },
    proxy::haproxy::datagram::{
        MAX_PROXY_V2_DATAGRAM_SIZE, decode_proxy_v2_datagram, encode_proxy_v2_datagram,
    },
    quic::{
        ConnectionIdGenerator as _,
        proxy::backend::{QuicBackendRelay, QuicBackendRouter, RoutedConnectionIdGenerator},
    },
    udp::proxy::DatagramRouter as _,
};
use std::{hint::black_box, num::NonZeroUsize, sync::Arc, time::Duration};

mod bench_alloc;

fn main() {
    divan::main();
}

fn pool(count: u16) -> Arc<BackendPool<SocketAddress>> {
    let one = NonZeroUsize::MIN;
    let pool = BackendPool::new(
        one,
        ProbePolicy {
            timeout: Duration::from_secs(1),
            successes: one,
            failures: one,
        },
    );
    let members: Vec<_> = (1..=count)
        .map(|port| Backend {
            id: BackendId {
                backend: u64::from(port),
                incarnation: 1,
            },
            target: SocketAddress::local_ipv4(port),
            capabilities: vec![Udp],
        })
        .collect();
    assert!(pool.reconcile(1, members.clone()));
    tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .unwrap()
        .block_on(async {
            for member in members {
                assert_eq!(
                    pool.probe(member.id, Udp, |_| async { true }).await,
                    Some(true)
                );
            }
        });
    Arc::new(pool)
}

#[divan::bench(args = [2, 16, 128])]
fn assign_and_release(b: divan::Bencher, count: u16) {
    let pool = pool(count);
    b.bench_local(|| drop(black_box(pool.select(Udp).unwrap())));
}

#[divan::bench(args = [2, 8, 16])]
fn established_cache_hit(b: divan::Bencher, count: u16) {
    established(b, count, false);
}

#[divan::bench(args = [2, 8, 16])]
fn established_last_key_miss(b: divan::Bencher, count: u16) {
    established(b, count, true);
}

fn established(b: divan::Bencher, count: u16, alternate: bool) {
    let pool = pool(count);
    let mut routes = QuicBackendRouter::new(1, Duration::from_secs(60));
    let mut packets = [[0x40; 1200]; 2];
    for key in (1..=count).rev() {
        let mut issuer = RoutedConnectionIdGenerator::from_key(&[key as u8; 32]);
        for packet in &mut packets {
            packet[1..21].copy_from_slice(&issuer.generate_cid());
        }
        assert!(routes.register(
            BackendId {
                backend: key.into(),
                incarnation: 1
            },
            issuer
        ));
    }
    let mut router = QuicBackendRelay::new(routes, |_| pool.select(Udp), |a| *a);
    let client = SocketAddress::local_ipv4(443);
    let mut initial = [0; 1200];
    initial[..6].copy_from_slice(&[0xc0, 0, 0, 0, 1, 8]);
    initial[16..18].copy_from_slice(&[0x44, 0x9e]);
    assert!(router.to_egress(client, client, &initial).is_some());
    // Alternate two valid IDs in a one-slot cache to time forced misses.
    let mut index = 0;
    router.to_egress(client, client, &packets[index]).unwrap();
    b.bench_local(|| {
        index ^= usize::from(alternate);
        router
            .to_egress(client, client, black_box(&packets[index]))
            .unwrap()
            .destination()
    });
}

#[divan::bench(args = [64, 1200, 1400])]
fn encode_and_decode(b: divan::Bencher, size: usize) {
    let client = SocketAddress::local_ipv4(1234);
    let public = SocketAddress::local_ipv4(443);
    let data = vec![0; size];
    let mut scratch = [0; MAX_PROXY_V2_DATAGRAM_SIZE];
    b.bench_local(|| {
        let frame = encode_proxy_v2_datagram(
            &mut scratch,
            public.into_std(),
            client.into_std(),
            black_box(&data),
        )
        .unwrap();
        black_box(decode_proxy_v2_datagram(black_box(frame)).unwrap());
    });
}
