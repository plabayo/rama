//! Membership on sparse host lists. Each batch mixes hits and misses.

use divan::{Bencher, black_box, counter::ItemsCount};
use rama::net::address::ip::{IpNetSet, ipnet::IpNet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

const BATCH: usize = 1024;

fn main() {
    divan::main();
}

fn address(v6: bool, n: u32) -> IpAddr {
    if v6 {
        Ipv6Addr::from((0x2001_0db8_u128 << 96) | (u128::from(n) << 64)).into()
    } else {
        Ipv4Addr::from(0x0a00_0000 + n).into()
    }
}

fn lookup(bencher: Bencher, count: u32, v6: bool) {
    let set: IpNetSet = (0..count)
        .map(|n| IpNet::from(address(v6, n * 2)))
        .collect();
    let mut seed = 42_u32;
    let probes: [IpAddr; BATCH] = std::array::from_fn(|_| {
        seed = seed.wrapping_mul(1664525).wrapping_add(1013904223);
        address(v6, ((u64::from(seed) * u64::from(2 * count)) >> 32) as u32)
    });
    bencher.counter(ItemsCount::new(BATCH)).bench(|| {
        for ip in black_box(&probes) {
            black_box(set.contains(*ip));
        }
    });
}

#[divan::bench(args = [1, 64, 4096, 65536])]
fn ipv4(bencher: Bencher, count: u32) {
    lookup(bencher, count, false);
}

#[divan::bench(args = [1, 64, 4096, 65536])]
fn ipv6(bencher: Bencher, count: u32) {
    lookup(bencher, count, true);
}
