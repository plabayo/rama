//! Compare indexed lookups and policy exclusions with a linear CIDR scan.

#![no_main]

use libfuzzer_sys::fuzz_target;
use rama::net::address::ip::{IpNetPolicy, IpNetSet, ipnet::IpNet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

fn matches(networks: &[IpNet], ip: IpAddr) -> bool {
    let ip = ip.to_canonical();
    networks.iter().any(|net| {
        if let (IpAddr::V4(v4), IpNet::V6(v6)) = (ip, net) {
            v6.prefix_len() >= 96 && v6.contains(&v4.to_ipv6_mapped())
        } else {
            net.contains(&ip)
        }
    })
}

fuzz_target!(|bytes: &[u8]| {
    if bytes.len() > 4096 {
        return;
    }

    if let Ok(text) = std::str::from_utf8(bytes) {
        let _parsed = text.parse::<IpNetSet>();
    }

    let mut networks = Vec::new();

    for block in bytes.chunks(18).take(64) {
        let mut data = [0; 18];
        data[..block.len()].copy_from_slice(block);
        let [kind, bits, a, b, c, d, ..] = data;
        let v4 = Ipv4Addr::new(a, b, c, d);
        let (addr, len) = match kind % 3 {
            0 => (v4.into(), bits % 33),
            1 => (v4.to_ipv6_mapped().into(), 96 + bits % 33),
            _ => {
                let mut octets = [0; 16];
                octets.copy_from_slice(&data[2..]);
                (Ipv6Addr::from(octets).into(), bits % 129)
            }
        };

        if let Ok(network) = IpNet::new(addr, len) {
            networks.push(network);
        }
    }

    let set = networks.iter().copied().collect::<IpNetSet>();
    let (allow, deny) = networks.split_at(networks.len() / 2);
    let policy = IpNetPolicy::from(allow.iter().copied().collect::<IpNetSet>())
        .except(deny.iter().copied().collect::<IpNetSet>());

    for net in &networks {
        let outside = match net.broadcast() {
            IpAddr::V4(a) => Ipv4Addr::from(a.to_bits().wrapping_add(1)).into(),
            IpAddr::V6(a) => Ipv6Addr::from(a.to_bits().wrapping_add(1)).into(),
        };

        for ip in [net.addr(), net.network(), net.broadcast(), outside] {
            assert_eq!(set.contains(ip), matches(&networks, ip));
            assert_eq!(
                policy.contains(ip),
                matches(allow, ip) && !matches(deny, ip)
            );
        }
    }
});
