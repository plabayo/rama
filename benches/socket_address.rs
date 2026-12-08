use std::{
    hash::{BuildHasher as _, Hash, RandomState},
    mem::size_of,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6},
};

use ahash::{HashMap, HashMapExt as _, RandomState as AHashState};
use divan::{Bencher, black_box};
use rama::net::address::{SocketAddress, ip::has_interface_zone};

const IPV4: SocketAddr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 443));
const GLOBAL_IPV6: SocketAddr = SocketAddr::V6(SocketAddrV6::new(
    Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 1),
    443,
    0,
    0,
));
const LINK_LOCAL_IPV6: SocketAddr = SocketAddr::V6(SocketAddrV6::new(
    Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1),
    443,
    0,
    3,
));

fn main() {
    eprintln!(
        "IP and port: {} bytes. SocketAddress: {} bytes. Demux addresses with separate interface: {} bytes. Native demux addresses: {} bytes.",
        size_of::<IpPort>(),
        size_of::<SocketAddress>(),
        size_of::<PeerAndLocalWithInterface>(),
        size_of::<PeerAndLocal>(),
    );
    divan::main();
}

#[divan::bench(types = [SocketAddress, SocketAddr], args = [IPV4, GLOBAL_IPV6, LINK_LOCAL_IPV6])]
fn equality<A: From<SocketAddr> + Eq>(bencher: Bencher<'_, '_>, native: SocketAddr) {
    let left = A::from(native);
    let right = A::from(native);
    bencher.bench_local(|| black_box(&left) == black_box(&right));
}

#[divan::bench(types = [SocketAddress, SocketAddr], args = [IPV4, GLOBAL_IPV6, LINK_LOCAL_IPV6])]
fn hash<A: From<SocketAddr> + Hash>(bencher: Bencher<'_, '_>, native: SocketAddr) {
    let endpoint = A::from(native);
    let state = RandomState::new();
    bencher.bench_local(|| state.hash_one(black_box(&endpoint)));
}

#[divan::bench(types = [SocketAddress, SocketAddr], args = [IPV4, GLOBAL_IPV6, LINK_LOCAL_IPV6])]
fn lookup<A: From<SocketAddr> + Eq + Hash>(bencher: Bencher<'_, '_>, mut native: SocketAddr) {
    let mut entries = HashMap::with_capacity(64);
    let key = A::from(native);
    for port in native.port()..native.port() + 64 {
        native.set_port(port);
        entries.insert(A::from(native), port);
    }
    bencher.bench_local(|| entries.get(black_box(&key)));
}

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
struct IpPort {
    ip_addr: IpAddr,
    port: u16,
}

impl From<SocketAddr> for IpPort {
    fn from(address: SocketAddr) -> Self {
        Self {
            ip_addr: address.ip(),
            port: address.port(),
        }
    }
}

#[derive(PartialEq, Eq, Hash)]
struct PeerAndLocalWithInterface {
    local: IpPort,
    peer: IpPort,
    interface: Option<u32>,
}

#[derive(PartialEq, Eq, Hash)]
struct PeerAndLocal {
    local: SocketAddress,
    peer: SocketAddress,
}

trait DemuxKey: Eq + Hash {
    type Endpoint: Copy + From<SocketAddr>;

    fn endpoints(local: Self::Endpoint, peer: Self::Endpoint, interface: Option<u32>) -> Self;
}

impl DemuxKey for PeerAndLocalWithInterface {
    type Endpoint = IpPort;

    fn endpoints(
        mut local: Self::Endpoint,
        mut peer: Self::Endpoint,
        interface: Option<u32>,
    ) -> Self {
        local.ip_addr = local.ip_addr.to_canonical();
        peer.ip_addr = peer.ip_addr.to_canonical();
        Self {
            local,
            peer,
            interface: interface
                .filter(|_| has_interface_zone(local.ip_addr) || has_interface_zone(peer.ip_addr)),
        }
    }
}

impl DemuxKey for PeerAndLocal {
    type Endpoint = SocketAddress;

    fn endpoints(local: Self::Endpoint, peer: Self::Endpoint, _interface: Option<u32>) -> Self {
        Self { local, peer }
    }
}

#[divan::bench(types = [PeerAndLocalWithInterface, PeerAndLocal], args = [IPV4, GLOBAL_IPV6])]
fn demux_lookup<K: DemuxKey>(bencher: Bencher<'_, '_>, native: SocketAddr) {
    let local = K::Endpoint::from(native);
    let interface = Some(3);
    let mut entries = HashMap::with_capacity_and_hasher(64, AHashState::with_seeds(1, 2, 3, 4));
    let mut peer = native;
    for port in 10000..10064 {
        peer.set_port(port);
        entries.insert(
            K::endpoints(local, K::Endpoint::from(peer), interface),
            port,
        );
    }
    peer.set_port(10031);
    let peer = K::Endpoint::from(peer);
    bencher.bench_local(|| {
        entries.get(&K::endpoints(
            black_box(local),
            black_box(peer),
            black_box(interface),
        ))
    });
}
