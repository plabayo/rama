//! Socket open latency and allocations: raw and packet UDP binds and the
//! configured UDP and TCP connectors.

#![expect(clippy::unwrap_used, reason = "benchmark setup must succeed")]

use divan::{Bencher, black_box};
use rama::{
    net::{
        client::{ConnectRequest, ConnectorService as _},
        socket::{SocketOptions, opts::Domain},
    },
    udp::{UdpPacketSocket, proxy::UdpConnector},
};
use std::{net::SocketAddr, time::Instant};
use tokio::runtime::Builder;

#[path = "../bench_alloc.rs"]
mod bench_alloc;

#[cfg(windows)]
mod windows;

const LOOPBACK: ([u8; 4], u16) = ([127, 0, 0, 1], 0);

fn socket_open(mut op: impl FnMut(), bencher: Option<Bencher>, name: &str) {
    for _ in 0..128 {
        op();
    }
    if let Some(bencher) = bencher {
        bencher.bench_local(op);
        return;
    }

    let mut samples = vec![0; 2_000];
    for sample in &mut samples {
        let start = Instant::now();
        op();
        *sample = start.elapsed().as_nanos();
    }
    samples.sort_unstable();
    eprintln!(
        "{name}: p50={} ns p99={} ns",
        samples[samples.len() / 2],
        samples[samples.len() * 99 / 100 - 1]
    );
}

fn raw_bind(bencher: Option<Bencher>) {
    let mut options = SocketOptions::default_udp();
    options.address = Some(LOOPBACK.into());
    socket_open(
        || {
            drop(black_box(
                black_box(&options).try_build_socket(Domain::IPv4).unwrap(),
            ))
        },
        bencher,
        "raw_bind",
    );
}

fn packet_bind(bencher: Option<Bencher>) {
    let runtime = Builder::new_current_thread().enable_all().build().unwrap();
    socket_open(
        || {
            drop(black_box(
                runtime.block_on(UdpPacketSocket::bind(LOOPBACK)).unwrap(),
            ))
        },
        bencher,
        "packet_bind",
    );
}

fn udp_connect(bencher: Option<Bencher>) {
    let runtime = Builder::new_current_thread().enable_all().build().unwrap();
    let peer = std::net::UdpSocket::bind(SocketAddr::from(LOOPBACK)).unwrap();
    let peer_addr = peer.local_addr().unwrap();
    let connector = UdpConnector::default();
    socket_open(
        || {
            let request = ConnectRequest::new(peer_addr.into());
            drop(black_box(
                runtime.block_on(connector.connect(request)).unwrap(),
            ));
        },
        bencher,
        "udp_connect",
    );
}

#[cfg(feature = "tcp")]
fn tcp_connect(bencher: Option<Bencher>) {
    use rama::tcp::client::TcpStreamConnector as _;
    use std::sync::Arc;
    use tokio::net::TcpListener;

    let runtime = Builder::new_current_thread().enable_all().build().unwrap();
    let mut listen_options = SocketOptions::default_tcp();
    listen_options.address = Some(LOOPBACK.into());
    // Close the accepted side first without building up TIME_WAIT across repeated sweeps.
    listen_options.linger = Some(std::time::Duration::ZERO);
    let listener = listen_options.try_build_socket(Domain::IPv4).unwrap();
    listener.set_nonblocking(true).unwrap();
    listener.listen(32).unwrap();
    let listener = {
        let _runtime = runtime.enter();
        TcpListener::from_std(listener.into()).unwrap()
    };
    let address = listener.local_addr().unwrap();
    let options = Arc::new(SocketOptions::default_tcp());
    socket_open(
        || {
            runtime
                .block_on(async {
                    tokio::time::timeout(std::time::Duration::from_secs(3), async {
                        let (client, accepted) =
                            tokio::join!(options.connect(address), listener.accept());
                        drop(black_box(accepted.unwrap()));
                        drop(black_box(client.unwrap()));
                    })
                    .await
                })
                .unwrap();
        },
        bencher,
        "tcp_connect",
    );
}

#[divan::bench]
fn raw_bind_open(bencher: Bencher) {
    raw_bind(Some(bencher));
}

#[divan::bench]
fn packet_bind_open(bencher: Bencher) {
    packet_bind(Some(bencher));
}

#[divan::bench]
fn udp_connect_open(bencher: Bencher) {
    udp_connect(Some(bencher));
}

#[cfg(feature = "tcp")]
#[divan::bench]
fn tcp_connect_open(bencher: Bencher) {
    tcp_connect(Some(bencher));
}

fn latency() {
    #[cfg(windows)]
    if windows::foreign_latency() {
        return;
    }

    raw_bind(None);
    packet_bind(None);
    udp_connect(None);
    #[cfg(feature = "tcp")]
    tcp_connect(None);
    #[cfg(windows)]
    windows::inline_latency();
}

fn main() {
    if std::env::var_os("RAMA_SOCKET_OPEN_LATENCY").is_some() {
        latency();
    } else {
        divan::main();
    }
}
