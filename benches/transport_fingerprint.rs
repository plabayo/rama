//! Run with cargo bench --no-default-features --features tcp,udp --bench transport_fingerprint
#![expect(clippy::unwrap_used, reason = "benchmark fixtures must be valid")]

mod bench_alloc;
#[path = "../rama-tcp/src/userspace/fixtures.rs"]
mod tcp;
#[path = "../rama-udp/src/userspace/fixtures.rs"]
mod udp;

use std::io::Write;

use divan::{Bencher, black_box};
use rama::{
    extensions::Extensions,
    tcp::{
        fingerprint::{Ja4T, P0f, TcpFingerprint},
        userspace::{Layout, Role, capture, wire::Flags},
    },
    udp::{
        fingerprint::UdpFingerprint,
        userspace::{Surplus, capture::Capture},
    },
};

fn main() {
    divan::main();
}

#[divan::bench]
fn tcp_key(bencher: Bencher<'_, '_>) {
    let syn = capture::syn(&tcp::SYN4, Role::Passive).unwrap();
    bencher.bench_local(|| TcpFingerprint::compute_from_observation(black_box(&syn)));
}

#[divan::bench]
fn ja4t_compute(bencher: Bencher<'_, '_>) {
    let syn = capture::syn(&tcp::SYN4, Role::Passive).unwrap();
    bencher.bench_local(|| Ja4T::compute_from_observation(black_box(&syn)));
}

#[divan::bench]
fn p0f_syn(bencher: Bencher<'_, '_>) {
    let syn = capture::syn(&tcp::SYN4, Role::Passive).unwrap();
    bencher.bench_local(|| P0f::compute_from_observation(black_box(&syn)));
}

#[divan::bench]
fn udp_key(bencher: Bencher<'_, '_>) {
    let capture = Capture::packet(&udp::UDP4, None).unwrap();
    bencher.bench_local(|| UdpFingerprint::compute_from_capture(black_box(&capture)));
}

#[divan::bench]
fn ja4t_ipv6(bencher: Bencher<'_, '_>) {
    let syn = capture::syn(&tcp::SYN6, Role::Passive).unwrap();
    bencher.bench_local(|| Ja4T::compute_from_observation(black_box(&syn)));
}

#[divan::bench(args = [64000, 3000, 2468, 12347])]
fn p0f_compute(bencher: Bencher<'_, '_>, window: u16) {
    // Own MSS, Ethernet MTU, peer MSS and no exact divisor.
    let mut syn = capture::syn(&tcp::SYN4, Role::Passive).unwrap();
    let mut response = syn;
    response.header.flags |= Flags::ACK;
    response.header.ack = syn.header.seq.wrapping_add(1);
    response.header.window = window;
    response.options = Layout::new(response.header.flags, &[2, 4, 5, 0]).unwrap();
    syn.options = Layout::new(Flags::SYN, &[2, 4, 4, 210, 1, 3, 3, 7]).unwrap();
    bencher.bench_local(|| P0f::compute_from_observations(black_box(&response), black_box(&syn)));
}

#[divan::bench(args = [0, 8, 64])]
fn udp_option_layout(bencher: Bencher<'_, '_>, count: usize) {
    let mut capture = Capture::packet(&udp::UDP6, None).unwrap();
    if let Capture::Packet(packet) = &mut capture {
        packet.options = Surplus::Present(vec![1; count].into_boxed_slice());
    }
    let key = UdpFingerprint::compute_from_capture(&capture).unwrap();
    assert_eq!(key.options().unwrap().len(), count);
    bencher.bench_local(|| UdpFingerprint::compute_from_capture(black_box(&capture)));
}

#[divan::bench]
fn request_lookup(bencher: Bencher<'_, '_>) {
    let connection = Extensions::new();
    connection.insert(capture::inspect_syn(&tcp::SYN4).unwrap());
    let request = connection.fork().fork();
    bencher.bench_local(|| black_box(&request).get_connection_ref::<capture::SavedSyn>());
}

fn render(key: impl std::fmt::Display) {
    let mut buffer = [0; 128];
    let mut output = &mut buffer[..];
    write!(output, "{key}").unwrap();
    let used = 128 - output.len();
    black_box(&buffer[..used]);
}

#[divan::bench]
fn tcp_text(bencher: Bencher<'_, '_>) {
    let syn = capture::syn(&tcp::SYN4, Role::Passive).unwrap();
    let key = TcpFingerprint::compute_from_observation(&syn).unwrap();
    bencher.bench_local(|| render(black_box(&key)));
}

#[divan::bench]
fn ja4t_text(bencher: Bencher<'_, '_>) {
    let syn = capture::syn(&tcp::SYN4, Role::Passive).unwrap();
    let key = Ja4T::compute_from_observation(&syn).unwrap();
    bencher.bench_local(|| render(black_box(&key)));
}

#[divan::bench]
fn p0f_text(bencher: Bencher<'_, '_>) {
    let syn = capture::syn(&tcp::SYN4, Role::Passive).unwrap();
    let key = P0f::compute_from_observation(&syn).unwrap();
    bencher.bench_local(|| render(black_box(&key)));
}

#[divan::bench]
fn udp_text(bencher: Bencher<'_, '_>) {
    let capture = Capture::packet(&udp::UDP4, None).unwrap();
    let key = UdpFingerprint::compute_from_capture(&capture).unwrap();
    bencher.bench_local(|| render(black_box(&key)));
}
