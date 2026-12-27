//! Seed with complete SYN, SYN-ACK and UDP packets. The saved-SYN path
//! reaches option decoding even after mutations invalidate TCP checksums.
#![no_main]
#![expect(
    clippy::unwrap_used,
    reason = "valid fixture handshakes and signature formatting must succeed"
)]

#[path = "../../rama-udp/src/userspace/fixtures.rs"]
mod fixtures;
#[path = "../../rama-tcp/src/userspace/fixtures.rs"]
mod tcp;

use libfuzzer_sys::fuzz_target;
use rama::{
    net::ip::dispatch::Dispatcher,
    tcp::{
        fingerprint::{Ja4T, Ja4TS, P0f, TcpFingerprint},
        userspace::{Handshake, Policy, Role, capture, proto::Connection},
    },
    udp::{
        fingerprint::UdpFingerprint,
        userspace::{Surplus, capture::Capture, wire},
    },
};

use std::{sync::LazyLock, time::Duration};

// Use a window that needs the peer MSS fallback. Pair with the client SYN
// even when mutation left a partial checksum on the captured SYN.
fn response(bytes: &[u8]) -> Handshake {
    let syn = capture::syn(bytes, Role::Passive).unwrap();
    let policy = Policy {
        initial_window: 12348,
        ..Policy::default()
    };
    let mut server =
        Connection::new(syn.destination, syn.source, policy, Role::Passive, 7).unwrap();
    Dispatcher::default()
        .dispatch(bytes, |_, input| {
            server.input(Duration::ZERO, input).unwrap();
            Some(())
        })
        .unwrap();
    server
        .transmit(Duration::ZERO, &mut [0; 1500])
        .unwrap()
        .unwrap();
    server.handshake().unwrap()
}

fuzz_target!(|bytes: &[u8]| {
    if let Ok(saved) = capture::inspect_syn(bytes) {
        let syn = &saved.observation;
        static V4: LazyLock<Handshake> = LazyLock::new(|| response(&tcp::SYN4));
        static V6: LazyLock<Handshake> = LazyLock::new(|| response(&tcp::SYN6));
        let response = if syn.ipv4.is_some() { &V4 } else { &V6 };
        let _paired = P0f::compute_from_observations(&response.local, syn).unwrap();
        let mut changed = *syn;
        changed.header.seq = changed.header.seq.wrapping_add(1);
        changed.source.set_port(0);
        changed.header.source = 0;
        changed.hop_limit = 0;
        let native = TcpFingerprint::compute_from_observation(syn);
        assert_eq!(native, TcpFingerprint::compute_from_observation(&changed));
        if let Ok(key) = native {
            assert_eq!(serde_json::to_value(&key).unwrap(), key.to_string());
            assert_eq!(key.options().count(), syn.options.iter_options().count());
        }
        let ja4t = Ja4T::compute_from_observation(syn);
        assert_eq!(ja4t, Ja4T::compute_from_observation(&changed));
        let _signature = P0f::compute_from_observation(syn).map(|p| p.to_string());
    }
    if let Ok(syn_ack) = capture::syn(bytes, Role::Active) {
        let _signature = Ja4TS::compute_from_observation(&syn_ack).map(|key| key.to_string());
        let _p0f = P0f::compute_from_observation(&syn_ack).map(|p| p.to_string());
    }
    if let Ok(packet) = Capture::packet(bytes, None)
        && let Ok(key) = UdpFingerprint::compute_from_capture(&packet)
    {
        assert_eq!(serde_json::to_value(&key).unwrap(), key.to_string());
    }
    // Exercise option framing independently of UDP and surplus checksums.
    let fixture = if bytes.len().is_multiple_of(2) {
        &fixtures::UDP4[..]
    } else {
        &fixtures::UDP6[..]
    };
    if bytes.len() <= wire::MAX_OPTIONS_BYTES + 1
        && let Ok(Capture::Packet(mut observation)) = Capture::packet(fixture, None)
    {
        observation.options = Surplus::Present(bytes.into());
        let key = UdpFingerprint::compute_from_observation(&observation);
        observation.header.hop_limit = 0;
        observation.udp_len = wire::HEADER_LEN;
        assert_eq!(key, UdpFingerprint::compute_from_observation(&observation));
        if let Ok(key) = key {
            assert_eq!(serde_json::to_value(&key).unwrap(), key.to_string());
        }
    }
});
