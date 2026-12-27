//! Offline replay with manual policy. No privileges or network device needed.
#![expect(
    clippy::print_stdout,
    reason = "show matching keys and differing hop limits"
)]

#[path = "../src/userspace/fixtures.rs"]
mod fixtures;

use rama_tcp::{
    fingerprint::{Ja4T, TcpFingerprint},
    userspace::{Layout, Policy, Role, capture, proto::Connection, wire::Flags},
};
use std::time::Duration;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    for (fixture, local, peer, window, mss) in [
        (
            &fixtures::SYN4[..],
            "192.0.2.1:5000",
            "192.0.2.2:443",
            64240,
            1460_u16,
        ),
        (
            &fixtures::SYN6[..],
            "[2001:db8::1]:5000",
            "[2001:db8::2]:443",
            64800,
            1440_u16,
        ),
    ] {
        let syn = capture::syn(fixture, Role::Passive).map_err(|e| format!("fixture {e:?}"))?;
        let ja4t = Ja4T::compute_from_observation(&syn)?;
        let native = TcpFingerprint::compute_from_observation(&syn)?;
        let mut policy = Policy {
            initial_window: window,
            timestamp_offset: Some(1),
            ..Policy::default()
        };
        let [hi, lo] = mss.to_be_bytes();
        policy.syn.options = Layout::new(
            Flags::SYN,
            &[
                2, 4, hi, lo, 4, 2, 8, 10, 0, 0, 0, 0, 0, 0, 0, 0, 1, 3, 3, 10,
            ],
        )?;
        // Deliberately change a path-dependent trait while preserving the key.
        policy.syn.hop_limit = 63;
        let mut flow = Connection::new(local.parse()?, peer.parse()?, policy, Role::Active, 123)?;
        let mut bytes = [0; 1500];
        let n = flow.transmit(Duration::ZERO, &mut bytes)?.ok_or("no SYN")?;
        // Inspect the emitted SYN as its receiver would.
        let emitted =
            capture::syn(&bytes[..n], Role::Passive).map_err(|e| format!("emitted SYN {e:?}"))?;
        assert_eq!(native, TcpFingerprint::compute_from_observation(&emitted)?);
        assert_eq!(ja4t, Ja4T::compute_from_observation(&emitted)?);
        assert_ne!(syn.hop_limit, emitted.hop_limit);
        println!(
            "{native}  JA4T {ja4t}  hop limits {} and {}",
            syn.hop_limit, emitted.hop_limit
        );
    }
    Ok(())
}
