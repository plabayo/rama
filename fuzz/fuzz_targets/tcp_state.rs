//! Two TCP peers, a virtual clock and one delayed packet in each direction.
#![no_main]
#![expect(
    clippy::unwrap_used,
    clippy::panic,
    reason = "unexpected peer errors and liveness failures are fuzz findings"
)]

use libfuzzer_sys::fuzz_target;
use rama::{
    net::ip::dispatch::Dispatcher,
    tcp::userspace::{Controller, Policy, Role, proto::Connection},
};
use std::{collections::VecDeque, time::Duration};

fn deliver(peer: &mut Connection, now: Duration, packet: &[u8]) {
    Dispatcher::default()
        .dispatch(packet, |_, input| {
            peer.input(now, input).unwrap();
            Some(())
        })
        .unwrap();
}

// Once faults stop, drain application queues and advance only to an
// advertised deadline. A healthy flow must not strand bytes or spin.
fn drain(peers: &mut [Connection; 2], expected: &mut [VecDeque<u8>; 2], mut now: Duration) {
    let mut buf = [0; 4096];
    // Each peer can retransmit a full ledger of 256 tiny segments.
    // Allow an ACK per segment plus window updates and close traffic.
    let mut at_once = 0;
    for _ in 0..2048 {
        let mut progress = false;
        for i in 0..2 {
            let n = peers[i].read(now, &mut buf);
            for &byte in &buf[..n] {
                assert_eq!(expected[i].pop_front(), Some(byte));
            }
            if let Some(size) = peers[i].transmit(now, &mut buf).unwrap() {
                deliver(&mut peers[1 - i], now, &buf[..size]);
                at_once += 1;
                assert!(at_once <= 1152, "packet loop at {now:?}");
                progress = true;
            } else {
                assert!(peers[i].deadline().is_none_or(|d| d > now));
            }
        }
        for peer in peers.iter() {
            assert_eq!(
                peer.events().failure,
                None,
                "failure during loss-free drain"
            );
        }
        if progress {
            continue;
        }
        if expected.iter().all(VecDeque::is_empty) && peers.iter().all(|p| p.events().flushed) {
            return;
        }
        let Some(deadline) = peers.iter().filter_map(Connection::deadline).min() else {
            panic!("healthy peers stalled with outstanding bytes");
        };
        assert!(deadline > now);
        now = deadline;
        at_once = 0;
    }
    panic!("failed to drain two 4 KiB queues");
}

fuzz_target!(|input: &[u8]| {
    let Some((&config, steps)) = input.split_first() else {
        return;
    };
    let (a, b) = if config & 1 == 0 {
        ("192.0.2.1:1024", "192.0.2.2:80")
    } else {
        ("[2001:db8::1]:1024", "[2001:db8::2]:80")
    };
    let (a, b) = (a.parse().unwrap(), b.parse().unwrap());
    let policy = Policy {
        controller: if config & 2 == 0 {
            Controller::NewReno
        } else {
            Controller::Cubic
        },
        ack_delay: Duration::from_millis(u64::from(config >> 3)),
        send_capacity: 4096,
        receive_capacity: 4096,
        initial_window: 4096,
        ..Policy::default()
    };
    let mut peers = [
        Connection::new(a, b, policy, Role::Active, u32::MAX - 17).unwrap(),
        Connection::new(b, a, policy, Role::Passive, 42).unwrap(),
    ];
    let mut expected = [VecDeque::<u8>::new(), VecDeque::new()];
    let mut held = [Vec::new(), Vec::new()];
    let mut now = Duration::ZERO;
    let mut buf = [0; 1500];

    // Most cases reach data transfer immediately. Leave some handshakes
    // under script control to exercise retransmission and cancellation.
    if config & 4 == 0 {
        for i in [0, 1, 0] {
            let n = peers[i].transmit(now, &mut buf).unwrap().unwrap();
            deliver(&mut peers[1 - i], now, &buf[..n]);
        }
    }

    // A long loss script may consume the final allowed retransmission
    // before delivery resumes. Reserve retry budget in the drain cases.
    let check_drain = config & 128 == 0;
    for (step, &op) in steps.iter().take(512).enumerate() {
        if check_drain && now >= Duration::from_secs(15) {
            break;
        }
        let i = usize::from(op & 1);
        let j = 1 - i;
        let size = 1 + usize::from(op >> 4) * 97;
        match (op >> 1) & 7 {
            0..=2 => {
                buf[..size].fill(step as u8);
                let n = peers[i].write(&buf[..size]);
                expected[j].extend(&buf[..n]);
            }
            3 => {
                let n = peers[i].read(now, &mut buf[..size]);
                for byte in &buf[..n] {
                    assert_eq!(expected[i].pop_front(), Some(*byte));
                }
            }
            4 if !held[i].is_empty() => {
                deliver(&mut peers[j], now, &held[i]);
                held[i].clear();
            }
            5 => {
                let jump = Duration::from_millis(1 << (op >> 4));
                now += if check_drain {
                    jump.min(Duration::from_secs(8))
                } else {
                    jump
                };
            }
            6 if op >= 240 => peers[i].abort(),
            6 => peers[i].shutdown(),
            _ => {}
        }

        for src in [i, j] {
            let dst = 1 - src;
            if let Some(n) = peers[src].transmit(now, &mut buf).unwrap() {
                let packet = &buf[..n];
                match op >> 4 {
                    1 if src == i => continue,
                    2 if src == i => {
                        held[src].clear();
                        held[src].extend_from_slice(packet);
                        continue;
                    }
                    3 => deliver(&mut peers[dst], now, packet),
                    _ => {}
                }
                deliver(&mut peers[dst], now, packet);
            } else {
                assert!(peers[src].deadline().is_none_or(|d| d > now));
            }
            let events = peers[src].events();
            assert!(events.readable <= expected[src].len());
            if events.eof && events.failure.is_none() {
                assert_eq!(events.readable, expected[src].len());
            }
        }
        now += Duration::from_millis(1);
    }
    // Loss and explicit aborts can terminate a peer during the script.
    // Once the link is reliable, a new timeout is a finding.
    if check_drain && peers.iter().all(|peer| peer.events().failure.is_none()) {
        drain(&mut peers, &mut expected, now);
    }
});
