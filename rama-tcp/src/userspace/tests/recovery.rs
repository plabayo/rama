use super::*;

#[test]
fn ecn_negotiation_feedback_and_cwr() {
    let p = Policy {
        ecn: true,
        ..Default::default()
    };
    let (mut a, mut b) = endpoints(true, p, p);
    establish(&mut a, &mut b);
    assert!(a.handshake().unwrap().negotiated.ecn);
    a.write(b"mark me");
    let mut data = send(&mut a, 5);
    assert_eq!(IpPacket::parse(&data).unwrap().traffic_class(), 2);
    rama_net::ip::set_traffic_class(&mut data, 3).unwrap();
    deliver(&mut b, 6, &data);
    let ack = send(&mut b, 26);
    assert!(tcp(&ack).header.flags.contains(Flags::ECE));
    deliver(&mut a, 27, &ack);
    a.write(b"reduced");
    let data = send(&mut a, 28);
    assert!(tcp(&data).header.flags.contains(Flags::CWR));
    deliver(&mut b, 29, &data);
    assert!(!tcp(&send(&mut b, 49)).header.flags.contains(Flags::ECE));
}

#[test]
fn pmtu_requires_matching_outstanding_sequence() {
    use rama_net::ip::icmp::{IcmpErrorKind, encode_icmp_error};
    for v6 in [false, true] {
        let (mut a, mut b) = endpoints(v6, Policy::default(), Policy::default());
        establish(&mut a, &mut b);
        a.write(&[7; 1400]);
        let data = send(&mut a, 5);
        let invalid = changed(&data, |h| h.seq = h.seq.wrapping_sub(1));
        for (packet, expected) in [(&invalid, 1500), (&data, 1280)] {
            let mut out = [0; 1600];
            let n = encode_icmp_error(
                IpPacket::parse(packet).unwrap(),
                b.local_addr().ip(),
                IcmpErrorKind::PacketTooBig { mtu: 1280 },
                &mut out,
            )
            .unwrap()
            .unwrap();
            deliver(&mut a, 6, &out[..n]);
            assert_eq!(a.path_mtu(), expected);
        }
        let retry = send(&mut a, 7);
        assert_eq!(retry.len(), 1280);
        assert_eq!(tcp(&retry).header.seq, tcp(&data).header.seq);
        deliver(&mut b, 8, &retry);
        deliver(&mut a, 29, &send(&mut b, 28));
        deliver(&mut b, 30, &send(&mut a, 30));
        deliver(&mut a, 51, &send(&mut b, 50));
        assert!(a.events().flushed);

        // A verified PTB holds the lower limit for ten minutes. Only
        // unambiguous delivery of a larger packet promotes the path.
        for ms in [599_900, 600_010] {
            a.write(&[9; 2000]);
            let probe = send(&mut a, ms);
            if ms < 600_000 {
                assert_eq!(probe.len(), 1280);
            } else {
                assert_eq!(probe.len(), 1390);
            }
            assert_eq!(a.path_mtu(), 1280);
            deliver(&mut b, ms + 1, &probe);
            deliver(&mut a, ms + 22, &send(&mut b, ms + 21));
            assert_eq!(usize::from(a.path_mtu()), probe.len());
            deliver(&mut b, ms + 23, &send(&mut a, ms + 23));
            deliver(&mut a, ms + 44, &send(&mut b, ms + 43));
            assert!(a.events().flushed);
        }
    }
}

#[test]
fn newreno_cubic_rack_and_tail_traces() {
    use crate::userspace::{Controller, recovery::Recovery};
    for algo in [Controller::NewReno, Controller::Cubic] {
        let mut r = Recovery::new(algo, 1000);
        r.sample(T::from_millis(40));
        r.sent(T::ZERO, 0, 1000);
        r.sent(T::from_millis(1), 1000, 2000);
        assert_eq!(r.tail, Some(T::from_millis(81)));
        r.sack(T::from_millis(41), 1000, 2000);
        assert_eq!(r.hole(), Some(0));
        assert_eq!(r.rack, Some(T::from_millis(51)));
        r.loss(0, 2000, 1000);
        // Only two segments were outstanding, despite a ten-segment window.
        assert_eq!(r.cwnd, 2000);
        r.progress(T::from_millis(100), 1000, 1000, 1000);
        assert_eq!(r.recover, Some(2000));
        r.progress(T::from_millis(110), 2000, 1000, 1000);
        assert!(r.recover.is_none());

        let mut r = Recovery::new(algo, 1000);
        for seq in (0..10000).step_by(1000) {
            r.sent(T::ZERO, seq, seq + 1000);
        }
        r.loss(0, 10000, 1000);
        assert_eq!(
            r.cwnd,
            if algo == Controller::Cubic {
                7000
            } else {
                5000
            }
        );
        r.progress(T::from_millis(110), 10000, 10000, 1000);
        r.progress(T::from_secs(1), 11000, 1000, 1000);
        let first = r.cwnd;
        r.progress(T::from_secs(10), 12000, 1000, 1000);
        assert!(r.cwnd > first);
        if algo == Controller::Cubic {
            assert_eq!(r.cwnd - first, 500)
        } else {
            assert!(r.cwnd - first < 250)
        }
    }
}

/// The virtual link holds complete owned packets. A size filter models a
/// black hole with no ICMP response. Delivery advances only to known events.
#[test]
fn black_hole_resegments_and_probes_upward() {
    use std::collections::VecDeque;
    let (mut a, mut b) = endpoints(false, Policy::default(), Policy::default());
    establish(&mut a, &mut b);
    let mut queue = VecDeque::new();
    let mut now = T::from_millis(10);
    let mut output = [0; 1500];
    let mut dropped = 0;
    let mut delivered = Vec::new();
    for round in 0..2 {
        let bytes = vec![round; 4500];
        assert_eq!(a.write(&bytes), 4500);
        for _ in 0..200 {
            for (forward, c) in [(true, &mut a), (false, &mut b)] {
                for _ in 0..8 {
                    let Some(n) = c.transmit(now, &mut output).unwrap() else {
                        break;
                    };
                    if n > 1100 {
                        dropped += 1;
                        continue;
                    }
                    queue.push_back((now + T::from_millis(1), forward, output[..n].to_vec()));
                }
            }
            if a.events().flushed && queue.is_empty() {
                break;
            }
            let next = [a.deadline(), b.deadline(), queue.front().map(|p| p.0)]
                .into_iter()
                .flatten()
                .min()
                .unwrap();
            assert!(next >= now);
            now = next;
            while queue.front().is_some_and(|p| p.0 <= now) {
                let (_, forward, packet) = queue.pop_front().unwrap();
                deliver(
                    if forward { &mut b } else { &mut a },
                    now.as_millis() as u64,
                    &packet,
                );
            }
        }
        assert!(a.events().flushed, "{:?}", a.events());
        assert!(dropped > 0);
        let mut buf = vec![0; 8192];
        let n = b.read(now, &mut buf);
        delivered.extend_from_slice(&buf[..n]);
        assert_eq!(n, bytes.len());
        if round == 0 {
            assert_eq!(a.path_mtu(), 576);
            now += T::from_secs(11)
        } else {
            assert!(a.path_mtu() > 576 && a.path_mtu() <= 1100)
        }
    }
    assert_eq!(delivered, [vec![0; 4500], vec![1; 4500]].concat());
}

#[test]
fn ece_without_loss_does_not_retransmit() {
    let p = Policy {
        ecn: true,
        ..Default::default()
    };
    let (mut a, mut b) = endpoints(false, p, p);
    establish(&mut a, &mut b);
    a.write(&[1; 4000]);
    let first = send(&mut a, 4);
    let _second = send(&mut a, 4);
    let _third = send(&mut a, 4);
    deliver(&mut b, 5, &first);
    let ack = send(&mut b, 25);
    deliver(&mut a, 26, &changed(&ack, |h| h.flags |= Flags::ECE));
    assert_eq!(
        a.transmit(T::from_millis(26), &mut [0; 1500]).unwrap(),
        None
    );
    a.write(b"more");
    let new = send(&mut a, 27);
    assert_eq!(tcp(&new).payload, b"more");
    assert!(tcp(&new).header.flags.contains(Flags::CWR));
}

#[test]
fn duplicate_prefix_sack() {
    let (mut a, mut b) = endpoints(false, Policy::default(), Policy::default());
    establish(&mut a, &mut b);
    a.write(b"abcdefghij");
    let data = send(&mut a, 4);
    let seq = tcp(&data).header.seq;
    deliver(&mut b, 5, &data);
    assert_eq!(b.deadline(), Some(T::from_millis(25)));
    deliver(&mut b, 6, &data);
    let ack = send(&mut b, 6);
    let block = tcp(&ack)
        .iter_options()
        .flatten()
        .find(|o| o[0] == 5)
        .unwrap();
    assert_eq!(&block[2..6], &seq.to_be_bytes());
    assert_eq!(&block[6..10], &seq.wrapping_add(10).to_be_bytes());
    assert_eq!(b.events().readable, 10);
}

#[test]
fn three_duplicate_acks_retransmit_only_the_hole() {
    let (mut a, mut b) = endpoints(false, Policy::default(), Policy::default());
    establish(&mut a, &mut b);
    let body = vec![42; 5600];
    a.write(&body);
    let missing = send(&mut a, 4);
    // RFC 5681 §2. Fresh SACK information counts even when the
    // advertised window changes. Stay ahead of the RACK timer.
    let burst = [send(&mut a, 5), send(&mut a, 5), send(&mut a, 5)];
    for (i, data) in burst.iter().enumerate() {
        let ms = 5;
        deliver(&mut b, ms, data);
        deliver(&mut a, ms, &send(&mut b, ms));
        if i < 2 {
            assert_eq!(
                a.transmit(T::from_millis(ms), &mut [0; 1500]).unwrap(),
                None
            );
        }
    }

    let retry = send(&mut a, 5);
    assert_eq!(tcp(&retry).header.seq, tcp(&missing).header.seq);
    assert_eq!(tcp(&retry).payload, tcp(&missing).payload);
    assert_eq!(a.transmit(T::from_millis(7), &mut [0; 1500]).unwrap(), None);
    deliver(&mut b, 10, &retry);
    deliver(&mut a, 11, &send(&mut b, 10));
    assert!(a.events().flushed);
    assert_eq!(a.deadline(), None);
    let mut received = vec![0; 6000];
    let n = b.read(T::from_millis(12), &mut received);
    assert_eq!(&received[..n], body);
}

#[test]
fn rack_and_tail_fire_before_rto() {
    for tail in [false, true] {
        let (mut a, mut b) = endpoints(false, Policy::default(), Policy::default());
        establish(&mut a, &mut b);
        a.write(&vec![1; if tail { 20 } else { 2000 }]);
        let missing = send(&mut a, 5);
        if !tail {
            deliver(&mut b, 6, &send(&mut a, 6));
            let sack = send(&mut b, 6);
            deliver(&mut a, 7, &sack);
        }
        let when = a.deadline().unwrap();
        assert_eq!(when, T::from_micros(if tail { 49000 } else { 7500 }));
        assert_eq!(
            a.transmit(when.saturating_sub(T::from_millis(1)), &mut [0; 1500])
                .unwrap(),
            None
        );
        let retry = send(&mut a, when.as_micros().div_ceil(1000) as u64);
        assert_eq!(tcp(&retry).header.seq, tcp(&missing).header.seq);
        assert_eq!(tcp(&retry).payload, tcp(&missing).payload);
    }
}

#[test]
fn tail_probe_requires_a_fresh_rtt_sample() {
    use crate::userspace::{Controller, recovery::Recovery};
    let mut r = Recovery::new(Controller::NewReno, 1000);
    r.sample(T::from_millis(40));
    r.sent(T::ZERO, 0, 1000);
    r.probed_tail(1000);
    r.packets[0].retried = true;
    r.progress(T::from_millis(160), 1000, 1000, 1000);
    r.sent(T::from_millis(161), 1000, 2000);
    assert_eq!(r.tail, None);
    r.acknowledge_tail(2000, 2000, 1000, |_| false);
    r.progress(T::from_millis(201), 2000, 1000, 1000);
    r.sent(T::from_millis(202), 2000, 3000);
    assert_eq!(r.tail, Some(T::from_millis(322)));
}

#[test]
fn cumulative_ack_releases_sacked_flight_across_wrap() {
    use crate::userspace::{
        Controller,
        recovery::{MAX_FLIGHT, Recovery},
    };
    let mut r = Recovery::new(Controller::NewReno, 1000);
    let mut seq = u32::MAX - 1500;
    for i in 0..=MAX_FLIGHT {
        let start = T::from_millis(i as u64 * 10);
        let middle = seq.wrapping_add(1000);
        let end = middle.wrapping_add(1000);
        r.sent(start, seq, middle);
        r.sent(start, middle, end);
        r.sack(T::from_millis(41), middle, end);
        assert_eq!(r.hole(), Some(seq));
        r.progress(start + T::from_millis(5), end, 2000, 1000);
        assert!(r.packets.is_empty());
        assert_eq!(
            (r.rack, r.tail, r.timeout, r.retry),
            (None, None, None, None)
        );
        seq = end;
    }
}

#[test]
fn sack_after_a_lost_retransmission_recovers_before_timeout() {
    use crate::userspace::Controller;
    for controller in [Controller::NewReno, Controller::Cubic] {
        for v6 in [false, true] {
            let (mut a, mut b) = endpoints(
                v6,
                Policy {
                    controller,
                    ..Default::default()
                },
                Policy::default(),
            );
            establish(&mut a, &mut b);
            let body: Vec<_> = (0..32000).map(|i| (i % 251) as u8).collect();
            assert_eq!(a.write(&body), body.len());
            let missing = send(&mut a, 4);
            let mut burst = Vec::new();
            loop {
                let mut out = vec![0; 1500];
                let Some(size) = a.transmit(T::from_millis(4), &mut out).unwrap() else {
                    break;
                };
                out.truncate(size);
                burst.push(out);
            }
            assert!(burst.len() >= 3);
            // The first two new SACKs each permit just one Limited Transmit.
            for i in 0..2 {
                deliver(&mut b, 5, &burst[i]);
                deliver(&mut a, 5, &send(&mut b, 5));
                burst.push(send(&mut a, 5));
                assert_eq!(a.transmit(T::from_millis(5), &mut [0; 1500]).unwrap(), None);
            }
            for packet in &burst[2..] {
                deliver(&mut b, 5, packet);
                deliver(&mut a, 5, &send(&mut b, 5));
            }
            let repair = send(&mut a, 6);
            assert_eq!(tcp(&repair).header.seq, tcp(&missing).header.seq);
            // Drop this repair too. The next packet must be fresh data.
            let evidence = send(&mut a, if v6 { 6 } else { 7 });
            let last = tcp(burst.last().unwrap());
            assert_eq!(
                tcp(&evidence).header.seq,
                last.header.seq.wrapping_add(last.payload.len() as u32)
            );
            // The sender may fill the rest of the reduced window.
            // Lose those segments too, keeping only the first SACK.
            let mut in_flight = tcp(&repair).payload.len() + tcp(&evidence).payload.len();
            let mut packet = [0; 1500];
            while let Some(n) = a.transmit(T::from_millis(7), &mut packet).unwrap() {
                let sent = tcp(&packet[..n]);
                assert!(!sent.payload.is_empty());
                in_flight += sent.payload.len();
                assert!(in_flight <= 14600);
            }
            deliver(&mut b, 8, &evidence);
            deliver(&mut a, 9, &send(&mut b, 8));
            let deadline = a.deadline().unwrap().max(T::from_millis(9));
            assert!(deadline < T::from_millis(50));
            let retry = send(&mut a, deadline.as_millis() as u64);
            assert_eq!(tcp(&retry).header.seq, tcp(&missing).header.seq);
            deliver(&mut b, 50, &retry);
            let mut out = vec![0; body.len()];
            let n = b.read(T::from_millis(51), &mut out);
            assert_eq!(
                n,
                burst.iter().map(|p| tcp(p).payload.len()).sum::<usize>()
                    + tcp(&retry).payload.len()
                    + tcp(&evidence).payload.len()
            );
            assert_eq!(out[..n], body[..n]);
        }
    }
}

#[test]
fn limited_transmit_needs_fresh_evidence_and_never_inflates_cwnd() {
    use crate::userspace::{Controller, recovery::Recovery};
    let mut r = Recovery::new(Controller::NewReno, 1000);
    for seq in (0..10000).step_by(1000) {
        r.sent(T::ZERO, seq, seq + 1000);
    }
    assert!(r.sack(T::from_millis(41), 1000, 2000));
    assert!(!r.duplicate_ack(true, true));
    assert_eq!(r.send_limit(10000, 1000), 12000);
    r.sent(T::from_millis(1), 10000, 11000);
    assert!(!r.has_send_allowance());
    let mut fast = 0;
    for _ in 0..1000 {
        let fresh = r.sack(T::from_millis(41), 1000, 2000);
        assert!(!fresh);
        fast += usize::from(r.duplicate_ack(fresh, true));
        assert!(!r.has_send_allowance());
    }
    assert_eq!(fast, 1);
    assert_eq!(r.cwnd, 10000);
}

#[test]
fn lost_repair_reduces_again_and_charges_every_hole() {
    use crate::userspace::{Controller, recovery::Recovery};
    for controller in [Controller::NewReno, Controller::Cubic] {
        let mut r = Recovery::new(controller, 1000);
        for seq in (0..10000).step_by(1000) {
            r.sent(T::ZERO, seq, seq + 1000);
        }
        r.loss(0, 10000, 1000);
        let reduced = r.cwnd;
        r.packets[0].retried = true;
        r.packets[0].sent = T::from_millis(1);
        r.packets[0].sent_high = 10000;
        assert_eq!(r.send_limit(10000, 1000), 10000);
        r.sack(T::from_millis(41), 8000, 10000);
        assert_eq!(r.send_limit(10000, 1000), 10000);
        r.sack(T::from_millis(41), 1000, 8000);
        assert_eq!(r.send_limit(10000, 1000), 9000 + reduced);
        r.sent(T::from_millis(2), 10000, 11000);
        assert_eq!(r.send_limit(11000, 1000), 9000 + reduced);
        assert!(r.sack(T::from_millis(41), 10000, 11000));
        assert!(r.rack.is_some());
        assert_eq!(r.rack_expired(T::from_millis(100), 11000, 1000), Some(0));
        assert!(r.cwnd < reduced);
        assert_eq!(r.recover, Some(11000));
    }
}

#[test]
fn timeout_restarts_slow_start_and_tracks_the_current_flight() {
    use crate::userspace::{Controller, recovery::Recovery};
    let mut r = Recovery::new(Controller::NewReno, 1000);
    r.cwnd = 40000;
    for seq in (0..16000).step_by(1000) {
        r.sent(T::ZERO, seq, seq + 1000);
    }
    r.loss(0, 16000, 1000);
    r.sent(T::ZERO, 16000, 17000);
    r.backoff(T::from_secs(1));
    r.timeout_loss(17000, 17000, 1000);
    assert_eq!(r.recover, Some(17000));
    assert_eq!(r.cwnd, 1000);
    r.backoff(T::from_secs(3));
    r.timeout_loss(17000, 17000, 1000);
    assert_eq!(r.rto, T::from_secs(4));
    r.packets[0].retried = true;
    r.packets[0].timed_out = false;
    r.progress(T::from_secs(4), 1000, 1000, 1000);
    assert_eq!(r.cwnd, 2000);
    assert_eq!(r.retry, Some(1000));
    r.progress(T::from_secs(5), 17000, 16000, 1000);
    assert_eq!(r.cwnd, 3000);
    assert_eq!(r.recover, None);
    assert_eq!(r.timeout, None);
}

#[test]
fn no_delivery_evidence_leaves_the_rto_in_charge() {
    let (mut a, mut b) = endpoints(false, Policy::default(), Policy::default());
    establish(&mut a, &mut b);
    a.write(b"only segment");
    let original = send(&mut a, 5);
    let probe = send(&mut a, 49);
    assert_eq!(tcp(&probe).header.seq, tcp(&original).header.seq);
    assert_eq!(a.deadline(), Some(T::from_millis(1005)));
    let retry = send(&mut a, 1005);
    assert_eq!(tcp(&retry).payload, b"only segment");
    assert_eq!(a.deadline(), Some(T::from_millis(3005)));
}

#[test]
fn older_sacks_identify_a_second_original_hole_not_a_lost_repair() {
    use crate::userspace::{Controller, recovery::Recovery};
    for timeout in [false, true] {
        let mut r = Recovery::new(Controller::NewReno, 1000);
        for seq in (0..10000).step_by(1000) {
            r.sent(T::ZERO, seq, seq + 1000);
        }
        r.loss(0, 10000, 1000);
        if timeout {
            r.backoff(T::from_secs(1));
            r.timeout_loss(10000, 10000, 1000);
        }
        let reduced = r.cwnd;
        r.packets[0].retried = true;
        r.packets[0].sent = T::from_secs(1);
        r.packets[0].sent_high = 10000;
        r.sack(T::from_millis(41), 2000, 5000);
        r.sack(T::from_millis(41), 6000, 10000);
        assert_eq!(
            r.rack_expired(T::from_millis(100), 10000, 1000),
            (!timeout).then_some(1000)
        );
        assert_eq!(r.cwnd, reduced);
        assert_eq!(r.rack_expired(T::from_millis(100), 10000, 1000), None);
    }
}

#[test]
fn rack_repairs_the_second_gap_while_the_first_repair_is_in_flight() {
    let (mut a, mut b) = endpoints(false, Policy::default(), Policy::default());
    establish(&mut a, &mut b);
    let data = vec![42; 1448 * 10];
    a.write(&data);
    let flight: Vec<_> = (0..10).map(|_| send(&mut a, 4)).collect();
    for packet in &flight[1..4] {
        deliver(&mut b, 5, packet);
        deliver(&mut a, 5, &send(&mut b, 5));
    }
    let first = send(&mut a, 6);
    assert_eq!(tcp(&first).header.seq, tcp(&flight[0]).header.seq);
    for packet in &flight[5..] {
        deliver(&mut b, 6, packet);
        deliver(&mut a, 6, &send(&mut b, 6));
    }
    let when = a.deadline().unwrap();
    assert!(when < T::from_millis(50));
    let second = send(&mut a, when.as_millis() as u64);
    assert_eq!(tcp(&second).header.seq, tcp(&flight[4]).header.seq);
    deliver(&mut b, 50, &first);
    deliver(&mut a, 51, &send(&mut b, 50));
    assert_eq!(
        a.transmit(T::from_millis(51), &mut [0; 1500]).unwrap(),
        None
    );
    deliver(&mut b, 52, &second);
    deliver(&mut a, 53, &send(&mut b, 52));
    assert!(a.events().flushed);
    let mut out = vec![0; data.len()];
    assert_eq!(b.read(T::from_millis(54), &mut out), data.len());
    assert_eq!(out, data);
}

#[test]
fn divided_acks_do_not_multiply_repairs() {
    use crate::userspace::{Controller, recovery::Recovery};
    for timeout in [false, true] {
        let mut r = Recovery::new(Controller::NewReno, 1000);
        r.sent(T::ZERO, 0, 1000);
        if timeout {
            r.backoff(T::from_secs(1));
            r.timeout_loss(1000, 1000, 1000);
        } else {
            r.loss(0, 1000, 1000);
        }
        r.packets[0].retried = true;
        let window = r.cwnd;
        for ack in 1..1000 {
            r.progress(T::from_secs(2), ack, 1, 1000);
            assert_eq!(r.retry, None);
            assert!(r.cwnd <= window + ack);
        }
    }
}

#[test]
fn same_tick_delivery_must_postdate_the_repair() {
    use crate::userspace::{Controller, recovery::Recovery};
    let mut r = Recovery::new(Controller::NewReno, 1000);
    r.sent(T::ZERO, 0, 1000);
    r.sent(T::ZERO, 1000, 2000);
    r.loss(0, 2000, 1000);
    r.packets[0].retried = true;
    r.packets[0].sent_high = 2000;
    assert!(r.sack(T::from_millis(41), 1000, 2000));
    assert_eq!(r.rack, None);
    r.sent(T::ZERO, 2000, 3000);
    assert!(r.sack(T::from_millis(41), 2000, 3000));
    assert_eq!(r.rack_expired(T::from_millis(100), 3000, 1000), Some(0));
    assert_eq!(r.cwnd, 2000);
}

#[test]
fn sack_of_a_repair_proves_only_losses_before_the_original() {
    use crate::userspace::{Controller, recovery::Recovery};
    let mut r = Recovery::new(Controller::NewReno, 1000);
    for seq in (0..4000).step_by(1000) {
        r.sent(T::ZERO, seq, seq + 1000);
    }
    r.packets[1].retried = true;
    r.packets[1].sent = T::from_millis(5);
    r.packets[1].sent_high = 4000;
    assert!(r.sack(T::from_millis(41), 1000, 2000));
    assert!(r.packets[1].sacked);
    assert!(r.rack.is_some());
    assert!(!r.sack(T::from_millis(41), 1000, 2000));
    assert!(r.sack(T::from_millis(41), 1000, 4000));
    assert_eq!(r.rack_expired(T::from_millis(100), 4000, 1000), Some(0));
}

#[test]
fn one_sack_exposes_multiple_holes_without_double_charging_repairs() {
    use crate::userspace::{Controller, recovery::Recovery};
    let mut r = Recovery::new(Controller::NewReno, 1000);
    for seq in (0..6000).step_by(1000) {
        r.sent(T::ZERO, seq, seq + 1000);
    }
    assert!(r.sack(T::from_millis(10), 3000, 6000));
    assert_eq!(r.rack_expired(T::from_millis(100), 6000, 1000), Some(0));
    r.loss(0, 6000, 1000);
    r.cwnd = 2000;
    for i in 0..2 {
        assert_eq!(r.next_lost(6000), Some(i as u32 * 1000));
        r.packets[i].lost = false;
        r.packets[i].retried = true;
        r.packets[i].sent_high = 6000;
    }
    assert_eq!(r.next_lost(6000), None);
    assert_eq!(r.send_limit(6000, 1000), 6000);
    assert!(!r.sack(T::from_millis(11), 3000, 6000));
    assert_eq!(r.rack, None);
    r.progress(T::from_millis(12), 1000, 1000, 1000);
    assert_eq!(r.next_lost(6000), Some(2000));
}

#[test]
fn loss_beyond_the_recovery_point_starts_a_new_window() {
    use crate::userspace::{Controller, recovery::Recovery};
    let mut r = Recovery::new(Controller::NewReno, 1000);
    for seq in (0..10000).step_by(1000) {
        r.sent(T::ZERO, seq, seq + 1000);
        if seq == 4000 {
            r.loss(0, 5000, 1000);
        }
    }
    assert!(r.sack(T::from_millis(10), 8000, 10000));
    assert_eq!(r.rack_expired(T::from_millis(10), 10000, 1000), Some(0));
    let reduced = r.cwnd;
    r.progress(T::from_millis(20), 7000, 7000, 1000);
    assert_eq!(r.recover, Some(10000));
    assert!(r.cwnd < reduced);
    assert_eq!(r.retry, Some(7000));
}

#[test]
fn reordered_originals_keep_the_first_deadline_and_defer_later_holes() {
    use crate::userspace::{Controller, recovery::Recovery};
    let mut r = Recovery::new(Controller::NewReno, 1000);
    r.sample(T::ZERO);
    for seq in (0..6000).step_by(1000) {
        r.sent(T::ZERO, seq, seq + 1000);
    }
    let now = T::from_millis(10);
    assert!(r.sack(now, 2000, 3000));
    let first = r.rack.unwrap();
    assert!(first > now);
    let later = now + T::from_micros(20);
    assert!(r.sack(later, 1000, 2000));
    assert!(r.sack(later, 5000, 6000));
    assert!(r.reorder_steps > 1);
    assert_eq!(r.rack, Some(first));
    assert_eq!(r.rack_expired(first, 6000, 1000), Some(0));
    assert!(!r.packets[3].lost);
    let next = r.rack.unwrap();
    assert!(next > first);
    assert_eq!(r.rack_expired(next, 6000, 1000), Some(3000));
    assert!(r.packets[4].lost);
}

#[test]
fn entering_recovery_consumes_newly_due_rack_holes_in_one_tick() {
    use crate::userspace::{Controller, recovery::Recovery};
    let mut r = Recovery::new(Controller::NewReno, 1000);
    r.sample(T::from_millis(20));
    for seq in (0..4000).step_by(1000) {
        r.sent(T::ZERO, seq, seq + 1000);
    }
    assert!(r.sack(T::from_millis(20), 1000, 2000));
    let first = r.rack.unwrap();
    assert!(r.sack(T::from_millis(21), 3000, 4000));
    r.loss(0, 4000, 1000);
    r.packets[0].retried = true;
    r.packets[0].sent_high = 4000;
    assert_eq!(r.rack_expired(first, 4000, 1000), Some(2000));
    assert_eq!(r.rack, None);
}

#[test]
fn sack_block_order_in_one_ack_is_not_reordering() {
    use crate::userspace::{Controller, recovery::Recovery};
    for blocks in [[(3000, 5000), (1000, 2000)], [(1000, 2000), (3000, 5000)]] {
        let mut r = Recovery::new(Controller::NewReno, 1000);
        for seq in (0..5000).step_by(1000) {
            r.sent(T::ZERO, seq, seq + 1000);
        }
        let now = T::from_millis(10);
        assert!(r.sack_blocks(now, &blocks, true, |_| true));
        assert_eq!(r.reorder_steps, 1);
        assert_eq!(r.rack, Some(now));
    }
}

#[test]
fn recovery_packetization_respects_the_remaining_byte_budget() {
    use crate::userspace::{Controller, recovery::Recovery};
    let mut r = Recovery::new(Controller::NewReno, 1448);
    r.backoff(T::from_secs(1));
    r.timeout_loss(1448, 1448, 1448);
    assert_eq!(r.bulk_segment_size(1448), 1448);
    r.progress(T::from_secs(2), 1448, 1448, 1448);
    r.sent(T::from_secs(3), 1448, 2896);
    r.loss(1448, 2896, 1448);
    let limit = r.send_limit(1448, 1448);
    let first = r.bulk_segment_size(1448).min(limit - 1448);
    assert_eq!(first, 724);
    r.sent(T::from_secs(4), 2896, 3620);
    let remaining = r.send_limit(2172, 1448) - 2172;
    assert_eq!(remaining, 724);
    assert_eq!(r.bulk_segment_size(1448).min(remaining), 724);
    assert_eq!(r.cwnd, 2896);
}

#[test]
fn separate_sacks_of_repairs_in_one_window_reduce_only_once() {
    use crate::userspace::{Controller, recovery::Recovery};
    let mut r = Recovery::new(Controller::NewReno, 1000);
    for seq in (0..10000).step_by(1000) {
        r.sent(T::ZERO, seq, seq + 1000);
    }
    r.loss(0, 10000, 1000);
    for i in 0..2 {
        let high = 10000 + i as u32 * 1000;
        r.packets[i].retried = true;
        r.packets[i].sent_high = high;
        r.sent(T::ZERO, high, high + 1000);
    }
    let now = T::from_millis(10);
    assert!(r.sack(now, 10000, 11000));
    assert_eq!(r.rack_expired(now, 12000, 1000), Some(0));
    assert_eq!(r.cwnd, 2500);
    assert!(r.sack(now, 11000, 12000));
    r.rack_expired(now, 12000, 1000);
    assert!(r.packets[1].lost);
    assert_eq!(r.cwnd, 2500);
}

#[test]
fn ecn_and_loss_share_one_response_until_new_data_is_lost() {
    use crate::userspace::{Controller, recovery::Recovery};
    let mut r = Recovery::new(Controller::NewReno, 1000);
    for seq in (0..10000).step_by(1000) {
        r.sent(T::ZERO, seq, seq + 1000);
    }
    r.packets[0].retried = true;
    r.packets[0].sent_high = 10000;
    assert!(r.marked(0, 10000, 1000));
    assert!(r.packets[0].loss_accounted);
    r.sent(T::ZERO, 10000, 11000);
    let now = T::from_millis(10);
    assert!(r.sack(now, 10000, 11000));
    let seq = r.rack_expired(now + T::from_secs(1), 11000, 1000).unwrap();
    r.loss(seq, 11000, 1000);
    assert_eq!(r.cwnd, 5000);
    assert_eq!(r.recover, Some(11000));
    r.progress(T::from_secs(2), 11000, 11000, 1000);
    r.sent(T::from_secs(3), 11000, 12000);
    r.loss(11000, 12000, 1000);
    assert_eq!(r.cwnd, 2000);
}

#[test]
fn a_repair_sent_after_ecn_can_signal_new_congestion() {
    use crate::userspace::{Controller, recovery::Recovery};
    let mut r = Recovery::new(Controller::NewReno, 1000);
    for seq in (0..10000).step_by(1000) {
        r.sent(T::ZERO, seq, seq + 1000);
    }
    assert!(r.marked(0, 10000, 1000));
    r.packets[0].retried = true;
    r.loss(0, 10000, 1000);
    assert_eq!(r.cwnd, 2500);
}

#[test]
fn loss_signals_cwr_once_on_new_data_only_when_ecn_is_negotiated() {
    for ecn in [false, true] {
        let p = Policy {
            ecn,
            ..Default::default()
        };
        let (mut a, mut b) = endpoints(false, p, p);
        establish(&mut a, &mut b);
        a.write(&[42; 5600]);
        let first = send(&mut a, 4);
        let rest = [send(&mut a, 4), send(&mut a, 4), send(&mut a, 4)];
        for packet in rest {
            deliver(&mut b, 5, &packet);
            deliver(&mut a, 5, &send(&mut b, 5));
        }
        let retry = send(&mut a, 6);
        assert_eq!(tcp(&retry).header.seq, tcp(&first).header.seq);
        assert!(!tcp(&retry).header.flags.contains(Flags::CWR));
        deliver(&mut b, 7, &retry);
        deliver(&mut a, 30, &send(&mut b, 30));
        a.write(&[43; 2000]);
        assert_eq!(
            tcp(&send(&mut a, 31)).header.flags.contains(Flags::CWR),
            ecn
        );
        assert!(!tcp(&send(&mut a, 31)).header.flags.contains(Flags::CWR));
    }
}

#[test]
fn delayed_ecn_echo_cannot_reduce_the_loss_window_twice() {
    use crate::userspace::{Controller, recovery::Recovery};
    let mut r = Recovery::new(Controller::NewReno, 1000);
    r.sent(T::ZERO, 0, 1000);
    r.loss(0, 1000, 1000);
    r.progress(T::from_millis(10), 1000, 1000, 1000);
    assert!(!r.marked(1000, 1000, 1000));
    assert_eq!(r.cwnd, 2000);
}

#[test]
fn jumbo_initial_windows_and_large_recovery_windows_keep_full_segments() {
    use crate::userspace::{Controller, recovery::Recovery};
    for controller in [Controller::NewReno, Controller::Cubic] {
        for mss in [536, 1448, 8960] {
            let mut r = Recovery::new(controller, mss);
            assert_eq!(r.bulk_segment_size(mss), mss);
            r.cwnd = 100 * mss;
            r.loss(0, 100 * mss, mss);
            assert_eq!(r.bulk_segment_size(mss), mss);
        }
    }
}

#[test]
fn partial_gap_fill_acknowledges_immediately() {
    let (mut a, mut b) = endpoints(false, Policy::default(), Policy::default());
    establish(&mut a, &mut b);
    a.write(&[7; 5000]);
    let first = send(&mut a, 5);
    let second = send(&mut a, 5);
    let third = send(&mut a, 5);
    deliver(&mut b, 6, &third);
    let _ = send(&mut b, 6);
    deliver(&mut b, 7, &first);
    assert_eq!(tcp(&send(&mut b, 7)).header.ack, tcp(&second).header.seq);
}

#[test]
fn timeout_repairs_share_credit_and_ignore_stale_sacks() {
    use crate::userspace::{Controller, recovery::Recovery};
    let mut r = Recovery::new(Controller::NewReno, 1000);
    let now = T::from_secs(1);
    r.sample(T::from_millis(50));
    for seq in (0..5000).step_by(1000) {
        r.sent(T::ZERO, seq, seq + 1000);
    }
    r.sent(now, 5000, 6000);
    r.sack(now, 1000, 2000);
    r.backoff(now);
    r.timeout_loss(6000, 6000, 1000);
    assert!(!r.packets[1].sacked);
    r.packets[0].retried = true;
    r.packets[0].timed_out = false;
    r.progress(now, 1, 1, 1000);
    assert_eq!(r.retry, None);
    r.progress(now, 1000, 999, 1000);
    // The recent original still consumes one segment of credit.
    assert_eq!(r.retry, Some(1000));
    r.packets[0].retried = true;
    r.packets[0].timed_out = false;
    assert_eq!(r.timeout_repair(now, 1000), None);
    r.sack(now, 5000, 6000);
    assert_eq!(r.timeout_repair(now, 1000), Some(2000));
    r.sent(now, 6000, 7000);
    assert_eq!(r.timeout_repair(now, 1000), None);
    r.sack(now, 2000, 3000);
    r.progress(now, 2000, 1000, 1000);
    assert_eq!(r.retry, Some(3000));
    r.backoff(now);
    r.timeout_loss(7000, 5000, 1000);
    assert_eq!(r.timeout_repair(now, 1000), None);
}

#[test]
fn sack_evidence_survives_a_change_of_head_during_timeout_recovery() {
    use crate::userspace::{Controller, recovery::Recovery};
    let mut r = Recovery::new(Controller::NewReno, 1000);
    r.sample(T::from_millis(10));
    for seq in (0..4000).step_by(1000) {
        r.sent(T::ZERO, seq, seq + 1000);
    }
    let now = T::from_secs(1);
    r.backoff(now);
    r.timeout_loss(4000, 4000, 1000);
    for p in &mut r.packets {
        p.sent = now;
        p.sent_high = 4000;
        p.retried = true;
        p.timed_out = false;
    }
    r.progress(now, 1000, 1000, 1000);
    let at = now + T::from_millis(10);
    assert!(r.sack(at, 3000, 4000));
    r.progress(at, 2000, 1000, 1000);
    assert_eq!(r.retry, None);
    // A window reduction leaves no room until the next fresh SACK.
    r.sent(at, 4000, 5000);
    r.cwnd = 1000;
    let deadline = r.rack.unwrap();
    assert_eq!(r.rack_expired(deadline, 5000, 1000), None);
    assert!(r.packets[0].lost);
    assert!(r.sack(deadline, 4000, 5000));
    assert_eq!(r.timeout_repair(deadline, 1000), Some(2000));
    assert_eq!(r.cwnd, 1000);
}
