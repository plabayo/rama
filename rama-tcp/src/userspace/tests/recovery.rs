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
        r.sack(1000, 2000);
        assert_eq!(r.hole(), Some(0));
        assert_eq!(r.rack, Some(T::from_millis(50)));
        r.loss(2000, 1000);
        let reduced = if algo == Controller::Cubic {
            7000
        } else {
            5000
        };
        assert_eq!(r.cwnd, reduced);
        r.progress(T::from_millis(100), 1000, 1000, 1000);
        assert_eq!(r.recover, Some(2000));
        r.progress(T::from_millis(110), 2000, 1000, 1000);
        assert!(r.recover.is_none());
        r.progress(T::from_secs(1), 3000, 1000, 1000);
        let first = r.cwnd;
        r.progress(T::from_secs(10), 4000, 1000, 1000);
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
    let mut last = Vec::new();
    // Deliver the burst before the RACK deadline at 7 ms.
    for _ in 0..3 {
        let ms = 5;
        let data = send(&mut a, ms);
        deliver(&mut b, ms, &data);
        last = send(&mut b, ms);
        deliver(&mut a, ms, &last);
    }

    // The first ACK also updates the advertised window.
    assert_eq!(a.transmit(T::from_millis(5), &mut [0; 1500]).unwrap(), None);
    deliver(&mut a, 6, &last);
    let retry = send(&mut a, 6);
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
        assert_eq!(when, T::from_millis(if tail { 49 } else { 8 }));
        assert_eq!(
            a.transmit(when.saturating_sub(T::from_millis(1)), &mut [0; 1500])
                .unwrap(),
            None
        );
        let retry = send(&mut a, when.as_millis() as u64);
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
    r.probe_tail();
    assert_eq!(r.retry, Some(0));
    r.packets[0].retried = true;
    r.progress(T::from_millis(160), 1000, 1000, 1000);
    r.sent(T::from_millis(161), 1000, 2000);
    assert_eq!(r.tail, None);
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
        r.sack(middle, end);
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
