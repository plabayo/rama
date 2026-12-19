use super::*;

#[test]
fn only_isolated_path_probe_loss_spares_the_window() {
    for isolated in [false, true] {
        let mut c = Connection::new(
            "192.0.2.1:1234".parse().unwrap(),
            "192.0.2.2:80".parse().unwrap(),
            Policy::default(),
            Role::Active,
            0,
        )
        .unwrap();
        c.next = 3400;
        c.path_probe = Some((1400, 1440));
        let r = &mut c.recovery;
        r.sample(Time::from_millis(100));
        let initial = r.cwnd;
        for (start, end) in [(0, 1400), (1400, 2400), (2400, 3400)] {
            r.sent(Time::ZERO, start, end);
        }
        r.sack(
            Time::from_millis(100),
            if isolated { 1400 } else { 2400 },
            3400,
        );
        let now = Time::from_millis(125);
        c.detect_loss(now, 1000, 0);
        assert_eq!(c.recovery.retry, Some(0));
        assert_eq!(c.recovery.cwnd == initial, isolated);
        if isolated {
            assert!(c.search_at >= now + Time::from_millis(100) * initial.div_ceil(1000));
        }
    }
}

#[test]
fn output_due_matches_the_earliest_deadline() {
    let mut c = Connection::new(
        "192.0.2.1:1234".parse().unwrap(),
        "192.0.2.2:80".parse().unwrap(),
        Policy::default(),
        Role::Active,
        0,
    )
    .unwrap();
    c.send_syn = false;
    c.state = Established;
    assert_eq!(c.write(&[0; 32]), 32);
    // A window shrink can leave more bytes in flight than the window.
    c.next = c.una.wrapping_add(16);
    c.window = 8;
    let now = Time::from_millis(10);
    c.tick(now);
    let times = [None, Some(Time::ZERO), Some(now), Some(now + now)];
    for state in [Established, TimeWait, Closed] {
        c.state = state;
        for ack in times {
            c.ack = ack;
            for expiry in times {
                c.expiry = expiry;
                assert_eq!(
                    c.output_due(now),
                    c.deadline().is_some_and(|at| at <= now),
                    "{state:?} {ack:?} {expiry:?}"
                );
            }
        }
    }
}

#[test]
fn tail_probe_prefers_new_data_without_overrunning_the_receive_window() {
    for space in [0, 27, 2048] {
        let mut c = Connection::new(
            "192.0.2.1:1234".parse().unwrap(),
            "192.0.2.2:80".parse().unwrap(),
            Policy::default(),
            Role::Active,
            0,
        )
        .unwrap();
        c.send_syn = false;
        c.state = Established;
        let mss = c.mss();
        c.recovery.sample(Time::from_millis(10));
        c.recovery.cwnd = 2 * mss;
        c.window = 2 * mss + space;
        c.max_window = c.window;
        let data = vec![1; 4 * mss as usize];
        assert_eq!(c.write(&data), data.len());
        let mut out = [0; 1500];
        for _ in 0..2 {
            assert!(c.transmit(Time::ZERO, &mut out).unwrap().is_some());
        }
        let high = c.next;
        let at = c.recovery.tail.unwrap();
        assert!(c.transmit(at, &mut out).unwrap().is_some());
        assert_eq!(c.next.wrapping_sub(high), space.min(mss));
        assert_eq!(c.recovery.packets.back().unwrap().retried, space == 0);
        assert_eq!(c.recovery.cwnd, 2 * mss);
        assert_eq!(c.recovery.tail, None);
        assert_eq!(c.transmit(at, &mut out).unwrap(), None);
    }
}

#[test]
fn full_size_delivery_delays_black_hole_fallback_only_for_this_flight() {
    let mut c = Connection::new(
        "192.0.2.1:1234".parse().unwrap(),
        "192.0.2.2:80".parse().unwrap(),
        Policy::default(),
        Role::Active,
        0,
    )
    .unwrap();
    c.send_syn = false;
    c.state = Established;
    c.neg.peer_mss = 1460;
    c.window = 65535;
    let mss = c.mss();
    let data = vec![1; 2 * mss as usize];
    assert_eq!(c.write(&data), data.len());
    let mut out = [0; 1500];
    for _ in 0..2 {
        assert!(c.transmit(Time::ZERO, &mut out).unwrap().is_some());
    }
    c.recovery.packets[1].sacked = true;
    for _ in 0..3 {
        c.timers(c.recovery.timeout.unwrap());
        assert_eq!(c.mss(), mss);
    }
    c.timers(c.recovery.timeout.unwrap());
    assert!(c.mss() < mss);
}

#[test]
fn only_sack_bulk_traffic_divides_the_last_congestion_window_opening() {
    for (sack, peer_mss) in [(false, 1460), (true, 1460), (true, 1447)] {
        let mut c = bulk_connection();
        c.neg.peer_mss = peer_mss;
        c.neg.sack = sack;
        c.window = 65535;
        c.max_window = c.window;
        let mss = c.mss();
        c.recovery.cwnd = 6 * mss;
        assert!(c.recovery.marked(c.una, c.next, mss));
        assert_eq!(c.recovery.cwnd, 3 * mss);
        let mut out = [0; 1500];
        let mut sizes = Vec::new();
        while c.can_send() {
            let start = c.next;
            assert!(c.transmit(Time::ZERO, &mut out).unwrap().is_some());
            sizes.push(c.next.wrapping_sub(start));
            assert!(sizes.len() <= 4);
        }
        if sack {
            assert_eq!(sizes, [mss, mss, mss.div_ceil(2), mss / 2]);
        } else {
            assert_eq!(sizes, [mss; 3]);
        }
        assert_eq!(c.next.wrapping_sub(c.una), 3 * mss);

        // A later ACK for only the first half must preserve evidence
        // that full-size originals made it across this path.
        c.una = c.una.wrapping_add(2 * mss);
        c.recovery
            .progress(Time::from_millis(1), c.una, 2 * mss, mss);
        if sack {
            c.una = c.una.wrapping_add(sizes[2]);
            c.recovery
                .progress(Time::from_millis(2), c.una, sizes[2], mss);
        }
        for _ in 0..2 {
            c.timers(c.recovery.timeout.unwrap());
            assert_eq!(c.mss(), mss);
        }
    }
}

fn bulk_connection() -> Connection {
    let mut c = Connection::new(
        "192.0.2.1:1234".parse().unwrap(),
        "192.0.2.2:80".parse().unwrap(),
        Policy::default(),
        Role::Active,
        0,
    )
    .unwrap();
    c.send_syn = false;
    c.state = Established;
    c.neg.peer_mss = 1460;
    c.recovery = Recovery::new(c.policy.controller, c.mss());
    c.neg.sack = true;
    c.window = 65535;
    c.max_window = c.window;
    let data = vec![1; 12 * c.mss() as usize];
    assert_eq!(c.write(&data), data.len());
    c
}

#[test]
fn only_an_unambiguous_retry_echo_collapses_backoff() {
    for (timestamps, distinct, latest) in [
        (true, true, true),
        (true, true, false),
        (true, false, true),
        (false, true, true),
    ] {
        let mut c = bulk_connection();
        c.neg.timestamps = timestamps;
        let mut out = [0; 1500];
        let start = Time::from_secs(2);
        c.transmit(start, &mut out).unwrap().unwrap();
        let original = c.policy.clock(start).wrapping_add(c.clock_bias);
        let at = c.recovery.timeout.unwrap();
        if !distinct {
            // Previous repair sent in the same timestamp tick as this retry.
            c.recovery.packets.front_mut().unwrap().sent = at;
        }
        c.transmit(at, &mut out).unwrap().unwrap();
        assert_eq!(c.recovery.rto, Time::from_secs(2));
        let echo = if latest {
            c.policy.clock(at).wrapping_add(c.clock_bias)
        } else {
            original
        };
        let ack = Segment {
            header: wire::Header {
                ack: c.next,
                flags: Flags::ACK,
                window: 65535,
                ..Default::default()
            },
            payload: &[],
            options: &[],
        };
        c.acknowledge(at + Time::from_millis(10), ack, Some(echo));
        let unambiguous = timestamps && distinct && latest;
        assert_eq!(
            c.recovery.rto,
            Time::from_secs(if unambiguous { 1 } else { 2 })
        );
        assert_eq!(
            c.recovery.srtt,
            unambiguous.then_some(Time::from_millis(10))
        );
    }
}

#[test]
fn one_recovery_probe_is_charged_to_pipe() {
    for eligible in [false, true] {
        let mut c = bulk_connection();
        let mss = c.mss();
        let mut out = [0; 1500];
        c.recovery.sample(Time::from_millis(10));
        for _ in 0..2 {
            c.transmit(Time::ZERO, &mut out).unwrap().unwrap();
        }
        let high = c.next;
        c.detect_loss(Time::from_millis(10), mss, c.una);
        let window = 2 * mss - u32::from(!eligible);
        c.recovery.cwnd = window;
        let timeout = c.recovery.timeout;
        c.transmit(Time::from_millis(10), &mut out)
            .unwrap()
            .unwrap();
        assert!(!c.can_send());
        let at = Time::from_millis(30);
        assert!(
            c.transmit(at.saturating_sub(Time::from_millis(1)), &mut out)
                .unwrap()
                .is_none()
        );
        assert_eq!(c.transmit(at, &mut out).unwrap().is_some(), eligible);
        assert_eq!(c.next - high, if eligible { mss.div_ceil(4) } else { 0 });
        assert_eq!(c.recovery.timeout, timeout);
        assert_eq!(c.recovery.cwnd, window);
        assert!(!c.can_send());
        c.recovery.arm_tail(at);
        if eligible {
            assert_eq!(c.recovery.tail, None);
        }
    }
}

#[test]
fn sack_samples_only_the_latest_new_original_during_recovery() {
    let mut r = Recovery::new(crate::userspace::Controller::NewReno, 1000);
    for seq in 0..6 {
        r.sent(
            Time::from_millis(seq),
            seq as u32 * 1000,
            (seq as u32 + 1) * 1000,
        );
    }
    r.loss(0, 6000, 1000);
    r.packets[3].retried = true;
    let now = Time::from_millis(12);
    assert!(r.sack(now, 3000, 4000));
    assert_eq!(r.srtt, None);
    assert!(r.sack(now, 1000, 3000));
    assert_eq!(r.srtt, Some(Time::from_millis(10)));
    assert!(!r.sack(Time::from_secs(1), 1000, 4000));
    assert!(r.sack(Time::from_secs(1), 4000, 5000));
    assert_eq!(r.srtt, Some(Time::from_millis(10)));
    r.probed(6000);
    assert!(r.sack(Time::from_secs(2), 5000, 6000));
    assert!(r.srtt.unwrap() > Time::from_millis(10));
}

#[test]
fn paced_recovery_probe_respects_peer_window_and_rto() {
    for space in [0, 17, 1000] {
        let mut c = bulk_connection();
        let mss = c.mss();
        c.recovery.sample(Time::from_millis(10));
        let mut out = [0; 1500];
        for _ in 0..2 {
            c.transmit(Time::ZERO, &mut out).unwrap().unwrap();
        }
        let high = c.next;
        c.detect_loss(Time::from_millis(10), mss, c.una);
        c.recovery.cwnd = 2 * mss;
        c.transmit(Time::from_millis(10), &mut out)
            .unwrap()
            .unwrap();
        let at = c.recovery.tail.unwrap();
        c.window = 2 * mss + space;
        c.recovery.pace = at + Time::from_millis(10);
        assert!(c.transmit(at, &mut out).unwrap().is_none());
        if space == 0 {
            assert_eq!(c.recovery.tail, None);
            continue;
        }
        assert_eq!(c.recovery.tail, Some(c.recovery.pace));
        c.transmit(c.recovery.pace, &mut out).unwrap().unwrap();
        assert_eq!(c.next.wrapping_sub(high), space.min(mss.div_ceil(4)));
        assert_eq!(c.recovery.timeout, Some(Time::from_secs(1)));
    }
}

#[test]
fn no_recovery_probe_while_holes_are_pending_or_after_timeout() {
    let mut r = Recovery::new(crate::userspace::Controller::NewReno, 1000);
    r.sample(Time::from_millis(10));
    r.sent(Time::ZERO, 0, 1000);
    r.loss(0, 1000, 1000);
    r.retry = Some(0);
    assert_eq!(r.recovery_probe_end(1000, 1000), None);
    r.retry = None;
    r.rack = Some(Time::ZERO);
    assert_eq!(r.recovery_probe_end(1000, 1000), None);
    r.rack = None;
    r.packets[0].lost = true;
    assert_eq!(r.recovery_probe_end(1000, 1000), None);
    r.packets[0].lost = false;
    r.arm_tail(Time::from_millis(990));
    assert_eq!(r.tail, None);
    r.backoff(Time::from_secs(1));
    r.timeout_loss(1000, 1000, 1000);
    assert_eq!(r.recovery_probe_end(1000, 1000), None);
}

#[test]
fn odd_opening_in_a_larger_reduced_window_needs_only_two_segments() {
    let mut r = Recovery::new(crate::userspace::Controller::NewReno, 1448);
    r.loss(0, 14480, 1448);
    assert_eq!(r.cwnd, 5 * 1448);
    let budget = 2173;
    let first = r.bulk_payload(1448, budget);
    assert_eq!(first, 1087);
    assert_eq!(r.bulk_payload(1448, budget - first), 1086);
}

#[test]
fn sack_of_recovery_probe_charges_lost_repair_once() {
    for sack in [false, true] {
        let mut c = bulk_connection();
        c.neg.sack = sack;
        let mss = c.mss();
        let mut out = [0; 1500];
        c.recovery.sample(Time::from_millis(10));
        for _ in 0..4 {
            c.transmit(Time::ZERO, &mut out).unwrap().unwrap();
        }
        let high = c.next;
        c.detect_loss(Time::from_millis(10), mss, c.una);
        c.recovery.cwnd = 4 * mss;
        c.transmit(Time::from_millis(10), &mut out)
            .unwrap()
            .unwrap();
        let at = c.recovery.tail.unwrap();
        assert_eq!(c.transmit(at, &mut out).unwrap().is_some(), sack);
        if !sack {
            assert_eq!(c.next, high);
            continue;
        }
        let now = at + Time::from_millis(10);
        assert!(c.recovery.sack(now, high, c.next));
        c.tick(now);
        assert_eq!(c.recovery.retry, Some(c.una));
        assert_eq!(c.recovery.cwnd, 2 * mss);
        assert!(!c.recovery.sack(now, high, c.next));
        c.tick(now);
        assert_eq!(c.recovery.cwnd, 2 * mss);
    }
}

#[test]
fn sack_of_second_timeout_repair_exposes_lost_first_repair() {
    for (timestamps, echo_matches, elapsed) in [
        (true, true, 10),
        (true, true, 9),
        (true, false, 10),
        (false, false, 10),
        (false, false, 9),
    ] {
        let mut c = bulk_connection();
        c.neg.timestamps = timestamps;
        let mss = c.mss();
        c.recovery.sample(Time::from_millis(10));
        let mut out = [0; 1500];
        for _ in 0..6 {
            c.transmit(Time::ZERO, &mut out).unwrap().unwrap();
        }
        let high = c.next;
        let rto = c.recovery.timeout.unwrap();
        c.transmit(rto, &mut out).unwrap().unwrap();
        let now = rto + Time::from_millis(10);
        let ack = Segment {
            header: wire::Header {
                ack: c.una.wrapping_add(mss),
                flags: Flags::ACK,
                window: 65535,
                ..Default::default()
            },
            payload: &[],
            options: &[],
        };
        c.acknowledge(now, ack, None);
        for i in 0..2 {
            assert_eq!(c.recovery.retry, Some(c.una.wrapping_add(i * mss)));
            c.transmit(now, &mut out).unwrap().unwrap();
        }
        assert_eq!(c.recovery.retry, None);
        let timeout = c.recovery.timeout;
        let at = now + Time::from_millis(elapsed);
        let blocks = [(c.una.wrapping_add(mss), c.una.wrapping_add(2 * mss))];
        let mut options = [1u8; 12];
        options[..2].copy_from_slice(&[5, 10]);
        options[2..6].copy_from_slice(&blocks[0].0.to_be_bytes());
        options[6..10].copy_from_slice(&blocks[0].1.to_be_bytes());
        // RFC 7323 §4.3 permits the previous in-order timestamp.
        let echo = c
            .policy
            .clock(if echo_matches { now } else { rto })
            .wrapping_add(c.clock_bias);
        let sack = Segment {
            header: wire::Header {
                ack: c.una,
                flags: Flags::ACK,
                window: 65535,
                ..Default::default()
            },
            payload: &[],
            options: &options,
        };
        c.acknowledge(at, sack, timestamps.then_some(echo));
        // Even a stale echo frees credit for the next old hole.
        assert_eq!(c.recovery.retry, Some(blocks[0].1));
        c.transmit(at, &mut out).unwrap().unwrap();
        assert_eq!(c.recovery.retry, None);
        let at = at + Time::from_millis(10);
        c.tick(at);
        let eligible = (!timestamps || echo_matches) && elapsed >= 10;
        assert_eq!(c.recovery.retry, eligible.then_some(c.una));
        assert_eq!(c.recovery.timeout, timeout);
        assert_eq!(c.recovery.recover, Some(high));
        assert_eq!(c.recovery.cwnd, 2 * mss);
        assert!(!c.recovery.fast_recovery());
        if eligible {
            c.transmit(at, &mut out).unwrap().unwrap();
            assert!(!c.recovery.sack_blocks(at, &blocks, true, |_| true));
            c.tick(at);
            assert_eq!(c.recovery.rack, None);
        }
    }
}

#[test]
fn only_delivery_of_original_probe_allows_another_after_fresh_sample() {
    for retried in [false, true] {
        let mut r = Recovery::new(crate::userspace::Controller::NewReno, 1000);
        r.sample(Time::from_millis(10));
        r.sent(Time::ZERO, 0, 1000);
        r.sent(Time::ZERO, 1000, 2000);
        if retried {
            r.probed_tail(2000);
            r.packets[1].retried = true;
        } else {
            r.probed(2000);
        }
        let now = Time::from_millis(10);
        assert!(r.sack(now, 1000, 2000));
        r.rack = None;
        r.arm_tail(now);
        assert_eq!(r.tail, None);
        r.sample(now);
        r.arm_tail(now);
        assert_eq!(r.tail.is_some(), !retried);
        assert!(!r.duplicate_ack(true, true));
        assert_eq!(r.limited_transmit(), !retried);
    }
}

fn missing_final_repair() -> Connection {
    let mut c = bulk_connection();
    let mss = c.mss();
    c.tx.truncate(2 * mss as usize);
    c.recovery.sample(Time::from_millis(10));
    let mut out = [0; 1500];
    for _ in 0..2 {
        c.transmit(Time::ZERO, &mut out).unwrap().unwrap();
    }
    assert!(
        c.recovery
            .sack(Time::from_millis(10), c.una.wrapping_add(mss), c.next)
    );
    let at = c.recovery.rack.unwrap();
    c.transmit(at, &mut out).unwrap().unwrap();
    assert!(c.recovery.fast_recovery());
    assert!(c.recovery.packets[0].retried);
    c
}

#[test]
fn final_repair_probe_charges_both_copies_and_preserves_the_rto() {
    for late_ack in [false, true] {
        let mut c = missing_final_repair();
        let mss = c.mss();
        let high = c.next;
        let rto = c.recovery.timeout.unwrap();
        let at = c.recovery.tail.unwrap();
        let mut out = [0; 1500];
        c.recovery.cwnd = 4 * mss;
        assert!(
            c.transmit(at.saturating_sub(Time::from_millis(1)), &mut out)
                .unwrap()
                .is_none()
        );
        let len = c.transmit(at, &mut out).unwrap().unwrap();
        let packet = rama_net::ip::IpPacket::parse(&out[..len]).unwrap();
        let probe = Segment::parse(
            packet.source(),
            packet.destination(),
            packet.upper_layer_payload().unwrap(),
        )
        .unwrap();
        assert_eq!(probe.header.seq, c.una);
        assert_eq!(probe.payload.len(), mss as usize);
        assert_eq!(c.next, high);
        assert_eq!(c.recovery.cwnd, 2 * mss);
        assert_eq!(c.recovery.send_limit(2 * mss, mss), 2 * mss);
        assert!(c.recovery.cwr);
        assert_eq!(c.recovery.recover, Some(high));
        assert_eq!(c.recovery.timeout, Some(rto));
        assert_eq!(c.recovery.tail, None);
        assert!(
            c.transmit(at + Time::from_millis(50), &mut out)
                .unwrap()
                .is_none()
        );
        if late_ack {
            let srtt = c.recovery.srtt;
            c.recovery
                .progress(at + Time::from_millis(100), high, 2 * mss, mss);
            assert_eq!(c.recovery.srtt, srtt);
            assert_eq!(c.recovery.timeout, None);
            assert!(c.recovery.packets.is_empty());
        } else {
            c.transmit(rto, &mut out).unwrap().unwrap();
            assert_eq!(c.recovery.cwnd, mss);
            assert_eq!(c.recovery.timeout, Some(rto + Time::from_secs(2)));
        }
    }
}

#[test]
fn final_repair_probe_rechecks_the_window_after_pacing() {
    for shrink in [false, true] {
        let mut c = missing_final_repair();
        let mss = c.mss();
        let at = c.recovery.tail.unwrap();
        let pace = at + Time::from_millis(10);
        c.recovery.pace = pace;
        c.recovery.cwnd = 2 * mss;
        assert!(c.transmit(at, &mut [0; 1500]).unwrap().is_none());
        assert_eq!(c.recovery.tail, Some(pace));
        c.window = mss - u32::from(shrink);
        assert_eq!(c.transmit(pace, &mut [0; 1500]).unwrap().is_some(), !shrink);
        assert_eq!(c.recovery.tail, None);
        assert_eq!(c.recovery.cwnd, 2 * mss);
    }
}

#[test]
fn final_repair_probe_requires_one_missing_repair_and_full_credit() {
    let cases: [fn(&mut Connection); 9] = [
        |c| c.neg.sack = false,
        |c| c.recovery.packets[0].retried = false,
        |c| c.recovery.packets[1].sacked = false,
        |c| c.recovery.cwnd = 2 * c.mss() - 1,
        |c| c.recovery.pace = c.recovery.timeout.unwrap(),
        |c| c.recovery.packets[0].lost = true,
        |c| c.recovery.packets[0].sent_high = c.una,
        |c| c.fin = Some(c.next),
        |c| c.recovery.rack = c.recovery.timeout,
    ];
    for change in cases {
        let mut c = missing_final_repair();
        change(&mut c);
        let at = c.recovery.tail.unwrap();
        let window = c.recovery.cwnd;
        assert!(c.transmit(at, &mut [0; 1500]).unwrap().is_none());
        assert_eq!(c.recovery.tail, None);
        assert_eq!(c.recovery.cwnd, window);
    }
}

#[test]
fn an_accounted_repair_does_not_reduce_the_window_again() {
    let mut c = missing_final_repair();
    let mss = c.mss();
    let at = c.recovery.tail.unwrap();
    c.recovery.cwnd = 4 * mss;
    c.recovery.packets[0].loss_accounted = true;
    c.transmit(at, &mut [0; 1500]).unwrap().unwrap();
    assert_eq!(c.recovery.cwnd, 4 * mss);
    assert_eq!(c.recovery.send_limit(2 * mss, mss), 4 * mss);
    assert!(!c.recovery.packets[0].loss_accounted);
}

#[test]
fn a_new_write_takes_priority_over_probing_a_repair() {
    let mut c = missing_final_repair();
    let at = c.recovery.tail.unwrap();
    let high = c.next;
    let cwnd = c.recovery.cwnd;
    assert_eq!(c.write(&[42]), 1);
    c.transmit(at, &mut [0; 1500]).unwrap().unwrap();
    assert_eq!(c.next, high.wrapping_add(1));
    assert_eq!(c.recovery.cwnd, cwnd);
}

#[test]
fn sub_mss_openings_use_the_remaining_credit_outside_fast_recovery() {
    let mut r = Recovery::new(crate::userspace::Controller::NewReno, 1448);
    r.sent(Time::ZERO, 0, 1448);
    r.loss(0, 1448, 1448);
    r.cwnd = 3 * 1448;
    assert_eq!(r.bulk_payload(1448, 1100), 724);
    r.progress(Time::from_millis(10), 1448, 1448, 1448);
    assert_eq!(r.bulk_payload(1448, 1100), 1100);
    assert_eq!(r.bulk_payload(1448, 1448), 724);
}

#[test]
fn a_rack_loss_releases_the_duplicate_charge_before_repairing_again() {
    let mut c = missing_final_repair();
    let mss = c.mss();
    let at = c.recovery.tail.unwrap();
    let mut out = [0; 1500];
    c.recovery.cwnd = 6 * mss;
    c.transmit(at, &mut out).unwrap().unwrap();

    // Give the sender credit for one more segment after the reduction.
    c.recovery.cwnd = 3 * mss;
    // New data sent after the probe can expose the loss of both copies.
    let start = c.next;
    assert_eq!(c.write(&vec![1; mss as usize]), mss as usize);
    c.transmit(at, &mut out).unwrap().unwrap();
    let high = c.next;
    assert_eq!(high, start.wrapping_add(mss));
    let r = &mut c.recovery;
    let now = at + Time::from_millis(10);
    assert!(r.sack(now, start, high));
    assert_eq!(r.rack_expired(now, high, mss), Some(c.una));
    assert_eq!(r.send_limit(3 * mss, mss), 5 * mss);
    c.recovery.retry = Some(c.una);
    c.transmit(now, &mut out).unwrap().unwrap();
    assert_eq!(c.recovery.send_limit(3 * mss, mss), 4 * mss);
}

#[test]
fn final_repair_requires_a_fresh_sample_and_stops_at_timeout() {
    let mut c = missing_final_repair();
    let at = c.recovery.tail.unwrap();
    let rto = c.recovery.timeout.unwrap();
    c.recovery.probed(c.una);
    c.recovery.arm_tail(at);
    assert_eq!(c.recovery.tail, None);
    c.transmit(rto, &mut [0; 1500]).unwrap().unwrap();
    c.recovery.sample(Time::from_millis(10));
    c.recovery.arm_tail(rto);
    assert_eq!(c.recovery.tail, None);
}

#[test]
fn larger_windows_prefer_full_segments_after_recovery() {
    for mss in [1447, 1448] {
        let mut r = Recovery::new(crate::userspace::Controller::NewReno, mss);
        r.sent(Time::ZERO, 0, mss);
        r.loss(0, mss, mss);
        r.cwnd = 5 * mss + 1;
        assert_eq!(r.bulk_payload(mss, mss), mss.div_ceil(2));
        r.progress(Time::from_millis(10), mss, mss, mss);
        r.cwnd = 5 * mss;
        assert_eq!(r.bulk_payload(mss, mss), mss.div_ceil(2));
        r.cwnd += 1;
        assert_eq!(r.bulk_payload(mss, mss), mss);
        assert_eq!(r.bulk_payload(mss, mss - 1), mss - 1);
    }
}

#[test]
fn larger_window_still_respects_short_application_writes() {
    let mut c = bulk_connection();
    let mss = c.mss();
    c.recovery.cwnd = 12 * mss;
    assert!(c.recovery.marked(c.una, c.next, mss));
    c.tx.truncate(2 * mss as usize);
    let mut out = [0; 1500];
    for i in 1..=2 {
        c.transmit(Time::ZERO, &mut out).unwrap().unwrap();
        assert_eq!(c.next.wrapping_sub(c.una), i * mss);
    }
    assert!(!c.can_send());

    // If the first segment disappears, the second is sufficient
    // evidence for RACK even without three duplicate ACKs.
    let now = Time::from_millis(10);
    assert!(c.recovery.sack(now, c.una.wrapping_add(mss), c.next));
    let at = c.recovery.rack.unwrap();
    assert!(at < c.recovery.timeout.unwrap());
    c.transmit(at, &mut out).unwrap().unwrap();
    assert!(c.recovery.packets[0].retried);
    assert!(c.recovery.packets[1].sacked);
}

#[test]
fn bulk_write_fills_the_last_full_segment_without_exceeding_cwnd() {
    let mut c = bulk_connection();
    let mss = c.mss();
    c.recovery.cwnd = 10 * mss + mss / 2;
    assert!(c.recovery.marked(c.una, c.next, mss));
    let mut out = [0; 1500];
    for i in 1..=5 {
        c.transmit(Time::ZERO, &mut out).unwrap().unwrap();
        assert_eq!(c.next.wrapping_sub(c.una), i * mss);
    }
    assert_eq!(c.recovery.cwnd - c.next.wrapping_sub(c.una), mss / 4);
    assert!(!c.can_send());
}

#[test]
fn blocked_repair_can_solicit_feedback_once() {
    for credit in [0, 1, 17] {
        let mut c = bulk_connection();
        let mss = c.mss();
        let mut out = [0; 1500];
        c.recovery.sample(Time::from_millis(10));
        for _ in 0..3 {
            c.transmit(Time::ZERO, &mut out).unwrap().unwrap();
        }
        let high = c.next;
        let now = Time::from_millis(10);
        c.detect_loss(now, mss, c.una);
        c.recovery.packets[1].lost = true;
        c.recovery.cwnd = 2 * mss + credit;
        c.transmit(now, &mut out).unwrap().unwrap();
        let at = c.recovery.tail.unwrap();
        let timeout = c.recovery.timeout;
        assert!(
            c.transmit(at.saturating_sub(Time::from_millis(1)), &mut out)
                .unwrap()
                .is_none()
        );
        c.transmit(at, &mut out).unwrap().unwrap();
        assert_eq!(c.next.wrapping_sub(high), mss.div_ceil(4));
        let flight = c.next.wrapping_sub(c.una);
        assert_eq!(c.recovery.send_limit(flight, mss), flight);
        assert_eq!(c.recovery.timeout, timeout);
        assert!(c.transmit(at, &mut out).unwrap().is_none());
        if credit == 0 {
            // No feedback, even for the probe. The RTO still repairs the head.
            c.tick(timeout.unwrap());
            assert_eq!(c.recovery.retry, Some(c.una));
            assert_eq!(c.recovery.cwnd, mss);
        } else {
            let now = at + Time::from_millis(10);
            assert!(c.recovery.sack(now, high, c.next));
            c.tick(now);
            assert_eq!(c.recovery.retry, Some(c.una));
            assert_eq!(c.recovery.cwnd, 2 * mss);
            c.transmit(now, &mut out).unwrap().unwrap();
            assert_eq!(c.recovery.retry, Some(c.una.wrapping_add(mss)));
        }
    }
}

#[test]
fn recovery_probe_respects_first_hole_order() {
    let mut r = Recovery::new(crate::userspace::Controller::NewReno, 1000);
    for (lo, hi) in [(0, 1000), (1000, 2000), (2000, 2200)] {
        r.sent(Time::ZERO, lo, hi);
    }
    r.loss(0, 2200, 1000);
    r.packets[1].lost = true;
    r.packets[2].lost = true;
    r.cwnd = 1199;
    assert_eq!(r.recovery_probe_end(2200, 1000), None);
    r.packets[0].retried = true;
    assert_eq!(r.recovery_probe_end(2200, 1000), Some(2450));
    r.cwnd = 1750;
    assert_eq!(r.next_lost(2200), None);
    assert_eq!(r.recovery_probe_end(2200, 1000), Some(2950));
    r.cwnd = 2000;
    assert_eq!(r.next_lost(2200), Some(1000));
    assert_eq!(r.recovery_probe_end(2200, 1000), None);
    r.cwnd = 999;
    assert_eq!(r.recovery_probe_end(2200, 1000), None);
}

#[test]
fn retransmitted_tail_waits_for_evidence_before_reducing_once() {
    for (duplicate, dsack) in [(false, false), (true, false), (false, true)] {
        let mut c = bulk_connection();
        let mss = c.mss();
        c.tx.truncate(mss as usize);
        c.recovery.sample(Time::from_millis(10));
        let mut out = [0; 1500];
        c.transmit(Time::ZERO, &mut out).unwrap().unwrap();
        let at = c.recovery.tail.unwrap();
        let initial = c.recovery.cwnd;
        c.transmit(at, &mut out).unwrap().unwrap();
        let mut ack = Segment {
            header: wire::Header {
                ack: c.next,
                flags: Flags::ACK,
                window: 65535,
                ..Default::default()
            },
            payload: &[],
            options: &[],
        };
        c.acknowledge(at, ack, None);
        assert_eq!(c.recovery.cwnd, initial);
        let mut block = [5, 10, 0, 0, 0, 0, 0, 0, 0, 0, 1, 1];
        if dsack {
            block[2..6].copy_from_slice(&c.una.wrapping_sub(mss).to_be_bytes());
            block[6..10].copy_from_slice(&c.una.to_be_bytes());
            ack.options = &block;
        }
        if duplicate || dsack {
            c.acknowledge(at, ack, None);
            ack.options = &[];
        }
        c.write(&vec![2; mss as usize]);
        c.transmit(at, &mut out).unwrap().unwrap();
        ack.header.ack = c.next;
        c.acknowledge(at, ack, None);
        let after = c.recovery.cwnd;
        if duplicate || dsack {
            assert!(after > initial);
        } else {
            assert_eq!(after, 2 * mss);
        }
        c.acknowledge(at, ack, None);
        assert_eq!(c.recovery.cwnd, after);
    }
}

#[test]
fn ecn_on_the_tail_ack_covers_the_same_congestion_window() {
    let mut r = Recovery::new(crate::userspace::Controller::NewReno, 1000);
    for seq in (0..8000).step_by(1000) {
        r.sent(Time::ZERO, seq, seq + 1000);
    }
    r.probed_tail(8000);
    r.packets[7].retried = true;
    let now = Time::from_millis(80);
    assert!(r.marked(8000, 8000, 1000));
    r.acknowledge_tail(8000, 8000, 1000, |_| false);
    r.progress(now, 8000, 8000, 1000);
    assert_eq!(r.cwnd, 4000);
    r.sent(now, 8000, 9000);
    r.acknowledge_tail(9000, 9000, 1000, |_| false);
    r.progress(now + Time::from_millis(10), 9000, 1000, 1000);
    assert!(r.cwnd >= 4000);
}

#[test]
fn excluded_tail_does_not_consume_the_probe() {
    let mut c = bulk_connection();
    let mss = c.mss();
    c.tx.truncate(2 * mss as usize);
    c.recovery.sample(Time::from_millis(10));
    let mut out = [0; 1500];
    for _ in 0..2 {
        c.transmit(Time::ZERO, &mut out).unwrap().unwrap();
    }
    let at = c.recovery.tail.unwrap();
    c.window = mss;
    assert!(c.transmit(at, &mut out).unwrap().is_none());
    c.window = 2 * mss;
    c.recovery.arm_tail(at);
    assert!(c.recovery.tail.is_some());
}

#[test]
fn follow_up_mtu_repair_can_disambiguate_a_backed_off_timer() {
    for (latest, short) in [(false, false), (true, false), (true, true)] {
        let mut c = bulk_connection();
        c.neg.timestamps = true;
        let mut out = [0; 1500];
        c.transmit(Time::ZERO, &mut out).unwrap().unwrap();
        for _ in 0..2 {
            let at = c.recovery.timeout.unwrap();
            c.transmit(at, &mut out).unwrap().unwrap();
        }
        let mss = c.mss();
        assert!(2 * mss < c.next.wrapping_sub(c.una));
        let mut ack = Segment {
            header: wire::Header {
                ack: c.una.wrapping_add(mss),
                flags: Flags::ACK,
                window: 65535,
                ..Default::default()
            },
            payload: &[],
            options: &[],
        };
        let at = Time::from_millis(3010);
        c.acknowledge(at, ack, None);
        assert_eq!(c.recovery.attempts, 0);
        assert_eq!(c.recovery.rto, Time::from_secs(4));
        c.transmit(at, &mut out).unwrap().unwrap();
        ack.header.ack = ack.header.ack.wrapping_add(mss - u32::from(short));
        let echo = c.policy.clock(at).wrapping_add(c.clock_bias);
        c.acknowledge(
            at + Time::from_millis(10),
            ack,
            Some(if latest { echo } else { echo.wrapping_sub(10) }),
        );
        assert_eq!(
            c.recovery.rto,
            Time::from_secs(if latest && !short { 1 } else { 4 })
        );
    }
}

#[test]
fn probe_of_a_previously_marked_tail_does_not_reduce_twice() {
    let mut r = Recovery::new(crate::userspace::Controller::NewReno, 1000);
    for seq in (0..8000).step_by(1000) {
        r.sent(Time::ZERO, seq, seq + 1000);
    }
    assert!(r.marked(0, 8000, 1000));
    r.probed_tail(8000);
    r.packets[7].retried = true;
    r.sent(Time::from_millis(100), 8000, 9000);
    r.acknowledge_tail(9000, 9000, 1000, |_| false);
    assert_eq!(r.cwnd, 4000);
}
