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
        r.sack(if isolated { 1400 } else { 2400 }, 3400);
        let now = Time::from_millis(125);
        c.detect_loss(now, 1000);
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
