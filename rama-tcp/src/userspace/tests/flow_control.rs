use super::*;

#[test]
fn overlap_and_out_of_order_fin() {
    let mut r = crate::userspace::receive::Receive::default();
    r.insert(3, b"def", true, 32);
    r.insert(2, b"cXXX", false, 32);
    r.insert(0, b"ab", false, 32);
    assert!(r.eof);
    assert_eq!(r.next, 7);
    assert_eq!(r.ready.make_contiguous(), b"abcdef");
}

#[test]
fn zero_window_probe_and_reopen() {
    let p = Policy {
        initial_window: 8,
        receive_capacity: 8,
        ..Default::default()
    };
    let (mut a, mut b) = endpoints(false, p, p);
    establish(&mut a, &mut b);
    assert_eq!(a.write(b"abcdefgh"), 8);
    assert!(a.write_fits_window());
    assert_eq!(a.write(b"ijkl"), 4);
    assert!(!a.write_fits_window());
    deliver(&mut b, 4, &send(&mut a, 3));
    deliver(&mut a, 25, &send(&mut b, 24));
    let mut buf = [0; 1500];
    assert_eq!(a.transmit(T::from_millis(25), &mut buf).unwrap(), None);
    assert_eq!(a.deadline(), Some(T::from_millis(1025)));
    let probe = send(&mut a, 1025);
    assert_eq!(tcp(&probe).payload, b"i");
    deliver(&mut b, 1026, &probe);
    assert_eq!(b.read(T::from_millis(1027), &mut buf), 8);
    deliver(&mut a, 1028, &send(&mut b, 1027));
    deliver(&mut b, 1029, &send(&mut a, 1028));
    deliver(&mut b, 1030, &send(&mut a, 1029));
    assert_eq!(b.read(T::from_millis(1030), &mut buf), 4);
    assert_eq!(&buf[..4], b"ijkl");
}

#[test]
fn no_stale_persist_after_flush() {
    let (mut a, mut b) = endpoints(false, Policy::default(), Policy::default());
    establish(&mut a, &mut b);
    a.write(&[42; 16]);
    deliver(&mut b, 4, &send(&mut a, 3));
    let ack = send(&mut b, 24);
    let partial = changed(&ack, |h| {
        h.ack = h.ack.wrapping_sub(8);
        h.window = 0
    });
    deliver(&mut a, 25, &partial);
    let mut out = [0; 1500];
    assert_eq!(a.transmit(T::from_millis(25), &mut out).unwrap(), None);
    deliver(&mut a, 26, &changed(&ack, |h| h.window = 0));
    assert!(a.events().flushed);
    assert_eq!(a.transmit(T::from_secs(2), &mut out).unwrap(), None);
    assert_eq!(a.deadline(), None);
}

#[test]
fn tiny_window_update_waits_for_growth_or_override() {
    for grow in [true, false] {
        let (mut a, mut b) = endpoints(false, Policy::default(), Policy::default());
        establish(&mut a, &mut b);
        a.write(b"x");
        deliver(&mut b, 4, &send(&mut a, 3));
        let ack = send(&mut b, 24);
        deliver(&mut a, 25, &changed(&ack, |h| h.window = 1));
        a.write(&[7; 2000]);
        assert_eq!(
            a.transmit(T::from_millis(25), &mut [0; 1500]).unwrap(),
            None
        );
        assert_eq!(a.deadline(), Some(T::from_millis(225)));
        if grow {
            deliver(&mut a, 26, &ack);
            assert_eq!(send(&mut a, 26).len(), 1500);
        } else {
            assert_eq!(tcp(&send(&mut a, 225)).payload.len(), 4);
        }
    }
}

#[test]
fn persist_backoff_and_accepted_probe_byte() {
    let (mut a, mut b) = endpoints(false, Policy::default(), Policy::default());
    establish(&mut a, &mut b);
    a.write(b"x");
    deliver(&mut b, 4, &send(&mut a, 3));
    let ack = send(&mut b, 24);
    deliver(&mut a, 25, &changed(&ack, |h| h.window = 0));
    a.write(b"abcdef");
    assert_eq!(
        a.transmit(T::from_millis(25), &mut [0; 1500]).unwrap(),
        None
    );
    let mut seq = tcp(&ack).header.ack;
    for ms in [1025, 3025, 7025] {
        assert_eq!(a.deadline(), Some(T::from_millis(ms)));
        let probe = send(&mut a, ms);
        assert_eq!(tcp(&probe).payload, b"a");
        assert_eq!(tcp(&probe).header.seq, seq);
        if ms == 7025 {
            deliver(&mut b, ms, &probe);
        }
    }
    deliver(&mut a, 7046, &send(&mut b, 7045));
    let rest = send(&mut a, 7046);
    seq = seq.wrapping_add(1);
    assert_eq!(tcp(&rest).header.seq, seq);
    assert_eq!(tcp(&rest).payload, b"bcdef");
    deliver(&mut b, 7047, &rest);
    let mut buf = [0; 16];
    assert_eq!(b.read(T::from_millis(7048), &mut buf), 7);
    assert_eq!(&buf[..7], b"xabcdef");
}

#[test]
fn shrinking_window_suspends_loss_retries() {
    let (mut a, mut b) = endpoints(false, Policy::default(), Policy::default());
    establish(&mut a, &mut b);
    a.write(&[42; 16]);
    deliver(&mut b, 4, &send(&mut a, 3));
    let ack = send(&mut b, 24);
    let partial = changed(&ack, |h| {
        h.ack = h.ack.wrapping_sub(8);
        h.window = 0;
    });
    let mut now = T::from_millis(25);
    for _ in 0..12 {
        deliver(&mut a, now.as_millis() as u64, &partial);
        assert_eq!(a.transmit(now, &mut [0; 1500]).unwrap(), None);
        now = a.deadline().unwrap();
        let probe = send(&mut a, now.as_millis() as u64);
        assert_eq!(tcp(&probe).payload, &[42]);
        assert_eq!(tcp(&probe).header.seq, tcp(&partial).header.ack);
        now += T::from_millis(1);
    }
    let ms = now.as_millis() as u64;
    deliver(&mut a, ms, &changed(&partial, |h| h.window = 1));
    assert_eq!(tcp(&send(&mut a, ms)).payload, &[42; 4]);
    deliver(&mut a, ms + 1, &ack);
    assert!(a.events().flushed);
    assert_eq!(a.deadline(), None);
}

#[test]
fn fin_must_fit_after_the_last_payload_byte() {
    for limit in 0..=7 {
        let mut r = crate::userspace::receive::Receive::default();
        r.next = u32::MAX - 2;
        r.insert(r.next, b"abcdef", true, limit);
        assert_eq!(r.eof, limit == 7);
        let accepted = limit.min(6);
        assert_eq!(r.ready.len(), accepted as usize);
        assert_eq!(r.next, (u32::MAX - 2).wrapping_add(limit));
        if !r.eof {
            r.insert(u32::MAX - 2, b"abcdef", true, 7 - accepted);
        }
        assert!(r.eof);
        assert_eq!(r.next, 4);
        assert_eq!(r.ready.make_contiguous(), b"abcdef");
    }
}

#[test]
fn crossing_persist_probes_resume_both_streams() {
    let p = Policy {
        initial_window: 700,
        receive_capacity: 700,
        ..Default::default()
    };
    let (mut a, mut b) = endpoints(false, p, p);
    establish(&mut a, &mut b);
    let cross = |a: &mut Connection, b: &mut Connection, ms| {
        let (x, y) = (send(a, ms), send(b, ms));
        deliver(b, ms + 1, &x);
        deliver(a, ms + 1, &y);
    };
    a.write(&[1; 800]);
    b.write(&[2; 800]);
    cross(&mut a, &mut b, 10);
    cross(&mut a, &mut b, 40);
    let mut buf = [0; 1500];
    for c in [&mut a, &mut b] {
        assert_eq!(c.transmit(T::from_millis(41), &mut buf).unwrap(), None);
        assert_eq!(c.deadline(), Some(T::from_millis(1041)));
    }
    let (x, y) = (send(&mut a, 1041), send(&mut b, 1041));
    assert_eq!(tcp(&x).payload, &[1]);
    assert_eq!(tcp(&y).payload, &[2]);
    // Both readers resume with probes in flight.
    for (c, byte) in [(&mut a, 2), (&mut b, 1)] {
        assert_eq!(c.read(T::from_millis(1041), &mut buf), 700);
        assert_eq!(buf[..700], [byte; 700]);
    }
    deliver(&mut b, 1042, &x);
    deliver(&mut a, 1042, &y);
    cross(&mut a, &mut b, 1043);
    cross(&mut a, &mut b, 1045);
    cross(&mut a, &mut b, 1066);
    for (c, byte) in [(&mut a, 2), (&mut b, 1)] {
        assert!(c.events().flushed);
        assert_eq!(c.read(T::from_millis(1068), &mut buf), 100);
        assert_eq!(buf[..100], [byte; 100]);
    }
}

#[test]
fn silent_persist_peer_times_out() {
    let p = Policy {
        initial_window: 0,
        ..Default::default()
    };
    let (mut a, mut b) = endpoints(false, p, p);
    establish(&mut a, &mut b);
    a.write(b"pending");
    let mut out = [0; 1500];
    assert_eq!(a.transmit(T::from_millis(4), &mut out).unwrap(), None);
    for _ in 0..8 {
        let when = a.deadline().unwrap();
        assert_eq!(tcp(&send(&mut a, when.as_millis() as u64)).payload, b"p");
    }
    assert_eq!(a.transmit(a.deadline().unwrap(), &mut out).unwrap(), None);
    assert_eq!(a.events().failure, Some(Failure::TimedOut));
    assert_eq!(a.deadline(), None);
}

#[test]
fn tiny_peer_mss_makes_bounded_progress() {
    let mut p = Policy::default();
    p.syn_ack.options = crate::userspace::Layout::new(
        Flags::SYN | Flags::ACK,
        &[2, 4, 0, 1, 1, 1, 8, 10, 0, 0, 0, 0, 0, 0, 0, 0],
    )
    .unwrap();
    let (mut a, mut b) = endpoints(false, Policy::default(), p);
    establish(&mut a, &mut b);
    assert_eq!(a.handshake().unwrap().negotiated.peer_mss, 1);
    a.write(b"ok");
    for (ms, byte) in [(4, b'o'), (5, b'k')] {
        let packet = send(&mut a, ms);
        assert_eq!(tcp(&packet).payload, &[byte]);
        deliver(&mut b, ms, &packet);
    }
    deliver(&mut a, 6, &send(&mut b, 5));
    assert!(a.events().flushed);
    assert_eq!(a.deadline(), None);
}

#[test]
fn blocked_tail_probe_does_not_hide_a_due_ack() {
    let policy = Policy {
        ack_delay: T::ZERO,
        nodelay: true,
        ..Policy::default()
    };
    let (mut a, mut b) = endpoints(false, policy, policy);
    establish(&mut a, &mut b);
    // Leave two packets outstanding, then shrink the window so that the
    // tail no longer fits. Incoming data still needs an immediate ACK.
    for ms in [4, 5] {
        a.write(&[7; 100]);
        drop(send(&mut a, ms));
    }
    let due = a.deadline().unwrap();
    assert!(due < T::from_secs(1));
    b.write(b"reply");
    let reply = changed(&send(&mut b, 6), |h| h.window = 1);
    let ms = due.as_millis() as u64;
    deliver(&mut a, ms, &reply);
    let ack = send(&mut a, ms);
    assert_eq!(tcp(&ack).header.ack, tcp(&reply).header.seq.wrapping_add(5));
    assert!(tcp(&ack).payload.is_empty());
    assert!(a.deadline().unwrap() > due);
}
