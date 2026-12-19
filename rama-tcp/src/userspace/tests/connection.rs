use super::*;

#[test]
fn pooled_packet_bound_covers_control_small_and_full_segments() {
    for v6 in [false, true] {
        let (mut a, mut b) = endpoints(v6, Policy::default(), Policy::default());
        let headers = if v6 { 100 } else { 80 };
        assert_eq!(a.packet_bound(), headers);
        let mut short = vec![0; headers];
        assert_eq!(a.transmit(T::ZERO, &mut short), Err(Error::Short));
        establish(&mut a, &mut b);
        assert_eq!(a.write(&[42; 64]), 64);
        assert_eq!(a.packet_bound(), headers + 64);
        let now = T::from_millis(4);
        a.tick(now);
        let mut packet = vec![0; a.packet_bound()];
        let n = a.transmit_after_tick(now, &mut packet).unwrap().unwrap();
        assert_eq!(tcp(&packet[..n]).payload, &[42; 64]);
        assert_eq!(a.write(&[1; 1500]), 1500);
        assert_eq!(a.packet_bound(), a.capacity());
    }
}

#[test]
fn handshake_loss_wrap_reordering_and_close() {
    for v6 in [false, true] {
        let (mut a, mut b) = endpoints(v6, Policy::default(), Policy::default());
        let syn = send(&mut a, 0);
        deliver(&mut b, 1, &syn);
        let _lost = send(&mut b, 1);
        let first = b.handshake().unwrap();
        assert_eq!(a.deadline(), Some(T::from_secs(1)));
        deliver(&mut b, 1001, &send(&mut a, 1000));
        assert_eq!(b.handshake().unwrap(), first);
        deliver(&mut a, 1002, &send(&mut b, 1001));
        deliver(&mut b, 1003, &send(&mut a, 1002));
        assert_eq!(a.events().state, State::Established);
        let bytes: Vec<_> = (0..4000).map(|i| i as u8).collect();
        assert_eq!(a.write(&bytes), 4000);
        let first = send(&mut a, 1010);
        let second = send(&mut a, 1010);
        let third = send(&mut a, 1010);
        assert_eq!(a.deadline(), Some(T::from_millis(4010)));
        deliver(&mut b, 1011, &third);
        deliver(&mut b, 1012, &second);
        deliver(&mut b, 1012, &second);
        assert_eq!(b.events().readable, 0);
        let ack = send(&mut b, 1012);
        assert!(tcp(&ack).iter_options().flatten().any(|o| o[0] == 5));
        deliver(&mut a, 1013, &ack);
        let retry = send(&mut a, 4010);
        assert_eq!(tcp(&first).header.seq, tcp(&retry).header.seq);
        deliver(&mut b, 4011, &retry);
        deliver(&mut b, 4012, &first);
        assert_eq!(b.events().readable, 4000);
        let mut buf = vec![0; 5000];
        assert_eq!(b.read(T::from_millis(4012), &mut buf), 4000);
        assert_eq!(buf[..4000], bytes);
        deliver(&mut a, 4013, &send(&mut b, 4012));
        assert!(a.events().flushed);
        a.shutdown();
        let fin = send(&mut a, 4014);
        assert_eq!(tcp(&fin).header.flags, Flags::FIN | Flags::ACK);
        // The retry was echoed unambiguously. Its 3 ms RTT permits a FIN
        // probe after two RTTs plus the delayed ACK allowance.
        assert_eq!(a.deadline(), Some(T::from_millis(4060)));
        deliver(&mut b, 10015, &send(&mut a, 10014));
        assert_eq!(b.events().state, State::CloseWait);
        assert_eq!(b.write(b"reply"), 5);
        deliver(&mut a, 10016, &send(&mut b, 10015));
        deliver(&mut b, 10037, &send(&mut a, 10036));
        b.shutdown();
        deliver(&mut a, 10038, &send(&mut b, 10037));
        deliver(&mut b, 10039, &send(&mut a, 10038));
        assert!(a.events().eof);
        assert_eq!(a.read(T::from_secs(11), &mut buf), 5);
        assert_eq!(&buf[..5], b"reply");
        assert_eq!(b.events().state, State::Closed);
        assert_eq!(a.events().state, State::TimeWait);
        assert_eq!(a.transmit(T::from_secs(251), &mut buf).unwrap(), None);
        assert_eq!(a.deadline(), None);
    }
}

#[test]
fn timeout_cancels_deadlines() {
    let (mut a, _) = endpoints(false, Policy::default(), Policy::default());
    let mut buf = [0; 1500];
    let mut now = T::ZERO;
    for _ in 0..10 {
        let _ = a.transmit(now, &mut buf).unwrap();
        let Some(next) = a.deadline() else { break };
        assert!(next > now);
        now = next;
    }
    assert_eq!(a.events().failure, Some(Failure::TimedOut));
    assert_eq!(a.deadline(), None);
}

#[test]
fn simultaneous_open_and_close() {
    let (mut a, b) = endpoints(false, Policy::default(), Policy::default());
    let mut b = Connection::new(
        b.local_addr(),
        b.peer_addr(),
        Policy::default(),
        Role::Active,
        200,
    )
    .unwrap();
    let x = send(&mut a, 0);
    let y = send(&mut b, 0);
    deliver(&mut b, 1, &x);
    deliver(&mut a, 1, &y);
    let x = send(&mut a, 1);
    let y = send(&mut b, 1);
    deliver(&mut b, 2, &x);
    deliver(&mut a, 2, &y);
    assert_eq!(a.events().state, State::Established);
    assert_eq!(b.events().state, State::Established);
    a.shutdown();
    b.shutdown();
    let x = send(&mut a, 3);
    let y = send(&mut b, 3);
    deliver(&mut b, 4, &x);
    deliver(&mut a, 4, &y);
    assert_eq!(a.events().state, State::Closing);
    let x = send(&mut a, 4);
    let y = send(&mut b, 4);
    deliver(&mut b, 5, &x);
    deliver(&mut a, 5, &y);
    assert_eq!(a.events().state, State::TimeWait);
    assert_eq!(b.events().state, State::TimeWait);
}

#[test]
fn reset_challenge_and_exact_match() {
    let (mut a, mut b) = endpoints(false, Policy::default(), Policy::default());
    establish(&mut a, &mut b);
    a.write(b"abc");
    let data = send(&mut a, 4);
    let rst = changed(&data, |h| {
        h.flags = Flags::RST;
        h.seq = h.seq.wrapping_add(1)
    });
    deliver(&mut b, 5, &rst);
    assert_eq!(tcp(&send(&mut b, 5)).header.flags, Flags::ACK);
    deliver(&mut b, 6, &rst);
    assert_eq!(b.deadline(), None);
    deliver(&mut b, 7, &changed(&data, |h| h.flags = Flags::RST));
    assert_eq!(b.events().failure, Some(Failure::Reset));
}

#[test]
fn abort_emits_one_reset() {
    let (mut a, mut b) = endpoints(false, Policy::default(), Policy::default());
    establish(&mut a, &mut b);
    a.abort();
    let reset = send(&mut a, 4);
    assert_eq!(a.events().failure, Some(Failure::Aborted));
    assert_eq!(tcp(&reset).header.flags, Flags::RST);
    deliver(&mut b, 5, &reset);
    assert_eq!(b.events().failure, Some(Failure::Reset));
    assert_eq!(a.deadline(), None);
}

#[test]
fn half_open_has_no_stale_ack_timer() {
    let (mut a, mut b) = endpoints(false, Policy::default(), Policy::default());
    deliver(&mut b, 1, &send(&mut a, 0));
    deliver(&mut a, 2, &send(&mut b, 1));
    let invalid = changed(&send(&mut a, 2), |h| h.seq = h.seq.wrapping_add(100000));
    deliver(&mut b, 3, &invalid);
    assert_eq!(b.transmit(T::from_millis(4), &mut [0; 1500]).unwrap(), None);
    assert_eq!(b.deadline(), Some(T::from_millis(1001)));
}

#[test]
fn scaled_syn_ack_then_active_close() {
    let mut p = Policy::default();
    p.syn_ack.options = crate::userspace::Layout::new(
        Flags::SYN | Flags::ACK,
        &[2, 4, 3, 232, 1, 3, 3, 6, 1, 1, 4, 2],
    )
    .unwrap();
    let (mut a, mut b) = endpoints(false, Policy::default(), p);
    establish(&mut a, &mut b);
    let n = a.handshake().unwrap().negotiated;
    assert_eq!(
        (n.peer_mss, n.peer_scale, n.sack, n.timestamps),
        (1000, 6, true, false)
    );
    a.write(&[1; 1000]);
    let data = send(&mut a, 4);
    assert_eq!(tcp(&data).payload.len(), 1000);
    deliver(&mut b, 5, &data);
    deliver(&mut a, 26, &send(&mut b, 25));
    a.shutdown();
    let fin = send(&mut a, 27);
    assert_eq!(
        tcp(&fin).header.seq,
        tcp(&data).header.seq.wrapping_add(1000)
    );
    deliver(&mut b, 28, &fin);
    deliver(&mut a, 29, &send(&mut b, 28));
    assert_eq!(a.events().state, State::FinWait2);
    b.shutdown();
    deliver(&mut a, 30, &send(&mut b, 30));
    deliver(&mut b, 31, &send(&mut a, 31));
    assert_eq!(
        (a.events().state, b.events().state),
        (State::TimeWait, State::Closed)
    );
}

#[test]
fn acknowledgment_bounds_precede_data_and_close() {
    for v6 in [false, true] {
        let (mut a, mut b) = endpoints(v6, Policy::default(), Policy::default());
        establish(&mut a, &mut b);
        b.write(b"reply");
        let packet = send(&mut b, 5);
        let ack = tcp(&packet).header.ack;
        let window = u32::from(Policy::default().initial_window);
        for (i, invalid) in [
            ack.wrapping_sub(window + 1),
            ack.wrapping_add(1),
            ack ^ (1 << 31),
        ]
        .into_iter()
        .enumerate()
        {
            let time = 10 + i as u64 * 101;
            deliver(
                &mut a,
                time,
                &changed(&packet, |h| {
                    h.ack = invalid;
                    h.flags |= Flags::FIN;
                }),
            );
            assert_eq!(a.events().state, State::Established);
            assert_eq!(a.events().readable, 0);
            let challenge = send(&mut a, time);
            assert_eq!(tcp(&challenge).header.flags, Flags::ACK);
            assert_eq!(tcp(&challenge).header.ack, tcp(&packet).header.seq);
        }
        deliver(&mut a, 320, &changed(&packet, |h| h.seq ^= 1 << 31));
        assert_eq!(a.events().readable, 0);
        deliver(
            &mut a,
            321,
            &changed(&packet, |h| h.ack = ack.wrapping_sub(window)),
        );
        assert_eq!(a.events().readable, 5);
    }
}

#[test]
fn retransmitted_syn_cannot_replace_owned_observation() {
    for v6 in [false, true] {
        let (mut a, mut b) = endpoints(v6, Policy::default(), Policy::default());
        let mut syn = send(&mut a, 0);
        deliver(&mut b, 1, &syn);
        let _lost = send(&mut b, 1);
        let original = b.handshake().unwrap();
        let other = changed(&syn, |h| h.window = 1);
        syn.fill(0);
        deliver(&mut b, 2, &other);
        deliver(&mut a, 3, &send(&mut b, 2));
        deliver(&mut b, 4, &send(&mut a, 3));
        assert_eq!(b.events().state, State::Established);
        assert_eq!(b.handshake().unwrap(), original);
        assert_eq!(
            original.peer.header.window,
            Policy::default().initial_window
        );
    }
}

#[test]
fn delayed_ack_echo_and_idle_timestamp_expiry() {
    let (mut a, mut b) = endpoints(false, Policy::default(), Policy::default());
    establish(&mut a, &mut b);
    a.write(b"one");
    deliver(&mut b, 5, &send(&mut a, 4));
    a.write(b"two");
    deliver(&mut b, 7, &send(&mut a, 6));
    let ack = send(&mut b, 7);
    let echo = crate::userspace::Offer::read(tcp(&ack).options).timestamp;
    assert_eq!(echo, Some((7, 4)));
    deliver(&mut a, 8, &ack);

    // Just over half a timestamp cycle. The same timestamp would be
    // stale on a recently active connection.
    let later = (1_u64 << 31) + 10;
    a.write(b"three");
    let packet = send(&mut a, later);
    deliver(&mut b, 10, &packet);
    assert_eq!(b.events().readable, 6);
    let _challenge = send(&mut b, 10);
    deliver(&mut b, later + 1, &packet);
    assert_eq!(b.events().readable, 11);
    let ack = send(&mut b, later + 21);
    assert_eq!(
        crate::userspace::Offer::read(tcp(&ack).options)
            .timestamp
            .unwrap()
            .1,
        later as u32
    );
}

#[test]
fn unspecified_addresses_are_rejected_before_open() {
    for (local, peer) in [
        ("192.0.2.1:80", "0.0.0.0:4000"),
        ("[2001:db8::1]:80", "[::]:4000"),
    ] {
        for role in [Role::Active, Role::Passive] {
            assert_eq!(
                Connection::new(
                    local.parse().unwrap(),
                    peer.parse().unwrap(),
                    Policy::default(),
                    role,
                    0
                )
                .unwrap_err(),
                Error::AddressFamily
            );
        }
    }
}

#[test]
fn timestamp_before_first_ack_uses_the_peer_syn_boundary() {
    let (mut a, mut b) = endpoints(false, Policy::default(), Policy::default());
    deliver(&mut b, 1, &send(&mut a, 0));
    deliver(&mut a, 2, &send(&mut b, 1));
    // A second peer segment arrives before the active opener emits its ACK.
    let (mut client, mut peer) = endpoints(false, Policy::default(), Policy::default());
    establish(&mut client, &mut peer);
    peer.write(b"early");
    let early = send(&mut peer, 1001);
    deliver(&mut a, 1002, &early);
    let ack = send(&mut a, 1002);
    assert_eq!(
        crate::userspace::Offer::read(tcp(&ack).options).timestamp,
        Some((1002, 1001))
    );
}

#[test]
fn later_data_confirms_the_syn_when_the_first_data_ack_is_lost() {
    for v6 in [false, true] {
        let (mut a, mut b) = endpoints(v6, Policy::default(), Policy::default());
        let syn = send(&mut a, 0);
        deliver(&mut b, 1, &syn);
        deliver(&mut a, 2, &send(&mut b, 1));

        let data = (0..2400).map(|i| (i % 251) as u8).collect::<Vec<_>>();
        assert_eq!(a.write(&data), data.len());
        let first = send(&mut a, 2);
        let later = send(&mut a, 3);
        let start = tcp(&first).header.seq;
        assert!(tcp(&later).header.seq < start); // Sequence space wrapped.
        // The same acknowledgment cannot complete an unsent SYN-ACK.
        let (_, mut passive) = endpoints(v6, Policy::default(), Policy::default());
        deliver(&mut passive, 1, &syn);
        deliver(
            &mut passive,
            4,
            &changed(&later, |h| h.ack = h.ack.wrapping_sub(1)),
        );
        assert_eq!(passive.events().state, State::SynReceived);

        for invalid in [
            changed(&later, |h| h.ack = h.ack.wrapping_sub(1)),
            changed(&later, |h| h.flags.set(Flags::SYN, true)),
            changed(&later, |h| h.flags.set(Flags::RST, true)),
            changed(&later, |h| h.ack = h.ack.wrapping_add(1)),
            changed(&later, |h| h.seq = start.wrapping_sub(1)),
            changed(&later, |h| h.seq = start.wrapping_add(1 << 30)),
        ] {
            deliver(&mut b, 4, &invalid);
            assert_eq!(b.events().state, State::SynReceived);
        }

        deliver(&mut b, 5, &later);
        assert_eq!(b.events().state, State::Established);
        let ack = send(&mut b, 5);
        assert_eq!(tcp(&ack).header.ack, start);
        assert_eq!(
            crate::userspace::Offer::read(tcp(&ack).options).timestamp,
            Some((5, 0))
        );
        assert!(
            tcp(&ack)
                .iter_options()
                .flatten()
                .any(|o| OptionKind::from(o[0]) == OptionKind::Sack)
        );
        let mut bytes = vec![0; data.len()];
        assert_eq!(b.read(T::from_millis(5), &mut bytes), 0);
        deliver(&mut b, 6, &first);
        let filled = send(&mut b, 6);
        assert_eq!(
            crate::userspace::Offer::read(tcp(&filled).options).timestamp,
            Some((6, 2))
        );
        assert_eq!(b.read(T::from_millis(6), &mut bytes), data.len());
        assert_eq!(bytes, data);
    }
}

#[test]
fn out_of_order_handshake_requires_data_and_valid_timestamps() {
    let (mut a, mut b) = endpoints(false, Policy::default(), Policy::default());
    deliver(&mut b, 1, &send(&mut a, 0));
    deliver(&mut a, 2, &send(&mut b, 1));
    let ack = send(&mut a, 2);
    deliver(&mut b, 3, &changed(&ack, |h| h.seq = h.seq.wrapping_add(1)));
    assert_eq!(b.events().state, State::SynReceived);

    a.write(b"data");
    let later = changed(&send(&mut a, 4), |h| h.seq = h.seq.wrapping_add(1));
    let ip = IpPacket::parse(&later).unwrap();
    let offset = later.len() - ip.upper_layer_payload().unwrap().len();
    let mut stale = [255; 12];
    stale[..4].copy_from_slice(&[1, 1, 8, 10]);
    for options in [[1; 12], stale] {
        let mut packet = later.clone();
        let segment = Segment {
            options: &options,
            ..tcp(&later)
        };
        segment
            .encode(ip.source(), ip.destination(), &mut packet[offset..])
            .unwrap();
        deliver(&mut b, 5, &packet);
        assert_eq!(b.events().state, State::SynReceived);
    }
    deliver(&mut b, 6, &later);
    assert_eq!(b.events().state, State::Established);
}
