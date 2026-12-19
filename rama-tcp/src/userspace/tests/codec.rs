use super::*;

#[test]
fn independent_segments_and_all_truncations() {
    for (a, b, checksum) in [
        ("192.0.2.1", "192.0.2.2", 7339u16),
        ("2001:db8::1", "2001:db8::2", 17722),
    ] {
        let (a, b) = (a.parse().unwrap(), b.parse().unwrap());
        let mut bytes = [
            0x30, 0x39, 0, 80, 0xde, 0xad, 0xbe, 0xef, 0, 0, 0, 0, 0x80, 2, 127, 255, 0, 0, 0, 0,
            2, 4, 5, 180, 1, 253, 3, 7, 0, 0, 0, 0, 65, 66, 67,
        ];
        bytes[16..18].copy_from_slice(&checksum.to_be_bytes());
        let s = Segment::parse(a, b, &bytes).unwrap();
        assert_eq!(s.header.seq, 0xdeadbeef);
        assert_eq!(s.payload, b"ABC");
        assert_eq!(
            s.iter_options().collect::<Result<Vec<_>, _>>().unwrap(),
            [&[2, 4, 5, 180][..], &[1], &[253, 3, 7], &[0, 0, 0, 0]]
        );
        for i in 0..bytes.len() {
            Segment::parse(a, b, &bytes[..i]).unwrap_err();
            let mut out = [42; 35];
            assert_eq!(s.encode(a, b, &mut out[..i]), Err(Error::Short));
            assert_eq!(out, [42; 35]);
            let mut broken = bytes;
            broken[i] ^= 1;
            Segment::parse(a, b, &broken).unwrap_err();
        }
        let mut out = [0; 35];
        assert_eq!(s.encode(a, b, &mut out), Ok(35));
        assert_eq!(out, bytes);
    }
}

#[test]
fn reject_invalid_headers() {
    let mut s = Segment {
        header: Header {
            flags: Flags::SYN,
            ..Header::default()
        },
        options: &[],
        payload: &[],
    };
    for opt in [
        &[2, 4, 0, 0][..],
        &[1, 1, 1, 8],
        &[42, 0, 0, 0],
        &[42, 1, 0, 0],
        &[42, 5, 0, 0],
        &[1; 44],
        &[1; 3],
        &[4, 2, 4, 2],
        &[8, 2, 0, 0],
        &[3, 4, 1, 0],
        &[5, 2, 0, 0],
    ] {
        s.options = opt;
        assert_eq!(s.validate(), Err(Error::Options));
    }
    s.options = &[1; 40];
    s.validate().unwrap();
    for flags in [
        Flags::SYN | Flags::FIN,
        Flags::SYN | Flags::RST,
        Flags::FIN | Flags::RST,
    ] {
        s.header.flags = flags;
        assert_eq!(s.validate(), Err(Error::Flags));
    }
}

#[test]
fn fixed_ipv4_ids_require_df_for_every_packet_class() {
    for class in 0..7 {
        let mut policy = Policy::default();
        let packet = match class {
            0 => &mut policy.syn,
            1 => &mut policy.syn_ack,
            2 => &mut policy.data,
            3 => &mut policy.ack,
            4 => &mut policy.retry,
            5 => &mut policy.close,
            _ => &mut policy.reset,
        };
        packet.df = false;
        assert_eq!(policy.validate(), Err(Error::Policy("df")));
    }

    let mut policy = Policy::default();
    policy.data.identification = 1234;
    policy.validate().unwrap();
}

#[test]
fn policy_checks_before_send() {
    use crate::userspace::{Layout, Offer, Policy};
    let mut p = Policy::default();
    p.validate().unwrap();
    let normal = p.syn.options.render(Some(Offer::default()), 55, 0, &[]);
    assert_eq!(normal.offer().mss, Some(1460));
    assert_eq!(normal.offer().scale, None);
    assert!(!normal.offer().sack);
    assert_eq!(normal.offer().timestamp, None);
    assert_eq!(
        p.syn.options.render(None, 55, 77, &[]).offer().timestamp,
        Some((55, 77))
    );
    Layout::new(Flags::SYN, &[3, 3, 15, 0]).unwrap_err();
    Layout::new(Flags::SYN, &[0, 1, 1, 1]).unwrap_err();
    Layout::new(Flags::SYN, &[44, 4, 0, 1]).unwrap();
    p.data.options = p.syn.options;
    p.validate().unwrap_err();
}

#[test]
fn negotiated_layout_matrix() {
    use crate::userspace::Offer;
    let p = Policy::default();
    for mask in 0..8 {
        let o = Offer {
            scale: (mask & 1 != 0).then_some(2),
            sack: mask & 2 != 0,
            timestamp: (mask & 4 != 0).then_some((7, 0)),
            mss: None,
        };
        let mut expected = vec![2, 4, 5, 180];
        match mask & 6 {
            2 => expected.extend([4, 2]),
            4 => expected.extend([1, 1, 8, 10, 0, 0, 0, 5, 0, 0, 0, 7]),
            6 => expected.extend([4, 2, 8, 10, 0, 0, 0, 5, 0, 0, 0, 7]),
            _ => {}
        }
        if mask & 1 != 0 {
            expected.extend([1, 3, 3, 2])
        }
        expected.resize(expected.len().next_multiple_of(4), 0);
        assert_eq!(
            p.syn_ack.options.render(Some(o), 5, 7, &[]).bytes(),
            expected
        );
        if mask & 4 == 0 {
            assert_eq!(
                p.data.options.render(Some(o), 5, 7, &[]).bytes(),
                &[] as &[u8]
            )
        }
    }
    assert_eq!(
        p.ack.options.render(None, 5, 7, &[(9, 12)]).bytes(),
        &[
            1, 1, 8, 10, 0, 0, 0, 5, 0, 0, 0, 7, 1, 1, 5, 10, 0, 0, 0, 9, 0, 0, 0, 12
        ]
    );
}

#[test]
fn reserved_syn_bits_and_mss_limit() {
    let (mut a, mut b) = endpoints(true, Policy::default(), Policy::default());
    let mut syn = send(&mut a, 0);
    syn[52] |= 1;
    let sum = u16::from_be_bytes([syn[56], syn[57]]);
    syn[56..58].copy_from_slice(&sum.wrapping_sub(256).to_be_bytes());
    deliver(&mut b, 1, &syn);
    let _ = send(&mut b, 1);
    let h = b.handshake().unwrap();
    assert_eq!(h.peer.header.reserved, 1);
    assert_eq!(h.local.header.reserved, 0);
    assert_eq!(h.peer.options.offer().mss, Some(1440));
}

#[test]
fn exact_bidirectional_ip_vectors() {
    // Generated independently using network-order structs and a folded
    // 16-bit sum. The two data segments cross before either is delivered.
    let mut lines = include_str!("stable.txt").lines();
    for v6 in [false, true] {
        let (mut a, mut b) = endpoints(v6, Policy::default(), Policy::default());
        let syn = send(&mut a, 0);
        deliver(&mut b, 1, &syn);
        let syn_ack = send(&mut b, 1);
        deliver(&mut a, 2, &syn_ack);
        deliver(&mut b, 3, &send(&mut a, 2));
        a.write(b"ping");
        b.write(b"pong");
        for packet in [&syn, &syn_ack, &send(&mut a, 5), &send(&mut b, 5)] {
            let line = lines.next().unwrap();
            let expected: Vec<_> = (0..line.len())
                .step_by(2)
                .map(|i| u8::from_str_radix(&line[i..i + 2], 16).unwrap())
                .collect();
            assert_eq!(packet, &expected);
        }
        let mut alt = Policy::default();
        let mut opts = alt.syn.options.bytes().to_vec();
        opts[19] = 3;
        alt.syn.options = crate::userspace::Layout::new(Flags::SYN, &opts).unwrap();
        let (mut a, _) = endpoints(v6, alt, Policy::default());
        let alternate = send(&mut a, 0);
        let ip_header = if v6 { 40 } else { 20 };
        assert_eq!(alternate.len(), syn.len());
        for (i, (x, y)) in syn.iter().zip(alternate).enumerate() {
            if i == ip_header + 39 {
                assert_eq!((*x, y), (2, 3));
            } else if ![ip_header + 16, ip_header + 17].contains(&i) {
                assert_eq!(*x, y)
            }
        }
    }
}

#[test]
fn peer_declines_each_extension() {
    for mask in 0..16 {
        let mut p = Policy {
            ecn: mask & 8 != 0,
            ..Default::default()
        };
        let mut opts = Vec::new();
        if mask & 1 != 0 {
            opts.extend([1, 3, 3, 2])
        }
        if mask & 2 != 0 {
            opts.extend([1, 1, 4, 2])
        }
        if mask & 4 != 0 {
            opts.extend([1, 1, 8, 10, 0, 0, 0, 0, 0, 0, 0, 0])
        }
        p.syn.options = crate::userspace::Layout::new(Flags::SYN, &opts).unwrap();
        let (mut a, mut b) = endpoints(
            false,
            p,
            Policy {
                ecn: true,
                ..Default::default()
            },
        );
        establish(&mut a, &mut b);
        for c in [&a, &b] {
            let n = c.handshake().unwrap().negotiated;
            assert_eq!(n.timestamps, mask & 4 != 0);
            assert_eq!(n.ecn, mask & 8 != 0);
            assert_eq!(n.sack, mask & 2 != 0);
            assert_eq!(n.local_scale, if mask & 1 != 0 { 2 } else { 0 });
        }
        a.write(b"test");
        let data = send(&mut a, 4);
        assert_eq!(tcp(&data).options.len(), if mask & 4 != 0 { 12 } else { 0 });
    }
}

#[test]
fn named_policy_errors_and_scaled_capacity() {
    let mut p = Policy {
        timestamp_tick: T::from_nanos(1),
        ..Default::default()
    };
    assert_eq!(p.validate(), Err(Error::Policy("timestamp_tick")));
    p.timestamp_tick = T::from_secs(1);
    p.receive_capacity = 1 << 20;
    assert_eq!(
        p.validate(),
        Err(Error::Policy("receive_capacity for negotiated scale"))
    );
    p.syn.options = crate::userspace::Layout::new(Flags::SYN, &[1, 3, 3, 5]).unwrap();
    p.syn_ack.options = p.syn.options;
    p.validate().unwrap();
}

#[test]
fn split_writes_match_contiguous_packets() {
    let payload: Vec<_> = (0..1447).map(|i| (i * 37) as u8).collect();
    for v6 in [false, true] {
        let (a, b) = endpoints(v6, Policy::default(), Policy::default());
        let src = a.local_addr().ip();
        let dst = b.local_addr().ip();
        let segment = Segment {
            header: Header {
                source: 4000,
                destination: 80,
                flags: Flags::ACK | Flags::PSH,
                ..Default::default()
            },
            options: &[253, 3, 42, 0],
            payload: &payload,
        };
        let mut expected = [0; 1500];
        let n = segment.encode(src, dst, &mut expected).unwrap();
        assert_eq!(Segment::parse(src, dst, &expected[..n]).unwrap(), segment);
        for split in 0..=payload.len() {
            let (head, tail) = payload.split_at(split);
            let mut out = [0; 1500];
            let split_segment = Segment {
                payload: head,
                ..segment
            };
            assert_eq!(
                split_segment
                    .encode_split(src, dst, tail, &mut out)
                    .unwrap(),
                n
            );
            assert_eq!(out, expected);
        }
    }
}

#[test]
fn retry_template_sets_the_payload_limit() {
    let mut p = Policy::default();
    p.retry.options = crate::userspace::Layout::new(
        Flags::ACK,
        &[1, 1, 8, 10, 0, 0, 0, 0, 0, 0, 0, 0, 253, 4, 0, 1],
    )
    .unwrap();
    let (mut a, mut b) = endpoints(false, p, Policy::default());
    establish(&mut a, &mut b);
    a.write(&[42; 1444]);
    let first = send(&mut a, 5);
    assert_eq!(first.len(), 1496);
    let retry = send(&mut a, 49);
    assert_eq!(retry.len(), 1500);
    assert_eq!(tcp(&first).payload, tcp(&retry).payload);
}

#[test]
fn prepared_options_match_rendering_at_every_timestamp_offset() {
    use crate::userspace::{Layout, Offer, policy::PreparedOptions};

    // Include unknown options, leading NOPs and EOL padding. A declined
    // timestamp also removes its alignment bytes.
    for offset in 0..=30 {
        let mut bytes = vec![1; offset];
        if offset >= 3 {
            bytes[..3].copy_from_slice(&[253, 3, 42]);
        }
        bytes.extend([8, 10, 0, 0, 0, 0, 0, 0, 0, 0]);
        bytes.resize(40, 0);
        let template = Layout::new(Flags::ACK, &bytes).unwrap();
        for timestamps in [false, true] {
            let mut negotiated = template;
            negotiated.negotiate(timestamps);
            let filter = (!timestamps).then(Offer::default);
            for (now, echo) in [(0, u32::MAX), (0x1234_5678, 9), (u32::MAX, 0)] {
                let prepared = PreparedOptions::established(negotiated, || {
                    assert!(timestamps);
                    (now, echo)
                });
                let expected = template.render(filter, now, echo, &[]);
                assert_eq!(prepared.layout().bytes(), expected.bytes());
                let sacks = [(u32::MAX, 3), (10, 27)];
                assert_eq!(
                    negotiated.render(filter, now, echo, &sacks).bytes(),
                    template.render(filter, now, echo, &sacks).bytes()
                );
            }
        }
    }
}

#[test]
fn public_encoder_rejects_bad_options_before_touching_output() {
    let segment = Segment {
        header: Header {
            flags: Flags::ACK,
            ..Default::default()
        },
        options: &[2, 4, 5, 180],
        payload: b"data",
    };
    let mut out = [0xa5; 64];
    let src = [192, 0, 2, 1].into();
    let dst = [192, 0, 2, 2].into();
    assert_eq!(segment.encode(src, dst, &mut out), Err(Error::Options));
    assert_eq!(out, [0xa5; 64]);
}

#[test]
fn either_handshake_offer_requires_established_timestamps() {
    use crate::userspace::Layout;

    for active in [false, true] {
        let mut policy = Policy::default();
        if active {
            policy.syn_ack.options = Layout::EMPTY;
        } else {
            policy.syn.options = Layout::EMPTY;
        }
        policy.validate().unwrap();
        policy.retry.options = Layout::EMPTY;
        assert_eq!(policy.validate(), Err(Error::Options));
        policy.syn.options = Layout::EMPTY;
        policy.syn_ack.options = Layout::EMPTY;
        policy.validate().unwrap();
    }
}
