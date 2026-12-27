//! Public IP fragmentation contract, also exercised without default features.
#![expect(
    clippy::unwrap_used,
    reason = "invalid wire fixtures should fail their test"
)]

use core::time::Duration;
use rama_net::ip::{
    IpPacket, IpPacketError, IpProtocol, Ipv4Header, Ipv6Header,
    dispatch::Dispatcher,
    fragment::{Error, Fragmenter, Limits, Reassembler, Usage},
    icmp::{IcmpErrorKind, encode_icmp_error},
    internet_checksum, set_traffic_class,
};

const ZERO: Duration = Duration::ZERO;

fn parse(b: &[u8]) -> IpPacket<'_> {
    IpPacket::parse(b).unwrap()
}

fn split(b: &[u8], mtu: usize) -> Vec<Vec<u8>> {
    let mut plan = Fragmenter::new(parse(b), mtu, 1234).unwrap();

    let mut packets = Vec::new();
    let size = plan.wire_len();
    let count = plan.remaining();
    while plan.remaining() > 0 {
        let mut buf = vec![0; plan.next_len()];
        assert_eq!(plan.write_next(&mut []), Err(IpPacketError::Truncated));
        assert_eq!(plan.write_next(&mut buf).unwrap(), buf.len());
        assert!(buf.len() <= mtu);
        packets.push(buf);
    }
    assert_eq!(packets.len(), count);
    assert_eq!(size, packets.iter().map(Vec::len).sum::<usize>());
    assert_eq!(plan.write_next(&mut []).unwrap(), 0);
    packets
}

fn hex(s: &str) -> Vec<u8> {
    s.as_bytes()
        .as_chunks::<2>()
        .0
        .iter()
        .map(|p| u8::from_str_radix(core::str::from_utf8(p).unwrap(), 16).unwrap())
        .collect()
}

#[test]
fn independent_peer_vectors() {
    for line in include_str!("data/ip-fragments.txt").lines().skip(1) {
        let mut fields = line.split_whitespace();
        let v = fields.next().unwrap();
        let proto = fields.next().unwrap().parse::<u8>().unwrap();
        let mtu = fields.next().unwrap().parse().unwrap();
        let original = hex(fields.next().unwrap());
        let packets: Vec<_> = fields.map(hex).collect();
        assert_eq!(parse(&original).source().is_ipv4(), v == "4");
        assert_eq!(parse(&original).protocol().unwrap().value(), proto);
        assert_eq!(split(&original, mtu), packets);

        for rotation in 0..packets.len() {
            let mut r = Reassembler::default();
            for i in 0..packets.len() {
                let p = parse(&packets[(i + rotation) % packets.len()]);
                let result = r.push(1, ZERO, p).unwrap();
                if i + 1 == packets.len() {
                    assert_eq!(result.as_ref(), Some(&original));
                    let view = parse(result.as_deref().unwrap());
                    assert!(!view.is_reassembled());
                    let marked = view.mark_reassembled();
                    assert!(marked.is_reassembled());
                    assert_eq!(marked.as_bytes(), original);
                    assert!(match marked {
                        IpPacket::V4(p) => p.is_reassembled(),
                        IpPacket::V6(p) => p.is_reassembled(),
                    });
                } else {
                    assert_eq!(result, None);
                    let usage = r.usage();
                    assert_eq!(r.push(1, ZERO, p).unwrap(), None);
                    assert_eq!(usage, r.usage());
                }
            }
            assert_eq!(r.usage(), Usage::default());
            assert!(r.deadline().is_none());
        }
    }
}

fn v4(at: u16, more: bool, len: usize) -> Vec<u8> {
    let mut bytes = vec![0; 20 + len];
    Ipv4Header::new(
        [192, 0, 2, 1].into(),
        [192, 0, 2, 2].into(),
        IpProtocol::UDP,
    )
    .try_with_fragment(at, more)
    .unwrap()
    .encode(&[], &vec![42; len], &mut bytes)
    .unwrap();
    bytes
}

#[test]
fn expiry_is_fixed_and_scoped() {
    let mut r = Reassembler::default();
    let first = v4(0, true, 16);
    let last = v4(16, false, 9);
    r.push(1, ZERO, parse(&first)).unwrap();
    r.push(2, Duration::from_secs(2), parse(&last)).unwrap();
    r.push(1, Duration::from_secs(59), parse(&first)).unwrap();
    assert!(r.expire_one(Duration::from_secs(59)).is_none());
    let event = r.expire_one(Duration::from_secs(60)).unwrap();
    assert_eq!(event.scope, 1);
    let invoking = parse(event.first.as_ref().unwrap());

    let mut out = [0; 576];
    let len = encode_icmp_error(
        invoking,
        invoking.destination(),
        IcmpErrorKind::ReassemblyTimeout,
        &mut out,
    )
    .unwrap()
    .unwrap();
    assert_eq!(&out[20..22], &[11, 1]);
    assert_eq!(parse(&out[..len]).protocol(), Some(IpProtocol::ICMP));
    assert!(
        r.expire_one(Duration::from_secs(62))
            .unwrap()
            .first
            .is_none()
    );
    assert_eq!(r.usage(), Usage::default());
}

#[test]
fn timeout_only_quotes_a_real_first_fragment() {
    let kind = IcmpErrorKind::ReassemblyTimeout;
    let mut out = [0; 1280];

    for (original, mtu) in [(v4(0, false, 64), 68), (v6(17, &[0; 64]), 96)] {
        let parts = split(&original, mtu);
        let first = parse(&parts[0]);
        let source = first.destination();

        for packet in [&original, &parts[1]] {
            assert_eq!(
                encode_icmp_error(parse(packet), source, kind, &mut out),
                Ok(None)
            );
        }

        let n = encode_icmp_error(first, source, kind, &mut out)
            .unwrap()
            .unwrap();
        let body = parse(&out[..n]).upper_layer_payload().unwrap();
        assert_eq!(&body[8..], &parts[0]);
        if source.is_ipv4() {
            assert_eq!(IcmpErrorKind::from_icmpv4(body[0], body[1], 0), Some(kind));
        } else {
            assert_eq!(IcmpErrorKind::from_icmpv6(body[0], body[1], 0), Some(kind));

            let mut atomic = parts[0].clone();
            atomic[43] = 0;
            assert_eq!(
                encode_icmp_error(parse(&atomic), source, kind, &mut out),
                Ok(None)
            );
        }
    }
}

#[test]
fn overlap_and_length_conflicts_destroy_queue() {
    for (a, b) in [
        (v4(0, true, 16), v4(8, false, 8)),
        (v4(16, true, 8), v4(8, false, 8)),
        (v4(16, false, 8), v4(24, false, 8)),
        (v4(8, false, 8), v4(16, true, 8)),
        (v4(8, false, 8), v4(8, true, 8)),
        (v4(0, true, 8), {
            let mut p = v4(0, true, 8);
            p[20] = 0;
            p
        }),
    ] {
        let mut r = Reassembler::default();
        r.push(1, ZERO, parse(&a)).unwrap();
        assert!(matches!(
            r.push(1, ZERO, parse(&b)),
            Err(Error::Conflict | Error::Overlap)
        ));
        assert_eq!(r.usage(), Usage::default());
    }
}

#[test]
fn pressure_is_bounded_and_recoverable() {
    for limits in [
        Limits {
            bytes: 28,
            ..Default::default()
        },
        Limits {
            bytes_per_source: 28,
            ..Default::default()
        },
        Limits {
            fragments: 1,
            ..Default::default()
        },
        Limits {
            fragments_per_datagram: 1,
            ..Default::default()
        },
        Limits {
            datagrams: 1,
            ..Default::default()
        },
        Limits {
            datagrams_per_source: 1,
            ..Default::default()
        },
    ] {
        let mut r = Reassembler::new(limits);
        let b = v4(0, true, 8);
        r.push(1, ZERO, parse(&b)).unwrap();
        let before = r.usage();
        let result = if limits.fragments_per_datagram == 1 {
            r.push(1, ZERO, parse(&v4(8, false, 8)))
        } else {
            r.push(2, ZERO, parse(&b))
        };
        assert_eq!(result, Err(Error::Limit));
        assert_eq!(before, r.usage());
        assert!(r.expire_one(Duration::from_secs(60)).is_some());
        assert_eq!(r.usage(), Usage::default());
        r.push(2, Duration::from_secs(61), parse(&b)).unwrap();
    }
}

#[test]
fn completion_releases_a_full_cache_without_an_extra_slot() {
    for (original, mtu) in [(v4(0, false, 80), 60), (v6(17, &[42; 80]), 88)] {
        let parts = split(&original, mtu);
        assert_eq!(parts.len(), 2);

        for sets in [1, 2] {
            let bytes = sets * parts[0].len();
            let mut cache = Reassembler::new(Limits {
                datagrams: sets,
                datagrams_per_source: sets,
                bytes,
                bytes_per_source: bytes,
                fragments: sets,
                fragments_per_datagram: 2,
            });

            // Fill every storage budget. The second scope forces tree storage.
            for (scope, part) in parts.iter().take(sets).enumerate() {
                assert_eq!(cache.push(scope as u64, ZERO, parse(part)), Ok(None));
            }

            assert_eq!(cache.usage().bytes, bytes);
            for scope in 0..sets {
                let packet = parse(&parts[1 - scope]);
                assert_eq!(
                    cache.push(scope as u64, ZERO, packet).unwrap().as_ref(),
                    Some(&original)
                );
            }

            assert_eq!(cache.usage(), Usage::default());
            assert_eq!(cache.deadline(), None);
        }
    }
}

#[test]
fn duplicate_headers_and_ecn_policy_are_checked_before_completion() {
    let mut parts = split(&v6(17, &[42; 80]), 88);
    let mut cache = Reassembler::default();
    let first = parse(&parts[0]);
    assert_eq!(cache.push(1, ZERO, first), Ok(None));

    let mut changed = parts[0].clone();
    changed[7] -= 1;
    assert_eq!(cache.push(1, ZERO, parse(&changed)), Err(Error::Overlap));
    assert_eq!(cache.usage(), Usage::default());

    for marking in [1, 2, 3] {
        assert_eq!(cache.push(1, ZERO, parse(&parts[0])), Ok(None));
        set_traffic_class(&mut parts[1], marking).unwrap();
        assert_eq!(cache.push(1, ZERO, parse(&parts[1])), Err(Error::Conflict));
        assert_eq!(cache.usage(), Usage::default());
    }

    parts[0][40] = 253;
    assert_eq!(cache.push(1, ZERO, parse(&parts[1])), Ok(None));
    assert_eq!(
        cache.push(1, ZERO, parse(&parts[0])),
        Err(Error::Unsupported)
    );
    assert_eq!(cache.usage(), Usage::default());
}

#[test]
fn copied_options_df_and_ecn() {
    let mut buf = [0; 108];
    let mut h = Ipv4Header::new(
        [192, 0, 2, 1].into(),
        [192, 0, 2, 2].into(),
        IpProtocol::UDP,
    );
    h.traffic_class = 2;
    let options = [0x82, 4, 9, 8, 7, 4, 4, 0];
    h.encode(&options, &[7; 80], &mut buf).unwrap();

    let mut parts = split(&buf, 68);
    assert_eq!(&parts[1][20..28], &[0x82, 4, 9, 8, 1, 1, 1, 1]);
    set_traffic_class(&mut parts[1], 3).unwrap();

    let mut r = Reassembler::default();
    r.push(0, ZERO, parse(&parts[1])).unwrap();
    let bytes = r.push(0, ZERO, parse(&parts[0])).unwrap().unwrap();
    set_traffic_class(&mut buf, 3).unwrap();
    assert_eq!(bytes, buf);
    set_traffic_class(&mut parts[0], 0).unwrap();
    r.push(0, ZERO, parse(&parts[1])).unwrap();
    assert_eq!(r.push(0, ZERO, parse(&parts[0])), Err(Error::Conflict));
    h.dont_fragment = true;
    h.encode(&options, &[7; 80], &mut buf).unwrap();
    assert_eq!(
        Fragmenter::new(parse(&buf), 68, 0).unwrap_err(),
        Error::DontFragment
    );
    assert_eq!(split(&buf, 108), [buf.to_vec()]);
}

fn v6(next: u8, payload: &[u8]) -> Vec<u8> {
    let mut bytes = vec![0; 40 + payload.len()];
    Ipv6Header::new(
        "2001:db8::1".parse().unwrap(),
        "2001:db8::2".parse().unwrap(),
        IpProtocol::new(next),
    )
    .encode(payload, &mut bytes)
    .unwrap();
    bytes
}

#[test]
fn extension_placement_atomic_and_first_header() {
    let mut chain = [0; 112];
    chain[0] = 60;
    chain[8] = 43;
    chain[16] = 60;
    chain[24] = 6;
    chain[44] = 0x60;
    let bytes = v6(0, &chain);
    assert_eq!(
        Fragmenter::new(parse(&bytes), 96, 0).unwrap_err(),
        Error::MtuTooSmall
    );

    let mut parts = split(&bytes, 104);
    assert_eq!(parts[0][56], 44);
    assert_eq!(parts[0][64], 60);
    assert_eq!(parts[0][72], 6);

    let mut r = Reassembler::default();

    let mut d = Dispatcher::default();
    let last = parts.pop().unwrap();
    assert!(r.push(0, ZERO, parse(&last)).unwrap().is_none());

    let mut atomic = parts[0].clone();
    atomic[67] = 0;
    let before = r.usage();
    assert_eq!(
        r.dispatch(0, ZERO, &mut d, &atomic, |_, _| Some(true)),
        Ok(Some(true))
    );
    assert_eq!(before, r.usage());
    for part in parts.iter().skip(1) {
        r.push(0, ZERO, parse(part)).unwrap();
    }
    assert_eq!(r.push(0, ZERO, parse(&parts[0])).unwrap(), Some(bytes));
    parts[0][92] = 0xf0;
    assert_eq!(
        r.push(0, ZERO, parse(&parts[0])),
        Err(Error::IncompleteHeader)
    );
}

#[test]
fn maximum_lengths_and_unaligned_mtu() {
    for bytes in [v4(0, false, 65515), v6(17, &vec![0; 65535])] {
        for mtu in [1280, 1499, 1500, 1503, 65534] {
            let mut r = Reassembler::default();
            let mut result = None;
            for part in split(&bytes, mtu).iter().rev() {
                assert!(result.is_none());
                result = r.push(0, ZERO, parse(part)).unwrap();
            }
            assert_eq!(result.as_ref(), Some(&bytes));
        }
    }
}

#[test]
fn ipv6_keys_overlap_and_privacy_quota() {
    let original = v6(17, &[42; 96]);
    let parts = split(&original, 96);

    let mut r = Reassembler::new(Limits {
        datagrams_per_source: 1,
        ..Default::default()
    });
    r.push(0, ZERO, parse(&parts[0])).unwrap();
    let mut other = parts[0].clone();
    other[23] ^= 1;
    assert_eq!(r.push(0, ZERO, parse(&other)), Err(Error::Limit));

    // Next Header in a non-initial fragment is ignored (RFC 8200 §4.5).
    let mut tail = parts[1].clone();
    tail[40] = 6;
    assert_eq!(r.push(0, ZERO, parse(&tail)).unwrap(), Some(original));
    r.push(0, ZERO, parse(&parts[0])).unwrap();
    tail[43] = 40;
    assert_eq!(r.push(0, ZERO, parse(&tail)), Err(Error::Overlap));
    assert_eq!(r.usage(), Usage::default());
    let mut changed = parts[0].clone();
    changed[40] = 58;
    r.push(0, ZERO, parse(&parts[0])).unwrap();
    assert_eq!(r.push(0, ZERO, parse(&changed)), Err(Error::Overlap));
    assert_eq!(r.usage(), Usage::default());
}

#[test]
fn sparse_offsets_and_protocol_isolation() {
    let mut r = Reassembler::default();
    let tail = v4(65512, false, 3);
    r.push(0, ZERO, parse(&tail)).unwrap();
    assert_eq!(r.usage().bytes, 23);
    let mut tcp = tail.clone();
    tcp[9] = 6;
    tcp[10..12].fill(0);
    let sum = internet_checksum(&tcp[..20]);
    tcp[10..12].copy_from_slice(&sum.to_be_bytes());
    r.push(0, ZERO, parse(&tcp)).unwrap();
    assert_eq!(r.usage().datagrams, 2);

    // The true first header makes the apparent maximum offset too large.
    let mut bytes = [0; 32];
    Ipv4Header::new(
        [192, 0, 2, 1].into(),
        [192, 0, 2, 2].into(),
        IpProtocol::UDP,
    )
    .try_with_fragment(0, true)
    .unwrap()
    .encode(&[1, 1, 1, 1], &[0; 8], &mut bytes)
    .unwrap();
    assert_eq!(r.push(0, ZERO, parse(&bytes)), Err(Error::Conflict));
    assert_eq!(r.usage().datagrams, 1);
    assert_eq!(r.usage().bytes, 23);
}

#[test]
fn incomplete_chain_can_report_parameter_problem() {
    let mut p = split(&v6(17, &[0; 64]), 80).remove(0);
    p[40] = 6;
    p[60] = 0xf0;

    let mut r = Reassembler::default();
    let first = parse(&p);
    assert_eq!(r.push(0, ZERO, first), Err(Error::IncompleteHeader));

    let mut out = [0; 1280];
    let kind = IcmpErrorKind::IncompleteHeaderChain;
    let n = encode_icmp_error(first, first.destination(), kind, &mut out)
        .unwrap()
        .unwrap();
    assert_eq!(&out[40..42], &[4, 3]);
    assert_eq!(&out[44..48], &[0; 4]);
    assert_eq!(IcmpErrorKind::from_icmpv6(4, 3, 0), Some(kind));
    assert_eq!(parse(&out[..n]).protocol(), Some(IpProtocol::ICMPV6));
    let source = first.destination();
    p[24] = 0xff;
    assert!(
        encode_icmp_error(parse(&p), source, kind, &mut out)
            .unwrap()
            .is_none()
    );
}

#[test]
fn interleaved_scopes_preserve_deadlines_and_release_charges() {
    let limits = Limits {
        datagrams: 2,
        datagrams_per_source: 2,
        bytes: 84,
        bytes_per_source: 84,
        fragments: 3,
        ..Default::default()
    };

    let mut cache = Reassembler::new(limits);
    let first = v4(0, true, 8);
    let tail = v4(8, false, 8);
    let original = v4(0, false, 16);

    for round in 0..3 {
        let now = Duration::from_secs(100 * round);
        let later = now + Duration::from_secs(3);

        // A second scope using the same IP tuple must retain its own timer.
        assert_eq!(cache.push(1, now, parse(&first)), Ok(None));
        assert_eq!(cache.push(2, later, parse(&tail)), Ok(None));
        assert_eq!(cache.deadline(), Some(now + Duration::from_secs(60)));
        assert_eq!(
            cache.usage(),
            Usage {
                datagrams: 2,
                fragments: 2,
                bytes: 56
            }
        );
        assert_eq!(cache.push(3, later, parse(&first)), Err(Error::Limit));

        assert_eq!(
            cache.push(1, later, parse(&tail)).unwrap().as_ref(),
            Some(&original)
        );
        assert_eq!(
            cache.usage(),
            Usage {
                datagrams: 1,
                fragments: 1,
                bytes: 28
            }
        );
        assert_eq!(cache.deadline(), Some(later + Duration::from_secs(60)));

        assert_eq!(
            cache.push(2, later, parse(&first)).unwrap().as_ref(),
            Some(&original)
        );
        assert_eq!(cache.usage(), Usage::default());
        assert_eq!(cache.deadline(), None);
    }
}

#[test]
fn promotion_preserves_each_wire_image_and_charge() {
    // One set exceeds the small index. The other crosses the byte threshold
    // with repeated Hop-by-Hop options, well before reaching 128 fragments.
    let mut payload = vec![0; 2048 + 40 * 16];
    payload[0] = 17;
    payload[1] = 255;

    for (mut original, mtu) in [(v4(0, false, 8 * 137), 28), (v6(0, &payload), 2112)] {
        for (i, b) in original.iter_mut().rev().take(640).enumerate() {
            *b = (i % 251) as u8;
        }

        let packets = split(&original, mtu);
        let bytes = packets.iter().map(Vec::len).sum();
        let mut cache = Reassembler::new(Limits {
            bytes,
            bytes_per_source: bytes,
            fragments: packets.len(),
            fragments_per_datagram: packets.len(),
            ..Default::default()
        });

        let mut order: Vec<_> = (0..packets.len()).collect();
        order.sort_by_key(|i| (i * 37) % packets.len());

        let mut used = Usage::default();
        for &i in &order[..order.len() - 1] {
            let part = parse(&packets[i]);
            assert_eq!(cache.push(9, ZERO, part), Ok(None));
            used.datagrams = 1;
            used.bytes += packets[i].len();
            used.fragments += 1;
            assert_eq!(cache.usage(), used);
        }

        // Even fragments stored before conversion must compare byte-for-byte.
        for &i in &order[..order.len() - 1] {
            assert_eq!(cache.push(9, ZERO, parse(&packets[i])), Ok(None));
        }

        assert_eq!(cache.usage(), used);
        let last = parse(&packets[order[order.len() - 1]]);
        assert_eq!(cache.push(9, ZERO, last), Ok(Some(original)));
        assert_eq!(cache.usage(), Usage::default());
        assert_eq!(cache.deadline(), None);
    }
}

#[test]
fn interleaving_after_reuse_preserves_gaps_and_overlap_policy() {
    let mut cache = Reassembler::default();
    let packets = split(&v6(17, &[33; 8192]), 1500);
    for p in &packets {
        cache.push(1, ZERO, parse(p)).unwrap();
    }

    let original = v6(17, &[55; 240]);
    let packets = split(&original, 96);
    for i in [3, 0, 4, 1] {
        assert_eq!(cache.push(1, ZERO, parse(&packets[i])), Ok(None));
    }

    let first = parse(&packets[0]);
    assert_eq!(cache.push(2, ZERO, first), Ok(None));
    assert_eq!(cache.push(1, ZERO, first), Ok(None));
    let mut changed = packets[3].clone();
    changed[48] ^= 1;
    assert_eq!(cache.push(1, ZERO, parse(&changed)), Err(Error::Overlap));
    assert_eq!(
        cache.usage(),
        Usage {
            datagrams: 1,
            bytes: packets[0].len(),
            fragments: 1
        }
    );

    for i in [1, 3, 4] {
        assert_eq!(cache.push(2, ZERO, parse(&packets[i])), Ok(None));
    }

    assert_eq!(cache.push(2, ZERO, parse(&packets[2])), Ok(Some(original)));
    assert_eq!(cache.usage(), Usage::default());
}

#[test]
fn every_six_fragment_order_preserves_gaps_and_duplicates() {
    let payload: Vec<_> = (0..257).map(|i| (i % 251) as u8).collect();
    let original = v6(17, &payload);
    let packets = split(&original, 96);
    assert_eq!(packets.len(), 6);
    let mut cache = Reassembler::default();

    // Enumerate each permutation by selecting from the unvisited suffix.
    for mut rank in 0..720 {
        let mut order = [0, 1, 2, 3, 4, 5];
        for i in 0..6 {
            let remaining = 6 - i;
            order.swap(i, i + rank % remaining);
            rank /= remaining;

            let packet = parse(&packets[order[i]]);
            let result = cache.push(1, ZERO, packet).unwrap();
            if remaining == 1 {
                assert_eq!(result.as_ref(), Some(&original));
            } else {
                assert_eq!(result, None);
                assert_eq!(cache.push(1, ZERO, packet), Ok(None));
                assert_eq!(cache.usage().fragments, i + 1);
            }
        }

        assert_eq!(cache.usage(), Usage::default());
    }
}
