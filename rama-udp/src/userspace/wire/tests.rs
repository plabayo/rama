#![allow(
    clippy::assertions_on_result_states,
    reason = "negative vectors may fail at different layers"
)]

use super::*;

fn header(v6: bool) -> Header {
    let (a, b, ip) = if v6 {
        (
            "[2001:db8::1]:1234",
            "[2001:db8::2]:4321",
            IpFields::V6 { flow_label: 123 },
        )
    } else {
        (
            "192.0.2.1:1234",
            "198.51.100.2:4321",
            IpFields::V4 {
                dont_fragment: true,
                identification: 42,
            },
        )
    };
    Header {
        source: a.parse().unwrap(),
        destination: b.parse().unwrap(),
        ip,
        hop_limit: 42,
        traffic_class: 3,
    }
}

fn parse(bytes: &[u8]) -> Result<Datagram<'_>, Error> {
    Datagram::parse(IpPacket::parse(bytes)?, Checksum::Required, true)
}

#[test]
fn golden_checksums_and_lengths() {
    for (v6, empty, odd, zero) in [
        (false, 0xfdf3, 0x398b, 0xfdef_u16),
        (true, 0x8eb6, 0xca4d, 0x8eb2),
    ] {
        let header = header(v6);
        let offset = if v6 { 40 } else { 20 };
        let mut bytes = [0; 64];
        for (payload, expected) in [
            (&b""[..], empty),
            (b"abc", odd),
            (&zero.to_be_bytes(), 0xffff),
        ] {
            let n = header
                .encode(payload, &[], Checksum::Required, &mut bytes)
                .unwrap();
            let datagram = parse(&bytes[..n]).unwrap();
            assert_eq!(datagram.header, header);
            assert_eq!(datagram.payload, payload);
            assert_eq!(datagram.checksum, expected);
            assert_eq!(
                &bytes[offset..offset + 6],
                &[4, 210, 16, 225, 0, 8 + payload.len() as u8]
            );
            for i in 0..n {
                assert!(parse(&bytes[..i]).is_err());
            }
            bytes[offset] ^= 1;
            assert_eq!(parse(&bytes[..n]).unwrap_err(), Error::Checksum);
            for len in [0, 7, 100] {
                bytes[offset + 5] = len;
                assert_eq!(parse(&bytes[..n]).unwrap_err(), Error::Length);
            }
        }
        let max = if v6 { 65527 } else { 65507 };
        let mut out = vec![0; offset + 8 + max];
        let payload = vec![1; max];
        header
            .encode(&payload, &[], Checksum::Required, &mut out)
            .unwrap();
        assert_eq!(parse(&out).unwrap().payload, payload);
        assert!(
            header
                .encode(&payload, &[], Checksum::Required, &mut out[1..])
                .is_err()
        );
        out.resize(out.len() + 1, 0);
        assert!(
            header
                .encode(&vec![1; max + 1], &[], Checksum::Required, &mut out)
                .is_err()
        );
    }
}

#[test]
fn explicit_ipv4_omission_only() {
    for v6 in [false, true] {
        let mut bytes = [0; 48];
        let n = header(v6)
            .encode(&[], &[], Checksum::OmitIpv4, &mut bytes)
            .unwrap();
        assert_eq!(parse(&bytes[..n]).is_ok(), v6);
        bytes[n - 2..].fill(0);
        let ip = IpPacket::parse(&bytes[..n]).unwrap();
        assert_eq!(Datagram::parse(ip, Checksum::OmitIpv4, false).is_ok(), !v6);
        assert!(parse(&bytes[..n]).is_err());
    }
}

// Independent one's-complement sum, including odd trailing bytes.
fn reference(bytes: &[u8]) -> u16 {
    let sum: u32 = bytes
        .chunks(2)
        .map(|p| u32::from(p[0]) * 256 + u32::from(*p.get(1).unwrap_or(&0)))
        .sum();
    ((65535 - sum % 65535) % 65535) as u16
}

#[test]
fn surplus_is_separate_and_aligned() {
    for v6 in [false, true] {
        let mut bytes = [0; 80];
        for data in [&b""[..], b"abc"] {
            let n = header(v6)
                .encode(data, &[1, 0, 0], Checksum::Required, &mut bytes)
                .unwrap();
            let start = n - 5 - data.len() % 2;
            let d = parse(&bytes[..n]).unwrap();
            assert_eq!(d.payload, data);
            assert_eq!(d.options, Options::Present(&[1, 0]));
            assert_eq!(
                reference(&[&[0, (n - start) as u8][..], &bytes[n - 5..n]].concat()),
                0
            );
            for i in start..n {
                bytes[i] ^= 1;
                let d = parse(&bytes[..n]).unwrap();
                assert_eq!(d.payload, data);
                assert!(matches!(d.options, Options::Discarded(_)));
                bytes[i] ^= 1;
            }
        }
    }
}

#[test]
fn ordered_safe_and_invalid_options() {
    for body in [
        &[1, 33, 3, 7, 51, 2, 0][..],
        &[33, 1],
        &[33, 4],
        &[33, 255, 0, 4],
        &[0, 1],
        &[192, 2],
        &[2, 2],
        &[3, 2],
        &[1; 65],
    ] {
        let mut area = vec![0, (body.len() + 2) as u8];
        area.extend_from_slice(body);
        let ocs = reference(&area);
        area[..2].copy_from_slice(&ocs.to_be_bytes());
        let decoded = options::decode(&area, false, true);
        if body.len() == 7 {
            assert_eq!(decoded, Options::Present(body));
        } else {
            assert!(matches!(decoded, Options::Discarded(_)));
        }
        assert_eq!(options::decode(&area, false, false), Options::Disabled);
        assert!(options::size(body, false).is_err());
    }
}

#[test]
fn option_limits_and_future_safe_extensions() {
    fn area(body: &[u8]) -> Vec<u8> {
        let mut bytes = ((body.len() + 2) as u16).to_be_bytes().to_vec();
        bytes.extend_from_slice(body);
        let sum = reference(&bytes);
        bytes[..2].copy_from_slice(&sum.to_be_bytes());
        bytes
    }
    for body in [
        &[][..],
        &[2, 8, 0, 0, 0, 0, 0, 0, 127, 4, 0, 1, 0],
        &[4, 6, 0, 0, 0, 0, 0],
    ] {
        assert_eq!(
            options::decode(&area(body), false, true),
            Options::Present(body)
        );
    }
    for n in [255, 512, 513] {
        let mut body = vec![0; n];
        body[..4].copy_from_slice(&[42, 255, (n >> 8) as u8, n as u8]);
        let bytes = area(&body);
        let observed = options::decode(&bytes, false, true);
        if n > 512 {
            assert_eq!(observed, Options::Discarded(DiscardReason::Limit));
        } else {
            assert_eq!(observed, Options::Present(&body));
        }
    }
    assert_eq!(
        options::decode(&area(&[0; 600]), false, true),
        Options::Present(&[0])
    );
    assert_eq!(
        options::decode(&[0], false, true),
        Options::Discarded(DiscardReason::MissingOcs)
    );
    assert_eq!(
        options::decode(&[0, 0], false, true),
        Options::Discarded(DiscardReason::ZeroOcs)
    );
    for n in [64, 65] {
        let body = [33, 2].repeat(n);
        assert_eq!(
            matches!(
                options::decode(&area(&body), false, true),
                Options::Present(_)
            ),
            n == 64
        );
    }
    options::size(&[1, 1], false).unwrap_err();
    for v6 in [false, true] {
        let mut out = vec![0; 65580];
        header(v6)
            .encode(
                &vec![0; if v6 { 65527 } else { 65507 }],
                &[0],
                Checksum::Required,
                &mut out,
            )
            .unwrap_err();
        let n = header(v6)
            .encode(b"hello", &[0], Checksum::Required, &mut out)
            .unwrap();
        let d = Datagram::parse(
            IpPacket::parse(&out[..n]).unwrap(),
            Checksum::Required,
            false,
        )
        .unwrap();
        assert_eq!(d.options, Options::Disabled);
        assert_eq!(d.payload, b"hello");
    }
}

// Independent checksum, including the surplus length word in place of OCS.
fn surplus(tlvs: &[u8]) -> Vec<u8> {
    let mut bytes = ((tlvs.len() + 2) as u16).to_be_bytes().to_vec();
    bytes.extend_from_slice(tlvs);
    let sum = nonzero(reference(&bytes));
    bytes[..2].copy_from_slice(&sum.to_be_bytes());
    bytes
}

#[test]
fn apc_network_order_and_empty_checksum() {
    let payload = [0; 32];
    let golden = [2, 6, 0x8a, 0x91, 0x36, 0xaa, 0];
    assert_eq!(report(&golden, &payload).unwrap().apc_valid, Some(true));
    assert_eq!(
        report(&[2, 6, 0xaa, 0x36, 0x91, 0x8a, 0], &payload)
            .unwrap()
            .apc_valid,
        Some(false)
    );
    let mut out = [0; 100];
    let n = header(false)
        .encode(&payload, &golden, Checksum::Required, &mut out)
        .unwrap();
    assert_eq!(&out[n - 9..n], surplus(&golden));
    assert_eq!(
        decode_area(&[0, 0, 1, 0], 0, true, true),
        Options::Present(&[1, 0])
    );
    assert_eq!(
        decode_area(&[0, 0, 1, 0], 0, true, false),
        Options::Discarded(DiscardReason::ZeroOcs)
    );
}

#[test]
fn fragment_bounds_and_binary_content() {
    let data = [192, 255, 0, 1];
    let mut raw = vec![1, 3, 12, 0, 29, 0, 0, 0, 7, 0, 0, 0, 12, 2, 6, 0, 0, 0, 0];
    raw.extend_from_slice(&data);
    let area = surplus(&raw);
    let Options::Fragment(f) = decode_area(&area, 0, true, false) else {
        panic!("expected standalone FRAG")
    };
    assert!(f.standalone());
    assert_eq!(f.data, data);
    assert_eq!(f.report.apc_valid, None);
    assert_eq!(
        decode_area(&area, 2, true, false),
        Options::Discarded(DiscardReason::Fragment)
    );
    for (field, value) in [
        (2, 11),
        (3, 9),
        (3, 22),
        (3, 34),
        (9, 1),
        (9, 7),
        (9, 65535),
        (11, 7),
        (11, 13),
    ] {
        let mut bad = raw.clone();
        if field == 2 {
            bad[field] = value as u8;
        } else {
            bad[field..field + 2].copy_from_slice(&u16::to_be_bytes(value));
        }
        assert_eq!(
            decode_area(&surplus(&bad), 0, true, false),
            Options::Discarded(DiscardReason::Fragment)
        );
    }
    let mut duplicate = vec![3, 10, 0, 30, 0, 0, 0, 1, 0, 8];
    duplicate.extend_from_within(..);
    duplicate.push(42);
    assert_eq!(
        decode_area(&surplus(&duplicate), 0, true, false),
        Options::Discarded(DiscardReason::Fragment)
    );
    let mut padding = vec![3, 10, 0, 22, 0, 0, 0, 1, 0, 8, 0, 1, 42];
    assert!(matches!(
        decode_area(&surplus(&padding), 0, true, false),
        Options::Discarded(_)
    ));
    padding[11] = 0;
    assert!(matches!(
        decode_area(&surplus(&padding), 0, true, false),
        Options::Fragment(_)
    ));
    padding[0] = 192;
    assert_eq!(
        decode_area(&surplus(&padding), 0, true, false),
        Options::Discarded(DiscardReason::Unsafe)
    );
}

#[test]
fn fragment_ocs_negative_zero_and_terminal_format() {
    for rdos in [None, Some(10)] {
        let mut packet = [0; 80];
        let mut data = [0; 2];
        let encode = |data: &[u8], packet: &mut [u8]| {
            header(false)
                .encode_fragment(
                    Fragment {
                        id: 123,
                        offset: 8,
                        rdos,
                        data,
                        report: Report::default(),
                    },
                    &[],
                    packet,
                )
                .unwrap()
        };
        let n = encode(&data, &mut packet);
        data.copy_from_slice(&packet[28..30]);
        encode(&data, &mut packet);
        assert_eq!(&packet[28..30], &[255, 255]);
        assert_eq!(packet[31], if rdos.is_some() { 12 } else { 10 });
        let Options::Fragment(f) = parse(&packet[..n]).unwrap().options else {
            panic!("expected FRAG")
        };
        assert_eq!(f.rdos, rdos);
        assert_eq!(f.data, data);
    }
}

#[test]
fn visit_datagram_options_borrows_each_occurrence() {
    let bytes = [1, 30, 2, 30, 3, 99, 0, 0];
    let mut options = Vec::new();
    visit_options(&bytes, |option| options.push(option.bytes())).unwrap();
    assert_eq!(
        options,
        [&bytes[..1], &bytes[1..3], &bytes[3..6], &bytes[6..7]]
    );
    let mut extended = [0; MAX_OPTIONS_BYTES];
    extended[..4].copy_from_slice(&[30, 255, 2, 0]);
    let mut values = Vec::new();
    for area in [&bytes[..], &extended] {
        visit_options(area, |o| values.push((o.kind(), o.value()))).unwrap();
    }
    assert_eq!(
        values,
        [
            (1, &[][..]),
            (30, &[]),
            (30, &[99]),
            (0, &[]),
            (30, &extended[4..])
        ]
    );
    assert_eq!(visit_options(&[30, 1], |_| {}), Err(DiscardReason::Length));
    assert_eq!(
        visit_options(&[1; MAX_OPTIONS + 1], |_| {}),
        Err(DiscardReason::Limit)
    );
}
