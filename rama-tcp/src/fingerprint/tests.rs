use super::*;
use crate::userspace::{
    Direction, Layout, Role,
    capture::{self, CaptureError},
    fixtures::{SYN4, SYN6},
    wire::{Flags, Header, Segment},
};
use rama_core::extensions::{Extensions, Ingress, NoExtensionsTransfer};
use rama_net::ip::{IpPacket, IpProtocol, Ipv4Header};
use serde_json::to_value;

fn sample() -> Observation {
    capture::syn(&SYN4, Role::Passive).unwrap()
}

#[test]
fn pinned_p0f_raw_signatures() {
    // Offline 3.09b raw_sig, empty database. Repeated SYNs are suppressed
    // by its flow tracker. Extraction from either image must be identical.
    for (i, line) in include_str!("vectors.txt").lines().enumerate() {
        let mut fields = line.split_ascii_whitespace();
        let server = fields.next().unwrap() == "server";
        let bytes = rama_utils::hex::decode::<Vec<u8>>(fields.next().unwrap()).unwrap();
        let expected = fields.next().unwrap();
        match i {
            0 | 1 => assert_eq!(bytes, SYN4),
            3 | 4 => assert_eq!(bytes, SYN6),
            _ => {}
        }
        let result = capture::syn(&bytes, if server { Role::Active } else { Role::Passive });
        if expected.ends_with(":df,bad:0") && expected.contains(":mss:") {
            // Wrong MSS length. Never weaken the checked transport parser.
            assert_eq!(result, Err(CaptureError::Invalid));
            continue;
        }
        let obs = result.unwrap();
        assert_eq!(
            P0f::compute_from_observation(&obs).unwrap().to_string(),
            expected,
            "vector {i}"
        );
    }
}

#[test]
fn identity_boundaries_and_collision() {
    let mut obs = sample();
    let native = |o: &Observation| TcpFingerprint::compute_from_observation(o).unwrap();
    let key = native(&obs);
    obs.source.set_port(1);
    obs.destination = "203.0.113.1:99".parse().unwrap();
    obs.header.seq = 0;
    obs.header.source = 1;
    obs.header.destination = 99;
    obs.ipv4.as_mut().unwrap().identification = 0;
    obs.payload_len = 8;
    obs.direction = Direction::Outbound;
    let mut bytes = obs.options.bytes().to_vec();
    bytes[8..12].fill(0);
    obs.options = Layout::new(Flags::SYN, &bytes).unwrap();
    assert_eq!(native(&obs), key);
    let original = sample();
    let mut changed = original;
    changed.traffic_class = 0x20;
    assert_eq!(native(&changed), key);
    assert_eq!(
        P0f::compute_from_observation(&original),
        P0f::compute_from_observation(&changed)
    );
    assert_ne!(original.traffic_class, changed.traffic_class);
    for mutate in [
        (|o: &mut Observation| o.header.window += 1) as fn(&mut Observation),
        |o| o.header.flags |= Flags::ECE,
        |o| o.header.reserved = 1,
        |o| o.header.ack = 1,
        |o| o.ipv4.as_mut().unwrap().dont_fragment = false,
        |o| o.options = Layout::EMPTY,
        |o| o.header.flags |= Flags::ACK,
    ] {
        let mut changed = sample();
        mutate(&mut changed);
        assert_ne!(native(&changed), key);
    }
    for i in [3, 19] {
        let mut changed = sample();
        bytes[i] ^= 1;
        changed.options = Layout::new(Flags::SYN, &bytes).unwrap();
        assert_ne!(native(&changed), key);
        bytes[i] ^= 1;
    }
    let mut reordered = sample();
    bytes.rotate_right(4);
    reordered.options = Layout::new(Flags::SYN, &bytes).unwrap();
    assert_ne!(native(&reordered), key);
}

fn opening_bytes(role: Role, mss: u16, window: u16, options: &[u8]) -> Vec<u8> {
    let client = [192, 0, 2, 2].into();
    let server = [192, 0, 2, 1].into();
    let (src, dst, source, destination, flags, ack) = match role {
        Role::Passive => (client, server, 40000, 7000, Flags::SYN, 0),
        Role::Active => (server, client, 7000, 40000, Flags::SYN | Flags::ACK, 12346),
    };
    let mut ip = Ipv4Header::new(src, dst, IpProtocol::TCP);
    ip.dont_fragment = true;
    let [hi, lo] = mss.to_be_bytes();
    let segment = Segment {
        header: Header {
            source,
            destination,
            flags,
            ack,
            window,
            seq: 12345,
            ..Header::default()
        },
        options: &[2, 4, hi, lo],
        payload: &[],
    };
    let mut tcp = [0; 24];
    segment.encode(src.into(), dst.into(), &mut tcp).unwrap();
    let mut bytes = [0; 64];
    let len = ip.encode(options, &tcp, &mut bytes).unwrap();
    bytes[..len].to_vec()
}

fn opening_packet(role: Role, mss: u16, window: u16, options: &[u8]) -> Observation {
    capture::syn(&opening_bytes(role, mss, window, options), role).unwrap()
}

#[test]
fn tcp1_excludes_ip_options() {
    let a = opening_packet(Role::Passive, 1460, 64240, &[]);
    let b = opening_packet(Role::Passive, 1460, 64240, &[1, 1, 1, 0]);
    assert_eq!(b.ip_options_or_extensions(), &[1, 1, 1, 0]);
    assert_eq!(
        TcpFingerprint::compute_from_observation(&a).unwrap(),
        TcpFingerprint::compute_from_observation(&b).unwrap()
    );
    assert_ne!(
        P0f::compute_from_observation(&a).unwrap(),
        P0f::compute_from_observation(&b).unwrap()
    );
}

#[test]
fn peer_mss_from_a_detached_syn() {
    let response = opening_packet(Role::Active, 1460, 2468, &[]);
    let peer = opening_packet(Role::Passive, 1234, 64240, &[]);
    assert_eq!(
        P0f::compute_from_observation(&response),
        Err(FingerprintError::MissingClientSyn)
    );
    let paired = P0f::compute_from_observations(&response, &peer).unwrap();
    assert!(paired.to_string().contains(":mss*2,"));
    assert_eq!(
        P0f::compute_from_observations(&response, &response),
        Err(FingerprintError::Invalid)
    );
}

#[test]
fn peer_validation_is_independent_of_the_server_window() {
    let v6 = capture::syn(&SYN6, Role::Passive).unwrap();
    let bytes = opening_bytes(Role::Passive, 1234, 64240, &[]);
    let ip = IpPacket::parse(&bytes).unwrap().mark_reassembled();
    let reassembled = Observation::from_packet(ip, Role::Passive).unwrap();
    let response = opening_packet(Role::Active, 1000, 2468, &[]);
    let key = P0f::compute_from_observations(&response, &reassembled).unwrap();
    assert!(key.to_string().contains(":mss*2,"));
    for window in [2000, 2468] {
        let response = opening_packet(Role::Active, 1000, window, &[]);
        for invalid in [&response, &v6] {
            assert_eq!(
                P0f::compute_from_observations(&response, invalid),
                Err(FingerprintError::Invalid)
            );
        }
    }
}

#[test]
fn raw_values_and_reference_limits() {
    let mut invalid = sample();
    invalid.ip_options_len = usize::MAX;
    assert_eq!(
        TcpFingerprint::compute_from_observation(&invalid),
        Err(FingerprintError::Invalid)
    );
    assert_eq!(
        P0f::compute_from_observation(&invalid),
        Err(FingerprintError::Invalid)
    );
    let mut ipv6 = capture::syn(&SYN6, Role::Passive).unwrap();
    ipv6.ip_options_len = 8;
    TcpFingerprint::compute_from_observation(&ipv6).unwrap();
    assert_eq!(
        P0f::compute_from_observation(&ipv6),
        Err(FingerprintError::Unsupported)
    );

    let mut duplicate = SYN4;
    duplicate[40..].copy_from_slice(&[
        2, 4, 5, 180, 2, 4, 0, 0, 3, 3, 15, 3, 3, 0, 1, 1, 1, 1, 1, 1,
    ]);
    let saved = capture::inspect_syn(&duplicate).unwrap();
    let native = TcpFingerprint::compute_from_observation(&saved.observation).unwrap();
    assert!(native.to_string().contains(":2.4=1460,2.4=0,3.3=15,3.3=0,"));
    let key = |o: &Observation| P0f::compute_from_observation(o).unwrap().to_string();
    let signature = key(&saved.observation);
    assert!(signature.contains(":0:64240,0:mss,mss,ws,ws,"));
    assert!(signature.contains("exws"));
    let mut o = sample();
    o.options = Layout::new(Flags::SYN, &[2, 4, 5, 51]).unwrap();
    assert!(key(&o).contains(":1331:"));
    o.header.flags |= Flags::ACK;
    assert!(key(&o).contains(":*:"));
    o.options = Layout::new(Flags::SYN, &[1; 24]).unwrap();
    assert!(!key(&o).contains("bad"));
    o.options = Layout::new(Flags::SYN, &[1; 40]).unwrap();
    assert!(key(&o).contains("bad"));
    let mut tail = [1; 28];
    tail[24..].copy_from_slice(&[2, 4, 5, 180]);
    let mut late_mss = o;
    late_mss.options = Layout::new(Flags::SYN, &tail).unwrap();
    let late = TcpFingerprint::compute_from_observation(&late_mss).unwrap();
    assert_eq!(late.options().last().unwrap().value, Some(1460));
    assert!(key(&late_mss).contains(":0:64240,0:"));
    assert_eq!(
        TcpFingerprint::compute_from_observation(&o)
            .unwrap()
            .options()
            .count(),
        40
    );
    assert_eq!(
        Ja4TS::compute_from_observation(&o).unwrap().to_string(),
        format!("64240_{}1_00_00", "1-".repeat(39))
    );
}

#[test]
fn quirk_order_and_ttl_edges() {
    let mut o = sample();
    for (ttl, suffix) in [
        (0, "32"),
        (32, "0"),
        (33, "31"),
        (64, "0"),
        (65, "?"),
        (92, "?"),
        (93, "35"),
        (128, "0"),
        (129, "?"),
        (255, "0"),
    ] {
        o.hop_limit = ttl;
        let s = P0f::compute_from_observation(&o).unwrap().to_string();
        assert!(s.starts_with(&format!("4:{ttl}+{suffix}:")));
    }
    for (class, flags, reserved) in [
        (1, Flags::SYN, 0),
        (0, Flags::SYN | Flags::ECE, 0),
        (0, Flags::SYN | Flags::CWR, 0),
        (0, Flags::SYN, 1),
    ] {
        o.traffic_class = class;
        o.header.flags = flags;
        o.header.reserved = reserved;
        assert!(
            P0f::compute_from_observation(&o)
                .unwrap()
                .to_string()
                .ends_with(":df,id+,ecn:0")
        );
    }
    o.ipv4 = Some(crate::userspace::Ipv4Evidence {
        identification: 0,
        dont_fragment: false,
    });
    o.header.seq = 0;
    o.header.urgent = 1;
    o.header.flags |= Flags::ACK | Flags::PSH;
    o.payload_len = 2;
    assert!(
        P0f::compute_from_observation(&o)
            .unwrap()
            .to_string()
            .ends_with(":id-,ecn,seq-,ack-,uptr+,pushf+:+")
    );
    o.header.flags |= Flags::URG;
    assert!(
        P0f::compute_from_observation(&o)
            .unwrap()
            .to_string()
            .ends_with(":id-,ecn,seq-,ack-,urgf+,pushf+:+")
    );
}

#[test]
fn reassembly_precludes_a_wire_signature() {
    let packet = IpPacket::parse(&SYN4).unwrap().mark_reassembled();
    let mut o = Observation::from_packet(packet, Role::Passive).unwrap();
    assert!(o.is_reassembled());
    for (flags, expected) in [
        (Flags::SYN, FingerprintError::Reassembled),
        (Flags::SYN | Flags::ACK, FingerprintError::Reassembled),
        (Flags::ACK, FingerprintError::Invalid),
    ] {
        o.header.flags = flags;
        assert_eq!(TcpFingerprint::compute_from_observation(&o), Err(expected));
        assert_eq!(P0f::compute_from_observation(&o), Err(expected));
        assert_eq!(Ja4T::compute_from_observation(&o), Err(expected));
        assert_eq!(Ja4TS::compute_from_observation(&o), Err(expected));
    }
}

#[test]
fn ja4t_and_ja4ts_match_zeek() {
    // FoxIO 97a6b51, latest.pcapng frames 7–8 and ipv6.pcapng frames 1–2.
    // Reconstruct just the relevant fields, with synthetic clock values.
    for (fixture, window, syn, syn_ack, client, server) in [
        (
            &SYN4[..],
            (64240, 26883),
            &[2, 4, 5, 180, 1, 3, 3, 8, 1, 1, 4, 2][..],
            [2, 4, 5, 180, 1, 1, 4, 2, 1, 3, 3, 8],
            "64240_2-1-3-1-1-4_1460_8",
            "26883_2-1-1-4-1-3_1460_8",
        ),
        (
            &SYN6[..],
            (65535, 65535),
            &[
                2, 4, 5, 66, 1, 3, 3, 6, 1, 1, 8, 10, 0, 0, 0, 1, 0, 0, 0, 0, 4, 2, 0, 0,
            ][..],
            [2, 4, 5, 66, 1, 1, 4, 2, 1, 3, 3, 10],
            "65535_2-1-3-1-1-8-4_1346_6",
            "65535_2-1-1-4-1-3_1346_10",
        ),
    ] {
        let mut o = capture::syn(fixture, Role::Passive).unwrap();
        o.header.window = window.0;
        o.options = Layout::new(o.header.flags, syn).unwrap();
        assert_eq!(
            Ja4T::compute_from_observation(&o).unwrap().to_string(),
            client
        );
        assert_eq!(
            Ja4TS::compute_from_observation(&o),
            Err(FingerprintError::NotApplicable)
        );

        o.direction = Direction::Outbound;
        o.header.flags |= Flags::ACK;
        o.header.ack = 1;
        o.header.window = window.1;
        o.options = Layout::new(o.header.flags, &syn_ack).unwrap();
        let key = Ja4TS::compute_from_observation(&o).unwrap();
        assert_eq!(key.to_string(), server);
        assert_eq!(to_value(&key).unwrap(), server);
        assert_eq!(
            Ja4T::compute_from_observation(&o),
            Err(FingerprintError::NotApplicable)
        );
    }
}

#[test]
fn ja4t_wire_values_and_retries() {
    // Independent hand calculations for the checked TCP vectors.
    let expected = [
        "64240_2-4-8-1-3_1460_10",
        "64240_2-4-8-1-3_1460_10",
        "64240_2-4-8-1-3_1460_10",
        "64800_2-4-8-1-3_1440_10",
        "64800_2-4-8-1-3_1440_10",
        "64800_2-4-8-1-3_1440_10",
        "3000_00_00_00",
        "3000_2-2-30-3-1_1280_15",
        "3000_00_00_00",
        "3000_00_00_00",
        "3000_1-3_00_14",
        "3000_2-3-1_1460_7",
        "3000_2-1-3_1460_7",
        "",
        "3000_8-1-1_00_00",
        "3000_1-1-1-1-1-1-1-1-1-1-1-1-1-1-1-1-1-1-1-1-1-1-1-1-1-1-1-1_00_00",
        "3000_1-1-1-1-1-1-1-1-1-1-1-1-1-1-1-1-1-1-1-1-1-1-1-1_00_00",
    ];
    let vectors = include_str!("vectors.txt").lines();
    assert_eq!(vectors.clone().count(), expected.len());
    for (row, want) in vectors.zip(expected) {
        let mut fields = row.split_ascii_whitespace();
        let server = fields.next().unwrap() == "server";
        let bytes = rama_utils::hex::decode::<Vec<u8>>(fields.next().unwrap()).unwrap();
        let role = if server { Role::Active } else { Role::Passive };
        let o = capture::syn(&bytes, role);
        if want.is_empty() {
            assert_eq!(o, Err(CaptureError::Invalid));
        } else if server {
            assert_eq!(
                Ja4TS::compute_from_observation(&o.unwrap())
                    .unwrap()
                    .to_string(),
                want
            );
        } else {
            assert_eq!(
                Ja4T::compute_from_observation(&o.unwrap())
                    .unwrap()
                    .to_string(),
                want
            );
        }
    }

    let mut o = sample();
    o.options = Layout::new(Flags::SYN, &[2, 4, 0, 7, 3, 3, 0, 0]).unwrap();
    assert_eq!(
        Ja4T::compute_from_observation(&o).unwrap().to_string(),
        "64240_2-3_07_00"
    );
    o.header.window = 0;
    assert_eq!(
        Ja4T::compute_from_observation(&o),
        Err(FingerprintError::Unsupported)
    );
}

#[test]
fn saved_syn_algorithms_use_only_the_selected_connection() {
    let saved = capture::inspect_syn(&SYN4).unwrap();
    assert!(saved.checksum_verified);
    let connection = Extensions::new();
    connection.insert(saved);
    let request = connection.fork().fork();
    assert_eq!(
        to_value(TcpFingerprint::compute(&request).unwrap()).unwrap(),
        "tcp1:c:4df:002:64240:2.4=1460,4.2,8.10,1.1,3.3=10:00"
    );
    assert_eq!(
        to_value(Ja4T::compute(&request).unwrap()).unwrap(),
        "64240_2-4-8-1-3_1460_10"
    );
    assert_eq!(
        to_value(P0f::compute(&request).unwrap()).unwrap(),
        "4:64+0:0:1460:mss*44,10:mss,sok,ts,nop,ws:df,id+:0"
    );
    assert_eq!(
        Ja4TS::compute(&request),
        Err(FingerprintError::NotApplicable)
    );
    let inner = request.fork_connection(&NoExtensionsTransfer::new());
    let wrapped = Extensions::new();
    wrapped.insert(Ingress(request));
    for ext in [&inner, &wrapped] {
        assert_eq!(TcpFingerprint::compute(ext), Err(FingerprintError::Missing));
        assert_eq!(Ja4T::compute(ext), Err(FingerprintError::Missing));
        assert_eq!(Ja4TS::compute(ext), Err(FingerprintError::Missing));
        assert_eq!(P0f::compute(ext), Err(FingerprintError::Missing));
    }
}

#[test]
fn zeek_omits_padding_and_suppresses_zero_windows() {
    let mut syn = sample();
    syn.header.window = 65535;
    // The Wireshark form and FoxIO Apple mapping include two trailing zeros.
    syn.options = Layout::new(
        Flags::SYN,
        &[
            2, 4, 5, 180, 1, 3, 3, 6, 1, 1, 8, 10, 0, 0, 0, 1, 0, 0, 0, 0, 4, 2, 0, 0,
        ],
    )
    .unwrap();
    assert_eq!(
        Ja4T::compute_from_observation(&syn).unwrap().to_string(),
        "65535_2-1-3-1-1-8-4_1460_6"
    );
    let mut bytes = SYN4;
    bytes[40..].fill(0);
    bytes[41] = 7;
    let padded = capture::inspect_syn(&bytes).unwrap();
    assert_eq!(
        Ja4T::compute_from_observation(&padded.observation)
            .unwrap()
            .to_string(),
        "64240_00_00_00"
    );
    let first = TcpFingerprint::compute_from_observation(&padded.observation).unwrap();
    bytes[41] = 99;
    let other = capture::inspect_syn(&bytes).unwrap();
    assert_eq!(
        first,
        TcpFingerprint::compute_from_observation(&other.observation).unwrap()
    );
    bytes[41] = 0;
    let clean = capture::inspect_syn(&bytes).unwrap();
    assert_ne!(
        first,
        TcpFingerprint::compute_from_observation(&clean.observation).unwrap()
    );
    syn.header.window = 0;
    syn.header.flags.insert(Flags::ACK);
    assert_eq!(
        Ja4TS::compute_from_observation(&syn),
        Err(FingerprintError::Unsupported)
    );
}

#[test]
fn p0f_small_peer_mss_and_signed_multiplier() {
    // Paired SYN and SYN-ACK raw_sig values from p0f 3.09b.
    for (mss, window, expected) in [
        (4, 2468, "mss*617"),
        (1, 40001, "40001"),
        (12, 12347, "12347"),
        (5, 12348, "12348"),
    ] {
        let syn = opening_packet(Role::Passive, mss, 64240, &[]);
        let ack = opening_packet(Role::Active, 1000, window, &[]);
        let key = P0f::compute_from_observations(&ack, &syn).unwrap();
        assert_eq!(
            key.to_string(),
            format!("4:64+0:0:1000:{expected},0:mss:df:0")
        );
    }
}

#[test]
fn native_key_retains_framing_without_tokens_or_flow_labels() {
    let mut syn = capture::syn(&SYN6, Role::Passive).unwrap();
    syn.options = Layout::new(Flags::SYN, &[34, 6, 9, 8, 7, 6, 1, 0]).unwrap();
    let key = TcpFingerprint::compute_from_observation(&syn).unwrap();
    syn.flow_label = Some(if syn.flow_label == Some(0) { 1 } else { 0 });
    syn.options = Layout::new(Flags::SYN, &[34, 6, 0, 0, 0, 0, 1, 0]).unwrap();
    assert_eq!(key, TcpFingerprint::compute_from_observation(&syn).unwrap());
    assert_eq!(key.options().next().unwrap().value, None);
    assert!(!format!("{key:?}").contains("9, 8, 7, 6"));
    assert_eq!(to_value(&key).unwrap(), key.to_string());
}
