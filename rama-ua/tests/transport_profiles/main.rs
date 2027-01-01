#![expect(
    clippy::unwrap_used,
    clippy::panic,
    reason = "invalid fixtures must fail the test"
)]

// The LinuxKit IPv4/IPv6 SYN and UDP packets are single observations.
// The near/far variants and the browser association are synthetic. Later
// packet assertions cover stack behaviour, not observed OS timing or layouts.
mod fixtures;
mod trace;

use rama_core::extensions::{Extensions, ExtensionsRef};
use rama_http::{HeaderMap, Method, Version};
#[cfg(feature = "embed-profiles")]
use rama_net::client::pool::ConnectionReuse;
use rama_net::{
    client::pool::PoolPartition,
    fingerprint::FingerprintError,
    ip::{
        IpFamily, TrafficClass,
        dispatch::Dispatcher,
        io::{PacketCapabilities, PacketReceiverExt, memory::linked_pair},
        profile::{Header, IpProfile, Path},
    },
    transport::{
        TransportProtocol as Protocol,
        replay::{Mode, Reason},
    },
};
use rama_tcp::{
    fingerprint::{Ja4T, TcpFingerprint},
    userspace::{
        Handshake, Layout, Policy as TcpPolicy, Role, Stack as TcpStack, capture,
        proto::{Connection, State},
    },
};
#[cfg(feature = "embed-profiles")]
use rama_ua::profile::{
    capture::{
        http2::{H2Capture, H2CaptureLimits, H2CapturedFrame, H2CapturedSetting},
        order::{OrderCaptureLimits, OrderNamespace, OrderedProtocolCapture},
    },
    format::compiled::{
        decode_compiled_profiles, encode_compiled_profiles, try_load_compiled_profiles,
    },
    replay::connection::{
        compiler::{
            ConnectionProfileBindings, ConnectionProfileCompiler, InstalledConnectionProfile,
        },
        transport::WithTransport,
    },
    selection::{
        capabilities::CapabilitySet,
        variants::{
            ProfileConnectionReuse, ProfileSelector, SelectionRequest, VariantPins, VersionOffer,
        },
    },
};
use rama_ua::{
    PlatformKind,
    profile::{
        analysis::profile::{AnalyzedProfile, ProfileAnalysisLimits, analyze_profile_evidence},
        capture::{
            CAPTURE_REVISION,
            completeness::ProfileCaptureCompleteness,
            headers::HeaderCapturePolicy,
            joint::{CaptureLevel, CapturedSlot, CapturedSlotKind, JointCapture},
            observation::ProfileCapture,
            transport::{Provenance, Sender, TransportCapture as Variant, TransportKey as Key},
        },
        evidence::{collector::ProfileEvidenceCollector, transaction::CaptureRunId},
        model::{
            identity::{ConnectionContext, ConnectionIpFamily, FlowKey, ProfileKey, Transport},
            ua::UserAgentProfile,
        },
        replay::{
            connection::transport::{Applied, ConnectError, TcpConnector, UdpConnector},
            request::ProfilePreservationDifference,
        },
        selection::{
            DrawKey, ProfileSeed,
            database::{
                UserAgentDatabase as Database,
                transport::{ComparedField, Error, Matches, Selection},
            },
        },
    },
};
use rama_udp::{
    DatagramError, DatagramSenderExt, DatagramSocket, SendDatagram,
    fingerprint::UdpFingerprint,
    userspace::{Policy as UdpPolicy, Stack as UdpStack, capture::Capture, profile::UdpProfile},
};
use rama_utils::octets::kib;
#[cfg(feature = "embed-profiles")]
use std::{collections::BTreeSet, fs, sync::Arc};
use std::{net::SocketAddr, time::Duration as Time};
use tokio::time::timeout;

fn key(family: IpFamily, protocol: Protocol) -> Key {
    Key {
        os: "Linux".into(),
        release: "7.0.14".into(),
        build: "linuxkit-arm64".into(),
        family,
        protocol,
        sender: Sender::Client,
        scenario: match protocol {
            Protocol::Tcp => "open",
            Protocol::Udp => "echo",
        }
        .into(),
        path_class: "veth".into(),
        provenance: Provenance::Fixture("linuxkit-veth".into()),
    }
}

fn rows() -> Vec<Variant> {
    let mut rows = vec![];
    for (family, syn, udp) in [
        (IpFamily::V4, &fixtures::SYN4[..], &fixtures::UDP4[..]),
        (IpFamily::V6, &fixtures::SYN6[..], &fixtures::UDP6[..]),
    ] {
        let o = capture::syn(syn, Role::Passive).unwrap();
        rows.push(Variant::tcp(key(family, Protocol::Tcp), "syn", &o, 0).unwrap());
        let Capture::Packet(d) = Capture::packet(udp, None).unwrap() else {
            panic!()
        };
        rows.push(Variant::udp(key(family, Protocol::Udp), "echo", &d, 0).unwrap());
        if family == IpFamily::V4 {
            for (name, hop) in [("near", 63), ("far", 61)] {
                let mut k = key(family, Protocol::Tcp);
                k.release = "test".into();
                k.build = "synthetic-1".into();
                k.provenance = Provenance::Synthetic;
                let mut observed = o;
                observed.hop_limit = hop;
                rows.push(Variant::tcp(k, name, &observed, 0).unwrap());
            }
        }
    }
    rows
}

fn analyze(rows: impl IntoIterator<Item = Variant>, browser: bool) -> AnalyzedProfile {
    analyze_joint(rows, browser, Version::HTTP_11, |_| vec![])
}

fn analyze_joint(
    rows: impl IntoIterator<Item = Variant>,
    browser: bool,
    version: Version,
    companion: impl Fn(&Variant) -> Vec<CapturedSlot>,
) -> AnalyzedProfile {
    let limits = ProfileAnalysisLimits::default();
    let mut profile = ProfileKey::new("Linux");
    if browser {
        profile.client = "Fixture".into();
        profile.platform = Some(PlatformKind::Linux);
        profile.user_agent = Some("Fixture/1.0 (Linux)".into());
    }
    let mut collector = ProfileEvidenceCollector::new(
        &profile,
        false,
        CaptureRunId::new(1, [0; 12]),
        [0; 32],
        1,
        limits,
    )
    .unwrap();
    let mut observe = |flow, connection, level, slots| {
        collector
            .observe(
                1,
                &ProfileCapture {
                    revision: CAPTURE_REVISION,
                    profile: profile.clone(),
                    flow,
                    connection,
                    joint: JointCapture {
                        level,
                        completeness: ProfileCaptureCompleteness::Complete,
                        slots,
                    },
                },
            )
            .unwrap()
    };
    for row in rows {
        for _ in 0..if row.name.as_ref() == "far" { 3 } else { 1 } {
            observe(
                None,
                ConnectionContext::default(),
                CaptureLevel::Connection,
                companion(&row)
                    .into_iter()
                    .chain([row.slot(kib(2)).unwrap()])
                    .collect(),
            );
        }
    }
    if browser {
        let mut headers = HeaderMap::new();
        headers.insert("user-agent", "Fixture/1.0 (Linux)".parse().unwrap());
        let policy = HeaderCapturePolicy::default();
        let value = policy
            .capture(
                ProfileCaptureCompleteness::Complete,
                version,
                &headers,
                None,
            )
            .unwrap()
            .canonical(&policy)
            .unwrap();
        let connection = ConnectionContext {
            transport: Some(if version == Version::HTTP_3 {
                Transport::Quic
            } else {
                Transport::Tcp
            }),
            ..Default::default()
        };
        observe(
            Some(FlowKey::Http {
                version,
                method: Method::GET,
                initiator: None,
                fetch: None,
                connection: connection.clone(),
            }),
            connection,
            CaptureLevel::Request,
            Box::new([CapturedSlot {
                kind: CapturedSlotKind::Headers,
                value,
            }]),
        );
    }
    analyze_profile_evidence(&collector.finish(), false, [0; 32], 1, 1, limits).unwrap()
}

fn build(rows: impl IntoIterator<Item = Variant>) -> Database {
    [UserAgentProfile::from_captured(analyze(rows, false))]
        .into_iter()
        .collect()
}

#[cfg(feature = "embed-profiles")]
fn fixture_set() -> Vec<u8> {
    let mut row = rows().remove(0);
    row.key.provenance = Provenance::Synthetic;
    encode_compiled_profiles(&[analyze(rows(), false), analyze([row], true)]).unwrap()
}

#[cfg(feature = "embed-profiles")]
#[test]
#[ignore = "explicit fixture regeneration"]
fn write_transport_fixtures() {
    fs::write("tests/transport_profiles/profiles.bin", fixture_set()).unwrap();
}

#[cfg(feature = "embed-profiles")]
#[test]
fn shared_compiled_set() {
    let mut bytes = fixture_set();
    assert_eq!(
        bytes.as_slice(),
        fs::read("tests/transport_profiles/profiles.bin").unwrap()
    );
    let db: Database = try_load_compiled_profiles(&bytes)
        .unwrap()
        .into_iter()
        .collect();
    db.select_transport(&key(IpFamily::V4, Protocol::Tcp), "syn")
        .unwrap();
    bytes[7] = 8;
    decode_compiled_profiles(&bytes).unwrap_err();
    bytes[7] = 255;
    decode_compiled_profiles(&bytes).unwrap_err();
    decode_compiled_profiles(&bytes[..12]).unwrap_err();
}

#[test]
fn transport_slot_bounds_and_identity() {
    let mut row = rows().remove(0);
    let value = row.canonical(kib(2)).unwrap();
    assert_eq!(row, Variant::from_canonical(&value, kib(2)).unwrap());
    row.canonical(value.bytes.len() - 1).unwrap_err();
    Variant::from_canonical(&value, value.bytes.len() - 1).unwrap_err();
    let invalid = ProfileCapture {
        revision: CAPTURE_REVISION,
        profile: ProfileKey::new("Linux"),
        flow: None,
        connection: ConnectionContext {
            ip_family: Some(ConnectionIpFamily::V6),
            ..Default::default()
        },
        joint: JointCapture {
            level: CaptureLevel::Connection,
            completeness: ProfileCaptureCompleteness::Complete,
            slots: Box::new([row.slot(kib(2)).unwrap()]),
        },
    };
    invalid.prepare(false, Default::default()).unwrap_err();
    let mut other = capture::syn(&fixtures::SYN4, Role::Passive).unwrap();
    other.header.seq = 42;
    other.header.source = 1234;
    other.ipv4.as_mut().unwrap().identification = 42;
    assert_eq!(
        value.bytes,
        Variant::tcp(row.key.clone(), "syn", &other, 0)
            .unwrap()
            .canonical(kib(2))
            .unwrap()
            .bytes
    );
    row.key.protocol = Protocol::Udp;
    row.canonical(kib(2)).unwrap_err();
    row.key.protocol = Protocol::Tcp;
    row.name = "a".repeat(97).into();
    row.canonical(kib(2)).unwrap_err();
}

#[test]
fn overflow_is_reported_for_the_affected_family() {
    let mut variants = rows();
    let mut extra = variants[0].clone();
    for hop in 1..=33 {
        extra.ip.hop_limit = hop;
        variants.push(extra.clone());
    }
    let db = build(variants);
    assert_eq!(
        db.select_transport(&key(IpFamily::V4, Protocol::Tcp), "syn")
            .unwrap_err(),
        Error::Limit
    );
    db.select_transport(&key(IpFamily::V6, Protocol::Tcp), "syn")
        .unwrap();
    let syn = capture::syn(&fixtures::SYN4, Role::Passive).unwrap();
    assert!(matches!(
        db.inspect_tcp(&syn),
        Matches::Insufficient(FingerprintError::Truncated)
    ));
}

#[test]
fn duplicate_name_only_blocks_the_ambiguous_lookup() {
    let mut variants = rows();
    let mut other = variants[0].clone();
    other.ip.hop_limit = 99;
    variants.push(other);
    let db = build(variants);
    assert_eq!(
        db.select_transport(&key(IpFamily::V4, Protocol::Tcp), "syn")
            .unwrap_err(),
        Error::Duplicate
    );
    db.select_transport(&key(IpFamily::V6, Protocol::Tcp), "syn")
        .unwrap();
    db.select_transport(&key(IpFamily::V4, Protocol::Udp), "echo")
        .unwrap();
}

#[test]
fn inspection_and_weighted_selection() {
    let db = build(rows());
    let mut obs = capture::syn(&fixtures::SYN4, Role::Passive).unwrap();
    obs.hop_limit = 63;
    let Matches::Candidates {
        candidates,
        ambiguous,
    } = db.inspect_tcp(&obs)
    else {
        panic!()
    };
    assert!(!ambiguous);
    assert_eq!(candidates.len(), 3);
    let exact = candidates
        .iter()
        .find(|c| c.conflicting.is_empty())
        .unwrap();
    assert_eq!(&*exact.variant.name, "near");
    let key = &exact.variant.key;
    let seed = ProfileSeed([1; 32]);
    let draws = |db: &Database| {
        (0..16)
            .map(|i| {
                db.draw_transport(key, seed, DrawKey([i; 32]))
                    .unwrap()
                    .variant()
                    .name
                    .clone()
            })
            .collect::<Vec<_>>()
    };
    let choices = draws(&db);
    assert_eq!(choices, draws(&build(rows().into_iter().rev())));

    assert!(choices.iter().any(|n| n.as_ref() == "far"));
    let mut missing = key.clone();
    missing.build = "another".into();
    assert_eq!(
        db.draw_transport(&missing, seed, DrawKey([0; 32]))
            .unwrap_err(),
        Error::Missing
    );
    obs.hop_limit = 59;
    assert!(matches!(db.inspect_tcp(&obs), Matches::Conflicting(_)));
    let Matches::Candidates {
        candidates,
        ambiguous: true,
    } = db.inspect_tcp_at(&obs, None)
    else {
        panic!()
    };
    assert!(
        candidates
            .iter()
            .all(|c| c.path_dependent.as_slice() == [ComparedField::HopLimit])
    );
    let Matches::Candidates {
        candidates,
        ambiguous: false,
    } = db.inspect_tcp_at(&obs, Some(4))
    else {
        panic!()
    };
    assert_eq!(
        &*candidates
            .iter()
            .find(|c| c.conflicting.is_empty())
            .unwrap()
            .variant
            .name,
        "near"
    );
    assert!(matches!(
        db.inspect_tcp_at(&obs, Some(255)),
        Matches::Conflicting(_)
    ));
    let Capture::Packet(udp) = Capture::packet(&fixtures::UDP4, None).unwrap() else {
        panic!()
    };
    assert!(matches!(
        db.inspect_udp(&udp, Sender::Client),
        Matches::Candidates {
            ambiguous: false,
            ..
        }
    ));
    let ext = Extensions::new();
    assert!(matches!(
        db.inspect_path(&ext, &udp, Sender::Client),
        Matches::Insufficient(_)
    ));
    ext.insert(Capture::Packet(udp.clone()));
    assert!(matches!(
        db.inspect_path(&ext, &udp, Sender::Client),
        Matches::Candidates { .. }
    ));
    let mut variants = rows();
    let mut second = variants[0].clone();
    second.name = "indistinguishable".into();
    variants.push(second);
    obs.hop_limit = 64;
    assert!(matches!(
        build(variants).inspect_tcp(&obs),
        Matches::Candidates {
            ambiguous: true,
            ..
        }
    ));
}

#[test]
fn override_precedes_path_and_does_not_mutate_shared_variant() {
    let db = build(rows());
    let selected = db
        .select_transport(&key(IpFamily::V4, Protocol::Tcp), "syn")
        .unwrap();
    let updated = selected
        .clone()
        .override_tcp(|p| p.syn.hop_limit = 55)
        .unwrap();
    let ext = Extensions::new();
    updated.clone().publish(&ext).unwrap();
    let partition = ext.get_ref::<PoolPartition>().unwrap().clone();
    updated.clone().publish(&ext).unwrap();
    assert_eq!(ext.get_ref::<PoolPartition>(), Some(&partition));
    assert_eq!(selected.clone().publish(&ext), Err(Error::Conflict));
    assert_eq!(Selection::of(&ext), Some(&updated));
    assert_ne!(selected, updated);
    assert_eq!(selected.variant(), updated.variant());
    assert_eq!(selected.tcp().unwrap().syn.hop_limit, 64);
    let path = Path {
        family: IpFamily::V4,
        mtu: 1400,
        endpoint: PacketCapabilities::new(1500, 1, 1),
    };
    updated
        .tcp()
        .unwrap()
        .prepare(path, Mode::Strict)
        .unwrap_err();
    let p = updated
        .tcp()
        .unwrap()
        .prepare(path, Mode::BestEffort)
        .unwrap();
    assert_eq!(p.policy().syn.hop_limit, 55);
    assert_eq!(p.policy().syn.options.offer().mss, Some(1360));
    assert_eq!(p.adjustments().len(), 3);
}

#[tokio::test]
async fn udp_builder_keeps_quic_limits_local_to_quic() {
    let (a, _b) = linked_pair(4.try_into().unwrap(), 1500.try_into().unwrap());
    let (stack, _driver) = UdpStack::new(a, UdpPolicy::default()).unwrap();
    let mut connector = UdpConnector::new(stack, ([192, 0, 2, 1], 0).into(), 1100);
    let ext = Extensions::new();
    build(rows())
        .select_transport(&key(IpFamily::V4, Protocol::Udp), "echo")
        .unwrap()
        .publish(&ext)
        .unwrap();
    assert!(matches!(
        connector.bind(&ext, Sender::Client),
        Err(ConnectError::Profile(Error::Policy(diff))) if diff.reason() == Reason::PathMtu
    ));
    connector.set_mode(Mode::BestEffort);
    assert!(matches!(
        connector.bind_quic(&ext, Sender::Client),
        Err(ConnectError::Profile(Error::Policy(diff))) if diff.field() == "mtu" && diff.reason() == Reason::PathMtu
    ));
    let (socket, _, applied) = connector.bind(&ext, Sender::Client).unwrap();
    assert_eq!(socket.capabilities().max_payload_ipv4, 1100 - 20 - 8);
    assert!(!applied.report.differences.is_empty());
}

#[tokio::test]
async fn quic_requires_df_without_changing_the_udp_selection() {
    let (a, mut wire) = linked_pair(4.try_into().unwrap(), 1500.try_into().unwrap());
    let (stack, driver) = UdpStack::new(a, UdpPolicy::default()).unwrap();
    let driver = tokio::spawn(driver.run());
    let connector = UdpConnector::new(stack, ([192, 0, 2, 1], 0).into(), 1500);
    let ext = Extensions::new();
    build(rows())
        .select_transport(&key(IpFamily::V4, Protocol::Udp), "echo")
        .unwrap()
        .override_udp(|p| {
            p.ip.header = Header::V4 {
                dont_fragment: false,
                generate_id: true,
            }
        })
        .unwrap()
        .publish(&ext)
        .unwrap();
    assert!(matches!(
        connector.bind_quic(&ext, Sender::Client),
        Err(ConnectError::Profile(Error::Policy(diff))) if diff.field() == "df" && diff.reason() == Reason::Unsupported
    ));
    let (quic, applied) = connector
        .clone()
        .with_mode(Mode::BestEffort)
        .bind_quic(&ext, Sender::Client)
        .unwrap();
    assert!(matches!(&*applied.report.differences,
        [ProfilePreservationDifference::Transport(diff)] if diff.field() == "df" && diff.reason() == Reason::Unsupported
    ));
    let (plain, _, applied) = connector.bind(&ext, Sender::Client).unwrap();
    assert!(applied.report.is_exact());
    for (socket, df) in [(quic, true), (plain, false)] {
        assert_eq!(socket.capabilities().may_fragment, !df);
        let peer: SocketAddr = ([192, 0, 2, 2], 443).into();
        socket
            .create_sender()
            .send(SendDatagram::new(peer, b"echo"))
            .await
            .unwrap();
        let mut bytes = [0; 1500];
        let n = timeout(Time::from_secs(2), wire.recv(&mut bytes))
            .await
            .unwrap()
            .unwrap()
            .len;
        assert_eq!(bytes[0], 0x45);
        assert_eq!(word(&bytes, 6), if df { 0x4000 } else { 0 });
        assert_eq!(&bytes[28..n], b"echo");
    }
    driver.abort();
}

#[tokio::test]
async fn quic_bindings_keep_profile_and_limits_per_socket() {
    for family in [IpFamily::V4, IpFamily::V6] {
        let (mut local, peer) = addresses(family);
        local.set_port(0);
        let (a, mut b) = linked_pair(8.try_into().unwrap(), 1500.try_into().unwrap());
        let (stack, driver) = UdpStack::new(a, Default::default()).unwrap();
        let driver = tokio::spawn(driver.run());
        let connector = UdpConnector::new(stack, local, 1500).with_options_supported(true);
        let mut row = rows()
            .into_iter()
            .find(|r| r.key.family == family && r.key.protocol == Protocol::Udp)
            .unwrap();
        row.key.provenance = Provenance::Synthetic;
        row.key.sender = Sender::Server;
        let db = build([row.clone()]);
        let bind = |hop| {
            let ext = Extensions::new();
            db.select_transport(&row.key, &row.name)
                .unwrap()
                .override_udp(|p| {
                    p.mtu = 1300;
                    p.ip.hop_limit = hop;
                    p.apc = true;
                    p.mds = Some(1200);
                    p.ip.header = match family {
                        IpFamily::V4 => Header::V4 {
                            dont_fragment: true,
                            generate_id: true,
                        },
                        IpFamily::V6 => Header::V6 {
                            generate_label: true,
                        },
                    };
                })
                .unwrap()
                .publish(&ext)
                .unwrap();
            assert!(matches!(
                connector.bind_quic(&ext, Sender::Client),
                Err(ConnectError::Profile(Error::Conflict))
            ));
            connector.bind_quic(&ext, Sender::Server).unwrap()
        };
        let (one, applied) = bind(48);
        let (two, other) = bind(49);
        assert_ne!(applied.selection, other.selection);
        let max = match family {
            IpFamily::V4 => one.capabilities().max_payload_ipv4,
            IpFamily::V6 => one.capabilities().max_payload_ipv6,
        };
        assert_eq!(max, 1300 - usize::from(family.header_len()) - 8 - 14);
        let mut first = one.create_sender().clone();
        let mut second = two.create_sender();
        assert!(matches!(
            first.send(SendDatagram::new(peer, &vec![0; max + 1])).await,
            Err(DatagramError::PayloadTooLarge { .. })
        ));
        assert!(!applied.udp_feedback.as_ref().unwrap().has_sent());
        let data = vec![0; max];
        let (a, c) = tokio::join!(
            first.send(SendDatagram::new(peer, &data)),
            second.send(SendDatagram::new(peer, b"second"))
        );
        a.unwrap();
        c.unwrap();
        assert!(applied.udp_feedback.unwrap().has_sent() && other.udp_feedback.unwrap().has_sent());
        let mut seen = [false; 2];
        for _ in 0..2 {
            let mut packet = [0; 1500];
            let len = timeout(Time::from_secs(2), b.recv(&mut packet))
                .await
                .unwrap()
                .unwrap()
                .len;
            assert!(len <= 1300);
            let bytes = &packet[..len];
            let hop = if len > 1200 { 48 } else { 49 };
            seen[usize::from(hop - 48)] = true;
            let udp = decode(bytes, family, 17, hop);
            assert_eq!(&udp[udp.len() - 5..], &[4, 4, 4, 176, 0]);
            match family {
                IpFamily::V4 => assert_ne!(word(bytes, 4), 0),
                IpFamily::V6 => assert_ne!(long(bytes, 0) & 0xfffff, 0),
            }
        }
        assert_eq!(seen, [true, true]);
        driver.abort();
    }
}

fn path(family: IpFamily) -> Path {
    Path {
        family,
        mtu: 1500,
        endpoint: PacketCapabilities::new(1500, 1, 1),
    }
}

fn addresses(family: IpFamily) -> (SocketAddr, SocketAddr) {
    let (a, b) = match family {
        IpFamily::V4 => ("192.0.2.1:4300", "192.0.2.2:443"),
        IpFamily::V6 => ("[2001:db8::1]:4300", "[2001:db8::2]:443"),
    };
    (a.parse().unwrap(), b.parse().unwrap())
}

fn send(c: &mut Connection, at: u64) -> Vec<u8> {
    let mut buf = vec![0; 1500];
    let len = c
        .transmit(Time::from_millis(at), &mut buf)
        .unwrap()
        .unwrap();
    buf.truncate(len);
    buf
}

fn receive(c: &mut Connection, at: u64, buf: &[u8]) {
    Dispatcher::default()
        .dispatch(buf, |_, input| {
            c.input(Time::from_millis(at), input).unwrap();
            Some(())
        })
        .unwrap();
}

fn word(buf: &[u8], at: usize) -> u16 {
    u16::from_be_bytes(buf[at..at + 2].try_into().unwrap())
}

fn long(buf: &[u8], at: usize) -> u32 {
    u32::from_be_bytes(buf[at..at + 4].try_into().unwrap())
}

// Independent byte offsets and checksums. UDP excludes alignment and surplus.
fn decode(packet: &[u8], family: IpFamily, protocol: u8, hop: u8) -> &[u8] {
    fn valid(bytes: &[u8]) -> bool {
        let sum: u32 = bytes
            .chunks(2)
            .map(|p| u32::from(p[0]) * 256 + u32::from(*p.get(1).unwrap_or(&0)))
            .sum();
        sum > 0 && sum.is_multiple_of(65535)
    }
    let (mut pseudo, body) = match family {
        IpFamily::V4 => {
            assert_eq!(&packet[..2], &[0x45, 0]);
            assert_eq!(usize::from(word(packet, 2)), packet.len());
            assert_eq!(&packet[6..10], &[0x40, 0, hop, protocol]);
            assert!(valid(&packet[..20]));
            let mut p = packet[12..20].to_vec();
            p.extend([0, protocol]);
            (p, &packet[20..])
        }
        IpFamily::V6 => {
            assert_eq!(word(packet, 0) >> 4, 0x600);
            assert_eq!(usize::from(word(packet, 4)) + 40, packet.len());
            assert_eq!(&packet[6..8], &[protocol, hop]);
            let mut p = packet[8..40].to_vec();
            p.extend([0, 0]);
            (p, &packet[40..])
        }
    };
    let n = if protocol == 17 {
        usize::from(word(body, 4))
    } else {
        body.len()
    };
    pseudo.extend((n as u16).to_be_bytes());
    if family == IpFamily::V6 {
        pseudo.extend([0, 0, 0, protocol]);
    }
    pseudo.extend(&body[..n]);
    assert!(valid(&pseudo));
    body
}

fn trace(row: &Variant, origin: u64) -> Vec<Vec<u8>> {
    let family = row.key.family;
    let (a, b) = addresses(family);
    let p = row.tcp_policy().unwrap();
    let hop = p.syn.hop_limit;
    let mut client = p;
    client.retry.hop_limit = 47;
    client.close.hop_limit = 46;
    let prepared = client.prepare(path(family), Mode::Strict).unwrap();
    let mut x =
        Connection::with_ip_seed(a, b, prepared.policy(), Role::Active, 100, 0x1234).unwrap();
    let server = TcpPolicy::for_ip(IpProfile::new(family))
        .prepare(path(family), Mode::Strict)
        .unwrap();
    let mut y =
        Connection::with_ip_seed(b, a, server.policy(), Role::Passive, 900, 0x5678).unwrap();
    let syn = send(&mut x, origin);
    let t = decode(&syn, family, 6, hop);
    assert_eq!((t[13], long(t, 4), word(t, 14)), (2, 100, p.initial_window));
    let golden = if family == IpFamily::V4 {
        &fixtures::SYN4[20..]
    } else {
        &fixtures::SYN6[40..]
    };
    assert_eq!(&t[20..28], &golden[20..28]);
    assert_eq!(&t[36..], &golden[36..]);
    assert_eq!(long(t, 28), origin as u32);
    assert_eq!(long(t, 32), 0);
    let syn_obs = capture::syn(&syn, Role::Passive).unwrap();
    assert_eq!(
        TcpFingerprint::compute_from_observation(&syn_obs)
            .unwrap()
            .to_string(),
        TcpFingerprint::from_profile(&p, Role::Active)
            .unwrap()
            .to_string()
    );
    assert_eq!(
        Ja4T::compute_from_observation(&syn_obs)
            .unwrap()
            .to_string(),
        if family == IpFamily::V4 {
            "64240_2-4-8-1-3_1460_10"
        } else {
            "64800_2-4-8-1-3_1440_10"
        }
    );
    receive(&mut y, origin + 1, &syn);
    let syn_ack = send(&mut y, origin + 1);
    let t = decode(&syn_ack, family, 6, 64);
    assert_eq!((t[13], long(t, 4), long(t, 8)), (0x12, 900, 101));
    assert_eq!(&t[20..28], &golden[20..28]);
    assert_eq!(&t[36..], &[1, 3, 3, 2]);
    assert_eq!(long(t, 32), origin as u32);
    receive(&mut x, origin + 2, &syn_ack);
    let ack = send(&mut x, origin + 2);
    let t = decode(&ack, family, 6, hop);
    assert_eq!((t[13], long(t, 8)), (0x10, 901));
    // The established receive window is the available capacity scaled by 10.
    assert_eq!(word(t, 14), 63);
    assert_eq!(&t[20..24], &[1, 1, 8, 10]);
    assert_eq!(long(t, 28), (origin + 1) as u32);
    receive(&mut y, origin + 3, &ack);
    assert_eq!(y.events().state, State::Established);
    prepared.verify(&x.handshake().unwrap()).unwrap();
    server.verify(&y.handshake().unwrap()).unwrap();
    assert_eq!(x.write(b"abc"), 3);
    let lost = send(&mut x, origin + 4);
    let t = decode(&lost, family, 6, hop);
    assert_eq!((t[13], &t[32..]), (0x18, &b"abc"[..]));
    let deadline = x.deadline().unwrap().as_millis() as u64;
    assert!((origin + 5..=origin + 1004).contains(&deadline));
    let retry = send(&mut x, deadline);
    let r = decode(&retry, family, 6, 47);
    assert_eq!((long(r, 4), r[13], &r[32..]), (long(t, 4), 0x18, &t[32..]));
    assert_eq!(long(r, 24), deadline as u32);
    receive(&mut y, deadline + 1, &retry);
    let mut data = [0; 3];
    assert_eq!(y.read(Time::from_millis(deadline + 2), &mut data), 3);
    assert_eq!(&data, b"abc");
    let feedback = send(&mut y, deadline + 25);
    assert_eq!(long(decode(&feedback, family, 6, 64), 8), 104);
    receive(&mut x, deadline + 26, &feedback);
    x.shutdown();
    let fin = send(&mut x, deadline + 27);
    let t = decode(&fin, family, 6, 46);
    assert_eq!((t[13], long(t, 4)), (0x11, 104));
    receive(&mut y, deadline + 28, &fin);
    y.shutdown();
    let other_fin = send(&mut y, deadline + 29);
    assert_eq!(decode(&other_fin, family, 6, 64)[13], 0x11);
    receive(&mut x, deadline + 30, &other_fin);
    let last = send(&mut x, deadline + 31);
    assert_eq!(decode(&last, family, 6, hop)[13], 0x10);
    receive(&mut y, deadline + 32, &last);
    assert_eq!(x.events().state, State::TimeWait);
    for (i, pkt) in [&syn, &ack, &lost, &retry, &fin, &last].iter().enumerate() {
        if family == IpFamily::V4 {
            assert_eq!(word(pkt, 4), 0x1234 + i as u16);
        } else {
            assert_eq!(long(pkt, 0) & 0xfffff, 0x1234);
        }
    }
    vec![
        syn, syn_ack, ack, lost, retry, feedback, fin, other_fin, last,
    ]
}

#[test]
fn profiles_replay_across_loss_close_and_clock_wrap() {
    for row in rows().iter().filter(|v| v.key.protocol == Protocol::Tcp) {
        assert_eq!(trace(row, 41), trace(row, 41));
        let _ = trace(row, u64::from(u32::MAX) - 2);
    }
}

#[tokio::test]
async fn udp_options_and_independent_decode() {
    for row in rows().iter().filter(|v| v.key.protocol == Protocol::Udp) {
        let family = row.key.family;
        let (local, peer) = addresses(family);
        for options in [false, true] {
            let mut p = row.udp_policy().unwrap();
            p.apc = options;
            p.mds = options.then_some(1400);
            let ext = Extensions::new();
            build([row.clone()])
                .select_transport(&row.key, &row.name)
                .unwrap()
                .override_udp(|profile| *profile = p)
                .unwrap()
                .publish(&ext)
                .unwrap();
            let (a, mut b) = linked_pair(4.try_into().unwrap(), 1500.try_into().unwrap());
            let (stack, driver) = UdpStack::new(a, UdpPolicy::default()).unwrap();
            let driver = tokio::spawn(driver.run());
            let mut connector = UdpConnector::new(stack, local, 1500);
            if options {
                assert!(matches!(
                    connector.bind(&ext, Sender::Client),
                    Err(ConnectError::Profile(Error::Policy(diff))) if diff.reason() == Reason::Unsupported
                ));
                connector.set_options_supported(true);
            }
            assert!(matches!(
                connector.bind(&ext, Sender::Server),
                Err(ConnectError::Profile(Error::Conflict))
            ));
            let (socket, prepared, applied) = connector.bind(&ext, Sender::Client).unwrap();
            assert!(applied.report.differences.is_empty());
            assert_eq!(applied.selection.udp().unwrap(), &p);
            let mut tx = socket.create_sender();
            let mut prior = None;
            for payload in [&b"echo"[..], &b"odd"[..], &b"generic"[..]] {
                let sent = if payload == b"generic" {
                    tx.send(SendDatagram::new(peer, payload)).await.unwrap();
                    assert!(applied.udp_feedback.as_ref().unwrap().has_sent());
                    None
                } else {
                    let (sent, report) = prepared
                        .send(&mut tx, &SendDatagram::new(peer, payload))
                        .await
                        .unwrap();
                    assert!(report.is_empty());
                    Some(sent)
                };
                let mut packet = [0; 1500];
                let n = timeout(Time::from_secs(2), b.recv(&mut packet))
                    .await
                    .unwrap()
                    .unwrap()
                    .len;
                if let Some(sent) = sent {
                    assert_eq!(n, sent.packet_len);
                }
                let body = decode(&packet[..n], family, 17, 64);
                let end = usize::from(word(body, 4));
                assert_eq!(&body[8..end], payload);
                if options {
                    let start = end.next_multiple_of(2) + 2;
                    assert_eq!(&body[start..start + 2], &[2, 6]);
                    assert_eq!(&body[start + 6..], &[4, 4, 5, 120, 0]);
                    // Independent bitwise CRC-32C and aligned option checksum.
                    let mut crc = u32::MAX;
                    for &byte in payload {
                        crc ^= u32::from(byte);
                        for _ in 0..8 {
                            crc = (crc >> 1) ^ if crc & 1 == 1 { 0x82f63b78 } else { 0 };
                        }
                    }
                    assert_eq!(long(body, start + 2), !crc);
                    let sum: usize = body[start - 2..]
                        .chunks(2)
                        .map(|w| usize::from(w[0]) * 256 + usize::from(*w.get(1).unwrap_or(&0)))
                        .sum();
                    assert_eq!((sum + body.len() - end) % 65535, 0);
                } else {
                    assert_eq!(end, body.len());
                }
                if family == IpFamily::V6 {
                    let label = long(&packet, 0) & 0xfffff;
                    assert_ne!(label, 0);
                    assert_eq!(prior.get_or_insert(label), &label);
                } else {
                    assert_ne!(word(&packet, 4), 0);
                }
                let cap = Capture::packet(&packet[..n], None).unwrap();
                let fp = UdpFingerprint::compute_from_capture(&cap).unwrap();
                assert_eq!(fp, UdpFingerprint::from_profile(&p).unwrap());
                if !options {
                    assert_eq!(
                        fp.to_string(),
                        UdpFingerprint::from_profile(&p).unwrap().to_string()
                    );
                }
            }
            driver.abort();
        }
    }
}

#[test]
fn preparation_checks_modes_generators_and_negotiation() {
    let v4 = path(IpFamily::V4);
    let ip = IpProfile::new(IpFamily::V4);
    let mut p = TcpPolicy::for_ip(ip);
    p.initial_rto = Time::from_secs(2);
    p.syn.ip_profile = Some(Header::V4 {
        dont_fragment: true,
        generate_id: true,
    });
    p.syn_ack.ip_profile = Some(Header::V4 {
        dont_fragment: true,
        generate_id: false,
    });
    let strict = p.prepare(v4, Mode::Strict).unwrap();
    let (a, b) = addresses(IpFamily::V4);
    let mut x = Connection::with_ip_seed(a, b, strict.policy(), Role::Active, 42, 65535).unwrap();
    let mut remote = TcpPolicy::default();
    remote.syn_ack.options = Layout::EMPTY;
    let mut y = Connection::new(b, a, remote, Role::Passive, 56).unwrap();
    let syn = send(&mut x, 0);
    assert_eq!(word(&syn, 4), 65535);
    assert_eq!(x.deadline(), Some(Time::from_secs(2)));
    let syn = send(&mut x, 2000);
    assert_eq!(word(&syn, 4), 1);
    receive(&mut y, 2001, &syn);
    receive(&mut x, 2002, &send(&mut y, 2001));
    let hs = x.handshake().unwrap();
    assert_eq!(
        strict.verify(&hs).unwrap_err().reason(),
        Reason::PeerDeclined
    );
    let report = p
        .prepare(v4, Mode::BestEffort)
        .unwrap()
        .verify(&hs)
        .unwrap();
    assert_eq!(report.len(), 3);
    assert!(report.iter().all(|d| d.reason() == Reason::PeerDeclined));
    p.initial_window += 1;
    p.prepare(v4, Mode::BestEffort)
        .unwrap()
        .verify(&hs)
        .unwrap_err();
    p.ack.options = Layout::EMPTY;
    p.prepare(v4, Mode::BestEffort).unwrap_err();
    p = TcpPolicy::for_ip(ip);

    p.data.traffic_class = TrafficClass::from_bits(3);
    p.retry.ip_profile = Some(Header::V4 {
        dont_fragment: false,
        generate_id: true,
    });
    assert_eq!(
        p.prepare(v4, Mode::Strict).unwrap_err().reason(),
        Reason::Unsupported
    );
    assert_eq!(
        p.prepare(v4, Mode::BestEffort).unwrap().adjustments().len(),
        2
    );
    p.syn.hop_limit = 0;
    p.prepare(v4, Mode::BestEffort).unwrap_err();
    Layout::replay(&[1, 1, 8, 10, 1, 2, 3, 4, 0, 0, 0, 0]).unwrap_err();
    Layout::replay(&[34, 4, 1, 2]).unwrap_err();
    Layout::replay(&[1; 44]).unwrap_err();
    let mut u = UdpProfile::new(IpProfile::new(IpFamily::V6));
    u.apc = true;
    u.mds = Some(1200);
    u.omit_ipv4_checksum = true;
    let v6 = path(IpFamily::V6);
    u.prepare(v6, false, Mode::Strict).unwrap_err();
    assert_eq!(
        u.prepare(v6, false, Mode::BestEffort)
            .unwrap()
            .adjustments()
            .len(),
        3
    );
    u.prepare(v4, true, Mode::BestEffort).unwrap_err();
}

#[tokio::test]
async fn concurrent_extension_choices_and_ephemeral_listener_routes() {
    timeout(Time::from_secs(5), async {
        let db = build(rows());
        let client_key = key(IpFamily::V4, Protocol::Tcp);
        let make = |hop| {
            let ext = Extensions::new();
            db.select_transport(&client_key, "syn")
                .unwrap()
                .override_tcp(|p| p.syn.hop_limit = hop)
                .unwrap()
                .publish(&ext).unwrap();
            ext
        };
        let one = make(55);
        let two = make(56);
        let server = |hop| {
            let mut row = rows().remove(0);
            row.key.sender = Sender::Server;
            row.key.provenance = Provenance::Synthetic;
            let ext = Extensions::new();
            let key = row.key.clone();
            build([row])
                .select_transport(&key, "syn")
                .unwrap()
                .override_tcp(|p| p.syn_ack.hop_limit = hop)
                .unwrap()
                .publish(&ext).unwrap();
            ext
        };
        let (a, b) = linked_pair(8.try_into().unwrap(), 1500.try_into().unwrap());
        let (clients, cd) = TcpStack::new(a, TcpPolicy::default()).unwrap();
        let (servers, sd) = TcpStack::new(b, TcpPolicy::default()).unwrap();
        let cd = tokio::spawn(cd.run());
        let sd = tokio::spawn(sd.run());
        let remote = "192.0.2.2:443".parse().unwrap();
        let x: SocketAddr = "192.0.2.1:0".parse().unwrap();
        let y = "192.0.2.3:0".parse().unwrap();
        let endpoint = TcpConnector::new(servers.clone(), remote, 1500);
        let mut listener = endpoint.listen(&server(65), &[(x.ip(), &server(66))]).unwrap();
        // A client declining the offered options is a per-flow rejection.
        // Leave the same listener running for both conforming clients.
        let mut bare = TcpPolicy::default();
        bare.syn.options = Layout::EMPTY;
        let (_client, rejected) = tokio::join!(
            clients.connect(x, remote, Some(bare)),
            listener.accept()
        );
        assert!(matches!(rejected, Err(ConnectError::Profile(Error::Policy(diff))) if diff.reason() == Reason::PeerDeclined));
        let first = TcpConnector::new(clients.clone(), x, 1500);
        let second = TcpConnector::new(clients.clone(), y, 1500);
        let (a, b, (first, second)) = tokio::join!(
            first.connect(&one, remote),
            second.connect(&two, remote),
            async {
                (
                    listener.accept().await.unwrap(),
                    listener.accept().await.unwrap(),
                )
            }
        );
        let (a, b) = (a.unwrap(), b.unwrap());
        for (flow, local, peer) in [(&a, 55, 66), (&b, 56, 65)] {
            let h = Handshake::extract(flow).unwrap();
            assert_eq!((h.local.hop_limit, h.peer.hop_limit), (local, peer));
            assert_ne!(h.local.source.port(), 0);
            let applied = flow.extensions().get_connection_ref::<Applied>().unwrap();
            assert_eq!(applied.selection.tcp().unwrap().syn.hop_limit, local);
            assert!(!applied.report.is_exact());
        }
        for flow in [first, second] {
            let h = Handshake::extract(&flow).unwrap();
            let applied = flow.extensions().get_connection_ref::<Applied>().unwrap();
            assert_eq!(
                applied.selection.tcp().unwrap().syn_ack.hop_limit,
                h.local.hop_limit
            );
        }
        cd.abort();
        sd.abort();
    })
    .await
    .unwrap();
}

#[cfg(feature = "embed-profiles")]
#[test]
fn co_observed_connection_variants_stay_together() {
    let complete = ProfileCaptureCompleteness::Complete;
    let h2 = |hop| CapturedSlot {
        kind: CapturedSlotKind::Http2EarlyFrames,
        value: H2Capture {
            completeness: complete,
            frames: Box::new([H2CapturedFrame::Settings {
                ack: false,
                entries: Box::new([H2CapturedSetting {
                    id: 1,
                    value: u32::from(hop),
                }]),
            }]),
        }
        .canonical(H2CaptureLimits::default())
        .unwrap(),
    };
    let quic = |hop| CapturedSlot {
        kind: CapturedSlotKind::QuicParameters,
        value: OrderedProtocolCapture::capture(
            complete,
            OrderNamespace::QuicParameter,
            [(4, [hop])],
            OrderCaptureLimits::default(),
        )
        .unwrap()
        .canonical(OrderCaptureLimits::default())
        .unwrap(),
    };
    let mut udp = rows().remove(1);
    udp.key.provenance = Provenance::Synthetic;
    let variants = rows()[2..4].to_vec();
    for (row, slot) in [(&udp, h2(61u8)), (&variants[0], quic(63u8))] {
        let joint = JointCapture {
            level: CaptureLevel::Connection,
            completeness: complete,
            slots: Box::new([slot, row.slot(kib(2)).unwrap()]),
        };
        joint.canonical(Default::default()).unwrap_err();
    }
    for (version, transport) in [
        (Version::HTTP_2, Transport::Tcp),
        (Version::HTTP_3, Transport::Quic),
    ] {
        let is_tcp = transport == Transport::Tcp;
        let paired = variants.iter().map(|row| {
            if is_tcp {
                return row.clone();
            }
            let mut datagram = udp.clone();
            datagram.name.clone_from(&row.name);
            datagram.ip.hop_limit = row.ip.hop_limit;
            datagram
        });
        let companion = |hop| if is_tcp { h2(hop) } else { quic(hop) };
        let profile = analyze_joint(paired, true, version, |r| {
            let mut slots = vec![companion(r.ip.hop_limit)];
            if !is_tcp {
                let limits = OrderCaptureLimits::default();
                slots.push(CapturedSlot {
                    kind: CapturedSlotKind::Http3Settings,
                    value: OrderedProtocolCapture::capture(
                        complete,
                        OrderNamespace::Http3Setting,
                        [(1, 0u64.to_be_bytes())],
                        limits,
                    )
                    .unwrap()
                    .canonical(limits)
                    .unwrap(),
                });
            }
            slots
        });
        let db =
            Database::try_from_compiled(&encode_compiled_profiles(&[profile]).unwrap()).unwrap();
        let context = ConnectionContext {
            ip_family: Some(ConnectionIpFamily::V4),
            transport: Some(transport),
            ..Default::default()
        };
        let req = SelectionRequest {
            client: ProfileSelector::default(),
            required: CapabilitySet {
                h2: is_tcp,
                h3: !is_tcp,
                quic: !is_tcp,
                ..Default::default()
            },
            flow: FlowKey::Http {
                version,
                method: Method::GET,
                initiator: None,
                fetch: None,
                connection: context.clone(),
            },
            pins: VariantPins::default(),
            offer: VersionOffer::Fixed,
        };
        let seed = ProfileSeed([7; 32]);
        let mut prior = None;
        let mut seen = BTreeSet::new();
        for n in 0..64 {
            let draw = DrawKey([n; 32]);
            let browser = db.select(&req, seed, draw).unwrap();
            let conn = browser.connection(&context, seed, draw).unwrap();
            let choice = Selection::from_connection(&browser, &conn).unwrap();
            let hop = choice.variant().ip.hop_limit;
            seen.insert(hop);
            let emulation = Arc::new(browser).emulation_context(seed, draw, draw);
            let input = Extensions::new();
            input.insert(context.clone());
            emulation.clone().publish(&input);
            let established = Extensions::new();
            choice.publish(&established).unwrap();
            let reuse = ConnectionReuse::new(ProfileConnectionReuse::new(
                &emulation,
                version,
                &established,
            ));
            assert!(reuse.matches(&input));
            let unprofiled = ConnectionReuse::new(ProfileConnectionReuse::new(
                &emulation,
                version,
                &Extensions::new(),
            ));
            assert!(!unprofiled.matches(&input));
            let (last_hop, last) = prior.get_or_insert((hop, reuse));
            assert_eq!(last.matches(&input), *last_hop == hop);
            let joint =
                JointCapture::from_canonical(&conn.effective.capture, Default::default()).unwrap();
            assert_eq!(joint.slots[0].value.bytes, companion(hop).value.bytes);
        }
        assert_eq!(seen.into_iter().collect::<Vec<_>>(), [61, 63]);
    }
}

#[cfg(feature = "embed-profiles")]
#[test]
fn exact_browser_link_survives_archive() {
    let browsers = try_load_compiled_profiles(&fixture_set())
        .unwrap()
        .into_iter()
        .collect::<Database>();
    let seed = ProfileSeed([7; 32]);
    let draw = DrawKey([1; 32]);
    let context = ConnectionContext {
        ip_family: Some(ConnectionIpFamily::V4),
        ..Default::default()
    };
    let browser = browsers
        .select(
            &SelectionRequest {
                client: ProfileSelector {
                    platform: Some(PlatformKind::Linux),
                    ..Default::default()
                },
                required: CapabilitySet {
                    h1: true,
                    ..Default::default()
                },
                flow: FlowKey::Http {
                    version: Version::HTTP_11,
                    method: Method::GET,
                    initiator: None,
                    fetch: None,
                    connection: ConnectionContext {
                        transport: Some(Transport::Tcp),
                        ..context
                    },
                },
                pins: VariantPins::default(),
                offer: VersionOffer::Fixed,
            },
            seed,
            draw,
        )
        .unwrap();
    let connection = browser.connection(&context, seed, draw).unwrap();
    let mut row = rows().remove(0);
    row.key.provenance = Provenance::Synthetic;
    let key = row.key;
    Selection::paired(&key, &browser, &connection)
        .unwrap()
        .tcp()
        .unwrap();
    let ext = Extensions::new();
    let compiler = WithTransport {
        inner: (),
        transport: key.clone(),
    };
    let (_, compiled) = connection
        .prepare_for_replay_with(|c| compiler.compile(&ext, &connection, c))
        .unwrap();
    let bindings = InstalledConnectionProfile::<Extensions>::apply(compiled, &ext);
    // A connector which ignored the admitted selection cannot claim replay.
    bindings.check(&ext).unwrap_err();
    let mut missing = key;
    missing.build = "different".into();
    assert_eq!(
        Selection::paired(&missing, &browser, &connection).unwrap_err(),
        Error::Missing
    );
    assert!(
        !connection
            .prepare_for_replay()
            .unwrap()
            .preservation_report
            .is_exact()
    );
}
