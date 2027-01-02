//! Controlled synthetic sender-side observations, independent of the SYN fixtures.

use super::*;
use rama_net::ip::io::{PacketReceiver, PacketSenderExt};
use rama_tcp::userspace::wire::Flags;
#[cfg(feature = "embed-profiles")]
use rama_ua::profile::format::canonical::CanonicalValue;
use rama_ua::profile::format::canonical::ProfileDataError;
use std::mem;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    time::Instant,
};

fn synthetic(family: IpFamily) -> TcpPolicy {
    let mut p = TcpPolicy::for_ip(IpProfile::new(family));
    p.receive_capacity = 98304;
    p.initial_rto = Time::from_millis(1800);
    p.ack_delay = Time::from_millis(34);
    p.timestamp_tick = Time::from_millis(2);
    for (i, pkt) in [&mut p.ack, &mut p.data, &mut p.retry, &mut p.close]
        .into_iter()
        .enumerate()
    {
        pkt.hop_limit = 50 + i as u8;
        let mut bytes = [1; 16];
        bytes[i..i + 10].copy_from_slice(&[8, 10, 0, 0, 0, 0, 0, 0, 0, 0]);
        pkt.options = Layout::new(Flags::ACK, &bytes).unwrap();
    }
    p
}

type Sample = (u64, Vec<u8>);

fn exercise(p: TcpPolicy, family: IpFamily, role: Role, start: u64, iss: u32) -> [Sample; 10] {
    let (a, b) = addresses(family);
    let active = role == Role::Active;
    let other = TcpPolicy::for_ip(IpProfile::new(family));
    let (pc, ps) = if active { (p, other) } else { (other, p) };
    let mut c = Connection::with_ip_seed(a, b, pc, Role::Active, iss, iss).unwrap();
    let mut s =
        Connection::with_ip_seed(b, a, ps, Role::Passive, iss.wrapping_add(100), iss).unwrap();
    let packet = |c: &mut Connection, t| (t, send(c, t));
    let first = packet(&mut c, start);
    let mut t = start + 1;
    let second = if active {
        t = start + 1800;
        let retry = packet(&mut c, t);
        t += 1;
        receive(&mut s, t, &retry.1);
        retry
    } else {
        receive(&mut s, t, &first.1);
        let lost = packet(&mut s, t);
        t += 1800;
        lost
    };
    let third = packet(&mut s, t);
    t += 1;
    receive(&mut c, t, &third.1);
    let fourth = packet(&mut c, t);
    t += 1;
    receive(&mut s, t, &fourth.1);
    let (local, remote) = if active {
        (&mut c, &mut s)
    } else {
        (&mut s, &mut c)
    };
    assert_eq!(remote.write(b"x"), 1);
    let inbound = packet(remote, t);
    receive(local, t, &inbound.1);
    let mut buf = [0; 1500];
    assert!(
        local
            .transmit(Time::from_millis(t + 33), &mut buf)
            .unwrap()
            .is_none()
    );
    t += 34;
    let ack = packet(local, t);
    receive(remote, t, &ack.1);
    assert_eq!(local.read(Time::from_millis(t), &mut [0]), 1);
    assert_eq!(local.write(b"hello"), 5);
    t += 1;
    let data = packet(local, t);
    assert!(
        local
            .transmit(Time::from_millis(t + 3599), &mut buf)
            .unwrap()
            .is_none()
    );
    t += 3600;
    let retry = packet(local, t);
    receive(remote, t, &retry.1);
    t += 20;
    let feedback = packet(remote, t);
    receive(local, t, &feedback.1);
    local.shutdown();
    let fin = packet(local, t + 1);
    [
        first, second, third, fourth, inbound, ack, data, retry, feedback, fin,
    ]
}

fn measured(
    packets: &[Sample; 10],
    family: IpFamily,
    role: Role,
) -> Result<Variant, ProfileDataError> {
    let mut k = key(family, Protocol::Tcp);
    k.provenance = Provenance::Synthetic;
    k.release = "test".into();
    k.build = "probe".into();
    k.scenario = "loss".into();
    k.sender = if role == Role::Active {
        Sender::Client
    } else {
        Sender::Server
    };
    Variant::tcp_trace(
        k,
        "probe",
        packets
            .each_ref()
            .map(|(at, bytes)| (Time::from_millis(*at), bytes.as_slice())),
    )
}

#[test]
fn measured_windows_layouts_and_loss_replay() {
    for family in [IpFamily::V4, IpFamily::V6] {
        for role in [Role::Active, Role::Passive] {
            let p = synthetic(family);
            let packets = exercise(p, family, role, 100, 1234);
            let row = measured(&packets, family, role).unwrap();
            let db = build([row.clone()]);
            let selection = db.select_transport(&row.key, "probe").unwrap();
            let policy = selection
                .tcp()
                .unwrap()
                .prepare(path(family), Mode::Strict)
                .unwrap()
                .policy();
            assert_eq!(policy.receive_capacity, p.receive_capacity);
            assert_eq!(policy.ack_delay, p.ack_delay);
            assert_eq!(policy.initial_rto, p.initial_rto);
            assert_eq!(policy.timestamp_tick, p.timestamp_tick);
            let replay = exercise(
                policy,
                family,
                role,
                2 * u64::from(u32::MAX) - 2000,
                u32::MAX - 2,
            );
            assert_eq!(measured(&replay, family, role).unwrap(), row);
            for (i, flags) in [0x10, 0x18, 0x18, 0x11].into_iter().enumerate() {
                let j = [5, 6, 7, 9][i];
                let before = decode(&packets[j].1, family, 6, 50 + i as u8);
                let after = decode(&replay[j].1, family, 6, 50 + i as u8);
                assert_ne!(long(before, 4), long(after, 4));
                assert_eq!(after[13], flags);
                assert_eq!(word(after, 14), if i == 0 { 24575 } else { 24576 });
                assert_eq!(after[12] >> 4, 9);
                assert_eq!(&after[20..22 + i], &before[20..22 + i]);
                assert_eq!(&after[30 + i..36], &before[30 + i..36]);
                assert_eq!(long(after, 22 + i), (replay[j].0 / 2) as u32);
            }
            assert_eq!(
                long(decode(&replay[9].1, family, 6, 53), 4),
                if role == Role::Active { 3 } else { 103 }
            );
        }
    }
}

#[tokio::test(start_paused = true)]
async fn measured_policy_reaches_driver_after_loss() {
    let family = IpFamily::V4;
    let samples = exercise(synthetic(family), family, Role::Active, 100, 1234);
    let row = measured(&samples, family, Role::Active).unwrap();
    let db = build([row.clone()]);
    let (a, b) = addresses(family);
    let (local, mut wire) = linked_pair(8.try_into().unwrap(), 1500.try_into().unwrap());
    let mut tx = wire.create_sender().unwrap();
    let (stack, driver) = TcpStack::new(local, Default::default()).unwrap();
    let driver = tokio::spawn(driver.run());
    let mut peer = Connection::new(
        b,
        a,
        TcpPolicy::for_ip(IpProfile::new(family)),
        Role::Passive,
        900,
    )
    .unwrap();
    let choice = db.select_transport(&row.key, "probe").unwrap();
    let ext = Extensions::new();
    choice.publish(&ext).unwrap();
    let open = tokio::spawn(async move {
        TcpConnector::new(stack, a, 1500)
            .connect(&ext, b)
            .await
            .unwrap()
    });
    let mut buf = [0; 1500];
    macro_rules! next {
        ($hop:expr,$flags:expr) => {{
            let n = timeout(Time::from_secs(5), wire.recv(&mut buf))
                .await
                .unwrap()
                .unwrap()
                .len;
            let bytes = &buf[..n];
            let tcp = decode(bytes, family, 6, $hop);
            assert_eq!(tcp[13], $flags);
            bytes
        }};
    }
    let elapsed = |start: Instant, ms: u64| {
        assert!(
            start.elapsed().abs_diff(Time::from_millis(ms)) <= Time::from_millis(2),
            "{:?} vs {ms}ms",
            start.elapsed()
        )
    };
    let first = long(&next!(64, 2)[20..], 4);
    let at = Instant::now();
    let syn = next!(64, 2);
    elapsed(at, 1800);
    assert_eq!(long(syn, 24), first);
    receive(&mut peer, 1800, syn);
    tx.send(&send(&mut peer, 1800)).await.unwrap();
    receive(&mut peer, 1801, next!(50, 16));
    let mut stream = open.await.unwrap();
    let applied = stream.extensions().get_connection_ref::<Applied>().unwrap();
    assert_eq!(applied.selection.variant(), &row);
    assert_eq!(peer.write(b"x"), 1);
    let at = Instant::now();
    tx.send(&send(&mut peer, 1802)).await.unwrap();
    let ack = next!(50, 16);
    elapsed(at, 34);
    assert_eq!(word(ack, 34), 24575);
    receive(&mut peer, 1836, ack);
    stream.read_exact(&mut [0]).await.unwrap();
    stream.write_all(b"hello").await.unwrap();
    let data = next!(51, 24);
    assert_eq!(word(data, 34), 24576);
    assert_eq!(&data[40..43], &[1, 8, 10]);
    let seq = long(data, 24);
    let at = Instant::now();
    let retry = next!(52, 24);
    elapsed(at, 3600);
    assert_eq!(long(retry, 24), seq);
    assert_eq!(&retry[40..44], &[1, 1, 8, 10]);
    receive(&mut peer, 5436, retry);
    tx.send(&send(&mut peer, 5456)).await.unwrap();
    let close = tokio::spawn(async move {
        stream.shutdown().await.unwrap();
        stream
    });
    let fin = next!(53, 17);
    assert_eq!(long(fin, 24), seq.wrapping_add(5));
    assert_eq!(&fin[40..45], &[1, 1, 1, 8, 10]);
    close.abort();
    driver.abort();
}

#[test]
fn reject_inconsistent_or_unmeasurable_samples() {
    let family = IpFamily::V4;
    let role = Role::Active;
    let p = synthetic(family);
    let packets = exercise(p, family, role, 100, 1234);
    let original = measured(&packets, family, role).unwrap();
    // An ACK of zero is valid when the SYN consumes the last sequence number.
    measured(&exercise(p, family, role, 100, u32::MAX), family, role).unwrap();
    for (a, b) in [(0, 2), (3, 5), (4, 6), (8, 9)] {
        let mut wrong = packets.clone();
        let (left, right) = wrong.split_at_mut(b);
        mem::swap(&mut left[a].1, &mut right[0].1);
        assert!(matches!(
            measured(&wrong, family, role),
            Err(ProfileDataError::Invalid("TCP trace"))
        ));
    }
    let mut phases = packets
        .each_ref()
        .map(|(at, bytes)| (Time::from_millis(*at), bytes.as_slice()));
    for (i, (at, _)) in phases.iter_mut().enumerate() {
        *at += Time::from_micros((i % 3) as u64 * 180);
    }
    assert_eq!(
        Variant::tcp_trace(original.key.clone(), "probe", phases).unwrap(),
        original
    );
    let mut invalid = packets.clone();
    invalid[7].1 = exercise(p, family, role, 100, 321)[7].1.clone();
    measured(&invalid, family, role).unwrap_err();
    for index in 0..10 {
        let mut invalid = packets.clone();
        invalid[index].1[24] ^= 1;
        measured(&invalid, family, role).unwrap_err();
    }
    let mut reversed = packets.clone();
    reversed[1].0 = reversed[2].0 + 1;
    assert!(matches!(
        measured(&reversed, family, role),
        Err(ProfileDataError::Invalid("TCP trace"))
    ));
    // Shorten the measured interval without reversing adjacent events.
    for index in [1, 5, 7] {
        let mut bad = packets.clone();
        bad[index].0 -= 10;
        assert!(matches!(
            measured(&bad, family, role),
            Err(ProfileDataError::Unsupported("TCP trace"))
        ));
    }
    let mut row = measured(&packets, family, role).unwrap();
    row.trace.as_mut().unwrap().ack_delay = Time::from_millis(500);
    row.canonical(kib(2)).unwrap_err();
}

#[cfg(feature = "embed-profiles")]
#[test]
fn trace_version_and_limits() {
    let packets = exercise(
        synthetic(IpFamily::V4),
        IpFamily::V4,
        Role::Active,
        100,
        1234,
    );
    let row = measured(&packets, IpFamily::V4, Role::Active).unwrap();
    let value = row.canonical(kib(2)).unwrap();
    for end in 0..value.bytes.len() {
        Variant::from_canonical(
            &CanonicalValue::from_bytes(value.bytes.slice(..end)),
            kib(2),
        )
        .unwrap_err();
    }
    for browser in [false, true] {
        let mut bytes = encode_compiled_profiles(&[analyze([row.clone()], browser)]).unwrap();
        assert_eq!(bytes[b"RAMAUAC".len()], 11);
        let db = Database::try_from_compiled(&bytes).unwrap();
        if browser {
            let profiles = decode_compiled_profiles(&bytes).unwrap();
            assert_eq!(encode_compiled_profiles(&profiles).unwrap(), bytes);
        } else {
            assert_eq!(
                db.select_transport(&row.key, "probe").unwrap().variant(),
                &row
            );
        }
        bytes[b"RAMAUAC".len()] = 10;
        Database::try_from_compiled(&bytes).unwrap_err();
    }
}
