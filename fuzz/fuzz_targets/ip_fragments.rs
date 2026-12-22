//! Exercise arbitrary checked packets and sequences that reach range admission.
#![no_main]
#![expect(
    clippy::unwrap_used,
    reason = "an aligned offset and bounded payload must encode successfully"
)]

use libfuzzer_sys::fuzz_target;
use rama::net::ip::{
    IpPacket, IpProtocol, Ipv4Header,
    dispatch::{Dispatcher, Input},
    fragment::{Fragmenter, Limits, Reassembler, Usage},
};
use std::time::Duration;

fuzz_target!(|bytes: &[u8]| {
    let limits = Limits {
        datagrams: 8,
        bytes: 4096,
        fragments: 32,
        ..Default::default()
    };

    let mut cache = Reassembler::new(limits);
    let mut dispatcher = Dispatcher::default();
    let mut now = Duration::ZERO;
    if let Ok(p) = IpPacket::parse(bytes) {
        _ = cache.dispatch(0, now, &mut dispatcher, bytes, |_, _| Some(()));
        if let Ok(mut plan) = Fragmenter::new(p, 1280, 777) {
            let mut out = [0; 1280];
            while plan.remaining() > 0 {
                let n = plan.next_len();
                assert_eq!(plan.write_next(&mut out), Ok(n));
                assert!(n > 0 && IpPacket::parse(&out[..n]).is_ok());
            }
        }
    }

    for op in bytes.as_chunks::<12>().0.iter().take(256) {
        now += Duration::from_secs(u64::from(op[0] >> 4));
        _ = cache.expire_one(now);

        let mut wire = [0u8; 120];
        let n = 8 * (1 + usize::from(op[2] >> 5));
        let offset = u16::from_be_bytes([op[2] & 1, op[3] & 0xf8]);
        let more = op[3] & 1 != 0;
        let id = op[1] & 3;
        let src = op[0] & 1;

        let len = if op[0] & 4 != 0 {
            // Keep the IPv4 checksum valid as the sequence mutates.
            let mut header = Ipv4Header::new(
                [192, 0, 2, src].into(),
                [192, 0, 2, 2].into(),
                IpProtocol::UDP,
            )
            .with_identification(u16::from(id))
            .try_with_fragment(offset, more)
            .unwrap();
            header.traffic_class = (op[1] >> 4) & 3;

            let mut payload = [0; 64];
            payload[..8].copy_from_slice(&op[4..]);
            header.encode(&[], &payload[..n], &mut wire).unwrap()
        } else {
            // The same set can mix bare and Hop-by-Hop fragment headers.
            let at = if op[0] & 8 != 0 { 48 } else { 40 };
            wire[0] = 0x60;
            wire[1] = op[1] & 0x30;
            wire[5] = (at - 40 + 8 + n) as u8;
            wire[if at == 40 { 6 } else { 40 }] = IpProtocol::FRAGMENT.value();
            wire[23] = src;
            wire[39] = 2;
            wire[at] = IpProtocol::UDP.value();
            wire[at + 2..at + 4].copy_from_slice(&(offset | u16::from(more)).to_be_bytes());
            wire[at + 7] = id;
            wire[at + 8..at + 16].copy_from_slice(&op[4..]);
            at + 8 + n
        };

        _ = cache.dispatch(
            u64::from(op[0] & 2),
            now,
            &mut dispatcher,
            &wire[..len],
            |_, input| {
                if let Input::Packet { packet, .. } = input {
                    assert!(!packet.fragment().is_some_and(|f| f.is_fragmented()));
                }
                Some(())
            },
        );
        let u = cache.usage();
        assert!(
            u.datagrams <= limits.datagrams
                && u.bytes <= limits.bytes
                && u.fragments <= limits.fragments
        );
    }

    while cache.expire_one(Duration::MAX).is_some() {}

    assert_eq!(cache.usage(), Usage::default());
});
