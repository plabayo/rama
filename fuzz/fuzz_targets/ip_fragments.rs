//! Exercise arbitrary checked packets and sequences that reach range admission.
#![no_main]
use libfuzzer_sys::fuzz_target;
use rama::net::ip::{
    IpPacket,
    dispatch::Dispatcher,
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
        let mut wire = [0u8; 112];
        wire[0] = 0x60;
        wire[1] = op[1] & 0x30;
        wire[6] = 44;
        wire[23] = op[0] & 1;
        wire[39] = 2;
        wire[40] = 17;
        wire[42] = op[2] & 1;
        wire[43] = op[3] & 0xf9;
        wire[47] = op[1] & 3;
        let n = 8 * (1 + usize::from(op[2] >> 5));
        wire[5] = (8 + n) as u8;
        wire[48..56].copy_from_slice(&op[4..]);
        _ = cache.dispatch(
            u64::from(op[0] & 2),
            now,
            &mut dispatcher,
            &wire[..48 + n],
            |_, input| {
                if let rama::net::ip::dispatch::Input::Packet { packet, .. } = input {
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
