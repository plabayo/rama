//! Exercise arbitrary packets and arbitrary options behind valid checksums.
#![no_main]
#![expect(
    clippy::unwrap_used,
    reason = "a failed round trip of a valid datagram is a fuzz finding"
)]

use libfuzzer_sys::fuzz_target;
use rama::{
    net::ip::{IpPacket, IpProtocol, Ipv4Header, internet_checksum},
    udp::userspace::wire::{Checksum, Datagram},
};

fuzz_target!(|bytes: &[u8]| {
    if bytes.len() > 65575 {
        return;
    }
    if let Ok(ip) = IpPacket::parse(bytes) {
        for mode in [Checksum::Required, Checksum::OmitIpv4] {
            if let Ok(data) = Datagram::parse(ip, mode, true) {
                assert_eq!(
                    Datagram::parse(ip, mode, false).unwrap().payload,
                    data.payload
                );
                let mut out = vec![0; bytes.len()];
                let len = data
                    .header
                    .encode(data.payload, &[], mode, &mut out)
                    .unwrap();
                let parsed =
                    Datagram::parse(IpPacket::parse(&out[..len]).unwrap(), mode, false).unwrap();
                assert_eq!(parsed.payload, data.payload);
                assert_eq!(parsed.header, data.header);
            }
        }
    }
    if bytes.len() > 65525 {
        return;
    }
    let mut out = vec![0; 30 + bytes.len()];
    let header = Ipv4Header::new(
        [192, 0, 2, 1].into(),
        [192, 0, 2, 2].into(),
        IpProtocol::UDP,
    );
    if let Ok(body) = header.encode_header(&[], 10 + bytes.len(), &mut out) {
        body[..8].copy_from_slice(&[0, 1, 0, 2, 0, 8, 0, 0]);
        body[8..10].copy_from_slice(&((bytes.len() + 2) as u16).to_be_bytes());
        body[10..].copy_from_slice(bytes);
        let sum = internet_checksum(&body[8..]);
        body[8..10].copy_from_slice(&sum.to_be_bytes());
        let data =
            Datagram::parse(IpPacket::parse(&out).unwrap(), Checksum::OmitIpv4, true).unwrap();
        assert!(data.payload.is_empty());
    }
});
