//! Tagged IP addresses used in local, versioned QUIC state (tokens and
//! handoff). Keep the family explicit to distinguish mapped IPv6 from IPv4.
//! Ports and IPv6 path metadata depend on the enclosing record.

use rama_core::bytes::{Buf, BufMut};
use rama_quic_proto::coding::{BufExt as _, BufMutExt as _};
use std::net::IpAddr;

pub(crate) fn encode_ip(buf: &mut impl BufMut, ip: IpAddr) {
    match ip {
        IpAddr::V4(x) => {
            buf.put_u8(0);
            buf.write(x);
        }
        IpAddr::V6(x) => {
            buf.put_u8(1);
            buf.write(x);
        }
    }
}

pub(crate) fn decode_ip<B: Buf>(buf: &mut B) -> Option<IpAddr> {
    match buf.get::<u8>().ok()? {
        0 => buf.get().ok().map(IpAddr::V4),
        1 => buf.get().ok().map(IpAddr::V6),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn token_ip_bytes_keep_the_original_family_and_network_order() {
        for ip in [
            IpAddr::from([192, 0, 2, 1]),
            "::ffff:192.0.2.1".parse().unwrap(),
        ] {
            let mut encoded = Vec::new();
            encode_ip(&mut encoded, ip);
            let mut expected = vec![u8::from(ip.is_ipv6())];
            match ip {
                IpAddr::V4(v4) => expected.extend_from_slice(&v4.octets()),
                IpAddr::V6(v6) => expected.extend_from_slice(&v6.octets()),
            }
            assert_eq!(encoded, expected);
            assert_eq!(decode_ip(&mut encoded.as_slice()), Some(ip));
        }
    }
}
