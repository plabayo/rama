//! Synchronous IP demultiplexing over borrowed packets (RFC 8200 §4).
//!
//! The caller supplies protocol lookup and owns all transport state. No
//! reassembly, local address filtering or ICMP generation happens here.

use super::{
    IpPacket, IpPacketError, IpProtocol,
    icmp::{self, IcmpErrorReport},
    internet_checksum,
};

/// Input to a protocol handler. The lookup key for errors is the original
/// protocol, even for an unknown ICMPv6 error type (RFC 4443 §2.4).
#[derive(Debug, Clone, Copy)]
#[non_exhaustive]
pub enum Input<'a> {
    /// Complete packet with extension headers removed from the payload.
    Packet {
        packet: IpPacket<'a>,
        payload: &'a [u8],
    },
    /// A checksum-verified ICMP envelope. The invoking packet can be
    /// truncated (RFC 792). Verify addresses, ports and transport-specific
    /// evidence before acting on a report, including any MTU change.
    Error {
        envelope: IpPacket<'a>,
        report: IcmpErrorReport,
        quote: icmp::IpPacketQuote,
        /// Original IP length, including headers, before quotation truncation.
        declared_len: usize,
        quoted_payload: &'a [u8],
    },
}

/// Reason a packet did not reach a handler.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum DropReason {
    /// Nothing follows the last IPv6 header.
    NoNextHeader,
    /// Quotation is invalid, opaque or missing its initial fragment.
    UnroutableQuote,
    /// Invalid outer packet or ICMP checksum.
    Malformed(IpPacketError),
    /// An opaque or unsupported extension chain.
    UnsupportedChain,
    /// An outer fragment requires reassembly.
    NeedsReassembly,
    /// No consumer registered for this protocol.
    Unhandled(IpProtocol),
}

/// Saturating receive counters. The caller retains all routing state.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Dispatcher {
    pub unroutable_quotes: u64,
    pub malformed: u64,
    pub unsupported_chains: u64,
    pub needs_reassembly: u64,
    pub unhandled: u64,
}

impl Dispatcher {
    /// Invoke the supplied router at most once. Return `None` from the router
    /// only when no handler is registered for the protocol.
    pub fn dispatch<'a, T>(
        &mut self,
        bytes: &'a [u8],
        route: impl FnOnce(IpProtocol, Input<'a>) -> Option<T>,
    ) -> Result<T, DropReason> {
        self.route(IpPacket::parse(bytes), route)
    }

    /// Deliver an already checked packet, e.g. after a proxy has selected
    /// local delivery instead of forwarding. Reuses the parsed header chain.
    pub fn dispatch_packet<'a, T>(
        &mut self,
        packet: IpPacket<'a>,
        route: impl FnOnce(IpProtocol, Input<'a>) -> Option<T>,
    ) -> Result<T, DropReason> {
        self.route(Ok(packet), route)
    }

    pub(super) fn route<'a, T>(
        &mut self,
        packet: Result<IpPacket<'a>, IpPacketError>,
        route: impl FnOnce(IpProtocol, Input<'a>) -> Option<T>,
    ) -> Result<T, DropReason> {
        packet
            .map_err(DropReason::from)
            .and_then(classify)
            .and_then(|(protocol, input)| {
                route(protocol, input).ok_or(DropReason::Unhandled(protocol))
            })
            .inspect_err(|reason| {
                let count = match reason {
                    DropReason::NoNextHeader => return,
                    DropReason::UnroutableQuote => &mut self.unroutable_quotes,
                    DropReason::Malformed(_) => &mut self.malformed,
                    DropReason::UnsupportedChain => &mut self.unsupported_chains,
                    DropReason::NeedsReassembly => &mut self.needs_reassembly,
                    DropReason::Unhandled(_) => &mut self.unhandled,
                };
                *count = count.saturating_add(1);
            })
    }
}

impl From<IpPacketError> for DropReason {
    fn from(error: IpPacketError) -> Self {
        match error {
            IpPacketError::ExtensionLimit | IpPacketError::Jumbogram => Self::UnsupportedChain,
            _ => Self::Malformed(error),
        }
    }
}

fn upper(packet: IpPacket<'_>) -> Result<(IpProtocol, &[u8]), DropReason> {
    if packet.fragment().is_some_and(|f| f.is_fragmented()) {
        return Err(DropReason::NeedsReassembly);
    }
    if matches!(packet, IpPacket::V6(_)) && packet.protocol() == Some(IpProtocol::NO_NEXT_HEADER) {
        return Err(DropReason::NoNextHeader);
    }
    packet
        .protocol()
        .zip(packet.upper_layer_payload())
        .ok_or(DropReason::UnsupportedChain)
}

fn classify(packet: IpPacket<'_>) -> Result<(IpProtocol, Input<'_>), DropReason> {
    let (protocol, payload) = upper(packet)?;
    let checksum = match packet {
        IpPacket::V4(_) if protocol == IpProtocol::ICMP => internet_checksum(payload),
        IpPacket::V6(v6) if protocol == IpProtocol::ICMPV6 => {
            icmp::icmpv6_checksum(v6.source(), v6.destination(), payload)?
        }
        _ => return Ok((protocol, Input::Packet { packet, payload })),
    };
    if payload.len() < if packet.source().is_ipv4() { 8 } else { 4 } {
        return Err(IpPacketError::Truncated.into());
    }
    if checksum != 0 {
        return Err(IpPacketError::Checksum.into());
    }
    if !icmp::is_icmp_error(packet) {
        return Ok((protocol, Input::Packet { packet, payload }));
    }
    let &[kind, code, _, _, a, b, c, d, ref body @ ..] = payload else {
        return Err(IpPacketError::Truncated.into());
    };
    // Keep strict quote validation shared with IP policy consumers.
    let original = icmp::parse_quote(body).map_err(|_err| DropReason::UnroutableQuote)?;
    if original.source().is_ipv4() != packet.source().is_ipv4() {
        return Err(DropReason::UnroutableQuote);
    }
    let (protocol, quoted_payload) = original
        .protocol()
        .zip(original.upper_layer_payload())
        .ok_or(DropReason::UnroutableQuote)?;
    let declared_len = match original {
        IpPacket::V4(_) => usize::from(u16::from_be_bytes([body[2], body[3]])),
        IpPacket::V6(_) => 40 + usize::from(u16::from_be_bytes([body[4], body[5]])),
    };
    let report = match packet {
        IpPacket::V4(_) => IcmpErrorReport::icmpv4(kind, code, u16::from_be_bytes([c, d]).into()),
        IpPacket::V6(_) => IcmpErrorReport::icmpv6(kind, code, u32::from_be_bytes([a, b, c, d])),
    }
    .with_reporter(packet.source());
    Ok((
        protocol,
        Input::Error {
            envelope: packet,
            report,
            quote: original.into(),
            declared_len,
            quoted_payload,
        },
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ip::{Ipv4Header, Ipv6Header, icmp::IcmpErrorKind};
    use core::net::{Ipv4Addr, Ipv6Addr};

    #[test]
    fn custom_and_udp_receive_borrowed_upper_payload() {
        let mut d = Dispatcher::default();
        let mut bytes = [0; 64];

        const CUSTOM: IpProtocol = IpProtocol::new(253);

        let n = Ipv4Header::new(Ipv4Addr::LOCALHOST, Ipv4Addr::LOCALHOST, CUSTOM)
            .encode(&[], b"test", &mut bytes)
            .unwrap();

        fn route(protocol: IpProtocol, input: Input<'_>) -> Option<usize> {
            let Input::Packet { packet, payload } = input else {
                panic!()
            };
            assert_eq!(packet.protocol(), Some(protocol));
            match protocol {
                IpProtocol::UDP | CUSTOM => Some(payload.len()),
                _ => None,
            }
        }

        assert_eq!(d.dispatch(&bytes[..n], route), Ok(4));
        let header = Ipv6Header::new(
            Ipv6Addr::LOCALHOST,
            Ipv6Addr::LOCALHOST,
            IpProtocol::DESTINATION_OPTIONS,
        );
        let n = header
            .encode(
                &[17, 0, 0, 0, 0, 0, 0, 0, 1, 2, 3, 4, 0, 8, 5, 6],
                &mut bytes,
            )
            .unwrap();
        assert_eq!(
            d.dispatch_packet(IpPacket::parse(&bytes[..n]).unwrap(), route),
            Ok(8)
        );
        assert_eq!(d, Dispatcher::default());
    }

    #[test]
    fn counts_drops_separately() {
        let mut d = Dispatcher::default();
        let mut bytes = [0; 64];
        let header = Ipv4Header::new(Ipv4Addr::LOCALHOST, Ipv4Addr::LOCALHOST, IpProtocol::TCP);
        let n = header.encode(&[], &[0; 8], &mut bytes).unwrap();
        assert_eq!(
            d.dispatch(&bytes[..n], |_, _| None::<()>),
            Err(DropReason::Unhandled(IpProtocol::TCP))
        );
        fn never(_: IpProtocol, _: Input<'_>) -> Option<()> {
            panic!()
        }
        assert_eq!(
            d.dispatch(&bytes[..n - 1], never),
            Err(DropReason::Malformed(IpPacketError::Truncated))
        );
        let n = header
            .try_with_fragment(0, true)
            .unwrap()
            .encode(&[], &[0; 8], &mut bytes)
            .unwrap();
        assert_eq!(
            d.dispatch(&bytes[..n], never),
            Err(DropReason::NeedsReassembly)
        );
        let n = Ipv6Header::new(Ipv6Addr::LOCALHOST, Ipv6Addr::LOCALHOST, IpProtocol::ESP)
            .encode(&[0; 8], &mut bytes)
            .unwrap();
        assert_eq!(
            d.dispatch(&bytes[..n], never),
            Err(DropReason::UnsupportedChain)
        );
        assert_eq!(
            d,
            Dispatcher {
                unroutable_quotes: 0,
                malformed: 1,
                unsupported_chains: 1,
                needs_reassembly: 1,
                unhandled: 1
            }
        );
    }

    #[test]
    fn echo_stays_with_icmp_and_all_truncations_are_rejected() {
        let addr = Ipv4Addr::LOCALHOST;
        let mut bytes = [0; 28];
        Ipv4Header::new(addr, addr, IpProtocol::ICMP)
            .encode(&[], &[8, 0, 247, 255, 0, 0, 0, 0], &mut bytes)
            .unwrap();
        let mut d = Dispatcher::default();
        for end in 0..bytes.len() {
            assert!(matches!(
                d.dispatch(&bytes[..end], |_, _| -> Option<()> { panic!() }),
                Err(DropReason::Malformed(_))
            ));
        }
        let payload = d
            .dispatch(&bytes, |protocol, input| {
                assert_eq!(protocol, IpProtocol::ICMP);
                let Input::Packet { payload, .. } = input else {
                    panic!()
                };
                Some(payload)
            })
            .unwrap();
        assert_eq!(payload, &bytes[20..]);
        assert_eq!(payload.as_ptr(), bytes[20..].as_ptr());
        assert_eq!(d.malformed, 28);
    }

    #[test]
    fn rfc792_short_quote_routes_to_tcp() {
        // Independent one's complement sums. The quoted IP length is 60,
        // but only the original header and eight TCP bytes are present.
        let mut bytes = [
            69, 0, 0, 56, 0, 0, 0, 0, 64, 1, 246, 192, 192, 0, 2, 3, 192, 0, 2, 1, 3, 4, 235, 15,
            0, 0, 5, 220, 69, 0, 0, 60, 0, 0, 0, 0, 64, 6, 246, 184, 192, 0, 2, 1, 192, 0, 2, 2, 0,
            1, 2, 3, 4, 5, 6, 7,
        ];
        let mut d = Dispatcher::default();
        d.dispatch(&bytes, |protocol, input| {
            let Input::Error {
                report,
                quote,
                quoted_payload,
                ..
            } = input
            else {
                panic!()
            };
            assert_eq!(protocol, IpProtocol::TCP);
            assert_eq!(quote.protocol, Some(protocol));
            assert_eq!(
                report.kind(),
                Some(IcmpErrorKind::PacketTooBig { mtu: 1500 })
            );
            assert_eq!(quoted_payload, &bytes[48..]);
            Some(())
        })
        .unwrap();
        bytes[55] ^= 1;
        assert_eq!(
            d.dispatch(&bytes, |_, _| -> Option<()> { panic!() }),
            Err(DropReason::Malformed(IpPacketError::Checksum))
        );
    }

    #[test]
    fn rfc4443_unknown_error_follows_quoted_extensions() {
        let addr = Ipv6Addr::LOCALHOST;
        let mut message = [0; 64];
        message[0] = 100;
        Ipv6Header::new(addr, addr, IpProtocol::DESTINATION_OPTIONS)
            .encode(
                &[17, 0, 0, 0, 0, 0, 0, 0, 1, 2, 3, 4, 0, 8, 5, 6],
                &mut message[8..],
            )
            .unwrap();
        let checksum = icmp::icmpv6_checksum(addr, addr, &message).unwrap();
        message[2..4].copy_from_slice(&checksum.to_be_bytes());
        let mut bytes = [0; 104];
        Ipv6Header::new(addr, addr, IpProtocol::ICMPV6)
            .encode(&message, &mut bytes)
            .unwrap();
        let mut d = Dispatcher::default();
        d.dispatch(&bytes, |protocol, input| {
            let Input::Error {
                report,
                quoted_payload,
                ..
            } = input
            else {
                panic!()
            };
            assert_eq!(protocol, IpProtocol::UDP);
            assert_eq!(report.kind(), None);
            assert_eq!(quoted_payload, &message[56..]);
            Some(())
        })
        .unwrap();
        bytes[8] ^= 1;
        assert_eq!(
            d.dispatch(&bytes, |_, _| -> Option<()> { panic!() }),
            Err(DropReason::Malformed(IpPacketError::Checksum))
        );
    }

    #[test]
    fn experimental_protocols_are_opaque() {
        let mut d = Dispatcher::default();
        let addr = Ipv6Addr::LOCALHOST;
        for number in [253, 254] {
            let mut bytes = [0; 64];
            let protocol = IpProtocol::new(number);
            for body in [
                &b"test"[..],
                &[6, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 9, 9, 9, 9],
            ] {
                let n = Ipv6Header::new(addr, addr, protocol)
                    .encode(body, &mut bytes)
                    .unwrap();
                assert_eq!(
                    d.dispatch(&bytes, |p, i| {
                        let Input::Packet { payload, .. } = i else {
                            panic!()
                        };
                        Some((p, payload))
                    }),
                    Ok((protocol, body))
                );
                assert_eq!(
                    icmp::IpPacketQuote::parse(&bytes[..n]).unwrap().protocol,
                    Some(protocol)
                );
            }
        }
    }

    #[test]
    fn icmp_bounds_and_quote_classification() {
        let mut d = Dispatcher::default();
        let mut bytes = [0; 96];
        let a = Ipv4Addr::LOCALHOST;
        let h = Ipv4Header::new(a, a, IpProtocol::ICMP);
        for i in 0..8 {
            let n = h.encode(&[], &[0; 8][..i], &mut bytes).unwrap();
            assert_eq!(
                d.dispatch(&bytes[..n], |_, _| Some(())),
                Err(DropReason::Malformed(IpPacketError::Truncated))
            );
        }
        let mut msg = [0; 36];
        msg[0] = 3;
        Ipv4Header::new(a, a, IpProtocol::TCP)
            .try_with_fragment(0, true)
            .unwrap()
            .encode(&[], &[1; 8], &mut msg[8..])
            .unwrap();
        for (i, result) in [(0, Ok(28)), (1, Err(DropReason::UnroutableQuote))] {
            msg[16] ^= i;
            msg[2..4].fill(0);
            let c = internet_checksum(&msg);
            msg[2..4].copy_from_slice(&c.to_be_bytes());
            let n = h.encode(&[], &msg, &mut bytes).unwrap();
            assert_eq!(
                d.dispatch(&bytes[..n], |_, input| {
                    let Input::Error { declared_len, .. } = input else {
                        panic!()
                    };
                    Some(declared_len)
                }),
                result
            );
        }
        assert_eq!(d.needs_reassembly, 0);
        assert_eq!(d.unroutable_quotes, 1);
        let a = Ipv6Addr::LOCALHOST;
        let h = Ipv6Header::new(a, a, IpProtocol::ICMPV6);
        let mut info = [200, 0, 0, 0];
        let c = icmp::icmpv6_checksum(a, a, &info).unwrap();
        info[2..].copy_from_slice(&c.to_be_bytes());
        h.encode(&info, &mut bytes).unwrap();
        assert_eq!(d.dispatch(&bytes, |p, _| Some(p)), Ok(IpProtocol::ICMPV6));
    }
}
