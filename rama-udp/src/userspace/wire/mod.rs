//! Checked, allocation-free UDP framing on ordinary IPv4 and IPv6 packets.

use rama_core::bytes::{Buf, BufMut};
use rama_net::ip::{InternetChecksum, IpPacket, IpPacketError, IpProtocol, Ipv4Header, Ipv6Header};
use std::{
    fmt,
    net::{IpAddr, SocketAddr},
};

mod options;
pub use options::{
    DiscardReason, Fragment, MAX_OPTIONS, MAX_OPTIONS_BYTES, Mrds, Options, Report, UdpOption,
    visit_options,
};
pub(super) use options::{crc, decode_area, report};

#[cfg(test)]
mod tests;

/// Fixed UDP header length in bytes (RFC 768).
pub const HEADER_LEN: usize = 8;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    Ip(IpPacketError),
    Protocol,
    Port,
    Length,
    Checksum,
    Options,
    AddressFamily,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "invalid UDP packet ({self:?})")
    }
}

impl std::error::Error for Error {}

impl From<IpPacketError> for Error {
    fn from(error: IpPacketError) -> Self {
        Self::Ip(error)
    }
}

#[derive(Default, Debug, Clone, Copy, PartialEq, Eq)]
pub enum Checksum {
    #[default]
    Required,
    /// Omit on IPv4 transmit, permit omission on IPv4 receive.
    OmitIpv4,
}

/// Only fields actually present on the corresponding IP family.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IpFields {
    V4 {
        dont_fragment: bool,
        identification: u16,
    },
    V6 {
        flow_label: u32,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Header {
    pub source: SocketAddr,
    pub destination: SocketAddr,
    pub hop_limit: u8,
    pub traffic_class: u8,
    pub ip: IpFields,
}

#[derive(Debug, Clone, Copy)]
pub struct Datagram<'a> {
    pub header: Header,
    pub checksum: u16,
    pub payload: &'a [u8],
    pub options: Options<'a>,
    pub packet_len: usize,
}

fn nonzero(value: u16) -> u16 {
    if value == 0 { u16::MAX } else { value }
}

// RFC 768 and RFC 8200 §8.1. Zero words contribute nothing, so
// ordinary IPv6 lengths and IPv4 lengths share the same suffix.
#[inline]
fn checksum(src: IpAddr, dst: IpAddr, bytes: &[u8]) -> Result<u16, Error> {
    let mut sum = InternetChecksum::new();
    match (src, dst) {
        (IpAddr::V4(a), IpAddr::V4(b)) => {
            sum.update(&a.octets());
            sum.update(&b.octets());
        }
        (IpAddr::V6(a), IpAddr::V6(b)) => {
            sum.update(&a.octets());
            sum.update(&b.octets());
        }
        _ => return Err(Error::AddressFamily),
    }
    let [hi, lo] = (bytes.len() as u16).to_be_bytes();
    sum.update(&[0, IpProtocol::UDP.value(), hi, lo]);
    sum.update(bytes);
    Ok(sum.finish())
}

impl<'a> Datagram<'a> {
    /// Parse only complete, unfragmented datagrams. Source port zero denotes
    /// an absent reply port (RFC 768). A destination port is required.
    pub fn parse(packet: IpPacket<'a>, mode: Checksum, options: bool) -> Result<Self, Error> {
        let base = Base::parse(packet, mode)?;
        let options = options::decode_area(
            base.surplus,
            base.payload.len(),
            options,
            base.checksum == 0,
        );
        Ok(Self {
            header: base.header,
            checksum: base.checksum,
            payload: base.payload,
            options,
            packet_len: packet.as_bytes().len(),
        })
    }
}

// Delay all option work until the receive binding has opted in.
pub(super) struct Base<'a> {
    pub header: Header,
    pub checksum: u16,
    pub payload: &'a [u8],
    pub surplus: &'a [u8],
}

impl<'a> Base<'a> {
    #[inline]
    pub(super) fn parse(packet: IpPacket<'a>, mode: Checksum) -> Result<Self, Error> {
        let (frame, bytes) = Self::framing(packet)?;
        if frame.checksum == 0 {
            if packet.source().is_ipv6() || mode == Checksum::Required {
                return Err(Error::Checksum);
            }
        } else if checksum(packet.source(), packet.destination(), bytes)? != 0 {
            return Err(Error::Checksum);
        }
        Ok(frame)
    }

    #[inline]
    fn framing(packet: IpPacket<'a>) -> Result<(Self, &'a [u8]), Error> {
        if packet.protocol() != Some(IpProtocol::UDP)
            || packet.fragment().is_some_and(|f| f.is_fragmented())
        {
            return Err(Error::Protocol);
        }
        let bytes = packet.upper_layer_payload().ok_or(Error::Protocol)?;
        let mut fields = bytes.get(..HEADER_LEN).ok_or(Error::Length)?;
        let source = fields.get_u16();
        let destination = fields.get_u16();
        let length = usize::from(fields.get_u16());
        let supplied = fields.get_u16();
        if destination == 0 {
            return Err(Error::Port);
        }
        let payload = bytes.get(HEADER_LEN..length).ok_or(Error::Length)?;
        let src = packet.source();
        let dst = packet.destination();
        let ip = match packet {
            IpPacket::V4(v) => IpFields::V4 {
                dont_fragment: v.dont_fragment(),
                identification: v.fragment().identification as u16,
            },
            IpPacket::V6(v) => IpFields::V6 {
                flow_label: v.flow_label(),
            },
        };
        Ok((
            Self {
                header: Header {
                    source: SocketAddr::new(src, source),
                    destination: SocketAddr::new(dst, destination),
                    hop_limit: packet.hop_limit(),
                    traffic_class: packet.traffic_class(),
                    ip,
                },
                checksum: supplied,
                payload,
                surplus: &bytes[length..],
            },
            &bytes[..length],
        ))
    }
}

impl Header {
    /// Inspect UDP framing on a capture where checksum offload may be pending.
    /// This skips checksum verification. Use [Datagram::parse] for delivery.
    pub fn inspect(packet: IpPacket<'_>) -> Result<Self, Error> {
        Base::framing(packet).map(|(frame, _)| frame.header)
    }

    /// Encode one complete IP packet. An empty options slice emits plain
    /// UDP. Supply ordered mandatory TLVs ending in EOL. The socket API validates peer state.
    #[inline]
    pub fn encode(
        &self,
        payload: &[u8],
        options: &[u8],
        mode: Checksum,
        out: &mut [u8],
    ) -> Result<usize, Error> {
        let size = options::size(options, !payload.len().is_multiple_of(2))?;
        self.encode_body(payload, size, mode, out, |area| {
            options::encode(options, area)
        })
    }

    pub(super) fn encode_fragment(
        &self,
        fragment: Fragment<'_>,
        per_fragment: &[u8],
        out: &mut [u8],
    ) -> Result<usize, Error> {
        let length = if fragment.rdos.is_some() { 12 } else { 10 };
        self.encode_body(
            &[],
            2 + length + per_fragment.len() + fragment.data.len(),
            Checksum::Required,
            out,
            |area| {
                let (ocs, body) = area.split_at_mut(2);
                let mut fields = &mut body[..];
                fields.put_u8(3);
                fields.put_u8(length as u8);
                fields.put_u16((10 + length + per_fragment.len()) as u16);
                fields.put_u32(fragment.id);
                fields.put_u16(fragment.offset);
                if let Some(rdos) = fragment.rdos {
                    fields.put_u16(rdos);
                }
                fields.put_slice(per_fragment);
                fields.copy_from_slice(fragment.data);
                let value = nonzero(options::checksum(body, body.len() + 2));
                ocs.copy_from_slice(&value.to_be_bytes());
            },
        )
    }

    fn encode_body(
        &self,
        payload: &[u8],
        size: usize,
        mode: Checksum,
        out: &mut [u8],
        write: impl FnOnce(&mut [u8]),
    ) -> Result<usize, Error> {
        if self.destination.port() == 0 {
            return Err(Error::Port);
        }
        let length = u16::try_from(HEADER_LEN + payload.len()).map_err(|_error| Error::Length)?;
        let total = usize::from(length) + size;
        let src = self.source.ip();
        let dst = self.destination.ip();
        let (header_len, body) = match (src, dst, self.ip) {
            (
                IpAddr::V4(a),
                IpAddr::V4(b),
                IpFields::V4 {
                    dont_fragment,
                    identification,
                },
            ) => {
                let mut ip =
                    Ipv4Header::new(a, b, IpProtocol::UDP).with_identification(identification);
                ip.dont_fragment = dont_fragment;
                ip.hop_limit = self.hop_limit;
                ip.traffic_class = self.traffic_class;
                (20, ip.encode_header(&[], total, out)?)
            }
            (IpAddr::V6(a), IpAddr::V6(b), IpFields::V6 { flow_label }) => {
                let mut ip =
                    Ipv6Header::new(a, b, IpProtocol::UDP).try_with_flow_label(flow_label)?;
                ip.hop_limit = self.hop_limit;
                ip.traffic_class = self.traffic_class;
                (40, ip.encode_header(total, out)?)
            }
            _ => return Err(Error::AddressFamily),
        };
        let (udp, surplus) = body.split_at_mut(length.into());
        let (mut header, data) = udp.split_at_mut(HEADER_LEN);
        header.put_u16(self.source.port());
        header.put_u16(self.destination.port());
        header.put_u16(length);
        header.put_u16(0);
        data.copy_from_slice(payload);
        if src.is_ipv6() || mode == Checksum::Required {
            let value = nonzero(checksum(src, dst, udp)?);
            udp[6..8].copy_from_slice(&value.to_be_bytes());
        }
        write(surplus);
        Ok(header_len + total)
    }
}

pub(super) use options::size as surplus_size;
