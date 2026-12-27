//! Borrowed TCP segments with checked framing and a caller-owned output buffer.

use super::policy::PreparedOptions;
use rama_core::bytes::{Buf, BufMut};
use rama_net::ip::{InternetChecksum, Ipv4Header, Ipv6Header};
use std::net::IpAddr;

mod options;

pub use options::{OptionKind, OptionShape, Options, TcpOption};

bitflags::bitflags! {
    /// TCP control bits (RFC 9293 §3.1). All eight bits have defined meanings.
    /// The adjacent reserved bits are recorded separately in [Header::reserved].
    #[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
    pub struct Flags: u8 {
        /// The sender has no more data. FIN consumes one sequence number.
        const FIN = 1 << 0;

        /// Synchronize sequence numbers. SYN consumes one sequence number.
        const SYN = 1 << 1;

        /// Reset the connection.
        const RST = 1 << 2;

        /// Request prompt delivery of queued data to the receiving application.
        const PSH = 1 << 3;

        /// The acknowledgment field contains the next expected sequence number.
        const ACK = 1 << 4;

        /// The urgent pointer is significant.
        const URG = 1 << 5;

        /// Echo congestion experienced, or negotiate ECN on SYN (RFC 3168 §6.1).
        const ECE = 1 << 6;

        /// Signal congestion window reduction, or offer ECN on SYN (RFC 3168 §6.1).
        const CWR = 1 << 7;
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    Short,
    Offset,
    Flags,
    Options,
    Checksum,
    AddressFamily,
    Length,
    Policy(&'static str),
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "invalid TCP segment ({self:?})")
    }
}

impl std::error::Error for Error {}

/// TCP fields in host byte order. The writer derives data offset and checksum.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Header {
    pub source: u16,
    pub destination: u16,
    pub seq: u32,
    pub ack: u32,
    pub flags: Flags,
    pub window: u16,
    pub urgent: u16,
    /// Low nibble of byte 12, retained on receive and zero on transmit.
    pub reserved: u8,
}

/// TCP header size before options, in bytes (RFC 9293 §3.1).
pub const FIXED_LEN: usize = 20;

/// Maximum TCP option area in bytes. Data Offset holds up to 15 words.
pub const MAX_OPTIONS_LEN: usize = 15 * 4 - FIXED_LEN;

/// Maximum receive window shift count (RFC 7323 §2.3).
pub const MAX_WINDOW_SCALE: u8 = 14;

/// Timestamp option and two alignment NOPs, in bytes (RFC 7323 Appendix A).
pub const ALIGNED_TIMESTAMP_LEN: usize = 12;

/// Combined IPv4 and TCP headers without options, in bytes.
pub const IPV4_OVERHEAD: u32 = (Ipv4Header::BASE_LEN + FIXED_LEN) as u32;

/// Combined IPv6 and TCP headers without extensions or options, in bytes.
pub const IPV6_OVERHEAD: u32 = (Ipv6Header::BASE_LEN + FIXED_LEN) as u32;

const CHECKSUM: std::ops::Range<usize> = 16..18;

impl Header {
    /// A SYN or SYN-ACK with no conflicting control flags.
    pub fn is_opening(&self) -> bool {
        self.reserved <= 0xf
            && self.flags.contains(Flags::SYN)
            && !self.flags.intersects(Flags::RST | Flags::FIN)
    }

    /// The Accurate ECN bit in the low bit of byte 12 (RFC 9768 §3.1.1).
    /// Reading this bit does not imply that AccECN was negotiated.
    pub fn ae(&self) -> bool {
        self.reserved & 1 != 0
    }

    fn validate_flags(&self) -> Result<(), Error> {
        let control = self.flags & (Flags::SYN | Flags::RST | Flags::FIN);
        if self.reserved != 0 || control.bits().count_ones() > 1 {
            return Err(Error::Flags);
        }
        Ok(())
    }

    // The fixed-size input makes every cursor advance below infallible.
    fn read(bytes: &[u8; FIXED_LEN]) -> (Self, usize) {
        let mut input = bytes.as_slice();
        let source = input.get_u16();
        let destination = input.get_u16();
        let seq = input.get_u32();
        let ack = input.get_u32();
        let offset_reserved = input.get_u8();
        let flags = Flags::from_bits_retain(input.get_u8());
        let window = input.get_u16();
        input.advance(2); // The checksum covers the original segment.
        let urgent = input.get_u16();

        let header_len = usize::from(offset_reserved >> 4) * 4;
        (
            Self {
                source,
                destination,
                seq,
                ack,
                flags,
                window,
                urgent,
                reserved: offset_reserved & 0x0f,
            },
            header_len,
        )
    }

    fn write(&self, fixed: &mut [u8; FIXED_LEN], header_len: usize) {
        let mut out = fixed.as_mut_slice();
        out.put_u16(self.source);
        out.put_u16(self.destination);
        out.put_u32(self.seq);
        out.put_u32(self.ack);

        // Data offset counts 32-bit words. Reserved bits must be zero.
        out.put_u8(((header_len / 4) as u8) << 4);
        out.put_u8(self.flags.bits());
        out.put_u16(self.window);
        out.put_u16(0); // Patched once the payload is in place.
        out.put_u16(self.urgent);
    }
}

/// A borrowed TCP segment. Construct a literal for writing or use
/// [Self::parse] for structurally validated received bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Segment<'a> {
    pub header: Header,
    pub options: &'a [u8],
    pub payload: &'a [u8],
}

impl<'a> Segment<'a> {
    /// Verify framing, known option sizes and the mandatory pseudo-header checksum.
    /// Preserve unusual options for observation. The connection checks flag context.
    pub fn parse(src: IpAddr, dst: IpAddr, bytes: &'a [u8]) -> Result<Self, Error> {
        Self::parse_with(&PseudoHeader::new(src, dst)?, bytes)
    }

    pub(super) fn parse_with(pseudo: &PseudoHeader, bytes: &'a [u8]) -> Result<Self, Error> {
        let segment = Self::parse_headers(bytes)?;
        let mut checksum = pseudo.checksum(bytes.len())?;
        checksum.update(bytes);
        if checksum.finish() != 0 {
            return Err(Error::Checksum);
        }

        Ok(segment)
    }

    // Only the saved-SYN metadata path may retain unverified headers.
    pub(super) fn parse_headers(bytes: &'a [u8]) -> Result<Self, Error> {
        let (fixed, body) = bytes.split_first_chunk().ok_or(Error::Short)?;
        let (header, header_len) = Header::read(fixed);
        let option_len = header_len.checked_sub(FIXED_LEN).ok_or(Error::Offset)?;
        let (options, payload) = body.split_at_checked(option_len).ok_or(Error::Offset)?;

        for option in Options(options) {
            option?;
        }

        Ok(Self {
            header,
            options,
            payload,
        })
    }

    /// Check stricter outbound flag and option context before encoding.
    pub fn validate(&self) -> Result<(), Error> {
        self.header.validate_flags()?;
        options::validate(self.header.flags, self.options)
    }

    pub fn iter_options(&self) -> Options<'a> {
        Options(self.options)
    }

    /// Write only after checking the complete segment and output bounds.
    pub fn encode(&self, src: IpAddr, dst: IpAddr, out: &mut [u8]) -> Result<usize, Error> {
        self.encode_split(src, dst, &[], out)
    }

    // A wrapped send queue supplies its second slice as tail. Copy both
    // directly into the packet without making the queue contiguous.
    #[inline]
    pub(super) fn encode_split(
        &self,
        src: IpAddr,
        dst: IpAddr,
        tail: &[u8],
        out: &mut [u8],
    ) -> Result<usize, Error> {
        self.validate()?;
        self.write_split(&PseudoHeader::new(src, dst)?, tail, out)
    }

    #[inline]
    fn write_split(
        &self,
        pseudo: &PseudoHeader,
        tail: &[u8],
        out: &mut [u8],
    ) -> Result<usize, Error> {
        let header_len = FIXED_LEN + self.options.len();
        let size = header_len + self.payload.len() + tail.len();
        let mut checksum = pseudo.checksum(size)?;
        let packet = out.get_mut(..size).ok_or(Error::Short)?;

        let (fixed, mut body) = packet.split_first_chunk_mut().ok_or(Error::Short)?;
        self.header.write(fixed, header_len);
        // Constant-size copies for the common timestamp and SYN layouts.
        match self.options.len() {
            0 => {}
            12 => body.put_slice(&self.options[..12]),
            20 => body.put_slice(&self.options[..20]),
            _ => body.put_slice(self.options),
        }
        for part in [self.payload, tail] {
            if !part.is_empty() {
                body.put_slice(part);
            }
        }

        checksum.update(packet);
        packet[CHECKSUM].copy_from_slice(&checksum.finish().to_be_bytes());
        Ok(size)
    }
}

impl PreparedOptions {
    #[inline]
    pub(super) fn encode(
        &self,
        header: Header,
        pseudo: &PseudoHeader,
        payload: (&[u8], &[u8]),
        out: &mut [u8],
    ) -> Result<usize, Error> {
        let segment = Segment {
            header,
            options: self.layout().bytes(),
            payload: payload.0,
        };
        header.validate_flags()?;
        debug_assert!(options::validate(header.flags, segment.options).is_ok());
        segment.write_split(pseudo, payload.1, out)
    }
}

// RFC 9293 §3.1. Swapping the two addresses preserves the sum, so
// a connection can share this prefix across both directions.
#[derive(Debug)]
pub(super) struct PseudoHeader(InternetChecksum);

impl PseudoHeader {
    pub(super) fn new(src: IpAddr, dst: IpAddr) -> Result<Self, Error> {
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
        sum.update(&[0, 6]);
        Ok(Self(sum))
    }

    // Ordinary IP datagrams only. The extra IPv6 words are zero.
    fn checksum(&self, size: usize) -> Result<InternetChecksum, Error> {
        let len = u16::try_from(size).map_err(|_err| Error::Length)?;
        let mut sum = self.0.clone();
        sum.update(&len.to_be_bytes());
        Ok(sum)
    }
}

#[cfg(test)]
mod tests;
