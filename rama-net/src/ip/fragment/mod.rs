//! Source fragmentation and local reassembly (RFC 791 §3.2, RFC 8200 §4.5).
//!
//! Prefer PMTU-aware segmentation (RFC 8900). Use [Fragmenter] on complete
//! locally generated packets. Feed incoming fragments to one [Reassembler]
//! per receive owner, before transport lookup. Route every fragment of a
//! datagram to the same owner, including fragments without transport ports.
//! The caller supplies a monotonic clock and drives [Reassembler::expire_one]
//! even when the link is idle. No background tasks or implicit ICMP sends.
//!
//! Use [Reassembler::dispatch] with a shared dispatcher. For a packet that
//! fits, [Fragmenter::write_next] copies it unchanged. A driver that already
//! owns the original buffer can skip the plan entirely in that case.

use super::{IpPacket, IpPacketError, IpProtocol, Ipv6Packet, packet::update_ipv4_checksum};
use core::fmt;

mod reassembly;
pub use reassembly::{DispatchError, Expired, Limits, Reassembler, Usage};

/// Failure to fragment or reassemble an IP packet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// An IP packet failed validation.
    Packet(IpPacketError),
    /// IPv4 DF prohibits fragmentation.
    DontFragment,
    /// The path cannot fit a legal first fragment.
    MtuTooSmall,
    /// Already fragmented or no supported extension/upper-layer layout.
    Unsupported,
    /// Incomplete first header chain (RFC 7112 §5).
    IncompleteHeader,
    /// Overlap other than an exact duplicate.
    Overlap,
    /// Incompatible lengths, fragment flags or ECN markings.
    Conflict,
    /// Admission or per-datagram budget exhausted.
    Limit,
}

impl From<IpPacketError> for Error {
    fn from(e: IpPacketError) -> Self {
        Self::Packet(e)
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Packet(e) => return e.fmt(f),
            Self::DontFragment => "IPv4 DF is set",
            Self::MtuTooSmall => "path MTU too small for IP fragmentation",
            Self::Unsupported => "unsupported IP fragmentation layout",
            Self::IncompleteHeader => "incomplete first fragment header chain",
            Self::Overlap => "overlapping IP fragments",
            Self::Conflict => "inconsistent IP fragments",
            Self::Limit => "IP reassembly limit exceeded",
        })
    }
}

impl core::error::Error for Error {}

// RFC 8200 includes the entire upper-layer header, including TCP options.
fn upper_header(ip: Ipv6Packet<'_>) -> Result<usize, Error> {
    let data = ip.upper_layer_payload().ok_or(Error::Unsupported)?;
    let len = match ip.protocol() {
        Some(IpProtocol::TCP) => {
            let words = data.get(12).ok_or(Error::IncompleteHeader)? >> 4;
            if words < 5 {
                return Err(Error::IncompleteHeader);
            }
            usize::from(words) * 4
        }
        Some(IpProtocol::UDP | IpProtocol::ICMPV6) => 8,
        _ => return Err(Error::Unsupported),
    };

    if len > data.len() {
        return Err(Error::IncompleteHeader);
    }

    Ok(ip.as_bytes().len() - data.len() + len)
}

/// Allocation-free plan for one original packet. All errors except a short
/// output buffer are reported before the first write. A packet that fits
/// passes unchanged. The caller owns ID uniqueness across sockets and ports
/// (RFC 6864 §4.3 and RFC 8200 §4.5).
#[derive(Debug)]
pub struct Fragmenter<'a> {
    bytes: &'a [u8],
    prefix: usize,
    // IPv6 Next Header field to patch. None means IPv4.
    next: Option<usize>,
    id: u32,
    offset: usize,
    stride: usize,
    mtu: usize,
}

impl<'a> Fragmenter<'a> {
    /// Use the packet's existing IPv4 ID or the supplied IPv6 ID. The
    /// effective MTU must also fit the packet endpoint. Never forward IPv6
    /// through this source-only API. For IPv6, the first fragment must fit
    /// the complete TCP, UDP or ICMPv6 header. Other upper layers return
    /// [Error::Unsupported] when fragmentation is required.
    pub fn new(packet: IpPacket<'a>, mtu: usize, ipv6_id: u32) -> Result<Self, Error> {
        let bytes = packet.as_bytes();
        if bytes.len() <= mtu {
            return Ok(Self {
                bytes,
                prefix: 0,
                next: None,
                id: 0,
                offset: 0,
                stride: bytes.len(),
                mtu,
            });
        }

        let (prefix, next, minimum) = match packet {
            IpPacket::V4(ip) => {
                if ip.dont_fragment() {
                    return Err(Error::DontFragment);
                }
                if ip.fragment().is_fragmented() {
                    return Err(Error::Unsupported);
                }
                (ip.header().len(), None, 8)
            }
            IpPacket::V6(ip) => {
                // Only Hop-by-Hop and headers through Routing are repeated.
                // A final Destination Options header belongs after Fragment.
                let mut end = 40;
                let mut prefix = 40;
                let mut next = 6;
                let mut routed = false;
                let mut destination = false;

                for ext in ip.extensions() {
                    let at = end;
                    end += ext.bytes.len();
                    match ext.protocol.value() {
                        0 if at == 40 => {}
                        43 if !routed => {
                            routed = true;
                            destination = false;
                        }
                        60 if !destination => {
                            destination = true;
                            continue;
                        }
                        _ => return Err(Error::Unsupported),
                    }

                    next = at;
                    prefix = end;
                }

                (prefix, Some(next), upper_header(ip)? - prefix)
            }
        };

        let stride = mtu.saturating_sub(prefix + usize::from(next.is_some()) * 8) & !7;
        if stride < minimum {
            return Err(Error::MtuTooSmall);
        }

        Ok(Self {
            bytes,
            prefix,
            next,
            id: ipv6_id,
            offset: 0,
            stride,
            mtu,
        })
    }

    fn header_len(&self) -> usize {
        self.prefix + usize::from(self.next.is_some()) * 8
    }

    /// Number of packets still to emit.
    pub fn remaining(&self) -> usize {
        let left = self.bytes.len() - self.prefix - self.offset;
        if left == 0 {
            return 0;
        }
        1 + left
            .saturating_sub(self.mtu - self.header_len())
            .div_ceil(self.stride)
    }

    /// Total remaining wire bytes, including repeated headers.
    pub fn wire_len(&self) -> usize {
        self.bytes.len() - self.prefix - self.offset + self.remaining() * self.header_len()
    }

    /// Exact space needed by the next write, or zero when finished.
    pub fn next_len(&self) -> usize {
        let left = self.bytes.len() - self.prefix - self.offset;
        if left == 0 {
            0
        } else if left + self.header_len() <= self.mtu {
            left + self.header_len()
        } else {
            self.stride + self.header_len()
        }
    }

    /// Write one packet, returning zero at completion. Short buffers can be retried.
    pub fn write_next(&mut self, out: &mut [u8]) -> Result<usize, IpPacketError> {
        let n = self.next_len();
        if n == 0 {
            return Ok(0);
        }

        let dst = out.get_mut(..n).ok_or(IpPacketError::Truncated)?;
        let h = self.header_len();

        let start = self.prefix + self.offset;
        let end = start + n - h;
        let more = end < self.bytes.len();
        dst[h..].copy_from_slice(&self.bytes[start..end]);
        dst[..self.prefix].copy_from_slice(&self.bytes[..self.prefix]);

        if let Some(next) = self.next {
            let ext = &mut dst[self.prefix..h];
            ext[0] = self.bytes[next];
            ext[1] = 0;
            ext[2..4].copy_from_slice(&(self.offset as u16 | u16::from(more)).to_be_bytes());
            ext[4..].copy_from_slice(&self.id.to_be_bytes());
            dst[next] = 44;
            dst[4..6].copy_from_slice(&((n - 40) as u16).to_be_bytes());
        } else if h != 0 {
            if self.offset != 0 {
                // Preserve copied options' original alignment by replacing
                // non-copied options with single-byte NOPs (RFC 791 §3.1).
                let mut i = 20;
                while i < h && dst[i] != 0 {
                    let kind = dst[i];
                    let len = if kind == 1 {
                        1
                    } else {
                        usize::from(dst[i + 1])
                    };
                    if kind & 128 == 0 {
                        dst[i..i + len].fill(1)
                    }
                    i += len;
                }
            }

            dst[2..4].copy_from_slice(&(n as u16).to_be_bytes());
            dst[6..8].copy_from_slice(
                &((self.offset as u16 >> 3) | (u16::from(more) << 13)).to_be_bytes(),
            );
            update_ipv4_checksum(&mut dst[..h]);
        }

        self.offset += n - h;
        Ok(n)
    }
}
