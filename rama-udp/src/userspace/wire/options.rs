//! RFC 9868 §§8–12. Mandatory options and bounded surplus framing.
//! Unknown SAFE options are observations. No automatic replies or negotiation.

use DiscardReason::{Length, Limit, Padding, Unsupported};
use rama_core::bytes::Buf;
use rama_net::ip::InternetChecksum;

/// Cap work per packet through EOL, excluding trailing padding.
pub const MAX_OPTIONS_BYTES: usize = 512;
/// Maximum number of options visited, counting NOPs and EOL.
pub const MAX_OPTIONS: usize = 64;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum DiscardReason {
    /// Nonzero alignment byte before OCS.
    Alignment,
    /// The surplus cannot hold an aligned checksum.
    MissingOcs,
    /// Unused OCS, including when IPv4 checksums are optional.
    ZeroOcs,
    /// The surplus checksum failed.
    BadOcs,
    /// A length field is missing, too small or extends beyond the area.
    Length,
    /// Nonzero bytes follow EOL or the transmit list lacks EOL.
    Padding,
    /// Malformed or repeated fragment descriptor.
    Fragment,
    /// Unsupported UNSAFE kind.
    Unsafe,
    /// More than 64 options or 512 bytes through EOL.
    Limit,
    /// An unsupported transmit kind.
    Unsupported,
}

/// Availability of surplus observations, independent of user data.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Options<'a> {
    /// IP payload and UDP length agree.
    Absent,
    /// Surplus present but processing disabled.
    Disabled,
    /// Invalid or unsupported surplus. User data is still available.
    Discarded(DiscardReason),
    /// Validated TLVs through EOL inclusive, without alignment, OCS or trailing padding.
    /// Includes duplicates and unknown SAFE values for observation. Only
    /// the first instance of non-repeatable kinds has meaning (§10).
    Present(&'a [u8]),
    /// A fragment awaiting reassembly, never application data.
    Fragment(Fragment<'a>),
}

pub(super) fn checksum(area: &[u8], length: usize) -> u16 {
    let mut sum = InternetChecksum::new();
    sum.update(&(length as u16).to_be_bytes());
    sum.update(area);
    sum.finish()
}

/// Maximum reassembled UDP size including the header and options.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Mrds {
    /// UDP header, data and per-datagram surplus, in bytes.
    pub size: u16,
    /// Maximum number of reassembled fragments.
    pub segments: u8,
}

impl Mrds {
    /// RFC 9868 §11.6 defaults before receiving an advertisement.
    pub const fn minimum(ipv4: bool) -> Self {
        Self {
            size: if ipv4 { 2926 } else { 2886 },
            segments: 2,
        }
    }
}

/// First occurrence of each mandatory option, in host byte order.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Report {
    /// A failed additional payload checksum is advisory (§11.3).
    pub apc_valid: Option<bool>,
    /// Receiver hint, independent of path MTU.
    pub mds: Option<u16>,
    /// Peer reassembly advertisement.
    pub mrds: Option<Mrds>,
    /// Opaque token from REQ, including zero.
    pub request: Option<u32>,
    /// Token echoed by the peer in RES.
    pub response: Option<u32>,
}

impl Report {
    pub(in crate::userspace) fn merge_fragment(&mut self, next: Self) {
        if let Some(size) = next.mds {
            self.mds = Some(self.mds.unwrap_or(size).min(size));
        }
        if let Some(limit) = next.mrds {
            let prev = self.mrds.unwrap_or(limit);
            self.mrds = Some(Mrds {
                size: prev.size.min(limit.size),
                segments: prev.segments.min(limit.segments),
            });
        }
        self.request = next.request.or(self.request);
        self.response = next.response.or(self.response);
    }
}

/// Offset and RDOS count bytes from the original UDP header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Fragment<'a> {
    /// Unique within the UDP tuple for the reassembly lifetime.
    pub id: u32,
    /// First data byte relative to the original UDP header.
    pub offset: u16,
    /// Original UDP length, carried only by the terminal fragment.
    pub rdos: Option<u16>,
    /// Bytes after Frag. Start, including any original surplus.
    pub data: &'a [u8],
    /// Options applying to this individual fragment.
    pub report: Report,
}

impl Fragment<'_> {
    /// Section 11.4 assigns offset zero to the single-fragment form.
    pub fn standalone(&self) -> bool {
        self.offset == 0 && self.rdos.is_some()
    }

    pub(in crate::userspace) fn start(&self) -> Option<usize> {
        let start = if self.standalone() {
            0
        } else {
            usize::from(self.offset.checked_sub(8)?)
        };
        let end = 8 + start + self.data.len();
        if end > 65535
            || (self.data.is_empty() && !self.standalone())
            || self
                .rdos
                .is_some_and(|n| !(8..=end).contains(&usize::from(n)))
        {
            return None;
        }
        Some(start)
    }
}

pub(in crate::userspace) fn crc(data: &[u8]) -> u32 {
    let mut hasher = rama_net::codec::crc32c::Crc32cHasher::new();
    hasher.update(data);
    hasher.finalize()
}

#[derive(Default)]
struct Parsed<'a> {
    used: usize,
    fragment: Option<Fragment<'a>>,
    report: Report,
}

// FRAG Start shortens the option area during the walk. Never interpret
// bytes from the fragment payload as options or EOL padding.
fn scan<'a>(
    bytes: &'a [u8],
    payload: Option<&[u8]>,
    transmit: bool,
    mut visit: impl FnMut(UdpOption<'a>),
) -> Result<Parsed<'a>, DiscardReason> {
    let mut result = Parsed::default();
    let mut seen = 0u8;
    let mut rest = bytes;
    for _ in 0..MAX_OPTIONS {
        let Some((&kind, tail)) = rest.split_first() else {
            break;
        };
        if result.used >= MAX_OPTIONS_BYTES {
            return Err(Limit);
        }
        if kind <= 1 {
            visit(UdpOption(&rest[..1]));
        }
        if kind == 0 {
            if tail.iter().any(|&b| b != 0) {
                return Err(Padding);
            }
            result.used += 1;
            return Ok(result);
        }
        if kind == 1 {
            result.used += 1;
            rest = tail;
            continue;
        }
        if kind >= 192 {
            return Err(DiscardReason::Unsafe);
        }
        if kind == 3
            && !matches!(tail, [10, ..] if tail.len() >= 9)
            && !matches!(tail, [12, ..] if tail.len() >= 11)
        {
            return Err(DiscardReason::Fragment);
        }
        let length = match tail {
            [255, hi, lo, ..] => {
                let n = usize::from(u16::from_be_bytes([*hi, *lo]));
                if n < 255 {
                    return Err(Length);
                }
                n
            }
            [255, ..] | [] => return Err(Length),
            [n, ..] => usize::from(*n),
        };
        let min = match kind {
            2 | 6 | 7 => 6,
            4 | 127 => 4,
            5 => 5,
            8 => 10,
            _ => 2,
        };
        if length < min {
            return Err(Length);
        }
        let Some((option, remaining)) = rest.split_at_checked(length) else {
            return Err(Length);
        };
        result.used += length;
        if result.used > MAX_OPTIONS_BYTES {
            return Err(Limit);
        }
        visit(UdpOption(option));
        rest = remaining;
        if kind > 7 {
            if transmit {
                return Err(Unsupported);
            }
            continue;
        }
        if seen & (1 << kind) != 0 {
            if kind == 3 {
                return Err(DiscardReason::Fragment);
            }
            if transmit {
                return Err(Unsupported);
            }
            continue;
        }
        seen |= 1 << kind;
        let mut value = &option[2..];

        match (kind, length) {
            (2, 6) => {
                // RFC 9868 §11.3 explicitly specifies network byte order.
                // Its iSCSI reference uses the same CRC with different wire order.
                if let Some(data) = payload {
                    result.report.apc_valid = Some(value.get_u32() == crc(data));
                }
            }
            (3, _) if !transmit => {
                let start = usize::from(value.get_u16())
                    .checked_sub(10)
                    .ok_or(DiscardReason::Fragment)?;
                if start < result.used || start > bytes.len() {
                    return Err(DiscardReason::Fragment);
                }
                let id = value.get_u32();
                let offset = value.get_u16();
                let rdos = (length == 12).then(|| value.get_u16());
                rest = &bytes[result.used..start];
                let fragment = Fragment {
                    id,
                    offset,
                    rdos,
                    data: &bytes[start..],
                    report: Report::default(),
                };
                fragment.start().ok_or(DiscardReason::Fragment)?;
                result.fragment = Some(fragment);
            }
            (4, 4) => result.report.mds = Some(value.get_u16()),
            (5, 5) => {
                result.report.mrds = Some(Mrds {
                    size: value.get_u16(),
                    segments: value.get_u8(),
                })
            }
            (6, 6) => result.report.request = Some(value.get_u32()),
            (7, 6) => result.report.response = Some(value.get_u32()),
            _ if transmit => return Err(Unsupported),
            (2, _) => result.report.apc_valid = Some(false),
            _ => {}
        }
    }
    if !rest.is_empty() {
        return Err(Limit);
    }
    if transmit {
        return Err(Padding);
    }
    Ok(result)
}

/// One UDP option with checked framing, borrowed from the surplus area.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UdpOption<'a>(&'a [u8]);

impl<'a> UdpOption<'a> {
    /// Wire kind, including unknown values.
    pub fn kind(self) -> u8 {
        self.0[0]
    }

    /// The complete option, including its kind and any length bytes.
    pub fn bytes(self) -> &'a [u8] {
        self.0
    }

    /// Data after the short or extended header (RFC 9868 §10).
    /// EOL and NOP have no data.
    pub fn value(self) -> &'a [u8] {
        match self.0 {
            [_, 255, _, _, data @ ..] | [_, _, data @ ..] => data,
            _ => &[],
        }
    }
}

/// Visit a datagram's UDP options in wire order, including duplicates, NOPs
/// and EOL. Pass the body from [Options::Present], without alignment or OCS.
/// Use [UdpOption::value] to skip the short or extended length field.
///
/// A malformed suffix or a fragment can return an error after earlier calls.
/// Discard partial results on error. This walk does not verify checksums.
pub fn visit_options<'a>(
    bytes: &'a [u8],
    visit: impl FnMut(UdpOption<'a>),
) -> Result<(), DiscardReason> {
    if bytes.len() > MAX_OPTIONS_BYTES {
        return Err(Limit);
    }
    let parsed = scan(bytes, None, false, visit)?;
    if parsed.fragment.is_some() {
        return Err(DiscardReason::Fragment);
    }
    Ok(())
}

pub(in crate::userspace) fn report(options: &[u8], payload: &[u8]) -> Result<Report, super::Error> {
    scan(options, Some(payload), false, |_| {})
        .map(|p| p.report)
        .map_err(|_error| super::Error::Options)
}

#[cfg(test)]
pub(in crate::userspace) fn decode(bytes: &[u8], odd: bool, enabled: bool) -> Options<'_> {
    decode_area(bytes, usize::from(odd), enabled, false)
}

pub(in crate::userspace) fn decode_area(
    bytes: &[u8],
    payload_len: usize,
    enabled: bool,
    allow_zero: bool,
) -> Options<'_> {
    if bytes.is_empty() {
        return Options::Absent;
    }
    if !enabled {
        return Options::Disabled;
    }
    let area = if !payload_len.is_multiple_of(2) {
        let Some(area) = bytes.strip_prefix(&[0]) else {
            return Options::Discarded(DiscardReason::Alignment);
        };
        area
    } else {
        bytes
    };
    let [hi, lo, body @ ..] = area else {
        return Options::Discarded(DiscardReason::MissingOcs);
    };
    if *hi == 0 && *lo == 0 {
        if !allow_zero {
            return Options::Discarded(DiscardReason::ZeroOcs);
        }
    } else if checksum(area, bytes.len()) != 0 {
        return Options::Discarded(DiscardReason::BadOcs);
    }
    match scan(body, None, false, |_| {}) {
        Ok(parsed) => match parsed.fragment {
            Some(_) if payload_len != 0 => Options::Discarded(DiscardReason::Fragment),
            Some(mut fragment) => {
                fragment.report = parsed.report;
                fragment.report.apc_valid = None;
                Options::Fragment(fragment)
            }
            None => Options::Present(&body[..parsed.used]),
        },
        Err(reason) => Options::Discarded(reason),
    }
}

pub(in crate::userspace) fn size(options: &[u8], odd: bool) -> Result<usize, super::Error> {
    if options.is_empty() {
        return Ok(0);
    }
    if options.len() > 65525 {
        return Err(super::Error::Length);
    }
    scan(options, None, true, |_| {}).map_err(|_reason| super::Error::Options)?;
    Ok(usize::from(odd) + 2 + options.len())
}

pub(in crate::userspace) fn encode(options: &[u8], out: &mut [u8]) {
    if out.is_empty() {
        return;
    }
    // Count the alignment byte in the length, but align checksum words
    // relative to the UDP header, including for odd application lengths.
    let offset = out.len() - options.len();
    out[..offset].fill(0);
    out[offset..].copy_from_slice(options);
    let ocs = super::nonzero(checksum(options, out.len()));
    out[offset - 2..offset].copy_from_slice(&ocs.to_be_bytes());
}
