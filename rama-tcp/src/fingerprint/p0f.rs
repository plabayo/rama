//! p0f 3.09b raw_sig, pinned to 4abbd20 on little-endian hosts.

use super::{FingerprintError, ipv4, is_syn_ack};
use crate::userspace::{
    Direction, Handshake, Observation,
    capture::SavedSyn,
    wire::{self, Flags, OptionKind},
};
use rama_core::extensions::Extensions;
use rama_net::ip::{ETHERNET_MTU, EcnCodepoint};
use std::fmt;

/// MAX_TCP_OPT in config.h counts all kinds, including EOL. Extra options set `bad`.
const MAX_OPTIONS: usize = 24;
/// The raw signature masks this p0f probe MSS on replies.
const SPECIAL_MSS: u16 = 1331;
/// guess_dist rounds TTL up to one of these starting values.
const INITIAL_TTLS: [u8; 4] = [32, 64, 128, u8::MAX];
/// MAX_DIST in config.h. Longer inferred paths print an unknown distance.
const MAX_DISTANCE: u8 = 35;
/// detect_win_multi keeps the window in bytes below this MSS.
const MIN_MSS_FOR_MULTIPLE: u16 = 100;
/// 3.09b checks the low bit of the ACK word before converting from network
/// order. On little-endian hosts that is bit 24 of the decoded number.
const ACK_QUIRK_MASK: u32 = 0x0100_0000;

/// Space taken by timestamps with the two alignment NOPs.
const TIMESTAMP_COST: u32 = wire::ALIGNED_TIMESTAMP_LEN as u32;
/// detect_win_multi tries standard Ethernet payload sizes even on other links.
const ETHERNET_MSS_V4: u32 = ETHERNET_MTU as u32 - wire::IPV4_OVERHEAD;
/// The equivalent payload size with the longer IPv6 base header.
const ETHERNET_MSS_V6: u32 = ETHERNET_MTU as u32 - wire::IPV6_OVERHEAD;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum Window {
    Bytes(u16),
    Mss(u16),
    Mtu(u16),
}

bitflags::bitflags! {
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
    // Bit order matches the raw_sig names below.
    struct Quirks: u16 {
        /// `df` — The IPv4 sender set Don't Fragment.
        const DF = 1;

        /// `id+` — The IPv4 ID is nonzero with DF set. An atomic datagram
        /// may carry any ID (RFC 6864 §4.1).
        const ID_PLUS = 1 << 1;

        /// `id-` — The IPv4 ID is zero even though fragmentation is allowed.
        const ID_MINUS = 1 << 2;

        /// `ecn` — The IP ECN field is nonzero or TCP carries ECE, CWR or AE.
        /// The opening packet alone cannot show whether negotiation succeeded.
        const ECN = 1 << 3;

        /// `flow` — The IPv6 flow label is nonzero. Its value is omitted.
        const FLOW = 1 << 4;

        /// `seq-` — The sender chose zero as its initial sequence number.
        const SEQ_MINUS = 1 << 5;

        /// `ack+` — ACK is clear but bit 24 of the acknowledgment number is
        /// set. See [ACK_QUIRK_MASK] for the little-endian p0f 3.09b rule.
        const ACK_PLUS = 1 << 6;

        /// `ack-` — The SYN-ACK carries an acknowledgment number of zero.
        const ACK_MINUS = 1 << 7;

        /// `uptr+` — The urgent pointer is nonzero with URG clear, so the
        /// receiver ignores the pointer (RFC 9293 §3.1).
        const URG_PTR = 1 << 8;

        /// `urgf+` — The opening segment has URG set, regardless of the pointer.
        const URG = 1 << 9;

        /// `pushf+` — The opening segment has PSH set, even if it carries no data.
        const PUSH = 1 << 10;

        /// `ts1-` — A timestamp option is present with a zero sender clock (TSval).
        const ZERO_TS = 1 << 11;

        /// `ts2+` — The initial SYN echoes a nonzero timestamp (TSecr) before
        /// receiving a timestamp from the peer (RFC 7323 §3.2).
        const ECHO = 1 << 12;

        /// `opt+` — Padding after EOL contains a nonzero byte (RFC 9293 §3.1).
        /// p0f 3.09b skips the final padding byte.
        const PADDING = 1 << 13;

        /// `exws` — The advertised window shift exceeds the limit in RFC 7323
        /// §2.3. The signature retains the raw shift count.
        const SCALE = 1 << 14;

        /// `bad` — More options follow p0f's [MAX_OPTIONS] limit. Rama rejects
        /// malformed option lengths before computing the signature.
        const BAD = 1 << 15;
    }
}

/// Passive TCP signature of a single SYN or SYN-ACK.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct P0f {
    ipv6: bool,
    ttl: u8,
    ip_options_len: u8,
    mss: Option<u16>,
    window: Window,
    scale: u8,
    options: [u8; MAX_OPTIONS],
    count: u8,
    padding: u8,
    quirks: Quirks,
    payload: bool,
}

impl P0f {
    /// Fingerprint the peer. Use the other side of a handshake for MSS fallback.
    pub fn compute(ext: &Extensions) -> Result<Self, FingerprintError> {
        if let Some(h) = Handshake::extract(ext) {
            return Self::compute_from_handshake(h, Direction::Inbound);
        }
        let saved = ext
            .get_connection_ref::<SavedSyn>()
            .ok_or(FingerprintError::Missing)?;
        Self::compute_from_observation(&saved.observation)
    }

    /// Include the initiating SYN when normalizing a server window.
    pub fn compute_from_handshake(
        handshake: &Handshake,
        direction: Direction,
    ) -> Result<Self, FingerprintError> {
        let (packet, opposite) = handshake.observations(direction);
        Self::compute_from_observations(packet, opposite)
    }

    /// Fingerprint the first packet of a pair captured outside a live handshake.
    /// The caller matches the flow. For a SYN-ACK, supply the initiating
    /// SYN of the same IP family. Only its advertised MSS is used, which
    /// survives IP reassembly. For a client SYN the opposite packet is ignored.
    pub fn compute_from_observations(
        packet: &Observation,
        opposite: &Observation,
    ) -> Result<Self, FingerprintError> {
        Self::from_packet(packet, Some(opposite))
    }

    /// Compute from one packet. Some SYN-ACK windows need the initiating SYN.
    pub fn compute_from_observation(o: &Observation) -> Result<Self, FingerprintError> {
        Self::from_packet(o, None)
    }

    fn from_packet(
        o: &Observation,
        opposite: Option<&Observation>,
    ) -> Result<Self, FingerprintError> {
        let server = is_syn_ack(o)?;
        if server
            && let Some(syn) = opposite
            && (!syn.header.is_opening()
                || syn.header.flags.contains(Flags::ACK)
                || syn.ipv4.is_some() != o.ipv4.is_some())
        {
            return Err(FingerprintError::Invalid);
        }
        let h = &o.header;
        let mut quirks = Quirks::empty();
        if let Some(v4) = ipv4(o)? {
            quirks.set(Quirks::DF, v4.dont_fragment);
            quirks.set(Quirks::ID_PLUS, v4.dont_fragment && v4.identification != 0);
            quirks.set(
                Quirks::ID_MINUS,
                !v4.dont_fragment && v4.identification == 0,
            );
        } else {
            if o.ip_options_len != 0 {
                return Err(FingerprintError::Unsupported);
            }
            quirks.set(Quirks::FLOW, o.flow_label != Some(0));
        }
        quirks.set(
            Quirks::ECN,
            EcnCodepoint::from_bits(o.traffic_class) != EcnCodepoint::NotEct
                || h.flags.intersects(Flags::CWR | Flags::ECE)
                || h.ae(),
        );
        quirks.set(Quirks::SEQ_MINUS, h.seq == 0);
        quirks.set(Quirks::ACK_PLUS, !server && h.ack & ACK_QUIRK_MASK != 0);
        quirks.set(Quirks::ACK_MINUS, server && h.ack == 0);
        quirks.set(
            Quirks::URG_PTR,
            !h.flags.contains(Flags::URG) && h.urgent != 0,
        );
        quirks.set(Quirks::URG, h.flags.contains(Flags::URG));
        quirks.set(Quirks::PUSH, h.flags.contains(Flags::PSH));
        let mut options = [0; MAX_OPTIONS];
        let mut count = 0;
        let mut mss = 0;
        let mut scale = 0;
        let mut timestamp = false;
        let mut padding = 0;
        for option in o.options.iter_options() {
            if count == MAX_OPTIONS {
                quirks.insert(Quirks::BAD);
                break;
            }
            options[count] = option.kind().into();
            count += 1;
            if let Some(size) = option.mss() {
                mss = size;
            } else if let Some(shift) = option.window_scale() {
                scale = shift;
                if shift > wire::MAX_WINDOW_SCALE {
                    quirks.insert(Quirks::SCALE);
                }
            } else if let Some((value, echo)) = option.timestamp() {
                timestamp = value != 0;
                if !timestamp {
                    quirks.insert(Quirks::ZERO_TS);
                }
                if !server && echo != 0 {
                    quirks.insert(Quirks::ECHO);
                }
            } else if let Some(bytes) = option.padding() {
                padding = bytes.len() as u8;
                // 3.09b misses a nonzero byte in the final padding position.
                if let Some((_, rest)) = bytes.split_last() {
                    quirks.set(Quirks::PADDING, rest.iter().any(|&b| b != 0));
                }
            }
        }
        let window = normalize_window(o, mss, timestamp, opposite)?;
        Ok(Self {
            ipv6: o.ipv4.is_none(),
            ttl: o.hop_limit,
            ip_options_len: o.ip_options_len as u8,
            mss: (!(server && mss == SPECIAL_MSS)).then_some(mss),
            window,
            scale,
            options,
            count: count as u8,
            padding,
            quirks,
            payload: o.payload_len != 0,
        })
    }
}

fn normalize_window(
    o: &Observation,
    mss: u16,
    timestamp: bool,
    opposite: Option<&Observation>,
) -> Result<Window, FingerprintError> {
    let raw = Window::Bytes(o.header.window);
    let win = u32::from(o.header.window);
    if mss < MIN_MSS_FOR_MULTIPLE || win == 0 {
        return Ok(raw);
    }
    let mss = u32::from(mss);
    let v6 = o.ipv4.is_none();
    // Use wide arithmetic even for the maximum advertised MSS.
    let multiple = |divisor: u32| {
        (divisor != 0 && win.is_multiple_of(divisor)).then(|| (win / divisor) as u16)
    };
    for divisor in [
        mss,
        if timestamp { mss - TIMESTAMP_COST } else { 0 },
        ETHERNET_MSS_V4,
        ETHERNET_MSS_V4 - TIMESTAMP_COST,
        if v6 { ETHERNET_MSS_V6 } else { 0 },
        if v6 {
            ETHERNET_MSS_V6 - TIMESTAMP_COST
        } else {
            0
        },
    ] {
        if let Some(n) = multiple(divisor) {
            return Ok(Window::Mss(n));
        }
    }
    let header = if v6 {
        wire::IPV6_OVERHEAD
    } else {
        wire::IPV4_OVERHEAD
    } + (o.ip_options_len + o.options.bytes().len()) as u32;
    for divisor in [
        mss + wire::IPV4_OVERHEAD,
        mss + header,
        if v6 { mss + wire::IPV6_OVERHEAD } else { 0 },
        u32::from(ETHERNET_MTU),
    ] {
        if let Some(n) = multiple(divisor) {
            return Ok(Window::Mtu(n));
        }
    }
    if o.header.flags.contains(Flags::ACK) {
        // Only this last fallback needs the initiating SYN. An isolated
        // SYN-ACK cannot tell us whether the peer advertised a divisor.
        let syn = opposite.ok_or(FingerprintError::MissingClientSyn)?;
        let peer = syn
            .options
            .iter_options()
            .take(MAX_OPTIONS)
            .filter_map(|option| option.mss().map(u32::from))
            .last()
            .unwrap_or(0);
        // The reference returns a signed 16-bit multiplier.
        if let Some(n) = multiple(peer).or_else(|| multiple(peer.saturating_sub(TIMESTAMP_COST)))
            && n <= i16::MAX as u16
        {
            return Ok(Window::Mss(n));
        }
    }
    Ok(raw)
}

impl fmt::Display for P0f {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let ttl = self.ttl;
        let distance = INITIAL_TTLS
            .into_iter()
            .find(|&initial| ttl <= initial)
            .unwrap_or(u8::MAX)
            - ttl;
        let version = if self.ipv6 { "6" } else { "4" };
        write!(f, "{version}:{ttl}+")?;
        if distance > MAX_DISTANCE {
            f.write_str("?")?;
        } else {
            write!(f, "{distance}")?;
        }
        write!(f, ":{}:", self.ip_options_len)?;
        match self.mss {
            Some(mss) => write!(f, "{mss}:")?,
            None => f.write_str("*:")?,
        }
        match self.window {
            Window::Bytes(n) => write!(f, "{n}")?,
            Window::Mss(n) => write!(f, "mss*{n}")?,
            Window::Mtu(n) => write!(f, "mtu*{n}")?,
        }
        write!(f, ",{}:", self.scale)?;
        for (i, &kind) in self.options[..usize::from(self.count)].iter().enumerate() {
            if i != 0 {
                f.write_str(",")?;
            }
            match OptionKind::from(kind) {
                OptionKind::End => write!(f, "eol+{}", self.padding)?,
                OptionKind::NoOperation => f.write_str("nop")?,
                OptionKind::MaxSegmentSize => f.write_str("mss")?,
                OptionKind::WindowScale => f.write_str("ws")?,
                OptionKind::SackPermitted => f.write_str("sok")?,
                OptionKind::Sack => f.write_str("sack")?,
                OptionKind::Timestamp => f.write_str("ts")?,
                OptionKind::Unknown(n) => write!(f, "?{n}")?,
            }
        }
        f.write_str(":")?;
        const NAMES: [&str; u16::BITS as usize] = [
            "df", "id+", "id-", "ecn", "flow", "seq-", "ack+", "ack-", "uptr+", "urgf+", "pushf+",
            "ts1-", "ts2+", "opt+", "exws", "bad",
        ];
        let mut bits = self.quirks.bits();
        while bits != 0 {
            f.write_str(NAMES[bits.trailing_zeros() as usize])?;
            bits &= bits - 1;
            if bits != 0 {
                f.write_str(",")?;
            }
        }
        f.write_str(if self.payload { ":+" } else { ":0" })
    }
}

rama_utils::macros::serde_str::impl_serde_str!(serialize display P0f);
