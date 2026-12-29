//! Connection-scoped wire settings and immutable handshake observations.

use super::capture::SavedSyn;
use super::wire::{self, Flags, Header, OptionKind, Options, Segment, TcpOption};
use rama_core::{
    bytes::Buf,
    extensions::{Extension, ExtensionsRef},
};
use rama_net::ip::{
    ETHERNET_MTU, EcnCodepoint, IpPacket, TrafficClass, profile::Header as IpHeader,
};
use std::{net::SocketAddr, time::Duration};

/// Exact option bytes, including alignment, EOL and padding.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Layout {
    bytes: [u8; wire::MAX_OPTIONS_LEN],
    len: u8,
    // Offset of TSval, or zero when absent. A timestamp starts with kind and length.
    timestamp: u8,
}

impl Layout {
    pub const EMPTY: Self = Self {
        bytes: [0; wire::MAX_OPTIONS_LEN],
        len: 0,
        timestamp: 0,
    };

    pub(super) fn update_echo(&mut self, echo: u32) {
        if self.timestamp != 0 {
            let at = usize::from(self.timestamp) + 4;
            self.bytes[at..at + 4].copy_from_slice(&echo.to_be_bytes());
        }
    }

    /// Validate the complete template. Timestamp words are filled at send time.
    pub fn new(flags: Flags, bytes: &[u8]) -> Result<Self, wire::Error> {
        Segment {
            header: Header {
                flags,
                ..Header::default()
            },
            options: bytes,
            payload: &[],
        }
        .validate()?;
        let mut out = Self::EMPTY;
        for o in Options(bytes).flatten() {
            out.append_option(o);
            let invalid = match OptionKind::from(o[0]) {
                OptionKind::WindowScale => o[2] > wire::MAX_WINDOW_SCALE,
                OptionKind::Sack => true, // Filled from live receive ranges.
                OptionKind::End => o.iter().any(|b| *b != 0),
                _ => false,
            };
            if invalid {
                return Err(wire::Error::Options);
            }
        }
        Ok(out)
    }

    /// Walk the original options without applying negotiation defaults.
    #[inline]
    pub fn iter_options(&self) -> impl Iterator<Item = TcpOption<'_>> {
        Options::from_layout(self)
    }

    pub fn bytes(&self) -> &[u8] {
        &self.bytes[..usize::from(self.len)]
    }

    /// Keep option order, alignment and advertised settings while erasing
    /// timestamps and opaque values. Check replay support separately.
    #[must_use]
    pub fn shape(&self) -> Self {
        let mut layout = Self::EMPTY;
        for option in self.iter_options() {
            layout.append_option_shape(option);
        }
        layout
    }

    // Appending validated slices. Rendering removes groups or replaces them
    // in place, and SACK expansion is capped by the remaining capacity.
    fn append(&mut self, bytes: &[u8]) {
        let start = usize::from(self.len);
        self.bytes[start..start + bytes.len()].copy_from_slice(bytes);
        self.len += bytes.len() as u8;
    }

    // Copy only the framing and the advertised numeric settings. The rest
    // of the option stays zero in a fresh layout, including EOL padding.
    #[inline]
    pub(crate) fn append_option_shape(&mut self, option: TcpOption<'_>) {
        let option = option.bytes();
        let start = usize::from(self.len);
        match OptionKind::from(option[0]) {
            OptionKind::End => {}
            OptionKind::NoOperation => self.bytes[start] = option[0],
            OptionKind::MaxSegmentSize => {
                self.bytes[start..start + 4].copy_from_slice(&option[..4])
            }
            OptionKind::WindowScale => self.bytes[start..start + 3].copy_from_slice(&option[..3]),
            kind => {
                self.bytes[start..start + 2].copy_from_slice(&option[..2]);
                if kind == OptionKind::Timestamp {
                    self.timestamp = self.len + 2;
                }
            }
        }
        self.len += option.len() as u8;
    }

    fn append_option(&mut self, option: &[u8]) {
        if OptionKind::from(option[0]) == OptionKind::Timestamp {
            self.timestamp = self.len + 2;
        }
        self.append(option);
    }

    // Only the connection's private copy changes. Preserve the configured
    // alignment, unknown options and padding when timestamps are declined.
    pub(super) fn negotiate(&mut self, timestamps: bool) {
        if !timestamps && self.timestamp != 0 {
            *self = self.render(Some(Offer::default()), 0, 0, &[]);
        }
    }

    pub(super) fn limit_mss(&mut self, limit: u16) {
        let mut pos = 0;
        for o in Options(self.bytes()).flatten() {
            if OptionKind::from(o[0]) == OptionKind::MaxSegmentSize {
                let mss = (&o[2..]).get_u16().min(limit);
                self.bytes[pos + 2..pos + 4].copy_from_slice(&mss.to_be_bytes());
                break;
            }
            pos += o.len();
        }
    }

    pub fn offer(&self) -> Offer {
        Offer::read(self.bytes())
    }

    pub(super) fn render(
        self,
        peer: Option<Offer>,
        clock: u32,
        echo: u32,
        sacks: &[(u32, u32)],
    ) -> Self {
        let mut out = Self::EMPTY;
        let mut nops = 0;
        let mut removed = false;
        for o in Options(self.bytes()).flatten() {
            let kind = OptionKind::from(o[0]);
            if kind == OptionKind::NoOperation {
                nops += 1;
                continue;
            }
            if peer.is_some_and(|p| match kind {
                OptionKind::WindowScale => p.scale.is_none(),
                OptionKind::SackPermitted => !p.sack,
                OptionKind::Timestamp => p.timestamp.is_none(),
                _ => false,
            }) {
                removed = true;
                nops = 0;
                continue;
            }

            // A leading NOP run belongs to the option it aligns. When SACK-permitted
            // disappears, restore the aligned timestamp words with two NOPs.
            if kind == OptionKind::Timestamp && removed && nops == 0 && out.len % 4 == 0 {
                nops = 2
            }
            out.append(&[1; wire::MAX_OPTIONS_LEN][..nops]);
            nops = 0;
            if kind == OptionKind::End && !sacks.is_empty() {
                break;
            }
            if kind == OptionKind::Timestamp {
                out.timestamp = out.len + 2;
                out.append(&[OptionKind::Timestamp.into(), 10]);
                out.append(&clock.to_be_bytes());
                out.append(&echo.to_be_bytes());
            } else {
                out.append(o);
            }
        }
        out.append(&[1; wire::MAX_OPTIONS_LEN][..nops]);
        let pad = usize::from((2 + 4 - out.len % 4) % 4);
        let count = sacks
            .len()
            .min((wire::MAX_OPTIONS_LEN - usize::from(out.len)).saturating_sub(2 + pad) / 8);
        if count > 0 {
            out.append(&[1; 3][..pad]);
            out.append(&[OptionKind::Sack.into(), (2 + count * 8) as u8]);
            for (a, b) in &sacks[..count] {
                out.append(&a.to_be_bytes());
                out.append(&b.to_be_bytes());
            }
        }
        out.len = out.len.next_multiple_of(4);
        out
    }
}

/// Options from a connection's admitted policy. Only timestamp values
/// change on the common path. Dynamically assembled options are checked.
pub(super) struct PreparedOptions(Layout);

impl PreparedOptions {
    pub(super) fn established(mut layout: Layout, clock: impl FnOnce() -> (u32, u32)) -> Self {
        if layout.timestamp != 0 {
            let (now, echo) = clock();
            let start = usize::from(layout.timestamp);
            let words = &mut layout.bytes[start..start + 8];
            words[..4].copy_from_slice(&now.to_be_bytes());
            words[4..].copy_from_slice(&echo.to_be_bytes());
        }
        Self(layout)
    }

    pub(super) fn checked(flags: Flags, layout: Layout) -> Result<Self, wire::Error> {
        Segment {
            header: Header {
                flags,
                ..Header::default()
            },
            options: layout.bytes(),
            payload: &[],
        }
        .validate()?;
        Ok(Self(layout))
    }

    pub(super) fn layout(&self) -> &Layout {
        &self.0
    }
}

/// Parsed option values. The last usable occurrence wins on input.
/// [Observation::options] retains every original occurrence.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct Offer {
    pub mss: Option<u16>,
    pub scale: Option<u8>,
    pub sack: bool,
    pub timestamp: Option<(u32, u32)>,
}

impl Offer {
    pub(super) fn read(options: &[u8]) -> Self {
        let mut p = Self::default();
        for option in Options(options).decoded().flatten() {
            if let Some(size) = option.mss() {
                if size != 0 {
                    p.mss = Some(size);
                }
            } else if let Some(shift) = option.window_scale() {
                p.scale = Some(shift.min(wire::MAX_WINDOW_SCALE));
            } else if let Some(timestamp) = option.timestamp() {
                p.timestamp = Some(timestamp);
            } else if option.kind() == OptionKind::SackPermitted {
                p.sack = true;
            }
        }
        p
    }
}

/// IP fields and TCP option layout for a single packet class.
/// TCP owns ECN negotiation.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct PacketPolicy {
    /// With a profile, IDs and labels are generated per flow. Literal
    /// identification and flow_label must both be zero in that case.
    pub ip_profile: Option<IpHeader>,
    pub options: Layout,
    pub hop_limit: u8,
    pub traffic_class: TrafficClass,
    /// IPv4 Don't Fragment. Must be true while identification is fixed.
    pub df: bool,
    pub identification: u16,
    pub flow_label: u32,
}

impl Default for PacketPolicy {
    fn default() -> Self {
        Self {
            ip_profile: None,
            options: Layout::EMPTY,
            hop_limit: 64,
            traffic_class: TrafficClass::default(),
            df: true,
            identification: 0,
            flow_label: 0,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Controller {
    NewReno,
    Cubic,
}

/// Frozen connection settings. Construct with struct update syntax using
/// [Self::default]. Admission calls [Self::validate] before emitting a packet.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Policy {
    /// Initial retransmission timeout before RTT samples (RFC 6298 §2.1).
    pub initial_rto: Duration,
    pub syn: PacketPolicy,
    pub syn_ack: PacketPolicy,
    pub data: PacketPolicy,
    pub ack: PacketPolicy,
    pub close: PacketPolicy,
    /// Retransmitted established data. SYN and FIN retries retain their original templates.
    pub retry: PacketPolicy,
    /// Offer classic ECN on the handshake.
    pub ecn: bool,
    /// Unscaled window sent in SYN or SYN-ACK.
    pub initial_window: u16,
    /// Logical receive limit including out-of-order bytes.
    pub receive_capacity: u32,
    /// Logical send limit including unacknowledged bytes.
    pub send_capacity: u32,
    /// Maximum delay for the first in-order segment.
    pub ack_delay: Duration,
    /// Timestamp precision between one millisecond and one second.
    pub timestamp_tick: Duration,
    /// A fixed offset overrides the driver's per-connection random value.
    pub timestamp_offset: Option<u32>,
    /// Initial path MTU in IP bytes. Must fit the endpoint.
    pub mtu: u16,
    /// Send resets for packets without a matching flow or listener.
    /// Disable this when another handler owns unmatched flows.
    pub reset_unknown: bool,
    /// Retransmission limit for passive handshakes.
    pub syn_ack_retries: u8,
    pub reset: PacketPolicy,
    /// Allow small writes while earlier data remains in flight.
    pub nodelay: bool,
    pub controller: Controller,
    /// Minimum interval between new segments. Zero disables pacing.
    pub pacing: Duration,
}

impl Default for Policy {
    fn default() -> Self {
        // The checked encoder recognizes these SYN and timestamp layouts
        // in wire::options::validate. Keep the common case in sync.
        let syn = PacketPolicy {
            options: Layout::new(
                Flags::SYN,
                &[
                    2, 4, 5, 180, 4, 2, 8, 10, 0, 0, 0, 0, 0, 0, 0, 0, 1, 3, 3, 2,
                ],
            )
            .unwrap_or(Layout::EMPTY),
            ..Default::default()
        };
        let normal = PacketPolicy {
            options: Layout::new(Flags::ACK, &[1, 1, 8, 10, 0, 0, 0, 0, 0, 0, 0, 0])
                .unwrap_or(Layout::EMPTY),
            ..Default::default()
        };
        Self {
            initial_rto: Duration::from_secs(1),
            syn,
            syn_ack: syn,
            data: normal,
            ack: normal,
            close: normal,
            retry: normal,
            ecn: false,
            initial_window: 32768,
            receive_capacity: 65535,
            send_capacity: 65535,
            ack_delay: Duration::from_millis(20),
            timestamp_tick: Duration::from_millis(1),
            timestamp_offset: None,
            mtu: ETHERNET_MTU,
            reset_unknown: true,
            syn_ack_retries: 5,
            reset: PacketPolicy::default(),
            nodelay: true,
            controller: Controller::NewReno,
            pacing: Duration::ZERO,
        }
    }
}

/// A stack checks each immutable policy once, before admitting any flows.
#[derive(Clone, Copy, Debug)]
pub(super) struct CheckedPolicy(Policy);

impl CheckedPolicy {
    pub(super) fn new(policy: Policy) -> Result<Self, wire::Error> {
        policy.validate()?;
        Ok(Self(policy))
    }

    pub(super) fn get(&self) -> &Policy {
        &self.0
    }
}

impl Policy {
    /// Check packet templates, time intervals and queue limits.
    pub fn validate(&self) -> Result<(), wire::Error> {
        for (name, valid) in [
            (
                "receive_capacity",
                (1..=16 * 1024 * 1024).contains(&self.receive_capacity),
            ),
            (
                "send_capacity",
                (1..=16 * 1024 * 1024).contains(&self.send_capacity),
            ),
            (
                "initial_window",
                u32::from(self.initial_window) <= self.receive_capacity,
            ),
            ("mtu", self.mtu >= 576),
            (
                "initial_rto",
                (Duration::from_secs(1)..=Duration::from_secs(60)).contains(&self.initial_rto),
            ),
            ("pacing", self.pacing <= Duration::from_secs(60)),
            (
                "timestamp_tick",
                (Duration::from_millis(1)..=Duration::from_secs(1)).contains(&self.timestamp_tick),
            ),
            ("ack_delay", self.ack_delay < Duration::from_millis(500)),
        ] {
            if !valid {
                return Err(wire::Error::Policy(name));
            }
        }
        let offers_timestamps =
            self.syn.options.timestamp != 0 || self.syn_ack.options.timestamp != 0;
        for (p, f) in [
            (self.syn, Flags::SYN),
            (self.syn_ack, Flags::SYN | Flags::ACK),
            (self.data, Flags::ACK),
            (self.ack, Flags::ACK),
            (self.retry, Flags::ACK),
            (self.close, Flags::FIN | Flags::ACK),
            (self.reset, Flags::RST),
        ] {
            match (self.syn.ip_profile, p.ip_profile) {
                (
                    Some(IpHeader::V4 { .. }),
                    Some(IpHeader::V4 {
                        dont_fragment: true,
                        ..
                    }),
                ) => (),
                (a, b) if a == b && !matches!(a, Some(IpHeader::V4 { .. })) => (),
                _ => return Err(wire::Error::Policy("ip_profile")),
            }
            if p.ip_profile.is_some() && (p.identification != 0 || p.flow_label != 0) {
                return Err(wire::Error::Policy("ip_profile"));
            }
            if p.hop_limit == 0 {
                return Err(wire::Error::Policy("hop_limit"));
            }
            // RFC 6864 §4.3 requires unique IDs across all fragmentable
            // datagrams for an address pair and protocol, even on retries.
            if !p.df {
                return Err(wire::Error::Policy("df"));
            }
            if p.flow_label > 0xfffff {
                return Err(wire::Error::Policy("flow_label"));
            }
            if p.traffic_class.ecn() != EcnCodepoint::NotEct {
                return Err(wire::Error::Policy("traffic_class"));
            }
            Layout::new(f, p.options.bytes())?;
            if f.contains(Flags::SYN) {
                let scale = p.options.offer().scale.unwrap_or_default();
                if self.receive_capacity < (1u32 << scale)
                    || self.receive_capacity > (65535u32 << scale)
                {
                    return Err(wire::Error::Policy("receive_capacity for negotiated scale"));
                }
            }
            if !f.intersects(Flags::SYN | Flags::RST)
                && offers_timestamps
                && p.options.timestamp == 0
            {
                return Err(wire::Error::Options);
            }
        }
        Ok(())
    }

    pub(super) fn clock(&self, now: Duration) -> u32 {
        self.timestamp_offset
            .unwrap_or_default()
            .wrapping_add((now.as_nanos() / self.timestamp_tick.as_nanos()) as u32)
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct Negotiated {
    pub local_scale: u8,
    pub peer_scale: u8,
    pub sack: bool,
    pub timestamps: bool,
    pub ecn: bool,
    pub peer_mss: u16,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
/// Opening role of the local endpoint, independent of packet direction.
pub enum Role {
    Active,
    Passive,
}

/// Packet direction at the local endpoint.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Direction {
    Inbound,
    Outbound,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ipv4Evidence {
    pub identification: u16,
    pub dont_fragment: bool,
}

/// A received or emitted SYN or SYN-ACK. See [super::capture::SavedSyn]
/// for the checksum status of a kernel capture.
///
/// The public fields are a snapshot. Editing them changes what consumers see
/// without changing the connection or its negotiated settings.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct Observation {
    /// Whether local IP reassembly reconstructed the packet.
    pub(super) ip_reassembled: bool,
    /// Packet direction relative to the local endpoint.
    pub direction: Direction,
    /// Entire IP packet in bytes, including IP and TCP headers.
    pub packet_len: usize,
    /// TCP data bytes following the header and options.
    pub payload_len: usize,
    /// Total IPv4 option or IPv6 extension length, even if only a prefix was saved.
    pub ip_options_len: usize,
    pub(super) ip_options: [u8; Self::IP_OPTIONS_CAPACITY],
    /// Local endpoint's opening role in either direction.
    pub role: Role,
    /// Sender address and port in the packet.
    pub source: SocketAddr,
    /// Receiver address and port in the packet.
    pub destination: SocketAddr,
    /// Fixed TCP fields before negotiation.
    pub header: Header,
    /// TCP options in wire order, including padding.
    pub options: Layout,
    /// IPv4 TTL or IPv6 Hop Limit.
    pub hop_limit: u8,
    /// DSCP and ECN bits in wire order.
    pub traffic_class: u8,
    /// IPv6 flow label, including zero. Absent for IPv4.
    pub flow_label: Option<u32>,
    /// IPv4 identification and fragmentation policy. Absent for IPv6.
    pub ipv4: Option<Ipv4Evidence>,
}

impl Observation {
    /// Maximum IPv4 option or IPv6 extension bytes retained per handshake packet.
    pub const IP_OPTIONS_CAPACITY: usize = 64;

    /// Whether local IP reassembly reconstructed this opening packet.
    pub fn is_reassembled(&self) -> bool {
        self.ip_reassembled
    }

    /// Borrow the peer's opening packet on this connection, from a userspace
    /// handshake or a saved kernel SYN. Inspect [super::capture::SavedSyn]
    /// directly when the kernel capture's checksum verdict matters.
    pub fn extract(input: &impl ExtensionsRef) -> Option<&Self> {
        Handshake::extract(input).map(|h| &h.peer).or_else(|| {
            input
                .extensions()
                .get_connection_ref::<SavedSyn>()
                .map(|s| &s.observation)
        })
    }

    /// Retained prefix. [Self::ip_options_len] gives the full length.
    pub fn ip_options_or_extensions(&self) -> &[u8] {
        &self.ip_options[..self.ip_options_len.min(Self::IP_OPTIONS_CAPACITY)]
    }

    pub(super) fn capture(role: Role, packet: IpPacket<'_>, s: Segment<'_>) -> Self {
        let mut options = Layout::EMPTY;
        for option in s.iter_options().flatten() {
            options.append_option(option);
        }
        let mut ip_options = [0; Self::IP_OPTIONS_CAPACITY];
        let headers = match packet {
            IpPacket::V4(ip) => ip.options(),
            IpPacket::V6(ip) => {
                let extra = ip.payload().len() - ip.upper_layer_payload().unwrap_or_default().len();
                &ip.payload()[..extra]
            }
        };
        let n = headers.len().min(Self::IP_OPTIONS_CAPACITY);
        ip_options[..n].copy_from_slice(&headers[..n]);
        Self {
            ip_reassembled: packet.is_reassembled(),
            direction: Direction::Inbound,
            packet_len: packet.as_bytes().len(),
            payload_len: s.payload.len(),
            ip_options_len: headers.len(),
            ip_options,
            role,
            source: SocketAddr::new(packet.source(), s.header.source),
            destination: SocketAddr::new(packet.destination(), s.header.destination),
            header: s.header,
            options,
            hop_limit: packet.hop_limit(),
            traffic_class: packet.traffic_class(),
            flow_label: match packet {
                IpPacket::V6(v) => Some(v.flow_label()),
                IpPacket::V4(_) => None,
            },
            ipv4: match packet {
                IpPacket::V4(v) => Some(Ipv4Evidence {
                    identification: v.fragment().identification as u16,
                    dont_fragment: v.dont_fragment(),
                }),
                IpPacket::V6(_) => None,
            },
        }
    }
}

/// Inbound peer evidence and the first outbound SYN, frozen at establishment.
#[derive(Clone, Debug, PartialEq, Eq, Extension)]
#[extension(scope(connection))]
#[non_exhaustive]
pub struct Handshake {
    /// Opening packet received from the remote endpoint.
    pub peer: Observation,
    /// First SYN or SYN-ACK sent by this endpoint.
    pub local: Observation,
    /// Local settings requested before the handshake.
    pub requested: Policy,
    /// Settings in effect after processing the peer’s offer.
    pub negotiated: Negotiated,
}

impl Handshake {
    /// Opening packet in the requested direction and the other side of the handshake.
    pub fn observations(&self, direction: Direction) -> (&Observation, &Observation) {
        match direction {
            Direction::Inbound => (&self.peer, &self.local),
            Direction::Outbound => (&self.local, &self.peer),
        }
    }

    /// Borrow this connection’s handshake. Select a wrapped connection explicitly.
    pub fn extract(stream: &impl ExtensionsRef) -> Option<&Self> {
        stream.extensions().get_connection_ref::<Self>()
    }
}
