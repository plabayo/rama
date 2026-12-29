//! Controlled, sender-side TCP measurements. See [Trace::capture].

use super::{CaptureError as Error, Flags, Observation, Role, parse_packet, segment};
use crate::userspace::{Direction, Layout, PacketPolicy, Policy};
use rama_net::ip::{
    TrafficClass,
    profile::{Header, IpProfile},
};
use serde::{Serialize, Serializer};
use std::time::Duration;

/// Ordered options without live timestamp values, and IP generation choices.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash, Serialize)]
pub struct PacketShape {
    pub ip: IpProfile,
    #[serde(serialize_with = "serialize_layout")]
    pub options: Layout,
}

fn serialize_layout<S: Serializer>(layout: &Layout, s: S) -> Result<S::Ok, S::Error> {
    s.serialize_bytes(layout.bytes())
}

/// Two measured windows (one unread byte and empty), plus intervals between
/// events. No endpoints, absolute times, sequence space or payload are retained.
#[derive(Clone, Debug, Eq, PartialEq, Hash, Serialize)]
pub struct Trace {
    /// Pure ACK sent while one byte is queued.
    pub ack: PacketShape,
    /// First local write after the receive queue is drained.
    pub data: PacketShape,
    /// Retransmission of that write.
    pub retry: PacketShape,
    /// Standalone FIN after the peer acknowledges the write.
    pub close: PacketShape,
    /// Advertised window with one unread byte, before scaling.
    pub queued_window: u16,
    /// Advertised window after draining the queue, before scaling.
    pub empty_window: u16,
    /// Interval from the first local SYN or SYN-ACK to its retry.
    pub opening_retry: Duration,
    /// Interval from receipt of one byte to the delayed ACK.
    pub ack_delay: Duration,
    /// Interval from the lost write to its retransmission.
    pub data_retry: Duration,
    /// Time per TCP timestamp increment when negotiated.
    pub timestamp_tick: Option<Duration>,
}

impl Observation {
    /// Recover IP defaults only when the hop distance is known.
    pub fn ip_profile(&self, hops: u8) -> Result<IpProfile, Error> {
        let header = match (self.ipv4, self.flow_label) {
            (Some(v), None) => Header::V4 {
                dont_fragment: v.dont_fragment,
                generate_id: v.identification != 0,
            },
            (None, Some(label)) => Header::V6 {
                generate_label: label != 0,
            },
            _ => return Err(Error::Invalid),
        };
        Ok(IpProfile {
            header,
            hop_limit: self
                .hop_limit
                .checked_add(hops)
                .filter(|n| *n != 0)
                .ok_or(Error::Invalid)?,
            traffic_class: TrafficClass::from_bits(self.traffic_class),
        })
    }
}

fn shape(o: &Observation) -> Result<PacketShape, Error> {
    let options = Layout::replay(o.options.shape().bytes()).map_err(|_error| Error::Unsupported)?;
    Ok(PacketShape {
        ip: o.ip_profile(0)?,
        options,
    })
}

// Use millisecond observations so sub-millisecond collection jitter
// does not create a new evidence bucket on every run.
fn rounded(d: Duration) -> Result<Duration, Error> {
    let ms = ((d.as_nanos() + 500_000) / 1_000_000)
        .try_into()
        .map_err(|_error| Error::Unsupported)?;
    Ok(Duration::from_millis(ms))
}

// Payloads are borrowed only long enough to compare the lost write with its retry.
struct Sample<'a> {
    at: Duration,
    packet: Observation,
    payload: &'a [u8],
}

impl<'a> Sample<'a> {
    fn decode(role: Role, (at, bytes): (Duration, &'a [u8])) -> Result<Self, Error> {
        let ip = parse_packet(bytes)?;
        let (tcp, _) = segment(ip, false)?;
        let packet = Observation::capture(role, ip, tcp);
        if packet.ip_options_len != 0
            || packet.is_reassembled()
            || packet.header.reserved != 0
            || packet.header.urgent != 0
        {
            return Err(Error::Unsupported);
        }
        // Reject lossy decoding, including hidden bytes following the end marker.
        if packet.options.bytes() != tcp.options
            || packet
                .options
                .iter_options()
                .filter_map(|opt| opt.padding())
                .flatten()
                .any(|b| *b != 0)
        {
            return Err(Error::Unsupported);
        }
        Ok(Self {
            at,
            packet,
            payload: tcp.payload,
        })
    }

    fn follows(
        &self,
        sender: &Observation,
        seq: u32,
        ack: u32,
        flags: Flags,
        len: usize,
    ) -> Result<(), Error> {
        let p = &self.packet;
        if p.source != sender.source || p.destination != sender.destination {
            return Err(Error::Invalid);
        }
        if p.header.seq != seq
            || p.header.ack != ack
            || p.header.flags != Flags::ACK | flags
            || self.payload.len() != len
        {
            return Err(Error::Invalid);
        }
        Ok(())
    }

    fn timestamp(&self) -> Result<u32, Error> {
        self.packet
            .options
            .offer()
            .timestamp
            .map(|(value, _)| value)
            .ok_or(Error::Invalid)
    }
}

// Normalize the handshake once. All subsequent checks are relative to the
// sender under test, regardless of which endpoint initiated the connection.
struct Exchange<'a> {
    open: Sample<'a>,
    repeated: Sample<'a>,
    peer: Sample<'a>,
    handshake_ack: Sample<'a>,
    inbound: Sample<'a>,
    ack: Sample<'a>,
    data: Sample<'a>,
    retry: Sample<'a>,
    feedback: Sample<'a>,
    fin: Sample<'a>,
}

impl<'a> Exchange<'a> {
    fn decode(role: Role, packets: [(Duration, &'a [u8]); 10]) -> Result<Self, Error> {
        if packets.windows(2).any(|p| p[0].0 > p[1].0) {
            return Err(Error::Invalid);
        }
        let [
            first,
            second,
            third,
            handshake_ack,
            inbound,
            ack,
            data,
            retry,
            feedback,
            fin,
        ] = packets.map(|p| Sample::decode(role, p));
        let (mut open, repeated, peer) = match role {
            Role::Active => (first?, second?, third?),
            Role::Passive => (second?, third?, first?),
        };
        open.packet.direction = Direction::Outbound;
        Ok(Self {
            open,
            repeated,
            peer,
            handshake_ack: handshake_ack?,
            inbound: inbound?,
            ack: ack?,
            data: data?,
            retry: retry?,
            feedback: feedback?,
            fin: fin?,
        })
    }

    fn handshake(&self) -> Result<Layout, Error> {
        let local = &self.open.packet;
        let repeat = &self.repeated.packet;
        let remote = &self.peer.packet;
        if remote.source != local.destination
            || remote.destination != local.source
            || repeat.source != local.source
            || repeat.destination != local.destination
        {
            return Err(Error::Invalid);
        }
        let (syn, response) = match local.role {
            Role::Active => (local, remote),
            Role::Passive => (remote, local),
        };
        let next = syn.header.seq.wrapping_add(1);
        if syn.header.flags.contains(Flags::ACK)
            || !response.header.flags.contains(Flags::ACK)
            || response.header.ack != next
        {
            return Err(Error::Invalid);
        }
        self.handshake_ack.follows(
            syn,
            next,
            response.header.seq.wrapping_add(1),
            Flags::empty(),
            0,
        )?;

        let opening = local
            .opening_layout()
            .map_err(|_error| Error::Unsupported)?;
        remote
            .opening_layout()
            .map_err(|_error| Error::Unsupported)?;
        repeat
            .opening_layout()
            .map_err(|_error| Error::Unsupported)?;
        if local.header != repeat.header || shape(local)? != shape(repeat)? {
            return Err(Error::Invalid);
        }
        let offered = opening.offer();
        let other = remote.options.offer();
        if (offered.scale.is_some() && other.scale.is_none())
            || offered.timestamp.is_some() != other.timestamp.is_some()
        {
            return Err(Error::Unsupported);
        }
        Ok(opening)
    }

    fn transfer(&self) -> Result<(), Error> {
        let local = &self.open.packet;
        let remote = &self.peer.packet;
        let tx = local.header.seq.wrapping_add(1);
        let rx = remote.header.seq.wrapping_add(1);

        // Delay the ACK until one byte is queued, then drain before writing.
        self.inbound.follows(remote, rx, tx, Flags::PSH, 1)?;
        let drained = rx.wrapping_add(1);
        self.ack.follows(local, tx, drained, Flags::empty(), 0)?;

        let len = self.data.payload.len();
        if len == 0 || self.data.payload != self.retry.payload {
            return Err(Error::Invalid);
        }
        self.data.follows(local, tx, drained, Flags::PSH, len)?;
        self.retry.follows(local, tx, drained, Flags::PSH, len)?;
        let end = tx.wrapping_add(len as u32);
        self.feedback
            .follows(remote, drained, end, Flags::empty(), 0)?;
        self.fin.follows(local, end, drained, Flags::FIN, 0)?;

        // No more inbound data arrives. One empty window and one local
        // pure ACK template must explain all remaining observations.
        let empty = self.data.packet.header.window;
        if self.retry.packet.header.window != empty || self.fin.packet.header.window != empty {
            return Err(Error::Unsupported);
        }
        let third = &self.handshake_ack.packet;
        if local.role == Role::Active
            && (third.header.window != empty || shape(third)? != shape(&self.ack.packet)?)
        {
            return Err(Error::Unsupported);
        }
        Ok(())
    }

    fn clock(&self, interval: Duration) -> Result<Option<Duration>, Error> {
        let Some((start, _)) = self.open.packet.options.offer().timestamp else {
            return Ok(None);
        };
        let delta = self.repeated.timestamp()?.wrapping_sub(start);
        let tick = rounded(interval.checked_div(delta).ok_or(Error::Unsupported)?)?;
        if !(Duration::from_millis(1)..=Duration::from_secs(1)).contains(&tick) {
            return Err(Error::Unsupported);
        }

        let third = (self.open.packet.role == Role::Active).then_some(&self.handshake_ack);
        for sample in third.into_iter().chain([
            &self.repeated,
            &self.ack,
            &self.data,
            &self.retry,
            &self.fin,
        ]) {
            let elapsed = sample.at.saturating_sub(self.open.at);
            let clock = tick * sample.timestamp()?.wrapping_sub(start);
            if elapsed.abs_diff(clock) > tick + Duration::from_millis(1) {
                return Err(Error::Unsupported);
            }
        }
        Ok(Some(tick))
    }
}

impl Trace {
    /// Measure a complete controlled exchange at the sender under test.
    ///
    /// # Input
    ///
    /// Record ten consecutive IP packets with complete checksums and monotonic
    /// timestamps. The test harness drops the first local opening and first
    /// local write **after** recording each. Include both lost packets.
    ///
    /// 1. Active open records SYN, SYN retry, SYN-ACK, ACK. Passive open
    ///    records SYN, SYN-ACK, SYN-ACK retry, ACK.
    /// 2. Record one incoming byte and the delayed ACK before reading it.
    /// 3. Drain the queue. Record a local write, its retry, the peer ACK
    ///    and a standalone local FIN.
    ///
    /// # Result
    ///
    /// The first result is the local opening, including live flow identifiers.
    /// Retain only the trace for replay. One exchange is one observation.
    /// Intervals round to milliseconds. The sender clock must agree within
    /// one tick plus 1 ms collection jitter.
    ///
    /// An inconsistent flow or sequence is invalid. A valid exchange that
    /// cannot be reproduced by [Self::apply] is unsupported.
    pub fn capture(
        role: Role,
        packets: [(Duration, &[u8]); 10],
    ) -> Result<(Observation, Self), Error> {
        let exchange = Exchange::decode(role, packets)?;
        let opening = exchange.handshake()?;
        exchange.transfer()?;

        let open = exchange.open.packet;
        let opening_retry = rounded(exchange.repeated.at.saturating_sub(exchange.open.at))?;
        let trace = Self {
            ack: shape(&exchange.ack.packet)?,
            data: shape(&exchange.data.packet)?,
            retry: shape(&exchange.retry.packet)?,
            close: shape(&exchange.fin.packet)?,
            queued_window: exchange.ack.packet.header.window,
            empty_window: exchange.data.packet.header.window,
            opening_retry,
            ack_delay: rounded(exchange.ack.at.saturating_sub(exchange.inbound.at))?,
            data_retry: rounded(exchange.retry.at.saturating_sub(exchange.data.at))?,
            timestamp_tick: exchange.clock(opening_retry)?,
        };

        // Accept evidence only if a fresh policy can represent the observation.
        let mut policy = Policy::for_ip(open.ip_profile(0)?);
        policy.initial_window = open.header.window;
        trace.apply(&mut policy, opening)?;
        Ok((open, trace))
    }

    fn receive_capacity(&self, shift: u8, initial_window: u16) -> Result<u32, Error> {
        // Find the lowest capacity satisfying all three advertised windows.
        let quantum = 1u32 << shift;
        let empty = u32::from(self.empty_window) * quantum;
        let minimum = (u32::from(self.queued_window) * quantum + 1)
            .max(empty)
            .max(u32::from(initial_window));
        if minimum >> shift != u32::from(self.empty_window)
            || (minimum - 1) >> shift != u32::from(self.queued_window)
        {
            return Err(Error::Unsupported);
        }
        Ok(minimum)
    }

    fn check_intervals(&self) -> Result<(), Error> {
        let expected = self
            .opening_retry
            .saturating_mul(2)
            .clamp(Duration::from_secs(3), Duration::from_secs(60));
        if self.data_retry.abs_diff(expected) > Duration::from_millis(5) {
            return Err(Error::Unsupported);
        }
        let times = [
            self.opening_retry,
            self.data_retry,
            self.ack_delay,
            self.timestamp_tick.unwrap_or_default(),
        ];
        if times
            .iter()
            .any(|d| !d.subsec_nanos().is_multiple_of(1_000_000))
        {
            return Err(Error::Unsupported);
        }
        Ok(())
    }

    /// Convert measurements to live generators. A retried handshake has
    /// no RTT sample. The first loss therefore uses the backed-off initial
    /// timeout with the stack's post-handshake floor, never a recorded timer.
    /// Allow 5 ms scheduling error on the data retry. The empty and
    /// one-byte windows must agree to within one advertised unit. Pick the
    /// smallest compatible receive buffer when scaling hides low bits.
    pub fn apply(&self, policy: &mut Policy, opening: Layout) -> Result<(), Error> {
        let offer = opening.offer();
        self.check_intervals()?;
        if self.timestamp_tick.is_some() != offer.timestamp.is_some() {
            return Err(Error::Unsupported);
        }

        // Publish the copy only after all templates and their limits agree.
        let mut p = *policy;
        p.receive_capacity =
            self.receive_capacity(offer.scale.unwrap_or_default(), p.initial_window)?;
        p.initial_rto = self.opening_retry;
        p.ack_delay = self.ack_delay;
        if let Some(tick) = self.timestamp_tick {
            p.timestamp_tick = tick;
        }
        // Both templates must support the measured scale and timestamp policy.
        p.syn.options = opening;
        p.syn_ack.options = opening;
        for (packet, shape) in [
            (&mut p.ack, self.ack),
            (&mut p.data, self.data),
            (&mut p.retry, self.retry),
            (&mut p.close, self.close),
        ] {
            Layout::replay(shape.options.bytes()).map_err(|_error| Error::Unsupported)?;
            if shape.options.offer().timestamp.is_some() != self.timestamp_tick.is_some() {
                return Err(Error::Unsupported);
            }
            *packet = PacketPolicy {
                options: shape.options,
                hop_limit: shape.ip.hop_limit,
                ip_profile: Some(shape.ip.header),
                traffic_class: shape.ip.traffic_class,
                ..*packet
            };
        }
        p.validate().map_err(|_error| Error::Unsupported)?;
        *policy = p;
        Ok(())
    }
}
