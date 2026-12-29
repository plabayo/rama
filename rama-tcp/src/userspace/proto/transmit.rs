//! Pick one transmission, then render it directly into the link buffer.

use super::{
    Connection, Failure, PROBE_INTERVAL, RETRY_LIMIT,
    State::{CloseWait, Closed, FinWait1, LastAck, SynReceived, SynSent},
    before,
};
use crate::userspace::{
    Direction, Ipv4Evidence, Observation, Offer, PacketPolicy,
    policy::PreparedOptions,
    wire::{self, Flags, Header, Segment},
};
use rama_net::ip::EcnCodepoint;
use rama_net::ip::{IpProtocol, Ipv4Header, Ipv6Header, profile::Header as IpHeader};
use std::{
    net::{IpAddr, SocketAddr},
    ops::Range,
    time::Duration as Time,
};

// Keep offsets relative to SND.UNA until we borrow the send queue for encoding.
struct Transmission {
    seq: u32,
    flags: Flags,
    bytes: Range<usize>,
    policy: PacketPolicy,
    fresh: bool,
}

impl Transmission {
    fn control(seq: u32, flags: Flags, policy: PacketPolicy) -> Self {
        Self {
            seq,
            flags,
            bytes: 0..0,
            policy,
            fresh: false,
        }
    }
}

impl Connection {
    /// Emit at most one complete IP packet. Provide at least the configured MTU.
    /// A returned packet belongs to the caller until accepted by the link.
    pub fn transmit(&mut self, now: Time, out: &mut [u8]) -> Result<Option<usize>, wire::Error> {
        if out.len() < self.capacity() {
            return Err(wire::Error::Short);
        }
        self.tick(now);
        self.transmit_after_tick(now, out)
    }

    // The driver also ticks flows with no writable link slot.
    pub(in crate::userspace) fn transmit_after_tick(
        &mut self,
        now: Time,
        out: &mut [u8],
    ) -> Result<Option<usize>, wire::Error> {
        debug_assert!(out.len() >= self.packet_bound());
        let Some(segment) = self.next_transmission(now) else {
            return Ok(None);
        };
        self.encode_transmission(segment, now, out).map(Some)
    }

    // Control and recovery take precedence over new data. An ACK can
    // piggyback on any of them except a reset or an initial SYN.
    fn next_transmission(&mut self, now: Time) -> Option<Transmission> {
        if self.state == Closed {
            return None;
        }
        if let Some((seq, abort)) = self.reset.take() {
            if abort {
                self.fail(Failure::Aborted);
            }
            return Some(Transmission::control(seq, Flags::RST, self.policy.reset));
        }
        if matches!(self.state, SynSent | SynReceived) {
            return self.send_syn.then(|| self.handshake_segment(now));
        }
        // RFC 8985 §7.3. Prefer a single new segment to elicit an
        // unambiguous ACK, even when the congestion window is full.
        if self.recovery.tail.is_some_and(|at| at <= now) {
            let flight = self.next.wrapping_sub(self.una);
            let recovering = self.recovery.fast_recovery();
            let limit = if recovering {
                self.recovery
                    .recovery_probe_end(flight, self.mss())
                    .filter(|_| self.neg.sack)
            } else {
                (flight <= self.recovery.cwnd).then_some(self.window)
            };
            if let Some(limit) = limit
                && matches!(self.state, super::Established | CloseWait)
                && self.recovery.packets.len() < super::MAX_FLIGHT
                && flight < self.window.min(self.tx.len() as u32)
            {
                let at = self.send_at();
                if now >= at {
                    let segment = self.fresh_segment(now, limit.min(self.window));
                    self.recovery.probed(self.next);
                    return Some(segment);
                }
                self.recovery.tail = Some(at).filter(|t| Some(*t) < self.recovery.timeout);
            } else if recovering {
                self.recovery.tail = None;
                let mss = self.mss();
                if limit.is_some()
                    && matches!(self.state, super::Established | CloseWait)
                    // FIN is sent separately after the data queue drains.
                    // Keep its sequence number out of data probe accounting.
                    && self.fin.is_none()
                    && self.tx.len() == flight as usize
                    && self.recovery.can_probe_repair(self.next, mss, self.window)
                {
                    let at = self.send_at();
                    if now < at {
                        self.recovery.tail = Some(at).filter(|t| Some(*t) < self.recovery.timeout);
                    } else if let Some(segment) = self.retransmission(self.una, now, true) {
                        return Some(segment);
                    }
                }
            } else {
                self.recovery.tail = None;
                if let Some(seq) = self
                    .recovery
                    .packets
                    .iter()
                    .rev()
                    .find(|p| !p.sacked)
                    .map(|p| p.start)
                    && let Some(segment) = self.retransmission(seq, now, false)
                {
                    let len = if segment.flags.contains(Flags::FIN) {
                        1
                    } else {
                        segment.bytes.len() as u32
                    };
                    self.recovery.probed_tail(seq.wrapping_add(len));
                    return Some(segment);
                }
            }
        }
        // A shrinking window can exclude the tail probe. Still service
        // any ACK due on the same turn.
        if let Some(seq) = self.recovery.retry.take()
            && let Some(segment) = self.retransmission(seq, now, false)
        {
            return Some(segment);
        }
        if self.can_send() && now >= self.send_at() {
            return Some(
                self.fresh_segment(now, self.send_limit(self.next.wrapping_sub(self.una))),
            );
        }
        if self.persist_needed() && self.probe.is_some_and(|at| at <= now) {
            return self.persist_segment(now);
        }

        self.ack
            .filter(|at| *at <= now)
            .map(|_| Transmission::control(self.next, Flags::ACK, self.policy.ack))
    }

    fn handshake_segment(&mut self, now: Time) -> Transmission {
        self.send_syn = false;
        let mut flags = Flags::SYN;
        let policy = if self.state == SynReceived {
            flags |= Flags::ACK;
            flags.set(Flags::ECE, self.neg.ecn);
            self.policy.syn_ack
        } else {
            flags.set(Flags::ECE | Flags::CWR, self.policy.ecn);
            self.policy.syn
        };

        // Only the initial SYN gives an unambiguous RTT sample.
        self.opened = (self.next == self.iss).then_some(now);
        self.next = self.iss.wrapping_add(1);
        self.recovery.timeout.get_or_insert(now + self.recovery.rto);
        Transmission::control(self.iss, flags, policy)
    }

    fn retransmission(&mut self, seq: u32, now: Time, probe_repair: bool) -> Option<Transmission> {
        // Keep the independent RTO until cumulative progress.

        self.recovery.tail = None;
        if let Some((end, size)) = self.path_probe
            && before(seq, end)
        {
            // A retry can no longer prove delivery of the larger packet.
            self.search_high = size - 1;
            self.path_probe = None;
            self.search_at = self.search_at.max(now + PROBE_INTERVAL);
        }

        let mut segment = if self.fin == Some(seq) {
            Transmission::control(seq, Flags::FIN | Flags::ACK, self.policy.close)
        } else {
            let start = seq.wrapping_sub(self.una) as usize;
            let mut end = self
                .tx
                .len()
                .min(self.next.wrapping_sub(self.una) as usize)
                .min(start + self.mss() as usize);
            if self.window != 0 {
                end = end.min(self.window as usize);
            }
            if end <= start {
                return None;
            }
            Transmission {
                seq,
                flags: Flags::ACK,
                bytes: start..end,
                policy: self.policy.retry,
                fresh: false,
            }
        };

        if probe_repair {
            self.recovery.probed_repair(self.next, self.mss());
        }
        if let Some(packet) = self.recovery.packets.iter_mut().find(|p| p.start == seq) {
            packet.distinct_retry_stamp = self.recovery.timeout_recovery
                && self.neg.timestamps
                && now.saturating_sub(packet.sent) >= self.policy.timestamp_tick;
            packet.retried = true;
            packet.timed_out = false;
            packet.later_repair = false;
            packet.loss_accounted = false;
            packet.lost = false;
            packet.sent = now;
            packet.sent_high = self.next;
            segment.bytes.end = segment
                .bytes
                .end
                .min(packet.end.wrapping_sub(self.una) as usize);
            if self.recovery.fast_recovery() {
                self.recovery.retry = self.recovery.next_lost(self.next);
                self.recovery.arm_tail(now);
            } else if self.neg.sack {
                self.recovery.retry = self.recovery.timeout_repair(now, self.mss());
            }
        }
        Some(segment)
    }

    fn fresh_segment(&mut self, now: Time, limit: u32) -> Transmission {
        self.sws = None;
        let seq = self.next;
        let segment = if self.tx.is_empty() {
            self.fin = Some(seq);
            self.state = if self.state == CloseWait {
                LastAck
            } else {
                FinWait1
            };
            self.next = seq.wrapping_add(1);
            Transmission::control(seq, Flags::FIN | Flags::ACK, self.policy.close)
        } else {
            let start = seq.wrapping_sub(self.una) as usize;
            let budget = self.tx.len().min(limit as usize) - start;
            let count = self.data_len(now, start, budget);
            let mut flags = Flags::ACK;
            flags.set(
                Flags::CWR,
                self.neg.ecn && std::mem::take(&mut self.recovery.cwr),
            );
            self.next = seq.wrapping_add(count as u32);
            Transmission {
                seq,
                flags,
                bytes: start..start + count,
                policy: self.policy.data,
                fresh: true,
            }
        };

        self.recovery.sent(now, seq, self.next);
        self.recovery.pace = now + self.policy.pacing;
        segment
    }

    fn data_len(&mut self, now: Time, start: usize, budget: usize) -> usize {
        let mss = self.mss() as usize;
        // Outside fast recovery, send a full SMSS whenever doing so
        // still leaves at least half a segment for the next send.
        let normal = if budget < 2 * mss
            && self.neg.sack
            && (budget < mss + mss / 2 || self.recovery.fast_recovery())
            && (self.window as usize).min(self.tx.len()) >= start + 2 * mss
        {
            self.recovery.bulk_payload(mss as u32, budget as u32) as usize
        } else {
            budget.min(mss)
        };
        // Probe with new data only, once the path is stable and flight empty.
        if start != 0
            || self.search_high <= self.mtu
            || now < self.search_at
            || self.path_probe.is_some()
            || self.recovery.recover.is_some()
        {
            return normal;
        }

        let candidate = self.mtu + (self.search_high - self.mtu).div_ceil(2);
        let bytes = self.mss_at(candidate) as usize;
        let size = self.overhead() as usize + bytes + self.policy.data.options.bytes().len();
        if bytes <= normal || bytes > budget || size <= self.mtu as usize {
            return normal;
        }
        self.path_probe = Some((self.next.wrapping_add(bytes as u32), size as u16));
        bytes
    }

    fn persist_segment(&mut self, now: Time) -> Option<Transmission> {
        // RFC 9293 §3.8.6.1. A responsive peer may advertise zero indefinitely.
        if self.unanswered >= RETRY_LIMIT {
            self.fail(Failure::TimedOut);
            return None;
        }
        self.unanswered += 1;
        self.persist = (2 * self.persist).min(Time::from_secs(60));
        self.probe = Some(now + self.persist);
        if self.tx.is_empty() {
            // Only a FIN remains. Solicit a window update.
            return Some(Transmission::control(
                self.una.wrapping_sub(1),
                Flags::ACK,
                self.policy.ack,
            ));
        }

        // Account for new data immediately. Crossing probes must be
        // acknowledged with the updated SND.NXT.
        if self.next == self.una {
            self.next = self.una.wrapping_add(1);
            self.recovery.sent(now, self.una, self.next);
            self.recovery.timeout = None;
            self.recovery.tail = None;
        }
        if let Some(first) = self.recovery.packets.front_mut() {
            first.retried = true;
            first.timed_out = false;
            first.later_repair = false;
            first.distinct_retry_stamp = false;
        }

        Some(Transmission {
            seq: self.una,
            flags: Flags::ACK,
            bytes: 0..1,
            policy: self.policy.retry,
            fresh: false,
        })
    }

    fn payload_slices(&self, bytes: Range<usize>) -> (&[u8], &[u8]) {
        let (head, tail) = self.tx.as_slices();
        if bytes.end <= head.len() {
            return (&head[bytes], &[]);
        }
        let end = bytes.end - head.len();
        if bytes.start >= head.len() {
            return (&tail[bytes.start - head.len()..end], &[]);
        }
        (&head[bytes.start..], &tail[..end])
    }

    fn ip_fields(&self, mut packet: PacketPolicy) -> PacketPolicy {
        match packet.ip_profile {
            Some(IpHeader::V4 {
                generate_id: true, ..
            }) => {
                packet.identification = (self.ip_seed as u16).max(1);
            }
            Some(IpHeader::V6 {
                generate_label: true,
            }) => {
                packet.flow_label = (self.ip_seed & 0xfffff).max(1);
            }
            _ => (),
        }
        packet
    }

    pub(in crate::userspace) fn final_ack(&self, now: Time) -> FinalAck {
        let mut policy = self.ip_fields(self.policy.ack);
        policy.options = *PreparedOptions::established(policy.options, || {
            (
                self.policy.clock(now).wrapping_add(self.clock_bias),
                self.echo,
            )
        })
        .layout();
        FinalAck {
            next: self.next,
            receive_next: self.rx.next,
            peer_stamp: self.neg.timestamps.then_some(self.latest_stamp),
            policy,
            window: self.window_field(),
            ece: self.ce,
        }
    }

    fn encode_transmission(
        &mut self,
        segment: Transmission,
        now: Time,
        out: &mut [u8],
    ) -> Result<usize, wire::Error> {
        let Transmission {
            seq,
            mut flags,
            bytes,
            policy,
            fresh,
        } = segment;
        let policy = self.ip_fields(policy);
        let count = bytes.len();
        self.ack = None;
        if self.ce && !flags.intersects(Flags::SYN | Flags::RST) {
            flags |= Flags::ECE
        }
        if count > 0 && bytes.end == self.tx.len() {
            flags |= Flags::PSH
        }
        let syn = flags.contains(Flags::SYN);
        let mut sacks = [(0, 0); 4];
        let n = if self.neg.sack
            && !flags.intersects(Flags::SYN | Flags::FIN | Flags::RST)
            && flags.contains(Flags::ACK)
            && count == 0
        {
            let n = self.rx.sacks(&mut sacks);
            if let Some(dup) = self.duplicate.take() {
                sacks.rotate_right(1);
                sacks[0] = dup;
                (n + 1).min(4)
            } else {
                n
            }
        } else {
            0
        };
        let clock = || {
            (
                self.policy.clock(now).wrapping_add(self.clock_bias),
                self.echo,
            )
        };
        let options = if syn || n != 0 || flags.contains(Flags::RST) {
            // A reset can precede negotiation. SYNs and SACKs have variable layouts.
            let filter = if syn {
                self.first_rx.as_ref().map(|o| o.options.offer())
            } else {
                (!self.neg.timestamps).then(Offer::default)
            };
            let (stamp, echo) = clock();
            let mut layout = policy.options.render(filter, stamp, echo, &sacks[..n]);
            if syn {
                layout.limit_mss(self.mtu - self.overhead() as u16);
            }
            PreparedOptions::checked(flags, layout)?
        } else {
            PreparedOptions::established(policy.options, clock)
        };
        let header = Header {
            source: self.local.port(),
            destination: self.peer.port(),
            seq,
            ack: if !flags.contains(Flags::ACK) {
                0
            } else {
                self.rx.next
            },
            flags,
            window: if flags.contains(Flags::RST) {
                0
            } else if syn {
                self.policy.initial_window
            } else {
                self.window_field()
            },
            reserved: 0,
            urgent: 0,
        };
        self.last_window = if syn {
            u32::from(header.window)
        } else {
            u32::from(header.window) << self.neg.local_scale
        };
        let ecn = if fresh && self.neg.ecn {
            EcnCodepoint::Ect0
        } else {
            EcnCodepoint::NotEct
        };
        let traffic_class = policy.traffic_class.with_ecn(ecn).bits();
        let size = wire::FIXED_LEN + options.layout().bytes().len() + count;
        let (src, dst) = (self.local.ip(), self.peer.ip());
        let packet = ip_payload(src, dst, policy, traffic_class, size, out)?;
        options.encode(header, &self.pseudo, self.payload_slices(bytes), packet)?;
        if flags.contains(Flags::ACK) {
            self.last_ack_sent = header.ack;
        }
        let total = size + self.overhead() as usize - wire::FIXED_LEN;
        if syn && self.first_tx.is_none() {
            self.first_tx = Some(Observation {
                ip_reassembled: false,
                direction: Direction::Outbound,
                packet_len: total,
                payload_len: count,
                ip_options: [0; Observation::IP_OPTIONS_CAPACITY],
                ip_options_len: 0,
                role: self.role,
                source: self.local,
                destination: self.peer,
                header,
                options: *options.layout(),
                hop_limit: policy.hop_limit,
                traffic_class,
                flow_label: src.is_ipv6().then_some(policy.flow_label),
                ipv4: src.is_ipv4().then_some(Ipv4Evidence {
                    identification: policy.identification,
                    dont_fragment: policy.df,
                }),
            });
        }
        if src.is_ipv4() && policy.ip_profile.is_some_and(|h| h.generated()) {
            self.ip_seed = u32::from(policy.identification.wrapping_add(1).max(1));
        }
        Ok(total)
    }
}

// Preserve the final TCP fields and rendered options. Addresses and ports
// already live in the lookup key. Only duplicate FINs pay for packet encoding.
#[derive(Clone, Copy, Debug)]
pub(in crate::userspace) struct FinalAck {
    pub(in crate::userspace) next: u32,
    pub(in crate::userspace) receive_next: u32,
    pub(in crate::userspace) peer_stamp: Option<u32>,
    policy: PacketPolicy,
    window: u16,
    ece: bool,
}

impl FinalAck {
    // Reply with the final window and local timestamp. A retransmitted
    // FIN can carry a newer peer timestamp. No receive ranges survive EOF.
    pub(in crate::userspace) fn update_echo(&mut self, stamp: u32) {
        self.peer_stamp = Some(stamp);
        self.policy.options.update_echo(stamp);
    }

    pub(in crate::userspace) fn packet(
        self,
        local: SocketAddr,
        peer: SocketAddr,
    ) -> Result<Vec<u8>, wire::Error> {
        let options = self.policy.options.bytes();
        let size = wire::FIXED_LEN + options.len();
        let mut bytes = vec![
            0;
            size + if local.is_ipv4() {
                Ipv4Header::BASE_LEN
            } else {
                Ipv6Header::BASE_LEN
            }
        ];
        let payload = ip_payload(
            local.ip(),
            peer.ip(),
            self.policy,
            self.policy.traffic_class.bits(),
            size,
            &mut bytes,
        )?;
        let mut flags = Flags::ACK;
        flags.set(Flags::ECE, self.ece);
        let header = Header {
            source: local.port(),
            destination: peer.port(),
            seq: self.next,
            ack: self.receive_next,
            flags,
            window: self.window,
            ..Header::default()
        };
        Segment {
            header,
            options,
            payload: &[],
        }
        .encode(local.ip(), peer.ip(), payload)?;
        Ok(bytes)
    }
}

fn ip_payload(
    a: IpAddr,
    b: IpAddr,
    policy: PacketPolicy,
    tc: u8,
    size: usize,
    out: &mut [u8],
) -> Result<&mut [u8], wire::Error> {
    match (a, b) {
        (IpAddr::V4(a), IpAddr::V4(b)) => {
            let mut ip =
                Ipv4Header::new(a, b, IpProtocol::TCP).with_identification(policy.identification);
            ip.dont_fragment = policy.df;
            ip.hop_limit = policy.hop_limit;
            ip.traffic_class = tc;
            ip.encode_header(&[], size, out)
        }
        (IpAddr::V6(a), IpAddr::V6(b)) => {
            let mut ip = Ipv6Header::new(a, b, IpProtocol::TCP)
                .try_with_flow_label(policy.flow_label)
                .map_err(|_err| wire::Error::Flags)?;
            ip.hop_limit = policy.hop_limit;
            ip.traffic_class = tc;
            ip.encode_header(size, out)
        }
        _ => return Err(wire::Error::AddressFamily),
    }
    .map_err(|_err| wire::Error::Length)
}

/// RFC 9293 §3.10.7.1. Answer unmatched segments without allocating a TCB.
pub(in crate::userspace) fn closed_reply(
    local: SocketAddr,
    peer: SocketAddr,
    s: Segment<'_>,
    p: PacketPolicy,
) -> Result<Vec<u8>, wire::Error> {
    let acked = s.header.flags.contains(Flags::ACK);
    let consumed = s.payload.len() as u32
        + u32::from(s.header.flags.contains(Flags::SYN))
        + u32::from(s.header.flags.contains(Flags::FIN));
    let header = Header {
        source: local.port(),
        destination: peer.port(),
        flags: if acked {
            Flags::RST
        } else {
            Flags::RST | Flags::ACK
        },
        seq: if acked { s.header.ack } else { 0 },
        ack: if acked {
            0
        } else {
            s.header.seq.wrapping_add(consumed)
        },
        ..Default::default()
    };
    let options = p.options.bytes();
    let size = wire::FIXED_LEN + options.len();
    let mut out = vec![
        0;
        size + if local.is_ipv4() {
            Ipv4Header::BASE_LEN
        } else {
            Ipv6Header::BASE_LEN
        }
    ];
    let dst = ip_payload(
        local.ip(),
        peer.ip(),
        p,
        p.traffic_class.bits(),
        size,
        &mut out,
    )?;
    Segment {
        header,
        options,
        payload: &[],
    }
    .encode(local.ip(), peer.ip(), dst)?;
    Ok(out)
}
