//! A single connection. The owner supplies monotonically increasing durations,
//! calls transmit until quiescent or budget exhaustion, and schedules deadline.

use super::{
    Handshake, Negotiated, Observation, Offer, Policy, Role,
    policy::CheckedPolicy,
    receive::Receive,
    recovery::{MAX_FLIGHT, Recovery, before, between},
    wire::{self, Flags, OptionKind, Segment},
};
use rama_core::bytes::Buf;
use rama_net::ip::{
    EcnCodepoint, IpPacket, IpProtocol, dispatch::Input, icmp::IcmpErrorKind, profile::Family,
};
use std::{
    collections::VecDeque,
    net::{IpAddr, SocketAddr},
    time::Duration as Time,
};

mod transmit;

pub(super) use transmit::{FinalAck, closed_reply};

// RFC 5961 §7 leaves the rate to the implementation. Limit each flow.
const CHALLENGE_INTERVAL: Time = Time::from_millis(100);

// RFC 9293 §3.6.1 requires two maximum segment lifetimes.
pub(super) const TIME_WAIT: Time = Time::from_secs(240);

// Space out path searches even on short RTTs. Isolated loss can extend this.
const PROBE_INTERVAL: Time = Time::from_secs(10);

// Eight backed-off retries allow more than three minutes at the minimum RTO.
const RETRY_LIMIT: u8 = 8;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum State {
    SynSent,
    SynReceived,
    Established,
    FinWait1,
    FinWait2,
    Closing,
    CloseWait,
    LastAck,
    TimeWait,
    Closed,
}

use State::{
    CloseWait, Closed, Closing, Established, FinWait1, FinWait2, LastAck, SynReceived, SynSent,
    TimeWait,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Failure {
    Aborted,
    Reset,
    TimedOut,
    Unreachable,
    Shutdown,
}

/// Level-triggered stream readiness. Flushed means peer-acknowledged
/// here. The stream adapter implements socket-style local flush.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Events {
    pub state: State,
    pub readable: usize,
    pub writable: usize,
    pub flushed: bool,
    pub eof: bool,
    pub failure: Option<Failure>,
}

/// One four-tuple and its timers. Provide a single monotonic time base
/// to input, read and transmit. Each call emits at most one packet.
#[derive(Debug)]
pub struct Connection {
    local: SocketAddr,
    peer: SocketAddr,
    policy: Policy,
    // Flow-local generator state, independent of sequence numbers and clocks.
    ip_seed: u32,
    pseudo: wire::PseudoHeader,
    pub(super) clock_bias: u32,
    role: Role,
    state: State,
    failure: Option<Failure>,

    // Handshake evidence and negotiated wire layout.
    first_tx: Option<Observation>,
    first_rx: Option<Observation>,
    neg: Negotiated,
    echo: u32,
    latest_stamp: u32,
    echo_at: Time,
    last_ack_sent: u32,

    // Send sequence space and the peer's advertised window.
    iss: u32,
    una: u32,
    next: u32,
    window: u32,
    window_seq: u32,
    max_window: u32,
    sws: Option<Time>,

    rx: Receive,
    tx: VecDeque<u8>,
    recovery: Recovery,

    reset: Option<(u32, bool)>,
    last_window: u32,
    duplicate: Option<(u32, u32)>,
    send_syn: bool,
    opened: Option<Time>,
    close: bool,
    fin: Option<u32>,
    ack: Option<Time>,
    challenge: Time,
    expiry: Option<Time>,

    // Zero-window persist is independent of path MTU probing.
    probe: Option<Time>,
    persist: Time,
    unanswered: u8,

    mtu: u16,
    search_high: u16,
    path_probe: Option<(u32, u16)>,
    search_at: Time,

    ce: bool,
}

impl Connection {
    /// Construct a deterministic flow with an externally supplied ISN.
    /// Production callers should use Stack, which supplies keyed ISNs and
    /// keyed clock offsets. Passive owners must validate the initial SYN
    /// before allocating the connection, then deliver that packet via input.
    pub fn new(
        local: SocketAddr,
        peer: SocketAddr,
        p: Policy,
        role: Role,
        iss: u32,
    ) -> Result<Self, wire::Error> {
        Self::with_ip_seed(local, peer, p, role, iss, 0)
    }

    /// Like [Self::new], with an independent IP generator seed. The stack
    /// supplies fresh entropy. Use fixed values only in deterministic tests.
    pub fn with_ip_seed(
        local: SocketAddr,
        peer: SocketAddr,
        p: Policy,
        role: Role,
        iss: u32,
        ip_seed: u32,
    ) -> Result<Self, wire::Error> {
        Self::with_policy(local, peer, CheckedPolicy::new(p)?, role, iss, ip_seed)
    }

    pub(super) fn with_policy(
        local: SocketAddr,
        peer: SocketAddr,
        policy: CheckedPolicy,
        role: Role,
        iss: u32,
        ip_seed: u32,
    ) -> Result<Self, wire::Error> {
        let p = *policy.get();
        if p.syn
            .ip_profile
            .is_some_and(|h| h.family() != Family::of(local.ip()))
            || local == peer
            || local.is_ipv4() != peer.is_ipv4()
            || [local, peer].iter().any(|a| {
                matches!(a,SocketAddr::V6(v) if v.scope_id()!=0 || v.flowinfo()!=0)
                    || a.ip().is_unspecified()
                    || a.ip().is_multicast()
                    || a.port() == 0
                    || matches!(a.ip(),IpAddr::V4(v) if v.is_broadcast())
            })
            || local.is_ipv6() && p.mtu < 1280
        {
            return Err(wire::Error::AddressFamily);
        }
        Ok(Self {
            local,
            peer,
            policy: p,
            ip_seed,
            pseudo: wire::PseudoHeader::new(local.ip(), peer.ip())?,
            clock_bias: 0,
            role,
            state: if role == Role::Active {
                SynSent
            } else {
                SynReceived
            },
            failure: None,
            first_tx: None,
            first_rx: None,
            neg: Negotiated::default(),
            echo: 0,
            latest_stamp: 0,
            echo_at: Time::ZERO,
            last_ack_sent: 0,
            iss,
            una: iss,
            next: iss,
            window: 0,
            window_seq: 0,
            max_window: 0,
            sws: None,
            rx: Receive::default(),
            tx: VecDeque::new(),
            recovery: {
                let mut recovery =
                    Recovery::new(p.controller, if local.is_ipv4() { 536 } else { 1220 });
                recovery.rto = p.initial_rto;
                recovery
            },
            reset: None,
            last_window: 0,
            duplicate: None,
            send_syn: role == Role::Active,
            opened: None,
            close: false,
            fin: None,
            ack: None,
            challenge: Time::ZERO,
            expiry: None,
            probe: None,
            persist: Time::from_secs(1),
            unanswered: 0,
            mtu: p.mtu,
            search_high: p.mtu,
            path_probe: None,
            search_at: Time::ZERO,
            ce: false,
        })
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.local
    }

    pub fn peer_addr(&self) -> SocketAddr {
        self.peer
    }

    pub fn path_mtu(&self) -> u16 {
        self.mtu
    }

    /// First observed and emitted handshake packets, once both are available.
    pub fn handshake(&self) -> Option<Handshake> {
        Some(Handshake {
            peer: self.first_rx?,
            local: self.first_tx?,
            requested: self.policy,
            negotiated: self.neg,
        })
    }

    pub fn events(&self) -> Events {
        Events {
            state: self.state,
            readable: self.rx.ready.len(),
            writable: if !self.close && matches!(self.state, Established | CloseWait) {
                self.policy.send_capacity as usize - self.tx.len()
            } else {
                0
            },
            flushed: self.tx.is_empty(),
            eof: self.rx.eof,
            failure: self.failure,
        }
    }

    /// Queue a prefix, returning zero if no send space is available.
    pub fn write(&mut self, bytes: &[u8]) -> usize {
        let n = bytes.len().min(self.events().writable);
        self.tx.extend(&bytes[..n]);
        n
    }

    // A write that fits the advertised window cannot start persist or
    // silly window avoidance. Existing deadlines remain armed independently.
    pub(super) fn write_fits_window(&self) -> bool {
        self.tx.len() <= self.window as usize
    }

    /// Drain contiguous bytes. Consult events to distinguish pending and EOF.
    pub fn read(&mut self, now: Time, out: &mut [u8]) -> usize {
        self.read_with_window_update(now, out).0
    }

    // Only reopening the advertised window requires a driver turn.
    pub(super) fn read_with_window_update(&mut self, now: Time, out: &mut [u8]) -> (usize, bool) {
        let n = out.len().min(self.rx.ready.len());

        let (head, tail) = self.rx.ready.as_slices();
        let split = n.min(head.len());
        out[..split].copy_from_slice(&head[..split]);
        out[split..n].copy_from_slice(&tail[..n - split]);
        self.rx.ready.drain(..n);
        let growth = self.available().saturating_sub(self.last_window);
        let threshold = (self.policy.receive_capacity / 2).max(1).min(self.mss());
        let update = n > 0
            && growth >= threshold
            && self.window_field() != 0
            && !self.rx.eof
            && self.state != Closed;
        if update {
            self.ack = Some(now);
        }
        (n, update)
    }

    /// Stop accepting writes. A FIN follows acknowledgement of queued bytes.
    pub fn shutdown(&mut self) {
        self.close = true
    }

    /// Queue one reset for an open connection. Drain it with transmit.
    pub fn abort(&mut self) {
        if self.state == SynSent {
            self.fail(Failure::Aborted)
        } else if !matches!(self.state, Closed | TimeWait) {
            self.reset = Some((self.next, true));
            self.close = true
        }
    }

    pub(super) fn fail(&mut self, f: Failure) {
        self.failure = Some(f);
        self.state = Closed;
        self.tx = VecDeque::new();
        self.recovery = Recovery::new(self.policy.controller, 536);
        let ready = std::mem::take(&mut self.rx.ready);
        // Preserve a peer FIN already received before the device closed.
        // The application may still be draining the final bytes.
        let eof = self.rx.eof && f == Failure::Shutdown;
        self.rx = Receive::default();
        self.rx.ready = ready;
        self.rx.eof = eof;
        self.ack = None;
        self.probe = None;
        self.expiry = None;
        self.reset = None;
    }

    fn window_field(&self) -> u16 {
        ((self.available() >> self.neg.local_scale).min(65535)) as u16
    }

    fn available(&self) -> u32 {
        self.policy.receive_capacity - self.rx.ready.len() as u32
    }

    fn overhead(&self) -> u32 {
        if self.local.is_ipv4() {
            wire::IPV4_OVERHEAD
        } else {
            wire::IPV6_OVERHEAD
        }
    }

    pub(super) fn capacity(&self) -> usize {
        self.policy.mtu as usize
    }

    // Every payload, including a retry or a zero-window probe, comes
    // from the send queue. Control packets can still carry full options.
    pub(super) fn packet_bound(&self) -> usize {
        let headers = self.overhead() as usize + wire::MAX_OPTIONS_LEN;
        self.capacity().min(headers + self.tx.len())
    }

    fn mss(&self) -> u32 {
        self.mss_at(self.mtu)
    }

    fn mss_at(&self, mtu: u16) -> u32 {
        // Leave room to resend the same bytes with the retry template.
        let options = self
            .policy
            .data
            .options
            .bytes()
            .len()
            .max(self.policy.retry.options.bytes().len());
        (u32::from(mtu) - self.overhead())
            .min(u32::from(self.neg.peer_mss))
            .saturating_sub(options as u32)
            .max(1)
    }

    fn challenge(&mut self, now: Time) {
        if !matches!(self.state, SynSent | SynReceived) && now >= self.challenge {
            self.ack = Some(now);
            self.challenge = now + CHALLENGE_INTERVAL
        }
    }

    pub(super) fn final_sequences(&self) -> (u32, u32) {
        (self.next, self.rx.next)
    }

    // FIN-WAIT-2 can outlive a scoped driver. Its FIN was acknowledged,
    // but a late segment may still have queued an ACK or reset.
    pub(super) fn output_finished(&self) -> bool {
        self.state == FinWait2 && self.ack.is_none() && self.reset.is_none()
    }

    pub(super) fn can_retire(&self) -> bool {
        self.state == TimeWait && self.ack.is_none()
    }

    fn time_wait(&mut self, now: Time) {
        self.state = TimeWait;
        self.expiry = Some(now + TIME_WAIT);
        self.recovery = Recovery::new(self.policy.controller, 536);
        self.probe = None;
    }

    fn establish(&mut self, now: Time) {
        self.state = Established;
        self.una = self.next;
        self.send_syn = false;
        let attempts = self.recovery.attempts;
        let rto = self.recovery.rto;
        self.recovery = Recovery::new(self.policy.controller, self.mss());
        if attempts != 0 {
            // RFC 6298 §5.7 and RFC 6928 §2. A retried SYN has no
            // reliable RTT sample. Preserve any larger backed-off RTO.
            self.recovery.rto = rto.max(Time::from_secs(3));
            if attempts > 1 {
                self.recovery.cwnd = self.mss();
            }
        } else if let Some(t) = self.opened {
            self.recovery.sample(now.saturating_sub(t));
        }
    }

    fn observe(&mut self, now: Time, packet: IpPacket<'_>, s: Segment<'_>) {
        if self.first_rx.is_some() {
            return;
        }
        self.first_rx = Some(Observation::capture(self.role, packet, s));
        self.rx.next = s.header.seq.wrapping_add(1);
        // Use the SYN boundary until our first ACK reaches the wire.
        self.last_ack_sent = self.rx.next;
        self.window = u32::from(s.header.window);
        self.window_seq = s.header.seq;
        self.max_window = self.window;
        let remote = Offer::read(s.options);
        let ours = if self.role == Role::Passive {
            self.policy.syn_ack
        } else {
            self.policy.syn
        }
        .options
        .offer();
        let scale = ours.scale.zip(remote.scale).unwrap_or_default();
        self.neg = Negotiated {
            local_scale: scale.0,
            peer_scale: scale.1,
            sack: ours.sack && remote.sack,
            timestamps: ours.timestamp.is_some() && remote.timestamp.is_some(),
            ecn: self.policy.ecn
                && if s.header.flags.contains(Flags::ACK) {
                    s.header.flags & (Flags::ECE | Flags::CWR) == Flags::ECE
                } else {
                    s.header.flags.contains(Flags::ECE | Flags::CWR)
                },
            peer_mss: remote
                .mss
                .unwrap_or(if self.local.is_ipv4() { 536 } else { 1220 }),
        };
        // Filter each established template once, in place.
        let policy = &mut self.policy;
        for packet in [
            &mut policy.data,
            &mut policy.retry,
            &mut policy.ack,
            &mut policy.close,
        ] {
            packet.options.negotiate(self.neg.timestamps);
        }
        self.echo = remote.timestamp.unwrap_or_default().0;
        self.latest_stamp = self.echo;
        self.echo_at = now;
    }

    /// Accept only an input for this tuple. Invalid segments never change state.
    pub fn input(&mut self, now: Time, input: Input<'_>) -> Result<(), wire::Error> {
        match input {
            Input::Packet { packet, payload } if packet.protocol() == Some(IpProtocol::TCP) => {
                // Only the two addresses used to construct the prefix may reuse it.
                if packet.source() != self.peer.ip() || packet.destination() != self.local.ip() {
                    return Ok(());
                }
                let s = Segment::parse_with(&self.pseudo, payload)?;
                self.segment(now, packet, s);
            }
            Input::Error {
                envelope,
                report,
                quote,
                quoted_payload: b,
                declared_len,
                ..
            } if quote.protocol == Some(IpProtocol::TCP)
                && quote.source == self.local.ip()
                && quote.destination == self.peer.ip()
                && envelope.destination() == self.local.ip()
                && b.len() >= 8 =>
            {
                // ICMP may quote only the two ports and sequence number.
                let mut prefix = b;
                if prefix.get_u16() != self.local.port()
                    || prefix.get_u16() != self.peer.port()
                    || prefix.get_u32().wrapping_sub(self.una) >= self.next.wrapping_sub(self.una)
                {
                    return Ok(());
                }
                match report.kind() {
                    Some(IcmpErrorKind::PacketTooBig { mtu }) => {
                        let limit = if mtu == 0 && self.local.is_ipv4() {
                            [
                                65535, 32000, 17914, 8166, 4352, 2002, 1492, 1006, 508, 296, 68,
                            ]
                            .into_iter()
                            .find(|&v| v < declared_len as u32)
                            .unwrap_or(68)
                        } else {
                            mtu
                        };
                        // Leave room for the largest TCP header and data.
                        let floor = if self.local.is_ipv4() { 128 } else { 1280 };
                        if limit >= floor
                            && limit < declared_len as u32
                            && limit < u32::from(self.mtu)
                        {
                            self.mtu = limit as u16;
                            self.recovery.full_delivery = false;
                            // RFC 1191 §3 and RFC 8201 §5.3. Give a reported
                            // reduction ten minutes before testing a larger size.
                            self.search_high = self.policy.mtu;
                            self.search_at = now + Time::from_secs(600);
                            self.path_probe = None;
                            if !self.persist_needed() {
                                self.recovery.retry = self.recovery.hole();
                            }
                        }
                    }
                    Some(
                        IcmpErrorKind::PortUnreachable | IcmpErrorKind::AdministrativelyProhibited,
                    ) if self.state == SynSent => self.fail(Failure::Unreachable),
                    _ => {}
                }
            }
            _ => {}
        }
        Ok(())
    }

    pub(super) fn segment(&mut self, now: Time, packet: IpPacket<'_>, s: Segment<'_>) {
        let h = s.header;
        let f = h.flags;
        if f.contains(Flags::SYN) && f.intersects(Flags::FIN | Flags::RST) {
            return;
        }
        if self.state == Closed
            || packet.source() != self.peer.ip()
            || packet.destination() != self.local.ip()
            || h.source != self.peer.port()
            || h.destination != self.local.port()
        {
            return;
        }
        if self.state == TimeWait {
            if f.contains(Flags::FIN)
                && h.seq.wrapping_add(s.payload.len() as u32 + 1) == self.rx.next
            {
                self.ack = Some(now);
                self.time_wait(now)
            }
            return;
        }
        if self.state == SynSent {
            if f.contains(Flags::ACK) && (h.ack != self.next || self.next == self.iss) {
                if !f.contains(Flags::RST) && now >= self.challenge {
                    self.reset = Some((h.ack, false));
                    self.challenge = now + CHALLENGE_INTERVAL
                }
                return;
            }
            if f.contains(Flags::RST | Flags::ACK) {
                self.fail(Failure::Reset);
                return;
            }
            if !f.contains(Flags::SYN) {
                return;
            }
            self.observe(now, packet, s);
            if f.contains(Flags::ACK) {
                self.establish(now);
                self.ack = Some(now)
            } else {
                self.state = SynReceived;
                self.send_syn = true
            }
            return;
        }
        if self.state == SynReceived
            && self.first_rx.is_none()
            && f & (Flags::SYN | Flags::ACK) != Flags::SYN
        {
            return;
        }
        if self.state == SynReceived && f.contains(Flags::SYN) {
            if self.first_rx.is_none() {
                self.observe(now, packet, s);
                self.send_syn = true;
                return;
            }
            if h.seq.wrapping_add(1) != self.rx.next {
                return;
            }
            if !f.contains(Flags::ACK) {
                self.send_syn = true
            } else if self.role == Role::Active && h.ack == self.next && self.next != self.iss {
                self.establish(now);
                self.ack = Some(now)
            }
            return;
        }
        let offset = h.seq.wrapping_sub(self.rx.next) as i32;
        let length = s.payload.len() as i32 + i32::from(f.contains(Flags::FIN));
        let window = self.available() as i32;
        let valid = if length == 0 {
            offset == 0 || (offset > 0 && offset < window)
        } else {
            window > 0 && offset < window && i64::from(offset) + i64::from(length) > 0
        };
        if f.contains(Flags::RST) {
            if offset == 0 {
                self.fail(Failure::Reset)
            } else if valid {
                self.challenge(now)
            }
            return;
        }

        // RFC 2883 §3. Record only the duplicate prefix below RCV.NXT.
        if self.neg.sack
            && offset < 0
            && !s.payload.is_empty()
            && f & (Flags::ACK | Flags::SYN) == Flags::ACK
            && self.state != SynReceived
        {
            let len = (s.payload.len() as u32).min(offset.unsigned_abs());
            self.duplicate = Some((h.seq, h.seq.wrapping_add(len)));
        }

        // A peer probing us at the same time may have advanced its
        // sequence by one. Count that ACK as liveness only.
        if self.unanswered != 0
            && length == 0
            && offset == 1
            && f == Flags::ACK
            && h.ack == self.una
        {
            self.unanswered = 0;
        }
        let zero_probe = window == 0 && offset == 0 && length > 0;
        if (!valid && !zero_probe) || f.contains(Flags::SYN) {
            self.challenge(now);
            return;
        }
        if !f.contains(Flags::ACK) {
            return;
        }
        // RFC 9293 §3.10.7.4. The first data packet can carry the
        // final ACK. If it is lost, later in-window data still confirms
        // our SYN and can be buffered and SACKed across the gap.
        // Keep the exact sequence check for a bare ACK, which gives
        // us no data to retain or report across a gap.
        if self.state == SynReceived
            && (h.ack != self.next
                || self.next == self.iss
                || offset < 0
                || (offset > 0 && s.payload.is_empty()))
        {
            return;
        }

        // RFC 5961 §5.2. Check both edges before acting on timestamps,
        // congestion feedback, payload or FIN. The interval stays below
        // half the sequence space even at the largest window scale.
        let oldest = self.una.wrapping_sub(self.max_window);
        if !between(h.ack, oldest, self.next) {
            self.challenge(now);
            return;
        }
        let offered = Offer::read(s.options);
        if self.neg.timestamps {
            let Some((ts, _)) = offered.timestamp else {
                return;
            };
            // RFC 7323 §§4.3, 5.5. Echo the first unacknowledged
            // segment, and expire old comparisons before clock ambiguity.
            let expired = now.saturating_sub(self.echo_at) > Time::from_secs(24 * 86400);
            if !expired && before(ts, self.echo) {
                self.challenge(now);
                return;
            }
            // TS.Recent can lag out-of-order data. Keep a separate
            // high-water mark for RFC 6191 across connection incarnations.
            if expired || before(self.latest_stamp, ts) {
                self.latest_stamp = ts;
            }
            if expired || !before(self.last_ack_sent, h.seq) {
                self.echo = ts;
                self.echo_at = now;
            }
        }
        if self.state == SynReceived {
            self.establish(now)
        }
        if self.neg.ecn {
            if f.contains(Flags::CWR) {
                self.ce = false
            }
            if packet.ecn() == EcnCodepoint::Ce {
                self.ce = true
            }
            if f.contains(Flags::ECE) && self.next != self.una {
                self.recovery.marked(h.ack, self.next, self.mss());
            }
        }
        self.unanswered = 0;
        self.acknowledge(now, s, offered.timestamp.map(|(_, echo)| echo));
        if !self.persist_needed() {
            self.probe = None
        }
        if zero_probe {
            self.challenge(now);
            return;
        }
        if self.state == Closed {
            return;
        }
        if length > 0 {
            let old = self.rx.next;
            let eof = self.rx.eof;
            self.rx
                .insert(h.seq, s.payload, f.contains(Flags::FIN), self.available());
            self.ack = Some(
                if self.ack.is_some()
                    || offset != 0
                    // RFC 5681 §4.2 includes partial gap fills.
                    || self.rx.has_gap()
                    || self.rx.next.wrapping_sub(old) != s.payload.len() as u32
                    || f.contains(Flags::FIN)
                {
                    now
                } else {
                    now + self.policy.ack_delay
                },
            );
            if self.rx.eof && !eof {
                match self.state {
                    Established => self.state = CloseWait,
                    FinWait1 => self.state = Closing,
                    FinWait2 => self.time_wait(now),
                    _ => {}
                }
            }
        }
    }

    fn acknowledge(&mut self, now: Time, s: Segment<'_>, echo: Option<u32>) {
        let h = s.header;
        if before(h.ack, self.una) {
            return;
        }
        let old = self.window;
        if !before(h.seq, self.window_seq) {
            self.window = u32::from(h.window) << self.neg.peer_scale;
            self.window_seq = h.seq;
            self.max_window = self.max_window.max(self.window);
        }
        if self.window > 0 {
            self.probe = None;
            self.persist = Time::from_secs(1)
        }
        let mss = self.mss();
        let duplicate = h.ack == self.una
            && self.next != self.una
            && s.payload.is_empty()
            && self.window != 0
            && !h.flags.contains(Flags::FIN);
        self.recovery
            .acknowledge_tail(h.ack, self.next, mss, |end| {
                let sack = s
                    .iter_options()
                    .flatten()
                    .find(|o| OptionKind::from(o[0]) == OptionKind::Sack);
                if let Some(block) = sack {
                    // Only the first SACK block can be a D-SACK.
                    let mut edges = &block[2..];
                    self.neg.sack
                        && edges.len() >= 8
                        && before(edges.get_u32(), end)
                        && edges.get_u32() == end
                } else {
                    h.ack == end
                        && h.ack == self.una
                        && self.window == old
                        && s.payload.is_empty()
                        && !h.flags.contains(Flags::FIN)
                }
            });
        if h.ack != self.una {
            let n = h.ack.wrapping_sub(self.una);
            // RFC 6298 §3 and RFC 7323 §4.3. A hole-filling retry can
            // end exponential backoff if the echo identifies that copy.
            // Measure elapsed time locally, never from a peer's clock.
            // Progress resets the retry counter, but follow-up repairs
            // can still be carrying a backed-off timer. After MTU
            // fallback the retry may cover only part of the interval.
            if self.recovery.timeout_recovery
                && self.neg.timestamps
                && let Some(head) = self.recovery.packets.front()
                && head.distinct_retry_stamp
                && n >= head.len().min(mss)
                && echo == Some(self.policy.clock(head.sent).wrapping_add(self.clock_bias))
            {
                self.recovery.sample(now.saturating_sub(head.sent));
            }
            self.una = h.ack;
            if let Some((end, size)) = self.path_probe
                && !before(h.ack, end)
            {
                self.mtu = size;
                self.path_probe = None;
                self.search_at = now + PROBE_INTERVAL;
            }
            self.tx.drain(..self.tx.len().min(n as usize));
            self.recovery.progress(now, h.ack, n, mss);
            if self.fin.is_some_and(|seq| seq.wrapping_add(1) == h.ack) {
                self.fin = None;
                match self.state {
                    FinWait1 => self.state = FinWait2,
                    Closing => self.time_wait(now),
                    LastAck => self.state = Closed,
                    _ => {}
                }
            }
        }
        // Even a full option area can carry at most four SACK blocks.
        // Apply them together so wire order cannot suggest reordering.
        let mut blocks = [(0, 0); wire::MAX_OPTIONS_LEN / 8];
        let mut count = 0;
        if self.neg.sack {
            for o in s
                .iter_options()
                .flatten()
                .filter(|o| OptionKind::from(o[0]) == OptionKind::Sack)
            {
                for (i, block) in o[2..].as_chunks::<8>().0.iter().enumerate() {
                    let mut edges = block.as_slice();
                    let lo = edges.get_u32();
                    let hi = edges.get_u32();
                    if i == 0
                        && before(lo, hi)
                        && !before(self.una, hi)
                        && self.una.wrapping_sub(lo) <= self.policy.send_capacity
                    {
                        self.recovery.reorder_steps = (self.recovery.reorder_steps + 1).min(4);
                    }
                    if before(lo, hi)
                        && before(self.una, lo)
                        && between(lo, self.una, self.next)
                        && between(hi, lo, self.next)
                        && let Some(slot) = blocks.get_mut(count)
                    {
                        *slot = (lo, hi);
                        count += 1;
                    }
                }
            }
        }
        let new_sack = count != 0
            && self
                .recovery
                .sack_blocks(now, &blocks[..count], duplicate, |sent| {
                    // An out-of-order ACK may echo the last in-order
                    // timestamp (RFC 7323 §4.3). Keep the RFC 8985 §6.2
                    // guard and rely on the RTO if the echo is stale.
                    !self.neg.timestamps
                        || echo.is_some_and(|value| {
                            !before(value, self.policy.clock(sent).wrapping_add(self.clock_bias))
                        })
                });
        if duplicate
            && (old == self.window || new_sack)
            && self.recovery.duplicate_ack(
                new_sack,
                self.tx.len() > self.next.wrapping_sub(self.una) as usize,
            )
            && let Some(seq) = self.recovery.hole()
        {
            self.detect_loss(now, mss, seq);
        }

        if self.recovery.retry.is_none() {
            if self.recovery.fast_recovery() {
                self.recovery.retry = self.recovery.next_lost(self.next);
            } else if new_sack {
                // A fresh SACK can free slow-start credit without
                // advancing the cumulative ACK past a lost repair.
                self.recovery.retry = self.recovery.timeout_repair(now, mss);
            }
        }
        // A shrinking window can strand outstanding data. Persist is
        // the only active retransmission timer until the window reopens.
        if self.persist_needed() {
            self.recovery.timeout = None;
            self.recovery.tail = None;
            self.recovery.rack = None;
            self.recovery.retry = None;
        } else if old == 0 && self.window != 0 && !self.recovery.packets.is_empty() {
            self.recovery.timeout = Some(now + self.recovery.rto);
            self.recovery.retry = self.recovery.hole();
        }
    }

    fn detect_loss(&mut self, now: Time, mss: u32, seq: u32) {
        let r = &mut self.recovery;
        // RFC 4821 §7.6.2. Suppress congestion reduction only when SACK
        // proves delivery of every segment following the missing probe.
        if let Some((end, _)) = self.path_probe
            && before(seq, end)
            && r.packets.len() > 1
            && r.packets.iter().skip(1).all(|p| p.sacked)
        {
            let interval = r.srtt.unwrap_or(r.rto).saturating_mul(r.cwnd.div_ceil(mss));
            self.search_at = now.saturating_add(interval);
        } else {
            r.loss(seq, self.next, mss);
        }
        r.retry = Some(seq);
    }

    fn persist_needed(&self) -> bool {
        self.window == 0
            && (!self.tx.is_empty() || self.close)
            && matches!(self.state, Established | CloseWait)
    }

    fn send_limit(&self, flight: u32) -> u32 {
        let r = &self.recovery;
        if flight >= self.window || !r.has_send_allowance() {
            return self.window.min(r.cwnd);
        }
        self.window.min(r.send_limit(flight, self.mss()))
    }

    fn can_send(&self) -> bool {
        let flight = self.next.wrapping_sub(self.una);
        let queued = self.tx.len() as u32;
        if !matches!(self.state, Established | CloseWait)
            || self.recovery.packets.len() >= MAX_FLIGHT
            || !(flight < queued || self.close && self.tx.is_empty())
        {
            return false;
        }
        let limit = self.send_limit(flight);
        if flight >= limit {
            return false;
        }
        if flight != 0 && !self.policy.nodelay && queued.saturating_sub(flight) < self.mss() {
            return false;
        }
        // Avoid tiny congestion-window remainders in a bulk transfer.
        // Limited Transmit has its own segment budget.
        !(flight != 0
            && limit < queued
            && limit < self.window
            && !self.recovery.limited_transmit()
            && limit - flight < self.minimum_bulk_size())
    }

    fn minimum_bulk_size(&self) -> u32 {
        let mss = self.mss();
        if self.neg.sack && self.recovery.bulk_segment_size(mss) < mss {
            // The second half of an odd SMSS is one byte shorter.
            mss / 2
        } else {
            mss
        }
    }

    // RFC 9293 §3.8.6.2.1. A write is pushed, so allow its entire
    // remainder. Avoid slicing a larger write into tiny window updates.
    // Called after can_send has checked that flight fits the window.
    fn small_window(&self) -> bool {
        let flight = self.next.wrapping_sub(self.una);
        debug_assert!(flight < self.window);
        self.window < self.tx.len() as u32
            && self.window - flight < self.mss().min(self.max_window.div_ceil(2))
    }

    fn send_at(&self) -> Time {
        self.recovery.pace.max(self.sws.unwrap_or_default())
    }

    pub(super) fn ack_due(&self, now: Time) -> bool {
        self.ack.is_some_and(|at| at <= now)
    }

    // A due ACK already requires a transmit attempt. Avoid finding the
    // earliest of all active timers just to compare it to the clock.
    pub(super) fn output_due(&self, now: Time) -> bool {
        (self.state != Closed && self.ack_due(now)) || self.deadline().is_some_and(|at| at <= now)
    }

    /// Earliest active timer. A command or input may also enable immediate output.
    pub fn deadline(&self) -> Option<Time> {
        if self.state == Closed {
            return None;
        }
        if self.state == TimeWait {
            return self.expiry.into_iter().chain(self.ack).min();
        }
        let r = &self.recovery;
        [
            r.timeout,
            r.tail,
            r.rack,
            self.ack,
            self.probe.filter(|_| self.persist_needed()),
            self.expiry,
            self.can_send().then(|| {
                if self.small_window() {
                    self.send_at()
                } else {
                    r.pace
                }
            }),
            (self.reset.is_some() || self.send_syn || r.retry.is_some()).then_some(Time::ZERO),
        ]
        .into_iter()
        .flatten()
        .min()
    }

    pub(super) fn write_closed(&self) -> bool {
        self.close
    }

    pub(super) fn tick(&mut self, now: Time) {
        self.timers(now);
        if self.can_send() && self.small_window() {
            // Within the 100 ms to 1 s range in RFC 9293 §3.8.6.2.1.
            self.sws.get_or_insert(now + Time::from_millis(200));
        } else {
            self.sws = None;
        }
        if self.persist_needed() && self.probe.is_none() {
            self.persist = self.recovery.rto;
            self.probe = Some(now + self.persist);
        }
    }

    pub(super) fn blocked_deadline(&self) -> Option<Time> {
        self.recovery.timeout.into_iter().chain(self.expiry).min()
    }

    fn timers(&mut self, now: Time) {
        if self.expiry.is_some_and(|t| t <= now) {
            self.state = Closed;
            return;
        }
        if matches!(self.state, Closed | TimeWait) {
            return;
        }
        let mut mss = self.mss();
        let r = &mut self.recovery;
        if r.timeout.is_some_and(|t| t <= now) {
            if r.attempts
                >= if self.state == SynReceived {
                    self.policy.syn_ack_retries
                } else {
                    RETRY_LIMIT
                }
            {
                self.fail(Failure::TimedOut);
                return;
            }
            r.backoff(now);
            if matches!(self.state, SynSent | SynReceived) {
                self.send_syn = true;
                self.opened = None;
                return;
            }

            // Black-hole fallback when full-size packets repeatedly disappear.
            // Evidence from this flight argues against an MTU black
            // hole. Give full-sized repairs two more chances, but still
            // fall back if the path changed after the SACK.
            r.full_delivery |= r
                .packets
                .iter()
                .any(|p| p.sacked && p.end.wrapping_sub(p.start) >= mss);
            if r.attempts >= 2
                && (!r.full_delivery || r.attempts >= 4)
                && self.tx.len() >= mss as usize
            {
                let floor = if self.local.is_ipv4() { 576 } else { 1280 };
                if self.mtu > floor {
                    self.search_high = self.mtu - 1;
                    self.search_at = now + PROBE_INTERVAL;
                }
                self.mtu = self.mtu.min(floor);
                r.full_delivery = false;
                mss = mss.min(u32::from(self.mtu) - 100);
            }
            r.timeout_loss(self.next, self.next.wrapping_sub(self.una), mss);
            r.retry = Some(self.una);
        } else if r.rack.is_some_and(|t| t <= now)
            && let Some(seq) = r.rack_expired(now, self.next, mss)
        {
            self.detect_loss(now, mss, seq);
        }
    }
}

#[cfg(test)]
mod tests;
