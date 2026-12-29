//! Owned packet driver with bounded admission, round-robin output and one
//! runtime timer for the earliest protocol deadline.

use super::{
    Policy, Role,
    policy::CheckedPolicy,
    proto::{Connection, Failure, State},
    stream::{Shared, Stream, error},
    wire::{self, Flags, Segment},
};
use parking_lot::Mutex;
use rama_core::bytes::{Buf, BufMut};
use rama_core::error::BoxErrorExt as _;
use rama_core::io::BufSlot;
use rama_crypto::hmac::HmacSha2;
use rama_net::ip::{
    IpProtocol,
    dispatch::{Dispatcher, Input},
    fragment::{DispatchError, Limits as FragmentLimits, Reassembler},
    io::{
        PacketCapabilities, PacketMetadata, PacketReceiverOwned, PacketSenderOwned, ReceiveBatch,
    },
    profile::Family,
};
use rand::random;
use slab::Slab;
use std::{
    collections::{BTreeMap, VecDeque},
    future::poll_fn,
    io,
    net::{IpAddr, SocketAddr},
    sync::Arc,
    task::{Poll, Waker},
    time::Duration,
};
use tokio::{
    sync::{mpsc, oneshot},
    time::Instant,
};

mod group;
mod ports;
mod recent;
mod schedule;
mod scoped;

#[cfg(test)]
mod tests;

use recent::Recent;
use schedule::Schedule;
pub(super) use schedule::Signal;
use scoped::Drain;

type Key = (SocketAddr, SocketAddr);

type Pending = oneshot::Sender<io::Result<Stream>>;

const MAX_SEND_BATCH: usize = 32;

const MAX_RECEIVE_BATCH: usize = ReceiveBatch::LIMIT;

const MAX_PENDING_REPLIES: usize = 32;

// Amortize handoffs for standalone and scoped drivers. When run_group
// has several queues, give sibling tasks a turn after one full batch.
const POLL_BUDGET: usize = 3 * MAX_RECEIVE_BATCH;

const GROUP_POLL_BUDGET: usize = MAX_RECEIVE_BATCH;

const MAX_FLOWS: usize = 65_536;

const MAX_LISTENERS: usize = 256;

const BACKLOG: usize = 1024;

/// TIME-WAIT lasts two maximum segment lifetimes (RFC 9293 §3.6.1).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub enum TimeWait {
    /// Conservative two-minute MSL, retaining records for four minutes.
    #[default]
    Standard,
    /// Retain records for one minute. Use only where segments cannot
    /// survive longer than 30 seconds. Older duplicates may escape protection.
    Short,
}

impl TimeWait {
    pub fn duration(self) -> Duration {
        match self {
            Self::Standard => super::proto::TIME_WAIT,
            Self::Short => Duration::from_secs(60),
        }
    }
}

/// Stack-wide admission limits. Byte budgets cover heap storage requested
/// by the history tables, including their indexes. Live buffers grow on demand.
///
/// Budget each stack separately, including each queue in [Driver::run_group].
/// With both default 65,535-byte buffers full on 65,536 flows, payload alone
/// approaches 8 GiB. Size `max_connections` for the sum of send and receive
/// capacities per flow, leaving room for metadata, history and application I/O.
#[derive(Clone, Copy, Debug)]
#[non_exhaustive]
pub struct StackLimits {
    /// Live flows, including pending handshakes (1 to 65,536).
    pub max_connections: usize,
    /// Pending passive handshakes, also bounded by per-listener backlogs.
    pub max_half_open: usize,
    /// Keep this many live and close slots available for outbound dials.
    pub outbound_reserve: usize,
    pub time_wait_bytes: usize,
    /// Optional sequence floors after a peer closes first. Zero disables them.
    pub passive_history_bytes: usize,
    pub time_wait: TimeWait,
}

impl Default for StackLimits {
    fn default() -> Self {
        Self {
            max_connections: MAX_FLOWS,
            max_half_open: 2048,
            outbound_reserve: 0,
            time_wait_bytes: 96 * 1024 * 1024,
            passive_history_bytes: 2 * 1024 * 1024,
            time_wait: TimeWait::Standard,
        }
    }
}

impl StackLimits {
    /// Set both history budgets to hold exactly this many records each.
    /// For asymmetric workloads set the byte budgets independently.
    pub fn for_close_capacity(records: usize) -> io::Result<Self> {
        let (time_wait_bytes, passive_history_bytes) =
            Recent::budgets(records).ok_or_else(invalid)?;
        Ok(Self {
            time_wait_bytes,
            passive_history_bytes,
            ..Self::default()
        })
    }
}

/// Current occupancy and allocated heap bytes. Each live connection
/// reserves a possible TIME-WAIT slot. Passive floors are independently evictable.
#[derive(Debug, Clone, Copy)]
#[non_exhaustive]
pub struct HistoryUsage {
    pub time_wait: usize,
    pub time_wait_capacity: usize,
    pub time_wait_bytes: usize,
    pub passive: usize,
    pub passive_capacity: usize,
    pub passive_bytes: usize,
}

type Admission = (mpsc::Sender<Stream>, mpsc::OwnedPermit<Stream>);

#[derive(Debug, Clone, Copy, Default)]
#[non_exhaustive]
pub struct Counters {
    /// Times this queue left the shared task in [Driver::run_group].
    pub queue_promotions: u64,
    /// Times this queue rejoined the shared task after a quiet interval.
    pub queue_returns: u64,
    pub stalled_deadlines: u64,
    pub invalid_tcp: u64,
    pub refused: u64,
    /// SYNs rejected because live slots or retained tuple records were full.
    pub capacity_drops: u64,
    pub blocked_dials: u64,
    pub port_exhaustions: u64,
    /// New SYNs allowed to attempt a TIME-WAIT reopen.
    pub time_wait_reopens: u64,
    pub reserve_drops: u64,
    /// SYNs that could not safely reopen a TIME-WAIT tuple.
    pub time_wait_syn_drops: u64,
    /// Duplicate FIN replies dropped while the reply queue was full.
    pub time_wait_ack_drops: u64,
    /// Passive sequence floors reclaimed to make room for a close.
    pub passive_evictions: u64,
    /// Internal close reservations missing when a live flow retired.
    pub reservation_errors: u64,
    pub no_listener: u64,
    pub output_errors: u64,
    pub malformed_ip: u64,
    pub unhandled: u64,
    /// Fragments received while reassembly is disabled.
    pub fragments: u64,
    /// IP fragments rejected during reassembly, including budget drops.
    pub rejected_fragments: u64,
    pub unsupported_chains: u64,
    pub unroutable_quotes: u64,
}

#[derive(Debug)]
struct Entry {
    shared: Arc<Mutex<Shared>>,
    dial: Option<Pending>,
    accept: Option<Admission>,
}

struct SequenceKey(HmacSha2);

impl std::fmt::Debug for SequenceKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SequenceKey(..)")
    }
}

impl Default for SequenceKey {
    fn default() -> Self {
        Self(HmacSha2::new_256(&random()))
    }
}

impl SequenceKey {
    fn offsets(&self, (local, peer): Key) -> (u32, u32) {
        // Preserve the address, port order and network byte order for
        // both families. Two IPv6 endpoints need at most 36 bytes.
        let mut tuple = [0; 36];
        let mut out = tuple.as_mut_slice();
        for endpoint in [local, peer] {
            match endpoint.ip() {
                std::net::IpAddr::V4(v) => out.put_slice(&v.octets()),
                std::net::IpAddr::V6(v) => out.put_slice(&v.octets()),
            }
            out.put_u16(endpoint.port());
        }
        let unused = out.len();
        let mut bytes = [0; 32];
        self.0.sign(&tuple[..tuple.len() - unused], &mut bytes);
        let mut words = bytes.as_slice();
        (words.get_u32(), words.get_u32())
    }
}

#[derive(Debug)]
struct AdmissionPolicies {
    fallback: CheckedPolicy,
    peers: BTreeMap<IpAddr, CheckedPolicy>,
    accept: mpsc::Sender<Stream>,
}

#[derive(Debug, Default)]
struct Table {
    #[cfg(test)]
    fixed_isn: Option<u32>,
    secret: SequenceKey,
    counters: Counters,
    queue_promoted: bool,
    reset_at: Duration,
    replies: VecDeque<Vec<u8>>,
    listeners: BTreeMap<SocketAddr, AdmissionPolicies>,
    // Only incoming packets and admission need a tuple lookup. The
    // driver and stream wakeups address the bounded slab directly.
    index: BTreeMap<Key, usize>,
    flows: Slab<Entry>,
    schedule: Schedule,
    recent: Recent,
    limits: StackLimits,
    half_open: usize,
    drain: Drain,
    finish_error: Option<Failure>,
    closed: bool,
}

// Both paths clear scheduling first (Schedule::next does so in the pump).
// Keep tuple ownership, admission accounting and slab reuse in sync.
fn remove_flow(
    flows: &mut Slab<Entry>,
    index: &mut BTreeMap<Key, usize>,
    half_open: &mut usize,
    id: usize,
    key: Key,
) -> Entry {
    let entry = flows.remove(id);
    let removed = index.remove(&key);
    debug_assert_eq!(removed, Some(id));
    *half_open -= usize::from(entry.accept.is_some());
    entry
}

impl Table {
    // RFC 9293 §3.4.1. The keyed tuple offset is private to this stack.
    // Add a 4 microsecond clock so successive incarnations advance.
    fn open(
        &self,
        key: Key,
        policy: CheckedPolicy,
        role: Role,
        now: Duration,
    ) -> Result<Connection, wire::Error> {
        let (offset, clock_bias) = self.secret.offsets(key);
        let isn = offset.wrapping_add((now.as_micros() / 4) as u32);
        #[cfg(test)]
        let isn = self.fixed_isn.unwrap_or(isn);
        let isn = self.recent.initial_seq(key, now, isn);
        let ip_seed = if policy.get().syn.ip_profile.is_some() {
            random()
        } else {
            0
        };
        let mut conn = Connection::with_policy(key.0, key.1, policy, role, isn, ip_seed)?;
        if policy.get().timestamp_offset.is_none() {
            // Keep the clock offset stable across incarnations of this
            // tuple without exposing the ISN offset or a host-wide clock.
            conn.clock_bias = clock_bias
        }
        Ok(conn)
    }

    fn add(&mut self, c: Connection, dial: Option<Pending>, accept: Option<Admission>) -> usize {
        let key = (c.local_addr(), c.peer_addr());
        // Both admission paths reserve a slot before using its bitmap index.
        debug_assert!(self.flows.len() < MAX_FLOWS);
        self.half_open += usize::from(accept.is_some());
        let id = self.flows.insert(Entry {
            shared: Shared::new(c),
            dial,
            accept,
        });
        self.index.insert(key, id);
        self.schedule.dirty.insert(id);
        id
    }

    fn receive(
        &mut self,
        now: Duration,
        input: Input<'_>,
        default: &Policy,
        wakes: &mut Vec<Waker>,
    ) {
        match input {
            Input::Packet { packet, payload } => {
                let Ok(s) = Segment::parse(packet.source(), packet.destination(), payload) else {
                    self.counters.invalid_tcp = self.counters.invalid_tcp.saturating_add(1);
                    return;
                };
                let h = s.header;
                let local = SocketAddr::new(packet.destination(), h.destination);
                let peer = SocketAddr::new(packet.source(), h.source);
                if let Some(&id) = self.index.get(&(local, peer)) {
                    let entry = &self.flows[id];
                    let mut shared = entry.shared.lock();
                    shared.conn.segment(now, packet, s);
                    // The last ACK of a passive close can share a receive
                    // batch with the next SYN. Release the slot before that
                    // SYN, preserving the sequence floor and stream wakes.
                    let events = shared.conn.events();
                    if events.state == State::Closed
                        && events.failure.is_none()
                        && entry.accept.is_none()
                        && entry.dial.is_none()
                    {
                        self.recent.remember(&shared.conn, &mut self.counters, now);
                        shared.collect(wakes);
                        drop(shared);
                        self.schedule.clear(id);
                        remove_flow(
                            &mut self.flows,
                            &mut self.index,
                            &mut self.half_open,
                            id,
                            (local, peer),
                        );
                    } else if self.schedule.has_deferred_output()
                        && events.state == State::Established
                        && events.flushed
                        && entry.accept.is_none()
                        && entry.dial.is_none()
                        && shared.dropped.is_none()
                        && !shared.conn.write_closed()
                        && shared.conn.ack_due(now)
                        && shared.conn.blocked_deadline().is_none()
                    {
                        // With output already queued, another visit may only
                        // requeue this ACK. Collect wakers now and wake after
                        // the batch unlocks. Leave any dirty work intact.
                        shared.collect(wakes);
                        self.schedule.deferred.insert(id);
                    } else {
                        self.schedule.dirty.insert(id);
                    }
                    return;
                }
                let listener = self
                    .listeners
                    .get(&local)
                    .map(|p| (p.peers.get(&peer.ip()).unwrap_or(&p.fallback), &p.accept));
                let timestamps = h.flags.contains(Flags::SYN)
                    && listener
                        .is_some_and(|(p, _)| p.get().syn_ack.options.offer().timestamp.is_some());
                if self.recent.handles(
                    (local, peer),
                    now,
                    s,
                    timestamps,
                    &mut self.replies,
                    &mut self.counters,
                ) {
                    return;
                }
                if h.flags.contains(Flags::RST)
                    || local == peer
                    || [peer, local].iter().any(|a| {
                        a.ip().is_unspecified()
                            || a.ip().is_multicast()
                            || a.port() == 0
                            || matches!(a.ip(),std::net::IpAddr::V4(v) if v.is_broadcast())
                    })
                {
                    return;
                }
                if listener.is_none() || h.flags.contains(Flags::ACK) {
                    self.counters.no_listener = self.counters.no_listener.saturating_add(1);
                    if default.reset_unknown
                        && now >= self.reset_at
                        && self.replies.len() < MAX_PENDING_REPLIES
                        && let Ok(reply) = super::proto::closed_reply(local, peer, s, default.reset)
                    {
                        self.replies.push_back(reply);
                        // Cap unsolicited reset traffic at 100 replies/s per stack.
                        self.reset_at = now + Duration::from_millis(10);
                    }
                    return;
                }
                let Some((policy, accept)) = listener else {
                    return;
                };
                if h.flags & (Flags::SYN | Flags::ACK | Flags::RST | Flags::FIN) != Flags::SYN {
                    return;
                }
                // Receive can win the timer race on the first SYN after expiry.
                if self.recent.full(self.flows.len()) {
                    self.recent.expire(now);
                }
                // A newer SYN admitted by Recent::handles reuses its own
                // TIME-WAIT slot. Keep that record until the final ACK.
                if self.flows.len() >= self.limits.max_connections
                    || (self.recent.full(self.flows.len())
                        && !self.recent.waiting((local, peer), now))
                {
                    self.counters.capacity_drops = self.counters.capacity_drops.saturating_add(1);
                    return;
                }
                let reserve = self.limits.outbound_reserve;
                if reserve > 0
                    && (self.flows.len() + reserve >= self.limits.max_connections
                        || (self.recent.full(self.flows.len() + reserve)
                            && !self.recent.waiting((local, peer), now)))
                {
                    self.counters.reserve_drops = self.counters.reserve_drops.saturating_add(1);
                    return;
                }
                if self.half_open >= self.limits.max_half_open {
                    self.counters.refused = self.counters.refused.saturating_add(1);
                    return;
                }
                let Ok(permit) = accept.clone().try_reserve_owned() else {
                    self.counters.refused = self.counters.refused.saturating_add(1);
                    return;
                };
                let Ok(mut c) = self.open((local, peer), *policy, Role::Passive, now) else {
                    return;
                };
                c.segment(now, packet, s);
                self.add(c, None, Some((accept.clone(), permit)));
            }
            Input::Error {
                quote,
                quoted_payload: mut ports,
                ..
            } if ports.len() >= 8 => {
                let key = (
                    SocketAddr::new(quote.source, ports.get_u16()),
                    SocketAddr::new(quote.destination, ports.get_u16()),
                );
                if let Some(&id) = self.index.get(&key) {
                    self.schedule.dirty.insert(id);
                    let _result = self.flows[id].shared.lock().conn.input(now, input);
                }
            }
            _ => {}
        }
    }
}

/// Shared stack handle. By default up to 65,536 live flows including 2,048 half-open
/// handshakes share one device. See [StackLimits] for history budgets.
#[derive(Debug, Clone)]
pub struct Stack {
    origin: Instant,
    table: Arc<Mutex<Table>>,
    signal: Arc<Signal>,
    default: CheckedPolicy,
    capabilities: PacketCapabilities,
}

/// A listener reserves one of its backlog slots for every admitted SYN.
#[derive(Debug)]
pub struct Listener {
    stack: Stack,
    addr: SocketAddr,
    rx: mpsc::Receiver<Stream>,
}

impl Drop for Listener {
    fn drop(&mut self) {
        self.rx.close();
        let mut table = self.stack.table.lock();
        table.listeners.remove(&self.addr);
        let Table {
            flows, schedule, ..
        } = &mut *table;
        for (id, flow) in flows.iter() {
            if flow.accept.is_some() {
                schedule.dirty.insert(id);
            }
        }
        drop(table);
        while let Ok(mut stream) = self.rx.try_recv() {
            stream.abort();
        }
        self.stack.signal.wake_driver()
    }
}

impl Listener {
    pub async fn accept(&mut self) -> io::Result<Stream> {
        self.rx.recv().await.ok_or_else(|| error(Failure::Shutdown))
    }
}

fn invalid() -> io::Error {
    io::ErrorKind::InvalidInput.into()
}

impl Stack {
    /// Create the handle and its single driver. Run the latter on a Tokio task.
    pub fn new<R: PacketReceiverOwned>(rx: R, default: Policy) -> io::Result<(Self, Driver<R>)> {
        Self::with_limits(rx, default, StackLimits::default())
    }

    /// Size history for the expected distinct active closes per second
    /// multiplied by the retention interval, plus live flows and burst room.
    /// At capacity new dials return [io::ErrorKind::WouldBlock] and SYNs for
    /// new tuples are dropped. Active records are never evicted for space.
    pub fn with_limits<R: PacketReceiverOwned>(
        rx: R,
        default: Policy,
        limits: StackLimits,
    ) -> io::Result<(Self, Driver<R>)> {
        let recent = Recent::new(limits);
        if !(1..=MAX_FLOWS).contains(&limits.max_connections)
            || !(1..=MAX_FLOWS).contains(&limits.max_half_open)
            || limits.outbound_reserve >= limits.max_connections
            || limits.outbound_reserve >= recent.capacity()
        {
            return Err(invalid());
        }
        Self::start(rx, default, limits, recent)
    }

    fn start<R: PacketReceiverOwned>(
        rx: R,
        default: Policy,
        limits: StackLimits,
        recent: Recent,
    ) -> io::Result<(Self, Driver<R>)> {
        let tx = rx.create_sender_owned().map_err(io::Error::other)?;
        let a = rx.capabilities_owned();
        let b = tx.capabilities_owned();
        if a.max_receive_batch == 0 || b.max_send_batch == 0 || a.max_packet_size > 65575 {
            return Err(invalid());
        }
        let stack = Self {
            origin: Instant::now(),
            table: Arc::new(Mutex::new(Table {
                limits,
                recent,
                ..Table::default()
            })),
            signal: Default::default(),
            default: CheckedPolicy::new(default).map_err(|_err| invalid())?,
            capabilities: {
                let mut limits = b;
                limits.max_packet_size = b.max_packet_size.min(a.max_packet_size);
                limits.max_receive_batch = a.max_receive_batch;
                limits
            },
        };
        stack.policy(None)?;
        let receive = ReceiveBatch::new(a.max_receive_batch, a.max_packet_size);
        let initial = receive.width();
        let driver = Driver {
            stack: stack.clone(),
            rx,
            tx,
            dispatch: Dispatcher::default(),
            fragments: None,
            origin: stack.origin,
            batch: b.max_send_batch.min(MAX_SEND_BATCH),
            receive: BufSlot::new(receive),
            metadata: vec![PacketMetadata::new(0); initial],
            pool: Vec::new(),
            batch_storage: Vec::new(),
            wakes: Vec::new(),
            pending: None,
        };
        Ok((stack, driver))
    }

    /// Effective packet limits of the receive and send endpoints.
    pub fn packet_capabilities(&self) -> PacketCapabilities {
        self.capabilities
    }

    fn policy(&self, choice: Option<Policy>) -> io::Result<CheckedPolicy> {
        let p = match choice {
            Some(p) => CheckedPolicy::new(p).map_err(|_err| invalid())?,
            None => self.default,
        };
        if usize::from(p.get().mtu) > self.capabilities.max_packet_size {
            return Err(invalid());
        }
        Ok(p)
    }

    /// Bind an exact address. Wildcard binds are deliberately unsupported.
    /// Reopening a TIME-WAIT tuple follows RFC 6191 when both connections
    /// negotiate timestamps. Otherwise the SYN must advance past the old FIN.
    pub fn listen(&self, addr: SocketAddr, policy: Option<Policy>) -> io::Result<Listener> {
        let backlog = self.table.lock().limits.max_half_open.min(BACKLOG);
        self.listen_with_backlog(addr, policy, backlog)
    }

    /// Each half-open connection reserves one backlog slot.
    pub fn listen_with_backlog(
        &self,
        addr: SocketAddr,
        policy: Option<Policy>,
        backlog: usize,
    ) -> io::Result<Listener> {
        self.listen_inner(addr, policy, backlog, &[])
    }

    /// Select a policy for each remote IP address before the SYN-ACK.
    /// The caller resolves the table before binding. Admission does only an
    /// immutable lookup and never invokes an application callback under lock.
    /// Up to 256 explicit peers per listener. Others use the fallback policy.
    pub fn listen_with_peers(
        &self,
        addr: SocketAddr,
        policy: Option<Policy>,
        overrides: &[(IpAddr, Policy)],
    ) -> io::Result<Listener> {
        let backlog = self.table.lock().limits.max_half_open.min(BACKLOG);
        self.listen_inner(addr, policy, backlog, overrides)
    }

    fn listen_inner(
        &self,
        addr: SocketAddr,
        policy: Option<Policy>,
        backlog: usize,
        overrides: &[(IpAddr, Policy)],
    ) -> io::Result<Listener> {
        if overrides.len() > 256 || !(1..=self.table.lock().limits.max_half_open).contains(&backlog)
        {
            return Err(invalid());
        }
        let mut peers = BTreeMap::new();
        for &(peer, candidate) in overrides {
            if peer.is_ipv4() != addr.is_ipv4()
                || peer.is_unspecified()
                || peer.is_multicast()
                || candidate
                    .syn
                    .ip_profile
                    .is_some_and(|h| h.family() != Family::of(addr.ip()))
                || (peer.is_ipv6() && candidate.mtu < 1280)
                || peers.insert(peer, self.policy(Some(candidate))?).is_some()
            {
                return Err(invalid());
            }
        }
        let policy = self.policy(policy)?;
        if policy
            .get()
            .syn
            .ip_profile
            .is_some_and(|h| h.family() != Family::of(addr.ip()))
            || addr.port() == 0
            || addr.ip().is_unspecified()
            || addr.ip().is_multicast()
            || addr.is_ipv6() && policy.get().mtu < 1280
        {
            return Err(invalid());
        }
        let mut table = self.table.lock();
        if table.closed || table.drain.active() {
            return Err(error(Failure::Shutdown));
        }
        if table.listeners.len() >= MAX_LISTENERS || table.listeners.contains_key(&addr) {
            return Err(io::ErrorKind::AddrInUse.into());
        }
        let (tx, rx) = mpsc::channel(backlog);
        table.listeners.insert(
            addr,
            AdmissionPolicies {
                fallback: policy,
                peers,
                accept: tx,
            },
        );
        Ok(Listener {
            stack: self.clone(),
            addr,
            rx,
        })
    }

    /// Port zero selects a random ephemeral port. A dropped future releases
    /// the half-open slot on the next driver turn. Ephemeral selection skips
    /// local TIME-WAIT tuples. An explicit one returns [io::ErrorKind::AddrInUse].
    pub async fn connect(
        &self,
        mut local: SocketAddr,
        peer: SocketAddr,
        policy: Option<Policy>,
    ) -> io::Result<Stream> {
        let p = self.policy(policy)?;
        let (tx, rx) = oneshot::channel();
        if local.is_ipv4() != peer.is_ipv4() {
            return Err(invalid());
        }
        let mut ports = (local.port() == 0).then(ports::Candidates::new);
        let id = loop {
            {
                let mut t = self.table.lock();
                if t.closed || t.drain.active() {
                    return Err(error(Failure::Shutdown));
                }
                let now = self.origin.elapsed();
                t.recent.expire(now);
                let full =
                    t.flows.len() >= t.limits.max_connections || t.recent.full(t.flows.len());
                if full && ports.is_some() {
                    t.counters.blocked_dials = t.counters.blocked_dials.saturating_add(1);
                    return Err(io::ErrorKind::WouldBlock.into());
                }
                let available = |addr| {
                    !t.index.contains_key(&(addr, peer))
                        && !t.listeners.contains_key(&addr)
                        && !t.recent.waiting((addr, peer), now)
                };
                let found = if let Some(candidates) = &mut ports {
                    candidates.by_ref().take(128).any(|port| {
                        local.set_port(port);
                        available(local)
                    })
                } else {
                    available(local)
                };
                if found {
                    if full {
                        t.counters.blocked_dials = t.counters.blocked_dials.saturating_add(1);
                        return Err(io::ErrorKind::WouldBlock.into());
                    }
                    let conn = t
                        .open((local, peer), p, Role::Active, now)
                        .map_err(|_err| invalid())?;
                    break t.add(conn, Some(tx), None);
                }
                let Some(candidates) = &ports else {
                    return Err(io::ErrorKind::AddrInUse.into());
                };
                if candidates.len() == 0 {
                    t.counters.port_exhaustions = t.counters.port_exhaustions.saturating_add(1);
                    return Err(io::ErrorKind::AddrInUse.into());
                }
            }
            // Never scan the entire ephemeral space under the driver lock.
            tokio::task::yield_now().await;
        };

        // Close before notifying so a concurrent driver sees cancellation.
        struct Guard<'a> {
            signal: &'a Signal,
            id: usize,
            rx: oneshot::Receiver<io::Result<Stream>>,
        }

        impl Drop for Guard<'_> {
            fn drop(&mut self) {
                self.rx.close();
                self.signal.wake(self.id);
            }
        }

        let mut guard = Guard {
            signal: &self.signal,
            id,
            rx,
        };
        self.signal.wake_driver();
        (&mut guard.rx)
            .await
            .map_err(|_err| error(Failure::Shutdown))?
    }

    /// Stop admission and send best-effort resets. The driver closes its
    /// sender and reports a timeout after 100 ms without output progress.
    pub fn shutdown(&self) {
        self.table.lock().closed = true;
        self.signal.wake_driver()
    }

    /// Whether [Driver::run_group] currently runs this queue on a separate task.
    pub fn is_queue_promoted(&self) -> bool {
        self.table.lock().queue_promoted
    }

    pub fn counters(&self) -> Counters {
        self.table.lock().counters
    }

    /// Number of retained TIME-WAIT records competing for admission slots.
    pub fn time_wait_count(&self) -> usize {
        self.table.lock().recent.len()
    }

    pub fn history_usage(&self) -> HistoryUsage {
        self.table.lock().recent.usage()
    }

    /// Live flows, excluding the compact TIME-WAIT records.
    pub fn flow_count(&self) -> usize {
        self.table.lock().flows.len()
    }
}

/// The single receive owner. Polls both directions in batches of at most
/// 32 packets and yields after a bounded burst of ready batches.
pub struct Driver<R: PacketReceiverOwned> {
    stack: Stack,
    rx: R,
    tx: R::Sender,
    dispatch: Dispatcher,
    fragments: Option<Box<Reassembler>>,
    origin: Instant,
    batch: usize,
    receive: BufSlot<ReceiveBatch>,
    metadata: Vec<PacketMetadata>,
    pool: Vec<Vec<u8>>,
    batch_storage: Vec<Vec<u8>>,
    wakes: Vec<Waker>,
    pending: Option<BufSlot<Vec<Vec<u8>>>>,
}

impl<R: PacketReceiverOwned> Drop for Driver<R> {
    fn drop(&mut self) {
        let mut wakes = Vec::new();
        let mut t = self.stack.table.lock();
        t.closed = true;
        t.queue_promoted = false;
        t.listeners.clear();
        let flows = std::mem::take(&mut t.flows);
        t.index.clear();
        t.schedule = Schedule::default();
        t.recent = Recent::default();
        t.half_open = 0;
        drop(t);
        self.stack.signal.unregister();
        for (_, entry) in flows {
            let mut s = entry.shared.lock();
            s.conn.fail(Failure::Shutdown);
            s.collect(&mut wakes);
        }
        for w in wakes {
            w.wake()
        }
    }
}

// Tokio timers register with the runtime on first poll. Keep that
// registration when traffic pushes the next deadline back. An early
// wake only reruns the pump, which checks each timer against its clock.
fn poll_deadline(
    mut timer: std::pin::Pin<&mut Option<tokio::time::Sleep>>,
    cx: &mut std::task::Context<'_>,
    deadline: Option<Instant>,
) -> bool {
    let Some(at) = deadline else {
        timer.set(None);
        return false;
    };
    if timer.is_none() {
        timer.set(Some(tokio::time::sleep_until(at)));
    }
    let elapsed = timer.as_mut().as_pin_mut().is_some_and(|mut sleep| {
        if at < sleep.deadline() {
            sleep.as_mut().reset(at);
        }
        sleep.poll(cx).is_ready()
    });
    if elapsed {
        timer.set(None);
    }
    elapsed
}

impl<R: PacketReceiverOwned> Driver<R> {
    /// Enable local IP reassembly on this dedicated link. Each driver is a
    /// separate ingress scope. Route all fragments to the same receive queue.
    /// The driver silently expires sets. Use the IP API for ICMP generation.
    #[must_use]
    pub fn with_ip_reassembly(mut self, limits: FragmentLimits) -> Self {
        self.fragments = Some(Box::new(Reassembler::new(limits)));
        self
    }

    fn pump(&mut self) -> Option<Duration> {
        let now = self.origin.elapsed();
        let mut batch = std::mem::take(&mut self.batch_storage);
        let mut t = self.stack.table.lock();
        let Table {
            flows,
            index,
            schedule,
            recent,
            counters,
            half_open,
            drain,
            finish_error,
            ..
        } = &mut *t;
        recent.expire(now);
        schedule.collect(&self.stack.signal, now);
        let mut start = schedule.cursor;
        let mut output_errors = 0;
        let mut stalled = 0;
        loop {
            let writable = self.pending.is_none() && batch.len() < self.batch;
            let Some(id) = schedule.next(start, writable) else {
                break;
            };
            start = (id + 1) % MAX_FLOWS;
            let Some(e) = flows.get_mut(id) else {
                continue;
            };
            let mut deadline = None;
            let mut s = e.shared.lock();
            if e.dial.as_ref().is_some_and(Pending::is_closed)
                || e.accept.as_ref().is_some_and(|(tx, _)| tx.is_closed())
                || s.dropped.is_some() && s.conn.events().readable != 0
            {
                s.conn.abort()
            }
            if let Some(at) = s.dropped
                && s.conn.events().state != State::TimeWait
            {
                let expiry = at.duration_since(self.origin) + Duration::from_secs(120);
                if now >= expiry {
                    s.conn.fail(Failure::TimedOut)
                } else {
                    deadline = Some(expiry)
                }
            }
            s.conn.tick(now);
            if writable && s.conn.output_due(now) {
                // Reserve once for a full packet, but avoid zeroing an MTU
                // of spare capacity for every ACK or small write.
                let mut packet = self
                    .pool
                    .pop()
                    .unwrap_or_else(|| Vec::with_capacity(s.conn.capacity()));
                packet.resize(s.conn.packet_bound(), 0);
                match s.conn.transmit_after_tick(now, &mut packet) {
                    Ok(Some(n)) => {
                        packet.truncate(n);
                        batch.push(packet);
                        schedule.cursor = start;
                    }
                    Ok(None) => {
                        self.pool.push(packet);
                        if s.conn.deadline().is_some_and(|d| d <= now) {
                            stalled += 1;
                            s.conn.abort()
                        }
                    }
                    Err(_err) => {
                        output_errors += 1;
                        s.conn.fail(Failure::Shutdown);
                        self.pool.push(packet)
                    }
                }
            }
            let state = s.conn.events().state;
            if matches!(state, State::Established | State::CloseWait)
                && (e.dial.is_some() || e.accept.is_some())
                && let Some(h) = s.conn.handshake()
            {
                // Only a completed handshake supersedes the old incarnation.
                recent.forget((s.conn.local_addr(), s.conn.peer_addr()));
                let stream = Stream::new(
                    id,
                    e.shared.clone(),
                    self.stack.signal.clone(),
                    self.origin,
                    h,
                );
                drop(s);
                if let Some(tx) = e.dial.take() {
                    let _result = tx.send(Ok(stream));
                } else if let Some((_, permit)) = e.accept.take() {
                    *half_open -= 1;
                    drop(permit.send(stream));
                }
                s = e.shared.lock();
            }
            s.collect(&mut self.wakes);
            if state == State::Closed || s.conn.can_retire() {
                if s.conn.events().failure.is_none() {
                    recent.remember(&s.conn, counters, now);
                }
                if drain.active()
                    && let Some(failure) = s.conn.events().failure
                    && failure != Failure::Aborted
                {
                    finish_error.get_or_insert(failure);
                }
                let failure = s.conn.events().failure.unwrap_or(Failure::Shutdown);
                let key = (s.conn.local_addr(), s.conn.peer_addr());
                drop(s);
                if let Some(tx) = remove_flow(flows, index, half_open, id, key).dial {
                    let _result = tx.send(Err(error(failure)));
                }
                continue;
            }
            if let Some(d) = if writable {
                s.conn.deadline()
            } else {
                // A pending packet slot can stall indefinitely. Keep expiry
                // and retransmission timers armed, but defer more link work.
                schedule.deferred.insert(id);
                s.conn.blocked_deadline()
            } {
                deadline = Some(deadline.map_or(d, |old| old.min(d)))
            }
            if let Some(at) = deadline {
                schedule.arm(id, at);
            }
        }
        let deadline = schedule
            .deadline()
            .into_iter()
            .chain(recent.deadline())
            .min();
        t.counters.output_errors = t.counters.output_errors.saturating_add(output_errors);
        t.counters.stalled_deadlines = t.counters.stalled_deadlines.saturating_add(stalled);
        if self.pending.is_none()
            && batch.len() < self.batch
            && let Some(reply) = t.replies.pop_front()
        {
            batch.push(reply)
        }
        drop(t);
        for w in self.wakes.drain(..) {
            w.wake()
        }
        if batch.is_empty() {
            self.batch_storage = batch;
        } else {
            self.pending = Some(BufSlot::new(batch))
        }
        deadline
    }

    fn poll_output(&mut self, cx: &mut std::task::Context<'_>) -> Poll<io::Result<usize>> {
        if let Some(slot) = self.pending.as_mut()
            && let Poll::Ready(result) = self.tx.poll_send_owned::<Vec<u8>, _>(cx, slot)
        {
            let n = match result {
                Ok(n) => n,
                Err(rama_net::ip::io::PacketIoError::PacketTooLarge { .. }) => {
                    let mut t = self.stack.table.lock();
                    t.counters.output_errors = t.counters.output_errors.saturating_add(1);
                    1
                }

                // Concurrent shutdown can close the peer before our final reset.
                Err(rama_net::ip::io::PacketIoError::Closed) if self.stack.table.lock().closed => {
                    self.pending = None;
                    return Poll::Ready(Ok(0));
                }
                Err(e) => return Poll::Ready(Err(io::Error::other(e))),
            };
            let mut batch = slot.take().ok_or_else(invalid)?;
            if n == 0 || n > batch.len() {
                return Poll::Ready(Err(invalid()));
            }
            self.pool.extend(
                batch
                    .drain(..n)
                    .take(self.batch.saturating_sub(self.pool.len())),
            );
            if batch.is_empty() {
                self.pending = None;
                self.batch_storage = batch;
            } else {
                self.pending = Some(BufSlot::new(batch));
            }
            return Poll::Ready(Ok(n));
        }
        Poll::Pending
    }

    // A best-effort drain may finish only a prefix on a stalled device.
    // Keep the original owned operation alive until completion or driver drop.
    async fn drain(&mut self) -> io::Result<()> {
        {
            let mut t = self.stack.table.lock();
            let Table {
                flows, schedule, ..
            } = &mut *t;
            for (id, entry) in flows.iter() {
                schedule.dirty.insert(id);
                entry.shared.lock().conn.abort()
            }
        }
        loop {
            if self.pending.is_some() {
                let send = poll_fn(|cx| {
                    if let Poll::Ready(result) = self.poll_output(cx) {
                        return Poll::Ready(result.map(|_| ()));
                    }

                    // Make room for a peer draining at the same time. Nothing
                    // received during shutdown can create or revive a flow.
                    match self.rx.poll_recv_owned::<Vec<u8>, _>(
                        cx,
                        &mut self.receive,
                        &mut self.metadata,
                    ) {
                        Poll::Ready(Ok(_)) => cx.waker().wake_by_ref(),
                        Poll::Ready(Err(rama_net::ip::io::PacketIoError::Closed))
                        | Poll::Pending => {}
                        Poll::Ready(Err(e)) => return Poll::Ready(Err(io::Error::other(e))),
                    }
                    Poll::Pending
                });
                // A full table can take many turns on a narrow link. Only
                // completing an output prefix renews the stall deadline.
                tokio::time::timeout(Duration::from_millis(100), send)
                    .await
                    .map_err(|elapsed| io::Error::new(io::ErrorKind::TimedOut, elapsed))??;
            }
            self.pump();
            if self.pending.is_none() {
                return Ok(());
            }
        }
    }

    /// Drive local delivery and output until shutdown, device EOF or I/O error.
    pub async fn run(self) -> io::Result<()> {
        self.drive::<false>(POLL_BUDGET).await
    }

    // Specialize the loop so independent queues pay no per-batch check
    // for scoped completion. Only applications using both paths build both.
    async fn drive<const SCOPED: bool>(mut self, poll_budget: usize) -> io::Result<()> {
        let mut drained = Ok(());
        let signal = self.stack.signal.clone();
        let mut budget = poll_budget;
        let mut timer = std::pin::pin!(None);
        loop {
            let (closed, drain) = {
                let table = self.stack.table.lock();
                (table.closed, table.drain)
            };
            if closed {
                drained = self.drain().await;
                break;
            }
            if SCOPED && drain == Drain::Complete {
                break;
            }
            let mut deadline = self.pump();

            if let Some(cache) = &mut self.fragments {
                let now = self.origin.elapsed();
                for _ in 0..MAX_RECEIVE_BATCH {
                    if cache.expire_one(now).is_none() {
                        break;
                    }
                }
                if let Some(d) = cache.deadline() {
                    deadline = Some(deadline.map_or(d, |old| old.min(d)))
                }
            }

            let ready_to_close = SCOPED && drain.active() && self.update_drain()?;
            let mut work = None;
            let mut closed = false;
            // Slots live across polls, including when another readiness source wins.
            // Poll both directions each turn even when one is continuously ready.
            let origin = self.origin;
            poll_fn(|cx| {
                if ready_to_close && self.stack.table.lock().drain == Drain::Complete {
                    return Poll::Ready(Ok(()));
                }
                if self.pending.is_some()
                    && let Poll::Ready(result) = self.poll_output(cx)
                {
                    work = Some(result?);
                }
                if let Poll::Ready(result) =
                    self.rx
                        .poll_recv_owned::<Vec<u8>, _>(cx, &mut self.receive, &mut self.metadata)
                {
                    let n = match result {
                        Ok(n) => n,
                        Err(rama_net::ip::io::PacketIoError::Closed) => {
                            closed = true;
                            return Poll::Ready(Ok(()));
                        }
                        Err(e) => return Poll::Ready(Err(io::Error::other(e))),
                    };
                    let mut batch = self.receive.take().ok_or_else(invalid)?;
                    if n == 0 || n > batch.width() {
                        return Poll::Ready(Err(invalid()));
                    }
                    let mut table = self.stack.table.lock();
                    let now = self.origin.elapsed();
                    for b in &batch.as_mut()[..n] {
                        let route = |proto, input: Input<'_>| {
                            if proto != IpProtocol::TCP {
                                return None;
                            }
                            table.receive(now, input, self.stack.default.get(), &mut self.wakes);
                            Some(())
                        };

                        if let Some(cache) = &mut self.fragments {
                            if let Err(DispatchError::Fragment(_)) =
                                cache.dispatch(0, now, &mut self.dispatch, b, route)
                            {
                                let count = &mut table.counters.rejected_fragments;
                                *count = count.saturating_add(1);
                            }
                        } else {
                            // Drop only this packet. Publish dispatch counters after the batch.
                            _ = self.dispatch.dispatch(b, route);
                        }
                    }

                    table.counters.malformed_ip = self.dispatch.malformed;
                    table.counters.unhandled = self.dispatch.unhandled;
                    table.counters.fragments = self.dispatch.needs_reassembly;
                    table.counters.unsupported_chains = self.dispatch.unsupported_chains;
                    table.counters.unroutable_quotes = self.dispatch.unroutable_quotes;
                    drop(table);
                    for waker in self.wakes.drain(..) {
                        waker.wake();
                    }
                    batch.adjust(n);
                    self.metadata.resize(batch.width(), PacketMetadata::new(0));
                    self.receive.fill(batch);
                    work = Some(n.max(work.unwrap_or_default()));
                }
                if work.is_some()
                    || signal.notified(cx)
                    || poll_deadline(timer.as_mut(), cx, deadline.map(|at| origin + at))
                {
                    Poll::Ready(Ok(()))
                } else {
                    // Scoped self-wakes immediately repoll the application.
                    // Independent tasks benefit from periodic handoffs even
                    // across short waits when peers keep waking each other.
                    if SCOPED {
                        budget = poll_budget;
                    }
                    Poll::Pending
                }
            })
            .await?;
            if closed {
                // Completion can start while this receive is pending.
                let finishing = SCOPED && self.stack.table.lock().drain.active();
                if finishing && !self.update_drain()? {
                    drained = Err(io::ErrorKind::UnexpectedEof.into());
                }
                break;
            }
            // Charge the busier direction. Yield at the packet limit
            // or eight small turns. Standalone drivers count across waits,
            // scoped drivers count only consecutive ready turns.
            budget = budget.saturating_sub(work.unwrap_or_default().max(poll_budget / 8));
            if budget == 0 {
                // The last receive may have queued a reply. Publish readiness
                // before yielding even when the link never goes idle.
                if ready_to_close {
                    self.update_drain()?;
                }
                // Requeue directly. Deferring the wake until a reactor
                // turn adds a system call even on an in-memory link. Return
                // Pending so Tokio can schedule other runnable tasks.
                poll_fn(|cx| {
                    if budget == 0 {
                        budget = poll_budget;
                        cx.waker().wake_by_ref();
                        Poll::Pending
                    } else {
                        Poll::Ready(())
                    }
                })
                .await;
            }
        }
        let closed = poll_fn(|cx| self.tx.poll_close_owned(cx))
            .await
            .map_err(io::Error::other);
        drained.and(closed)
    }
}

/// Rama connector for a literal IP target on a userspace stack. Resolve
/// domains before calling this service. The input is returned unchanged.
#[derive(Clone, Debug)]
pub struct Connector {
    stack: Stack,
    local: SocketAddr,
    policy: Option<Policy>,
}

impl Stack {
    pub fn connector(&self, local: SocketAddr, policy: Option<Policy>) -> Connector {
        Connector {
            stack: self.clone(),
            local,
            policy,
        }
    }
}

impl<I> rama_core::Service<I> for Connector
where
    I: rama_net::ConnectorTargetInputExt
        + rama_net::ConnectorTransportProtocolInputExt
        + Send
        + 'static,
{
    type Output = rama_net::client::EstablishedClientConnection<Stream, I>;

    type Error = rama_net::client::ConnectionError;

    async fn serve(&self, input: I) -> Result<Self::Output, Self::Error> {
        use rama_net::client::{ConnectionError, ConnectionErrorKind, EstablishedClientConnection};
        let invalid = || {
            ConnectionError::local(
                rama_core::error::BoxError::from_static_str(
                    "userspace TCP requires a concrete TCP socket address",
                ),
                ConnectionErrorKind::InvalidInput,
            )
        };
        if matches!(
            input.connector_transport_protocol(),
            Some(rama_net::transport::TransportProtocol::Udp)
        ) {
            return Err(invalid());
        }
        let target = input
            .connector_target()
            .and_then(|t| t.socket_address())
            .ok_or_else(invalid)?;
        if !target.is_plain() {
            return Err(invalid());
        }
        let conn = self
            .stack
            .connect(self.local, target.into(), self.policy)
            .await
            .map_err(|e| ConnectionError::transport(e, ConnectionErrorKind::Unavailable))?;
        Ok(EstablishedClientConnection { input, conn })
    }
}

#[cfg(test)]
impl Stack {
    pub(super) fn set_test_isn(&self, isn: u32) {
        self.table.lock().fixed_isn = Some(isn)
    }
}
