use super::{Error, update_ipv4_checksum, upper_header};
use crate::ip::{
    IpPacket, IpProtocol,
    dispatch::{Dispatcher, DropReason, Input},
};
use crate::std::{
    boxed::Box,
    collections::{BTreeMap, BTreeSet},
    vec::Vec,
};
use core::{error, fmt, mem, net::IpAddr, ops::Range, time::Duration};

mod pieces;
use pieces::{Packed, Pieces};

/// Independent caps for retained packet storage and index cardinality.
/// Byte limits count whole wire packets, including repeated headers.
/// The count limits bound the indexes. The reassembler may reuse up to
/// 72 KiB within the byte limit for one queue. Converting that queue to
/// individual allocations can temporarily duplicate its bytes. Dispatch
/// can retain one additional completed packet buffer (at most 65,575 bytes).
/// A zero cap disables admission. IPv6 sources share a quota per /64.
/// Full caches reject new sets without evicting live ones. Capacity
/// returns on completion, rejection of a conflicting set or expiry.
/// Drive [Reassembler::expire_one] even when the link is idle.
#[derive(Clone, Copy, Debug)]
pub struct Limits {
    /// Maximum number of live sets across all scopes.
    pub datagrams: usize,
    /// Maximum live sets for one source across scopes.
    pub datagrams_per_source: usize,
    /// Maximum retained wire bytes across all scopes.
    pub bytes: usize,
    /// Maximum retained wire bytes for one source.
    pub bytes_per_source: usize,
    /// Maximum retained fragments, excluding the borrowed completing fragment.
    pub fragments: usize,
    /// Maximum fragments per packet, including the completing fragment.
    pub fragments_per_datagram: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            datagrams: 1024,
            datagrams_per_source: 64,
            bytes: 8 << 20,
            bytes_per_source: 1 << 20,
            fragments: 16384,
            fragments_per_datagram: 128,
        }
    }
}

impl Limits {
    fn queue_bytes(&self) -> usize {
        self.bytes.min(self.bytes_per_source)
    }

    #[inline]
    fn check_storage(&self, usage: Usage, source: Usage, len: usize) -> Result<(), Error> {
        if usage.fragments >= self.fragments
            || len > self.bytes - usage.bytes
            || len > self.bytes_per_source - source.bytes
        {
            return Err(Error::Limit);
        }

        Ok(())
    }
}

/// Live fragments only. Excludes indexes, spare capacity and completed packets.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Usage {
    /// Incomplete datagrams across all ingress scopes.
    pub datagrams: usize,
    /// Retained wire bytes, including headers.
    pub bytes: usize,
    /// Fragments held by the incomplete datagrams.
    pub fragments: usize,
}

impl Usage {
    fn add(&mut self, len: usize) {
        self.fragments += 1;
        self.bytes += len;
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct Key {
    scope: u64,
    src: IpAddr,
    dst: IpAddr,
    id: u32,
    // RFC 8200 §4.5: IPv6 Next Header is not part of the key.
    protocol: Option<u8>,
}

impl Key {
    fn source(self) -> IpAddr {
        match self.src {
            IpAddr::V6(v) => IpAddr::V6((u128::from(v) & (u128::MAX << 64)).into()),
            v @ IpAddr::V4(_) => v,
        }
    }
}

/// A timed-out queue. Only the original offset-zero fragment can be quoted.
/// With a first fragment, use [crate::ip::icmp::IcmpErrorKind::ReassemblyTimeout]
/// and apply link-specific suppression and rate limits before sending.
#[derive(Debug)]
pub struct Expired {
    /// Ingress scope supplied by the caller.
    pub scope: u64,
    /// Original offset-zero packet, if it arrived before expiry.
    pub first: Option<Box<[u8]>>,
}

#[derive(Debug, Default)]
struct Queue {
    deadline: Duration,
    pieces: Pieces,
    bytes: usize,
    payload: usize,
    // Bounds include holes. Once the final fragment arrives, end is fixed.
    bounds: Range<usize>,
    has_last: bool,
    // Zero until the offset-zero fragment establishes the header length.
    first_header: usize,
    ecn: u8,
    // Offset of the byte pointing to the IPv6 Fragment header.
    next: Option<usize>,
}

impl Queue {
    fn new(now: Duration, start: usize) -> Self {
        Self {
            bounds: start..start,
            deadline: now.saturating_add(Duration::from_secs(60)),
            ..Self::default()
        }
    }

    #[inline]
    fn store(&mut self, incoming: &Incoming<'_>, marks: u8, limit: usize) {
        self.ecn = marks;
        self.bytes += incoming.wire.len();
        self.payload += incoming.payload().len();

        self.bounds.start = self.bounds.start.min(incoming.start);
        self.bounds.end = self
            .bounds
            .end
            .max(incoming.start + incoming.payload().len());
        self.has_last |= !incoming.more;

        if incoming.start == 0 {
            self.first_header = incoming.header;
            self.next = incoming.next;
        }

        self.pieces.insert(incoming, limit);
    }

    fn check(&self, incoming: &Incoming<'_>, ecn: u8) -> Result<bool, Error> {
        let start = incoming.start;
        let end = start + incoming.payload().len();

        if ecn & 1 != 0 && ecn != 1 {
            return Err(Error::Conflict);
        }

        // Stored ranges are disjoint. If any intersects [start, end),
        // the last one starting before end must intersect it too.
        if start < self.bounds.end
            && end > self.bounds.start
            && let Some((at, p)) = self.pieces.before(end)
        {
            if at == start && p.bytes == incoming.wire {
                return Ok(false);
            }

            if at + p.payload().len() > start {
                return Err(Error::Overlap);
            }
        }

        if (self.has_last && (!incoming.more || end >= self.bounds.end))
            || (!incoming.more && end < self.bounds.end)
        {
            return Err(Error::Conflict);
        }

        // The first fragment determines how much room is left for payload.
        // IPv6 Payload Length excludes the base and removed Fragment header.
        let max = if incoming.next.is_some() {
            65535 + 48
        } else {
            65535
        };

        let header = if start == 0 {
            incoming.header
        } else {
            self.first_header
        };

        if header + self.bounds.end.max(end) > max {
            return Err(Error::Conflict);
        }

        Ok(true)
    }

    #[inline]
    fn completes(&self, incoming: &Incoming<'_>) -> bool {
        // Disjoint ranges with this exact byte count leave no gaps.
        if incoming.more {
            self.has_last && self.bounds.end == self.payload + incoming.payload().len()
        } else {
            self.payload == incoming.start
        }
    }

    fn finish(&self, incoming: &Incoming<'_>, marks: u8, bytes: &mut Vec<u8>) -> Result<(), Error> {
        let (first, header, next) = if incoming.start == 0 {
            (incoming.wire, incoming.header, incoming.next)
        } else {
            let first = self.pieces.first().ok_or(Error::Conflict)?;
            (first.bytes, first.header, self.next)
        };

        // Copy the completing piece directly from the receive buffer.
        let h = header - if next.is_some() { 8 } else { 0 };
        let n = h + self.payload + incoming.payload().len();
        bytes.clear();
        bytes.reserve_exact(n);
        bytes.extend_from_slice(&first[..h]);

        self.pieces.for_each_payload(|payload| {
            if bytes.len() == h + incoming.start {
                bytes.extend_from_slice(incoming.payload());
            }
            bytes.extend_from_slice(payload);
        });

        if bytes.len() == h + incoming.start {
            bytes.extend_from_slice(incoming.payload());
        }

        debug_assert_eq!(bytes.len(), n);

        // Preserve CE. For mixed ECT(0)/ECT(1) use ECT(0).
        let ecn = marks.ilog2() as u8;

        if let Some(next) = next {
            bytes[next] = first[h];
            bytes[4..6].copy_from_slice(&((n - 40) as u16).to_be_bytes());
            bytes[1] = (bytes[1] & !0x30) | (ecn << 4);
        } else {
            bytes[1] = (bytes[1] & !3) | ecn;
            bytes[2..4].copy_from_slice(&(n as u16).to_be_bytes());
            bytes[6..8].fill(0);
            update_ipv4_checksum(&mut bytes[..h]);
        }

        Ok(())
    }
}

fn completed(bytes: &[u8]) -> Result<IpPacket<'_>, Error> {
    // Removing Fragment must not expose another Fragment header.
    let packet = IpPacket::parse(bytes)?;
    if packet
        .fragment()
        .is_some_and(|f| f.is_fragmented() || matches!(packet, IpPacket::V6(_)))
    {
        return Err(Error::Conflict);
    }

    Ok(packet.mark_reassembled())
}

struct Incoming<'a> {
    wire: &'a [u8],
    start: usize,
    header: usize,
    next: Option<usize>,
    more: bool,
}

impl Incoming<'_> {
    fn payload(&self) -> &[u8] {
        &self.wire[self.header..]
    }
}

// Keep the preceding Next Header offset so completion can unlink Fragment.
// Later fragments may start inside an extension and have no transport view.
#[inline]
fn fragment_header(packet: IpPacket<'_>, start: usize) -> Result<(usize, Option<usize>), Error> {
    match packet {
        IpPacket::V4(p) => Ok((p.header().len(), None)),
        IpPacket::V6(p) => {
            if start == 0 {
                upper_header(p)?;
            }

            // A Fragment immediately following the base header was
            // already validated by the packet parser.
            if p.as_bytes()[6] == 44 {
                return Ok((48, Some(6)));
            }

            let mut next = 6;
            let mut at = 40;
            for ext in p.extensions() {
                if ext.protocol.value() == 44 {
                    return Ok((at + 8, Some(next)));
                }

                next = at;
                at += ext.bytes.len();
            }

            Err(Error::Unsupported)
        }
    }
}

/// Lazy local-delivery state. No storage is reserved for holes. Each arrival
/// checks a logarithmic number of ranges. A single queue can reuse storage
/// across completions. Interleaved queues and large sets use tree indexes.
/// Completion copies at most one IP datagram.
#[derive(Debug, Default)]
pub struct Reassembler {
    limits: Limits,
    usage: Usage,
    spare: Packed,
    output: Vec<u8>,
    single: Option<(Key, Queue)>,
    sources: BTreeMap<IpAddr, Usage>,
    queues: BTreeMap<Key, Queue>,
    expiry: BTreeSet<(Duration, Key)>,
}

impl Reassembler {
    /// Start empty with fixed resource limits.
    pub fn new(limits: Limits) -> Self {
        Self {
            limits,
            ..Self::default()
        }
    }

    /// Current occupancy across all ingress scopes.
    pub fn usage(&self) -> Usage {
        self.usage
    }

    /// Earliest absolute deadline relative to the caller's clock origin.
    pub fn deadline(&self) -> Option<Duration> {
        self.earliest().map(|(at, _)| at)
    }

    fn earliest(&self) -> Option<(Duration, Key)> {
        if let Some((key, q)) = &self.single {
            return Some((q.deadline, *key));
        }

        self.expiry.first().copied()
    }

    // One active datagram needs no secondary indexes. Move it into the
    // regular tables only when another key interleaves with it.
    fn index_single(&mut self) {
        if let Some((key, mut q)) = self.single.take() {
            q.pieces = Pieces::Sparse(q.pieces.into_sparse());
            self.sources.insert(key.source(), self.usage);
            self.expiry.insert((q.deadline, key));
            self.queues.insert(key, q);
        }
    }

    fn remove(&mut self, key: Key) -> Option<Queue> {
        if let Some((active, _)) = &self.single {
            if *active != key {
                return None;
            }

            self.usage = Usage::default();
            return self.single.take().map(|(_, q)| q);
        }

        let source = self.sources.get_mut(&key.source())?;
        let q = self.queues.remove(&key)?;
        self.expiry.remove(&(q.deadline, key));

        for usage in [&mut self.usage, &mut *source] {
            usage.datagrams -= 1;
            usage.bytes -= q.bytes;
            usage.fragments -= q.pieces.len();
        }

        if source.datagrams == 0 {
            self.sources.remove(&key.source());
        }

        Some(q)
    }

    /// Drain one due queue per call. Call until None, yielding between bursts.
    pub fn expire_one(&mut self, now: Duration) -> Option<Expired> {
        let (deadline, key) = self.earliest()?;
        if deadline > now {
            return None;
        }

        let q = self.remove(key)?;

        Some(Expired {
            scope: key.scope,
            first: q.pieces.into_first(),
        })
    }

    fn start(
        &mut self,
        key: Key,
        now: Duration,
        incoming: &Incoming<'_>,
        marks: u8,
    ) -> Result<(), Error> {
        // Delay promotion until a second key actually passes admission.
        let source = match &self.single {
            Some((active, _)) if active.source() == key.source() => self.usage,
            _ => self.sources.get(&key.source()).copied().unwrap_or_default(),
        };

        let len = incoming.wire.len();
        if self.usage.datagrams >= self.limits.datagrams
            || source.datagrams >= self.limits.datagrams_per_source
            || self.limits.fragments_per_datagram == 0
        {
            return Err(Error::Limit);
        }

        self.limits.check_storage(self.usage, source, len)?;
        let mut q = Queue::new(now, incoming.start);

        if self.usage.datagrams == 0 {
            q.pieces = Pieces::Packed(mem::take(&mut self.spare));
            q.store(incoming, marks, self.limits.queue_bytes());
            self.single = Some((key, q));
        } else {
            self.index_single();

            let source = self.sources.entry(key.source()).or_default();
            source.datagrams += 1;
            source.add(len);

            q.store(incoming, marks, self.limits.queue_bytes());
            self.expiry.insert((q.deadline, key));
            self.queues.insert(key, q);
        }

        self.usage.datagrams += 1;
        self.usage.add(len);

        Ok(())
    }

    /// Insert a real fragment. Returns None for a gap or duplicate. Bypass
    /// this method for ordinary packets and IPv6 atomic fragments (RFC 6946).
    /// A byte-identical duplicate leaves the deadline unchanged. Any other
    /// overlap discards the set silently (RFC 5722 §4, also applied to IPv4).
    /// Admission failure preserves existing queues. A set expires 60 seconds
    /// after first arrival (RFC 1122 §3.3.2 and RFC 8200 §4.5).
    ///
    /// IPv6 requires a complete TCP, UDP or ICMPv6 header in fragment zero.
    /// Other IPv6 upper layers return [Error::Unsupported] because their
    /// header lengths cannot be verified here (RFC 7112). IPv4 reassembly
    /// is independent of the upper-layer protocol.
    ///
    /// Duplicate comparison includes all headers. Mixed Not-ECT and ECN-capable
    /// markings discard the set. This conservative policy also covers mixtures
    /// without CE, which RFC 3168 §5.3 leaves unspecified.
    ///
    /// If passing a completed packet to a transport, restore provenance
    /// with `IpPacket::parse(&bytes)?.mark_reassembled()`. [Self::dispatch]
    /// does this automatically and reuses the output buffer.
    pub fn push(
        &mut self,
        scope: u64,
        now: Duration,
        packet: IpPacket<'_>,
    ) -> Result<Option<Vec<u8>>, Error> {
        if self.accept(scope, now, packet)? {
            completed(&self.output)?;
            Ok(Some(mem::take(&mut self.output)))
        } else {
            Ok(None)
        }
    }

    // A true result means output holds a complete packet. Validate it once
    // before lending it to the router or transferring ownership to the caller.
    fn accept(&mut self, scope: u64, now: Duration, packet: IpPacket<'_>) -> Result<bool, Error> {
        let f = packet
            .fragment()
            .filter(|f| f.is_fragmented())
            .ok_or(Error::Unsupported)?;

        let key = Key {
            scope,
            src: packet.source(),
            dst: packet.destination(),
            id: f.identification,
            protocol: match packet {
                IpPacket::V4(p) => Some(p.protocol().value()),
                IpPacket::V6(_) => None,
            },
        };

        let start = usize::from(f.offset);
        let (header, next) = match fragment_header(packet, start) {
            Ok(layout) => layout,
            Err(e) => {
                self.remove(key);
                return Err(e);
            }
        };

        let incoming = Incoming {
            wire: packet.as_bytes(),
            header,
            next,
            start,
            more: f.more,
        };

        if incoming.payload().is_empty() {
            self.remove(key);
            return Err(Error::Conflict);
        }

        let mark = 1 << packet.ecn().bits();
        let single = self.single.is_some();
        let existing = match &mut self.single {
            Some((active, q)) => (*active == key).then_some(q),
            None => self.queues.get_mut(&key),
        };

        let Some(q) = existing else {
            self.start(key, now, &incoming, mark)?;
            return Ok(false);
        };

        if q.deadline <= now {
            self.remove(key);
            self.start(key, now, &incoming, mark)?;
            return Ok(false);
        }

        let marks = q.ecn | mark;

        match q.check(&incoming, marks) {
            Err(e) => {
                self.remove(key);
                return Err(e);
            }
            Ok(false) => return Ok(false),
            Ok(true) => {}
        }

        // A completing fragment counts towards the work limit but borrows
        // the receive buffer. It releases storage even if the cache is full.
        if q.pieces.len() >= self.limits.fragments_per_datagram {
            return Err(Error::Limit);
        }

        if q.completes(&incoming) {
            let q = self.remove(key).ok_or(Error::Conflict)?;
            q.finish(&incoming, marks, &mut self.output)?;

            if let Pieces::Packed(mut packed) = q.pieces {
                packed.clear();
                self.spare = packed;
            }

            return Ok(true);
        }

        // A single queue accounts for the entire source quota.
        let source = if single {
            None
        } else {
            Some(self.sources.get_mut(&key.source()).ok_or(Error::Conflict)?)
        };

        let len = incoming.wire.len();
        let used = source.as_deref().copied().unwrap_or(self.usage);
        self.limits.check_storage(self.usage, used, len)?;

        self.usage.add(len);
        if let Some(source) = source {
            source.add(len);
        }

        q.store(&incoming, marks, self.limits.queue_bytes());
        Ok(false)
    }

    /// Parse once on the ordinary path. The callback may borrow the completed
    /// packet only during dispatch. Pending sets return Ok(None). Fragment
    /// errors are distinct from transport lookup and IP parsing failures.
    /// Reuses the output buffer. After warmup, a run of same-sized datagrams
    /// with no interleaving, up to 128 retained fragments and 72 KiB of wire
    /// data per set, can dispatch without allocating.
    pub fn dispatch<T>(
        &mut self,
        scope: u64,
        now: Duration,
        dispatcher: &mut Dispatcher,
        bytes: &[u8],
        route: impl FnOnce(IpProtocol, Input<'_>) -> Option<T>,
    ) -> Result<Option<T>, DispatchError> {
        let packet = match IpPacket::parse(bytes) {
            Ok(p) if p.fragment().is_some_and(|f| f.is_fragmented()) => p,
            other => {
                return dispatcher
                    .route(other, route)
                    .map(Some)
                    .map_err(DispatchError::Dispatch);
            }
        };

        if !self
            .accept(scope, now, packet)
            .map_err(DispatchError::Fragment)?
        {
            return Ok(None);
        }

        let packet = completed(&self.output).map_err(DispatchError::Fragment)?;
        let result = dispatcher
            .dispatch_packet(packet, route)
            .map(Some)
            .map_err(DispatchError::Dispatch);

        self.output.clear();
        result
    }
}

/// Source of an ingress rejection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DispatchError {
    /// Reassembly rejected a fragment or its set.
    Fragment(Error),
    /// Parsing or protocol dispatch failed.
    Dispatch(DropReason),
}

impl fmt::Display for DispatchError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Fragment(e) => e.fmt(f),
            Self::Dispatch(reason) => write!(f, "IP dispatch rejected packet: {reason:?}"),
        }
    }
}

impl error::Error for DispatchError {}
