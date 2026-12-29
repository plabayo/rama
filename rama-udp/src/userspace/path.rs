use super::{Policy, wire};
use ahash::HashMap;
use lru_slab::LruSlab;
use rama_net::ip::{IpPacket, IpProtocol};
use std::net::SocketAddr;
use tokio::time::Instant;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Path {
    pub local: SocketAddr,
    pub peer: SocketAddr,
    pub interface: Option<u32>,
}

/// Selector scoped to a single connection or socket. For live userspace
/// observations pass `&observation` so binding and path generations must
/// match. A bare [Path] only selects detached or kernel evidence.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct ObservedPath {
    path: Path,
    binding: u64,
    generation: u64,
}

impl From<&Observation> for ObservedPath {
    fn from(o: &Observation) -> Self {
        Self {
            path: o.path,
            binding: o.binding,
            generation: o.generation,
        }
    }
}

impl From<Path> for ObservedPath {
    fn from(path: Path) -> Self {
        Self {
            path,
            binding: 0,
            generation: 0,
        }
    }
}

impl std::fmt::Debug for ObservedPath {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ObservedPath").finish_non_exhaustive()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Surplus {
    Absent,
    Disabled,
    Discarded(wire::DiscardReason),
    Present(Box<[u8]>),
    Processed(Box<OptionReport>),
}

/// Per-datagram observations. Fragment reports combine minima and the
/// latest request and response in arrival order (§§11.5–11.7).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OptionReport {
    pub raw: Box<[u8]>,
    pub datagram: wire::Report,
    pub fragments: Option<wire::Report>,
    pub discarded: Option<wire::DiscardReason>,
}

impl OptionReport {
    pub fn effective(&self) -> wire::Report {
        let mut report = self.fragments.unwrap_or_default();
        report.merge_fragment(self.datagram);
        report.apc_valid = self.datagram.apc_valid;
        report
    }
}

impl Surplus {
    pub(super) fn len(&self) -> usize {
        match self {
            Self::Present(raw) => raw.len(),
            Self::Processed(report) => report.raw.len(),
            _ => 0,
        }
    }
}

/// Origin of the received wire image. Neither source authenticates the peer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ObservationSource {
    /// Received by this stack's packet driver.
    PacketLink,
    /// Supplied by a caller routing a shared IP stream.
    Dispatcher,
    /// Detached packet without a live binding.
    Capture,
}

/// Snapshot from the received IP packet. Kernel-only ancillary fields
/// (mark, timestamp, original destination) are unavailable.
/// Editing public fields changes the snapshot. It cannot create a live
/// socket binding or renew an expired path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Observation {
    /// Set when the IP dispatcher delivered a locally reassembled packet.
    pub(super) ip_reassembled: bool,
    /// How this stack obtained the packet.
    pub source: ObservationSource,
    /// IPv4 options or IPv6 extension bytes in wire order. An empty
    /// slice means absent. None means the chain exceeded 512 bytes.
    pub ip_options: Option<Box<[u8]>>,
    /// First IPv6 Next Header value. Unavailable on IPv4.
    pub next_header: Option<IpProtocol>,
    /// Local and remote endpoints and the receiving interface, if known.
    pub path: Path,
    /// Address and IP fields of the received packet.
    pub header: wire::Header,
    /// IP length of the arriving packet. For UDP reassembly the IP
    /// observations and checksum belong to the completing fragment.
    pub packet_len: usize,
    /// Original UDP length including the header after any reassembly.
    pub udp_len: usize,
    /// UDP checksum on the arriving packet. Zero denotes omission on IPv4.
    pub checksum: u16,
    /// Surplus area and processing outcome, separate from the UDP payload.
    pub options: Surplus,
    pub(super) generation: u64,
    pub(super) binding: u64,
}

impl Observation {
    /// Socket binding within this stack. Detached captures have no binding.
    pub fn binding_id(&self) -> Option<u64> {
        (self.binding != 0).then_some(self.binding)
    }

    /// Incarnation of this path within its binding. Changes after expiry or
    /// eviction, even if the endpoints are reused. Absent for detached packets.
    pub fn path_generation(&self) -> Option<u64> {
        (self.generation != 0).then_some(self.generation)
    }

    /// Whether the IP dispatcher reconstructed this packet from fragments.
    pub fn is_ip_reassembled(&self) -> bool {
        self.ip_reassembled
    }

    /// True if the local IP or UDP layer reassembled this datagram.
    pub fn is_reassembled(&self) -> bool {
        self.ip_reassembled
            || matches!(&self.options, Surplus::Processed(r) if r.fragments.is_some())
    }

    pub(super) fn ip_fields(packet: IpPacket<'_>) -> Option<(Option<&[u8]>, Option<IpProtocol>)> {
        Some(match packet {
            IpPacket::V4(ip) => (Some(ip.options()), None),
            IpPacket::V6(ip) => {
                let n = ip.payload().len() - ip.upper_layer_payload()?.len();
                (
                    (n <= 512).then(|| &ip.payload()[..n]),
                    Some(ip.next_header()),
                )
            }
        })
    }
}

#[derive(Debug, Clone, Copy)]
pub struct PathSummary {
    pub received: u64,
    pub sent: u64,
    /// User bytes before any truncation. Surplus and IP overhead are excluded.
    pub received_bytes: u64,
    /// User bytes admitted to the link queue.
    pub sent_bytes: u64,
    pub last_seen: Instant,
    pub last_header: Option<wire::Header>,
    pub mtu: Option<u32>,
    /// Last peer reassembly advertisement for this path.
    pub mrds: Option<wire::Mrds>,
    /// Most recent token eligible for an application-controlled RES.
    pub request: Option<u32>,
    /// Last matched ICMP feedback, including on shared unconnected sockets.
    pub last_error: Option<rama_net::ip::icmp::IcmpErrorKind>,
    pub(super) generation: u64,
    pub(super) flow_label: Option<u32>,
    pub(super) quote: Option<([u8; 8], u32)>,
}

/// The slab links active paths in recency order. Refresh and eviction
/// touch a constant number of slots, even on a busy wildcard socket.
#[derive(Debug, Default)]
pub(super) struct Paths {
    index: HashMap<Path, u32>,
    entries: LruSlab<(Path, PathSummary)>,
    next: u64,
}

impl Paths {
    // Dedicated UDP sockets often have exactly one path. Allocate its
    // slot lazily and build the hash index only on the second path.
    fn find(&self, key: &Path) -> Option<u32> {
        if self.entries.len() == 1 {
            let slot = self.entries.lru()?;
            return (self.entries.peek(slot).0 == *key).then_some(slot);
        }
        self.index.get(key).copied()
    }

    fn insert(&mut self, key: Path, policy: &Policy, now: Instant) -> u32 {
        if self.entries.is_empty() {
            self.entries = LruSlab::with_capacity(1);
        } else if self.entries.len() as usize >= policy.max_paths {
            if let Some(old) = self.entries.lru() {
                self.index.remove(&self.entries.remove(old).0);
            }
        } else if self.entries.len() == 1
            && let Some(slot) = self.entries.lru()
        {
            self.index.insert(self.entries.peek(slot).0, slot);
        }
        self.next += 1;
        let slot = self.entries.insert((key, PathSummary::new(now, self.next)));
        if self.entries.len() > 1 {
            self.index.insert(key, slot);
        }
        slot
    }

    // A send checks PMTU before it can commit to the queue. Retain the
    // slot under the same lock so commit needs no second path lookup.
    pub(super) fn probe(
        &self,
        key: &Path,
        policy: &Policy,
        now: Instant,
    ) -> (Option<u32>, Option<&PathSummary>) {
        let slot = self.find(key);
        let live = slot
            .map(|s| &self.entries.peek(s).1)
            .filter(|entry| now.duration_since(entry.last_seen) < policy.idle_timeout);
        (slot, live)
    }

    pub(super) fn get(&self, key: Path, policy: &Policy, now: Instant) -> Option<&PathSummary> {
        self.probe(&key, policy, now).1
    }

    pub(super) fn touch(&mut self, key: Path, policy: &Policy, now: Instant) -> &mut PathSummary {
        self.touch_slot(self.find(&key), key, policy, now)
    }

    pub(super) fn touch_slot(
        &mut self,
        slot: Option<u32>,
        key: Path,
        policy: &Policy,
        now: Instant,
    ) -> &mut PathSummary {
        let slot = slot.unwrap_or_else(|| self.insert(key, policy, now));
        let entry = &mut self.entries.get_mut(slot).1;
        if now.duration_since(entry.last_seen) >= policy.idle_timeout {
            self.next += 1;
            *entry = PathSummary::new(now, self.next);
        }
        entry.last_seen = now;
        entry
    }

    pub(super) fn matching(
        &mut self,
        key: Path,
        policy: &Policy,
        now: Instant,
    ) -> Option<&mut PathSummary> {
        let entry = &mut self.entries.peek_mut(self.find(&key)?).1;
        (now.duration_since(entry.last_seen) < policy.idle_timeout).then_some(entry)
    }
}

impl PathSummary {
    fn new(now: Instant, generation: u64) -> Self {
        Self {
            received: 0,
            sent: 0,
            received_bytes: 0,
            sent_bytes: 0,
            last_seen: now,
            last_header: None,
            mtu: None,
            mrds: None,
            request: None,
            last_error: None,
            generation,
            flow_label: None,
            quote: None,
        }
    }
}
