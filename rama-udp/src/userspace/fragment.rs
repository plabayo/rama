//! RFC 9868 §11.4. No partial payload or per-fragment report escapes
//! this binding until the terminal length and every byte agree.

use super::{
    Path, Policy, SendReport, State,
    wire::{self, Fragment, Mrds, Report},
};
use crate::DatagramError;
use ahash::HashMap;
use std::{collections::BTreeMap, time::Duration};
use std::{
    hash::BuildHasher,
    io,
    net::{IpAddr, SocketAddr},
};
use tokio::time::Instant;

const LIFETIME: Duration = Duration::from_secs(120);
const MAX_PENDING: usize = 64;
const MAX_PER_SOURCE: usize = 8;
// Charge small pieces for the index, allocation and fragment metadata.
const PIECE_COST: usize = 64;

pub(super) fn can_advertise(limit: Mrds, ipv4: bool, bytes: usize) -> bool {
    limit.size >= Mrds::minimum(ipv4).size
        && (2..=SEGMENTS).contains(&limit.segments)
        && usize::from(limit.size) - 8 + usize::from(limit.segments) * PIECE_COST <= bytes
}
pub(super) const SEGMENTS: u8 = 64;

/// Keyed per-path offset and bounded independent sequences across socket
/// rebinds (RFC 7739). A peer cannot sample a global send counter.
#[derive(Debug, Default)]
pub(super) struct Ids {
    hash: std::hash::RandomState,
    sequences: HashMap<u8, Sequence>,
}

impl Ids {
    pub(super) fn take(&mut self, path: impl std::hash::Hash, now: Instant) -> Option<u32> {
        let key = self.hash.hash_one(path);
        let seq = self
            .sequences
            .entry((key >> 32) as u8)
            .or_insert_with(|| Sequence::new(now));
        seq.take(now).map(|id| id.wrapping_add(key as u32))
    }
}

#[derive(Debug)]
struct Sequence {
    next: u32,
    start: Instant,
    issued: u64,
    previous: u64,
}

impl Sequence {
    fn new(now: Instant) -> Self {
        Self {
            next: rand::random(),
            start: now,
            issued: 0,
            previous: 0,
        }
    }

    fn take(&mut self, now: Instant) -> Option<u32> {
        let elapsed = now.duration_since(self.start);
        if elapsed >= LIFETIME {
            self.previous = if elapsed >= 2 * LIFETIME {
                0
            } else {
                self.issued
            };
            self.issued = 0;
            self.start = now;
        }
        if self.previous + self.issued >= 1 << 32 {
            return None;
        }
        self.issued += 1;
        let id = self.next;
        self.next = id.wrapping_add(1);
        Some(id)
    }
}

#[derive(Default, Debug)]
pub(super) struct Cache {
    pending: HashMap<(Path, u32), Assembly>,
    bytes: usize,
}

#[derive(Debug)]
struct Assembly {
    started: Instant,
    pieces: BTreeMap<usize, Box<[u8]>>,
    bytes: usize,
    terminal: Option<(usize, usize)>,
    report: Report,
}

pub(super) struct Complete {
    pub data: Vec<u8>,
    pub payload_len: usize,
    pub report: Report,
}

impl Assembly {
    fn charge(&self) -> usize {
        self.bytes + self.pieces.len() * PIECE_COST
    }
}

// Group IPv6 privacy addresses from the same /64 into one allowance.
fn source(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => IpAddr::V6((u128::from(v6) & (u128::MAX << 64)).into()),
        v4 @ IpAddr::V4(_) => v4,
    }
}

impl Cache {
    // At most 64 candidates. Sort once on pressure rather than scanning
    // the whole table again for each small assembly that must yield.
    fn make_room(&mut self, charge: usize, budget: usize) {
        if self.pending.len() < MAX_PENDING && self.bytes + charge <= budget {
            return;
        }
        let mut oldest: Vec<_> = self
            .pending
            .iter()
            .map(|(key, a)| (a.started, *key))
            .collect();
        oldest.sort_unstable_by_key(|(started, _)| *started);
        for (_, key) in oldest {
            if let Some(evicted) = self.pending.remove(&key) {
                self.bytes -= evicted.charge();
            }
            if self.pending.len() < MAX_PENDING && self.bytes + charge <= budget {
                break;
            }
        }
    }

    // Cleanup is demand-driven. Neither new fragments nor duplicates
    // extend the deadline. The table scan has a hard per-socket bound.
    pub(super) fn accept(
        &mut self,
        path: Path,
        f: Fragment<'_>,
        now: Instant,
        timeout: Duration,
        budget: usize,
    ) -> Result<Option<Complete>, ()> {
        self.pending.retain(|_, a| {
            if now.duration_since(a.started) < timeout.min(LIFETIME) {
                return true;
            }
            self.bytes -= a.charge();
            false
        });
        let key = (path, f.id);
        // Detach before validation. Any conflicting fragment invalidates
        // all previously saved pieces, even an exact duplicate.
        let mut a = self.pending.remove(&key).unwrap_or_else(|| Assembly {
            started: now,
            pieces: BTreeMap::new(),
            bytes: 0,
            terminal: None,
            report: Report::default(),
        });
        self.bytes -= a.charge();
        let start = f.start().ok_or(())?;
        let end = start + f.data.len();
        if f.standalone() && !a.pieces.is_empty() {
            return Err(());
        }
        // Only the nearest predecessor can overlap in a disjoint tree.
        if a.pieces
            .range(..end)
            .next_back()
            .is_some_and(|(pos, data)| *pos + data.len() > start)
        {
            return Err(());
        }
        let mut terminal = a.terminal;
        if let Some(rdos) = f.rdos {
            let payload_len = usize::from(rdos.checked_sub(8).ok_or(())?);
            if a.terminal.is_some()
                || payload_len > end
                || a.pieces
                    .last_key_value()
                    .is_some_and(|(pos, data)| *pos + data.len() > start)
            {
                return Err(());
            }
            terminal = Some((end, payload_len));
        } else if a.terminal.is_some_and(|(size, _)| end >= size) {
            return Err(());
        }
        // Budget pressure is recoverable. Preserve earlier pieces when
        // this fragment cannot be admitted, even if it is terminal.
        let budget = budget.min(1024 * 1024);
        let charge = a.charge() + f.data.len() + PIECE_COST;
        let mut peer_bytes = 0;
        let mut peer_count = 0;
        for ((other, _), active) in &self.pending {
            if source(other.peer.ip()) == source(path.peer.ip()) {
                peer_count += 1;
                peer_bytes += active.charge();
            }
        }
        let peer_limit = (budget / 4).max(65527 + PIECE_COST * usize::from(SEGMENTS));
        if peer_count >= MAX_PER_SOURCE || peer_bytes + charge > peer_limit || charge > budget {
            if !a.pieces.is_empty() {
                self.bytes += a.charge();
                self.pending.insert(key, a);
            }
            return Err(());
        }
        // The current assembly was detached before validation, so it
        // cannot evict itself. A complete packet needs no retained slot.
        if terminal.is_none_or(|(total, _)| total != a.bytes + f.data.len()) {
            self.make_room(charge, budget);
        }
        a.terminal = terminal;
        a.report.merge_fragment(f.report);
        a.bytes += f.data.len();
        a.pieces.insert(start, f.data.into());
        if let Some((total, payload_len)) = a.terminal
            && total == a.bytes
        {
            let mut data = Vec::with_capacity(total);
            for part in a.pieces.into_values() {
                data.extend_from_slice(&part);
            }
            return Ok(Some(Complete {
                data,
                payload_len,
                report: a.report,
            }));
        }
        if a.pieces.len() >= usize::from(SEGMENTS) {
            return Err(());
        }
        self.bytes += a.charge();
        self.pending.insert(key, a);
        Ok(None)
    }
}

pub(super) struct Plan<'a> {
    path: Path,
    payload: &'a [u8],
    options: &'a [u8],
    per_fragment: &'a [u8],
    report: SendReport,
    chunk: usize,
    tail: usize,
}

impl<'a> Plan<'a> {
    pub(super) fn new(
        mut header: wire::Header,
        mtu: usize,
        requested: usize,
        path: Path,
        limit: Mrds,
        payload: &'a [u8],
        areas: (&'a [u8], &'a [u8]),
    ) -> Result<Self, DatagramError> {
        let (options, per_fragment) = areas;
        let mut forced_df = false;
        if let wire::IpFields::V4 { dont_fragment, .. } = &mut header.ip {
            forced_df = !*dont_fragment;
            *dont_fragment = true;
        }
        // Each non-terminal packet adds OCS and a 10-byte FRAG TLV.
        // The last needs two extra bytes for RDOS (§11.6).
        let overhead = if path.local.is_ipv4() { 40 } else { 60 } + per_fragment.len();
        let chunk = mtu.saturating_sub(overhead);
        let surplus = wire::surplus_size(options, !payload.len().is_multiple_of(2))
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
        let tail = payload.len() + surplus;
        let capacity = (chunk * usize::from(limit.segments))
            .saturating_sub(2)
            .min(usize::from(limit.size).saturating_sub(8));
        if chunk <= 2 || tail > capacity {
            return Err(DatagramError::PayloadTooLarge {
                len: payload.len(),
                max: capacity.saturating_sub(surplus),
            });
        }
        let packets = (tail + 2).div_ceil(chunk);
        Ok(Self {
            path,
            payload,
            options,
            per_fragment,
            chunk,
            tail,
            report: SendReport {
                header,
                packets,
                packet_len: tail + packets * overhead + 2,
                effective_mtu: mtu,
                forced_df,
                size_clamped: mtu < requested,
            },
        })
    }

    pub(super) fn queue(
        self,
        state: &mut State,
        policy: &Policy,
        local: SocketAddr,
        now: Instant,
    ) -> Result<Option<SendReport>, DatagramError> {
        let report = self.report;
        if report.packets > policy.send_queue || report.packet_len > policy.send_bytes {
            return Err(io::Error::from(io::ErrorKind::InvalidInput).into());
        }
        if report.packets > policy.send_queue - state.outgoing.len()
            || report.packet_len > policy.send_bytes - state.bytes
        {
            return Ok(None);
        }
        let id = state
            .fragment_ids
            .get_or_insert_with(Ids::default)
            .take(self.path, now)
            .ok_or_else(|| io::Error::from(io::ErrorKind::AddrNotAvailable))?;
        let mut original = Vec::new();
        let data = if self.options.is_empty() {
            self.payload
        } else {
            original.extend_from_slice(self.payload);
            original.resize(self.tail, 0);
            // Each fragment has a nonzero OCS. Leave the aligned
            // original OCS zero per §11.4, step 1.
            original[self.tail - self.options.len()..].copy_from_slice(self.options);
            &original
        };
        let ip = if local.is_ipv4() { 20 } else { 40 };
        let mut start = 0;
        let mut packets = Vec::with_capacity(report.packets);
        let mut quote = None;
        for i in 0..report.packets {
            let last = i + 1 == report.packets;
            // Leave at least one byte for the terminal fragment.
            let end = if last {
                data.len()
            } else {
                (start + self.chunk).min(data.len() - 1)
            };
            let fragment = Fragment {
                id,
                offset: (8 + start) as u16,
                rdos: last.then_some((8 + self.payload.len()) as u16),
                data: &data[start..end],
                report: Report::default(),
            };
            let mut packet = state.free.pop().unwrap_or_default();
            packet.resize(
                ip + 20 + self.per_fragment.len() + usize::from(last) * 2 + end - start,
                0,
            );
            report
                .header
                .encode_fragment(fragment, self.per_fragment, &mut packet)
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
            if i == 0 {
                let mut header = [0; 8];
                header.copy_from_slice(&packet[ip..ip + 8]);
                quote = Some((header, packet.len() as u32));
            }
            packets.push(packet);
            start = end;
        }
        let summary = state
            .sockets
            .get_mut(&local)
            .ok_or(DatagramError::Closed)?
            .paths
            .touch(self.path, policy, now);
        summary.sent = summary.sent.saturating_add(1);
        summary.sent_bytes = summary.sent_bytes.saturating_add(self.payload.len() as u64);
        summary.quote = quote;
        state.bytes += report.packet_len;
        state.outgoing.extend(packets);
        Ok(Some(report))
    }
}
