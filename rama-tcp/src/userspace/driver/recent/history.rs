//! Fixed-lifetime records expire in insertion order. A slot links into
//! one randomized hash bucket and one doubly linked expiry queue.
//! Index zero is the end marker. Free slots reuse the bucket link.

use super::super::Key;
use std::{
    hash::{BuildHasher, RandomState},
    time::Duration,
};

const PAGE: usize = 256;

// Bound work under the table lock when many close records expire together.
const EXPIRY_BUDGET: usize = 32;

// A valid TCP pair has one address family and no IPv6 scope or flow info.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
struct Tuple(std::net::IpAddr, std::net::IpAddr, u16, u16);

impl From<Key> for Tuple {
    fn from((local, peer): Key) -> Self {
        Self(local.ip(), peer.ip(), local.port(), peer.port())
    }
}

#[derive(Clone, Copy)]
struct Slot<V> {
    expires: u64,
    prev: u32,
    next: u32,
    chain: u32,
    entry: Option<(Tuple, V)>,
}

pub(super) struct History<V> {
    hash: RandomState,
    buckets: Vec<u32>,
    pages: Vec<Box<[Slot<V>]>>,
    limit: usize,
    len: usize,
    free: u32,
    head: u32,
    deadline: Option<Duration>,
    tail: u32,
}

impl<V> std::fmt::Debug for History<V> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("History")
            .field("len", &self.len)
            .field("limit", &self.limit)
            .finish()
    }
}

impl<V: Copy> History<V> {
    fn with_limit(limit: usize) -> Self {
        Self {
            hash: RandomState::new(),
            buckets: vec![],
            pages: vec![],
            limit,
            len: 0,
            free: 0,
            head: 0,
            deadline: None,
            tail: 0,
        }
    }

    // Budget all requested heap storage, including page descriptors and
    // one bucket head per two slots. The last page may be partial.
    pub(super) fn cost(n: usize) -> u64 {
        n as u64 * size_of::<Slot<V>>() as u64
            + n.div_ceil(PAGE) as u64 * size_of::<Box<[Slot<V>]>>() as u64
            + n.div_ceil(2) as u64 * size_of::<u32>() as u64
    }

    pub(super) fn with_budget(bytes: usize) -> Self {
        let mut lo = 0;
        let mut hi = (bytes / size_of::<Slot<V>>()).min(u32::MAX as usize - 1);
        while lo < hi {
            let mid = lo + (hi - lo).div_ceil(2);
            if Self::cost(mid) <= bytes as u64 {
                lo = mid;
            } else {
                hi = mid - 1;
            }
        }
        Self::with_limit(lo)
    }

    pub(super) fn bytes(&self) -> usize {
        self.buckets.capacity() * size_of::<u32>()
            + self.pages.capacity() * size_of::<Box<[Slot<V>]>>()
            + (self.pages.len() * PAGE).min(self.limit) * size_of::<Slot<V>>()
    }

    pub(super) fn capacity(&self) -> usize {
        self.limit
    }

    pub(super) fn len(&self) -> usize {
        self.len
    }

    fn slot(&self, id: u32) -> &Slot<V> {
        let i = id as usize - 1;
        &self.pages[i / PAGE][i % PAGE]
    }

    fn slot_mut(&mut self, id: u32) -> &mut Slot<V> {
        let i = id as usize - 1;
        &mut self.pages[i / PAGE][i % PAGE]
    }

    fn bucket(&self, key: Tuple) -> usize {
        (self.hash.hash_one(key) as usize) % self.buckets.len()
    }

    fn allocate_page(&mut self) {
        if self.pages.is_empty() {
            self.buckets = vec![0; self.limit.div_ceil(2)];
            self.pages = Vec::with_capacity(self.limit.div_ceil(PAGE));
        }
        let base = self.pages.len() * PAGE;
        let len = (self.limit - base).min(PAGE);
        let mut page = vec![
            Slot {
                expires: 0,
                prev: 0,
                next: 0,
                chain: 0,
                entry: None
            };
            len
        ];
        for (i, slot) in page.iter_mut().enumerate().rev() {
            slot.chain = self.free;
            self.free = (base + i + 1) as u32;
        }
        self.pages.push(page.into_boxed_slice());
    }

    pub(super) fn get(&self, key: Key, now: Duration) -> Option<V> {
        if self.len == 0 {
            return None;
        }
        let key = Tuple::from(key);
        let mut id = self.buckets[self.bucket(key)];
        while id != 0 {
            let slot = self.slot(id);
            if let Some((stored, value)) = slot.entry
                && stored == key
            {
                return (Duration::from_nanos(slot.expires) > now).then_some(value);
            }
            id = slot.chain;
        }
        None
    }

    pub(super) fn remove(&mut self, key: Key) {
        if self.len != 0 {
            self.unlink(Tuple::from(key));
        }
    }

    fn unlink(&mut self, key: Tuple) {
        let b = self.bucket(key);
        let mut id = self.buckets[b];
        let mut previous = 0;
        while id != 0 {
            let slot = self.slot(id);
            let chain = slot.chain;
            if slot.entry.is_some_and(|(k, _)| k == key) {
                let (prev, next) = (slot.prev, slot.next);
                if previous == 0 {
                    self.buckets[b] = chain;
                } else {
                    self.slot_mut(previous).chain = chain;
                }
                if prev == 0 {
                    self.head = next;
                    // Retain the last deadline after a reopen. An idle
                    // stack releases storage when that record would expire.
                    if next != 0 {
                        self.deadline = Some(Duration::from_nanos(self.slot(next).expires));
                    }
                } else {
                    self.slot_mut(prev).next = next;
                }
                if next == 0 {
                    self.tail = prev;
                } else {
                    self.slot_mut(next).prev = prev;
                }
                let free = self.free;
                let slot = self.slot_mut(id);
                slot.entry = None;
                slot.chain = free;
                self.free = id;
                self.len -= 1;
                return;
            }
            previous = id;
            id = chain;
        }
    }

    // Caller has removed any previous record and reserved capacity.
    pub(super) fn append(&mut self, key: Key, expires: Duration, value: V) {
        debug_assert!(self.len < self.limit);
        let key = Tuple::from(key);
        if self.free == 0 {
            self.allocate_page();
        }
        let id = self.free;
        self.free = self.slot(id).chain;
        let b = self.bucket(key);
        let prev = self.tail;
        let chain = self.buckets[b];
        let expires = u64::try_from(expires.as_nanos()).unwrap_or(u64::MAX);
        *self.slot_mut(id) = Slot {
            entry: Some((key, value)),
            prev,
            next: 0,
            expires,
            chain,
        };
        self.buckets[b] = id;
        if prev == 0 {
            self.head = id;
            self.deadline = Some(Duration::from_nanos(expires));
        } else {
            debug_assert!(self.slot(prev).expires <= expires);
            self.slot_mut(prev).next = id;
        }
        self.tail = id;
        self.len += 1;
    }

    pub(super) fn deadline(&self) -> Option<Duration> {
        self.deadline
    }

    pub(super) fn pop(&mut self) {
        if self.head != 0
            && let Some((key, _)) = self.slot(self.head).entry
        {
            self.unlink(key);
        }
    }

    pub(super) fn expire(&mut self, now: Duration) {
        for _ in 0..self.len.min(EXPIRY_BUDGET) {
            if self.deadline().is_none_or(|at| at > now) {
                break;
            }
            self.pop();
        }
        if self.len == 0 && self.deadline().is_some_and(|at| at <= now) {
            self.buckets = Vec::new();
            self.pages = Vec::new();
            self.free = 0;
            self.deadline = None;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    fn key(i: u16) -> Key {
        (([192, 0, 2, 1], i).into(), ([192, 0, 2, 2], 80).into())
    }

    #[test]
    fn budget_includes_index_and_partial_pages() {
        for bytes in [0, 1, 128, 1000, 16_384, 32_768, 65_536] {
            let mut h = History::<u32>::with_budget(bytes);
            assert_eq!(h.bytes(), 0);
            for i in 1..=h.capacity() {
                h.append(key(i as u16), Duration::from_secs(1), i as u32);
                assert!(h.bytes() <= bytes);
            }
            assert!(bytes - h.bytes() < size_of::<Slot<u32>>() + size_of::<Box<[Slot<u32>]>>() + 4);
            while h.len() > 0 {
                let old = h.len();
                h.expire(Duration::from_secs(1));
                assert_eq!(h.len(), old.saturating_sub(EXPIRY_BUDGET));
            }
            assert_eq!(h.bytes(), 0);
        }
    }

    #[test]
    fn idle_after_reopen_releases_pages_at_the_original_deadline() {
        let mut history = History::with_limit(256);
        let at = Duration::from_secs(60);
        history.append(key(1), at, 1);
        history.remove(key(1));
        assert_eq!(history.len(), 0);
        assert_eq!(history.deadline(), Some(at));
        history.expire(at);
        assert_eq!(history.deadline(), None);
        assert_eq!(history.bytes(), 0);
    }

    #[test]
    fn refresh_and_reuse_match_ordered_map() {
        let mut history = History::with_limit(513);
        let mut model = BTreeMap::new();
        // Keep enough records live for multiple pages. Refresh an existing
        // tuple, cancel another and expire the oldest on the same turn.
        for tick in 1..=10_000_u64 {
            let now = Duration::from_secs(tick);
            history.expire(now);
            model.retain(|_, (expiry, _)| *expiry > now);
            let cancel = key((tick * 79 % 1021) as u16);
            history.remove(cancel);
            model.remove(&cancel);
            let k = key((tick * tick % 1021) as u16);
            history.remove(k);
            let expiry = now + Duration::from_secs(500);
            history.append(k, expiry, tick);
            model.insert(k, (expiry, tick));
            assert_eq!(history.len(), model.len());
            assert_eq!(history.deadline(), model.values().map(|v| v.0).min());
            if tick % 101 == 0 {
                for i in 0..1021 {
                    assert_eq!(history.get(key(i), now), model.get(&key(i)).map(|v| v.1));
                }
            }
        }
    }
}
