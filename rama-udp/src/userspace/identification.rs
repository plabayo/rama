//! RFC 6864 §4.3. IPv4 non-atomic datagrams share their ID space
//! across ports and socket rebinds, scoped by IP pair and protocol.

use ahash::{HashMap, RandomState};
use std::{net::IpAddr, time::Duration};
use tokio::time::Instant;

const LIFETIME: Duration = Duration::from_secs(120);

/// Lazy, bounded counters. Colliding IP pairs share a sequence, which
/// conservatively reduces their available IDs without permitting reuse.
#[derive(Debug, Default)]
pub(super) struct Identification {
    hash: RandomState,
    buckets: HashMap<u16, Sequence>,
}

impl Identification {
    pub(super) fn reserve(
        &mut self,
        source: IpAddr,
        destination: IpAddr,
        requested: Option<u16>,
        now: Instant,
    ) -> Option<u16> {
        let index = self.hash.hash_one((source, destination)) as u16 & 4095;
        let sequence = self
            .buckets
            .entry(index)
            .or_insert_with(|| Sequence::new(now));
        sequence.reserve(requested, now)
    }
}

/// Reserve a contiguous interval on the 16-bit ring. Two time windows
/// suffice because every ID in an older window has aged one full lifetime.
/// An explicit forward jump consumes the skipped part of the interval.
#[derive(Debug)]
struct Sequence {
    next: u16,
    current: u32,
    previous: u32,
    start: Instant,
    last: Instant,
}

impl Sequence {
    fn new(now: Instant) -> Self {
        Self {
            next: 0,
            current: 0,
            previous: 0,
            start: now,
            last: now,
        }
    }

    fn reserve(&mut self, requested: Option<u16>, now: Instant) -> Option<u16> {
        if now.duration_since(self.last) >= LIFETIME {
            self.previous = 0;
            self.current = 0;
            self.start = now;
        } else if now.duration_since(self.start) >= LIFETIME {
            self.previous = std::mem::take(&mut self.current);
            self.start = now;
        }
        // A zero ID can be rewritten independently for each fragment by
        // IP_HDRINCL. Skip zero for automatic allocation, charging the
        // gap below exactly like a caller-selected forward jump.
        let id = requested.unwrap_or(self.next.max(1));
        let advance = if self.previous + self.current == 0 {
            1
        } else {
            u32::from(id.wrapping_sub(self.next)) + 1
        };
        if self.previous + self.current + advance > 65536 {
            return None;
        }
        self.current += advance;
        self.next = id.wrapping_add(1);
        self.last = now;
        Some(id)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn automatic_ids_skip_zero_without_reuse() {
        let now = Instant::now();
        let mut seq = Sequence::new(now);
        for id in 1..=u16::MAX {
            assert_eq!(seq.reserve(None, now), Some(id));
        }
        assert_eq!(seq.reserve(None, now), None);
        assert_eq!(seq.reserve(None, now + LIFETIME), Some(1));
        // Explicit zero is legal on a portable link.
        assert_eq!(Sequence::new(now).reserve(Some(0), now), Some(0));
    }
}
