//! Recently closed tuples have no stream, queues or live scheduling slot.

mod history;

use super::{Counters, Key, MAX_PENDING_REPLIES, StackLimits};
use crate::userspace::{
    Offer,
    proto::{Connection, FinalAck},
    wire::{Flags, Segment},
};
use history::History;
use std::{collections::VecDeque, time::Duration};

#[derive(Debug)]
pub(super) struct Recent {
    active: History<FinalAck>,
    passive: History<u32>,
    retention: Duration,
}

impl Default for Recent {
    fn default() -> Self {
        Self::new(StackLimits::default())
    }
}

fn newer(seq: u32, previous: u32) -> bool {
    matches!(seq.wrapping_sub(previous), 1..=0x7fff_ffff)
}

impl Recent {
    pub(super) fn new(limits: StackLimits) -> Self {
        Self {
            active: History::with_budget(limits.time_wait_bytes),
            passive: History::with_budget(limits.passive_history_bytes),
            retention: limits.time_wait.duration(),
        }
    }

    pub(super) fn budgets(count: usize) -> Option<(usize, usize)> {
        if count == 0 || count >= u32::MAX as usize {
            return None;
        }
        Some((
            History::<FinalAck>::cost(count).try_into().ok()?,
            History::<u32>::cost(count).try_into().ok()?,
        ))
    }

    pub(super) fn len(&self) -> usize {
        self.active.len()
    }

    pub(super) fn capacity(&self) -> usize {
        self.active.capacity()
    }

    pub(super) fn usage(&self) -> super::HistoryUsage {
        super::HistoryUsage {
            time_wait: self.len(),
            time_wait_capacity: self.capacity(),
            time_wait_bytes: self.active.bytes(),
            passive: self.passive.len(),
            passive_capacity: self.passive.capacity(),
            passive_bytes: self.passive.bytes(),
        }
    }

    pub(super) fn full(&self, live: usize) -> bool {
        live + self.len() >= self.capacity()
    }

    pub(super) fn deadline(&self) -> Option<Duration> {
        self.active
            .deadline()
            .into_iter()
            .chain(self.passive.deadline())
            .min()
    }

    pub(super) fn expire(&mut self, now: Duration) {
        self.active.expire(now);
        self.passive.expire(now);
    }

    pub(super) fn forget(&mut self, key: Key) {
        self.active.remove(key);
        self.passive.remove(key);
    }

    pub(super) fn remember(&mut self, conn: &Connection, counters: &mut Counters, now: Duration) {
        let key = (conn.local_addr(), conn.peer_addr());
        // A tuple must have only one expiry link, even when replacing a
        // previous incarnation. Enforce that at insertion as well as open.
        self.forget(key);
        let expires = now + self.retention;
        if conn.can_retire() {
            if self.len() >= self.capacity() {
                debug_assert!(false, "missing reserved close slot");
                counters.reservation_errors = counters.reservation_errors.saturating_add(1);
                return;
            }
            self.active.append(key, expires, conn.final_ack(now));
        } else if self.passive.capacity() != 0 {
            if self.passive.len() == self.passive.capacity() {
                self.passive.pop();
                counters.passive_evictions = counters.passive_evictions.saturating_add(1);
            }
            self.passive.append(key, expires, conn.final_sequences().0);
        }
    }

    pub(super) fn waiting(&self, key: Key, now: Duration) -> bool {
        self.active.get(key, now).is_some()
    }

    pub(super) fn initial_seq(&self, key: Key, now: Duration, candidate: u32) -> u32 {
        let floor = self
            .active
            .get(key, now)
            .map(|a| a.next)
            .or_else(|| self.passive.get(key, now));
        if let Some(next) = floor
            && !newer(candidate, next)
        {
            return next.wrapping_add(1);
        }
        candidate
    }

    // RFC 6191 §2. Use timestamps only if both incarnations negotiated
    // them. With no old timestamp we conservatively require sequence progress.
    fn reopen(ack: FinalAck, s: Segment<'_>, timestamps: bool) -> bool {
        let seq_ok = newer(s.header.seq, ack.receive_next.wrapping_sub(1));
        if timestamps
            && let Some(previous) = ack.peer_stamp
            && let Some((stamp, _)) = Offer::read(s.options).timestamp
        {
            return newer(stamp, previous) || (stamp == previous && seq_ok);
        }
        seq_ok
    }

    pub(super) fn handles(
        &mut self,
        key: Key,
        now: Duration,
        s: Segment<'_>,
        timestamps: bool,
        replies: &mut VecDeque<Vec<u8>>,
        counters: &mut Counters,
    ) -> bool {
        let Some(mut ack) = self.active.get(key, now) else {
            return false;
        };
        let h = s.header;
        if h.flags.contains(Flags::SYN) {
            if !h.flags.intersects(Flags::ACK | Flags::FIN | Flags::RST)
                && Self::reopen(ack, s, timestamps)
            {
                counters.time_wait_reopens = counters.time_wait_reopens.saturating_add(1);
                return false;
            }
            counters.time_wait_syn_drops = counters.time_wait_syn_drops.saturating_add(1);
        } else if h.flags.contains(Flags::FIN)
            && !h.flags.contains(Flags::RST)
            && h.seq.wrapping_add(s.payload.len() as u32 + 1) == ack.receive_next
        {
            if let Some(previous) = ack.peer_stamp
                && let Some((ts, _)) = Offer::read(s.options).timestamp
                && newer(ts, previous)
            {
                ack.update_echo(ts);
            }
            self.active.remove(key);
            self.active.append(key, now + self.retention, ack);
            if replies.len() < MAX_PENDING_REPLIES {
                match ack.packet(key.0, key.1) {
                    Ok(packet) => replies.push_back(packet),
                    Err(_) => counters.output_errors = counters.output_errors.saturating_add(1),
                }
            } else {
                counters.time_wait_ack_drops = counters.time_wait_ack_drops.saturating_add(1);
            }
        }
        true
    }
}
