//! Coalesced flow readiness and at most one timer per live connection.

use super::MAX_FLOWS;
use parking_lot::Mutex;
use std::task::{Context, Waker};
use std::time::Duration;

const WORDS: usize = 64;

const PAGE: usize = WORDS * 64;

const _: () = assert!(MAX_FLOWS <= PAGE * 64);

#[derive(Debug, Clone, Copy)]
struct Page {
    words: [u64; WORDS],
    summary: u64,
}

impl Default for Page {
    fn default() -> Self {
        Self {
            words: [0; WORDS],
            summary: 0,
        }
    }
}

impl Page {
    pub(super) fn insert(&mut self, id: usize) {
        let word = id / 64;
        self.words[word] |= 1 << (id % 64);
        self.summary |= 1 << word;
    }

    fn drain_from(&mut self, other: &mut Self) {
        let mut words = other.summary;
        while words != 0 {
            let word = words.trailing_zeros() as usize;
            self.words[word] |= std::mem::take(&mut other.words[word]);
            words &= words - 1;
        }
        self.summary |= std::mem::take(&mut other.summary);
    }

    fn remove(&mut self, id: usize) {
        let word = id / 64;
        self.words[word] &= !(1 << (id % 64));
        if self.words[word] == 0 {
            self.summary &= !(1 << word);
        }
    }

    // Visit each slot at most once, starting at `start` and wrapping around.
    // The summary finds nonempty words without scanning empty ones.
    fn first(&self, other: Option<&Self>, start: usize) -> Option<usize> {
        let first_word = start / 64;
        let bits_at = |word: usize| self.words[word] | other.map_or(0, |other| other.words[word]);
        let first_bits = bits_at(first_word);
        let high_bits = first_bits & (u64::MAX << (start % 64));
        if high_bits != 0 {
            return Some(first_word * 64 + high_bits.trailing_zeros() as usize);
        }

        let summary = self.summary | other.map_or(0, |other| other.summary);
        let after = summary & u64::MAX.checked_shl((first_word + 1) as u32).unwrap_or(0);
        if after != 0 {
            let word = after.trailing_zeros() as usize;
            return Some(word * 64 + bits_at(word).trailing_zeros() as usize);
        }

        let before = summary & ((1_u64 << first_word) - 1);
        if before != 0 {
            let word = before.trailing_zeros() as usize;
            return Some(word * 64 + bits_at(word).trailing_zeros() as usize);
        }

        let low_bits = first_bits & ((1_u64 << (start % 64)) - 1);
        (low_bits != 0).then(|| first_word * 64 + low_bits.trailing_zeros() as usize)
    }
}

// Each page covers 4096 slots. Only nonempty pages participate in
// wake collection and the round-robin search.
#[derive(Debug, Default)]
pub(super) struct Ready {
    pages: Vec<Page>,
    active: u64,
}

impl Ready {
    fn ensure(&mut self, count: usize) {
        if self.pages.len() < count {
            // The common case needs only one page per readiness set.
            self.pages.reserve_exact(count - self.pages.len());
            self.pages.resize_with(count, Page::default);
        }
    }

    pub(super) fn insert(&mut self, id: usize) {
        let page = id / PAGE;
        self.ensure(page + 1);
        self.pages[page].insert(id % PAGE);
        self.active |= 1 << page;
    }

    fn remove(&mut self, id: usize) {
        let page = id / PAGE;
        if self.active & (1 << page) == 0 {
            return;
        }
        self.pages[page].remove(id % PAGE);
        if self.pages[page].summary == 0 {
            self.active &= !(1 << page);
        }
    }

    fn drain_from(&mut self, other: &mut Self) {
        if other.active == 0 {
            return;
        }
        self.ensure(other.pages.len());
        self.active |= other.active;
        while other.active != 0 {
            let page = other.active.trailing_zeros() as usize;
            self.pages[page].drain_from(&mut other.pages[page]);
            other.active &= other.active - 1;
        }
    }

    fn first(&self, other: Option<&Self>, start: usize) -> Option<usize> {
        let active = self.active | other.map_or(0, |r| r.active);
        if active == 0 {
            return None;
        }
        let current = start / PAGE;
        let lookup = |page: usize, offset| {
            let a = self.pages.get(page);
            let b = other.and_then(|r| r.pages.get(page));
            let slot = match a {
                Some(a) => a.first(b, offset),
                None => b?.first(None, offset),
            }?;
            Some(page * PAGE + slot)
        };
        let local = lookup(current, start % PAGE);
        let rest = active & !(1 << current);
        if rest == 0 || local.is_some_and(|id| id >= start) {
            return local;
        }
        let higher = rest & (u64::MAX << current);
        let next = if higher != 0 { higher } else { rest };
        lookup(next.trailing_zeros() as usize, 0)
    }
}

// Streams signal after releasing their connection lock. A stale signal
// after slot reuse can only request a redundant readiness check.
#[derive(Debug, Default)]
pub(in crate::userspace) struct Signal {
    pending: Mutex<Pending>,
}

// Exactly one driver consumes these events. Register its waker under
// the same lock as the bitmap so a write cannot race the check for work.
#[derive(Debug, Default)]
struct Pending {
    ready: Ready,
    // These writes can wait for a send slot. A concurrent control wake
    // or timer for the same flow still puts it on the dirty list.
    writes: Ready,
    control: bool,
    driver: Option<Waker>,
}

impl Signal {
    pub(in crate::userspace) fn wake(&self, id: usize) {
        self.notify(|pending| pending.ready.insert(id));
    }

    // Listener and stack changes have no flow id. Keep a permit even if
    // the driver is between checking the table and registering its waker.
    pub(super) fn wake_driver(&self) {
        self.notify(|pending| pending.control = true);
    }

    pub(in crate::userspace) fn wake_output(&self, id: usize) {
        self.notify(|pending| pending.writes.insert(id));
    }

    fn notify(&self, update: impl FnOnce(&mut Pending)) {
        let waker = {
            let mut pending = self.pending.lock();
            update(&mut pending);
            // Busy queues usually have no sleeping driver. Avoid writing
            // the waker slot on every stream write in that case.
            if pending.driver.is_none() {
                return;
            }
            pending.driver.take()
        };
        if let Some(waker) = waker {
            waker.wake();
        }
    }

    pub(super) fn notified(&self, cx: &Context<'_>) -> bool {
        let waker = cx.waker().clone();
        let old = {
            let mut pending = self.pending.lock();
            if std::mem::take(&mut pending.control)
                || pending.ready.active != 0
                || pending.writes.active != 0
            {
                return true;
            }
            pending.driver.replace(waker)
        };
        drop(old);
        false
    }

    pub(super) fn unregister(&self) {
        let waker = self.pending.lock().driver.take();
        drop(waker);
    }
}

// A cancelled minimum stays a lower bound. Groups can remain stale
// until the global minimum needs rebuilding. This can cause an extra
// scan of a group in collect, but can never hide a due timer.
// Arming an earlier timer restores the exact minimum without scanning.
#[derive(Debug, Default, Clone, Copy)]
struct Minimum {
    at: Option<Duration>,
    stale: bool,
}

impl Minimum {
    fn cancel(&mut self, at: Duration) {
        if self.at == Some(at) {
            self.stale = true;
        }
    }

    fn arm(&mut self, at: Duration) {
        if self.at.is_none_or(|old| at <= old) {
            self.at = Some(at);
            self.stale = false;
        }
    }
}

const TIMER_GROUP: usize = 64;

#[derive(Debug, Default)]
pub(super) struct Schedule {
    pub(super) dirty: Ready,
    pub(super) deferred: Ready,
    pub(super) cursor: usize,
    timers: Vec<Option<Duration>>,
    groups: Vec<Minimum>,
    earliest: Minimum,
}

impl Schedule {
    pub(super) fn has_deferred_output(&self) -> bool {
        self.deferred.active != 0
    }

    pub(super) fn collect(&mut self, signal: &Signal, now: Duration) {
        {
            let mut pending = signal.pending.lock();
            self.dirty.drain_from(&mut pending.ready);
            self.deferred.drain_from(&mut pending.writes);
        }
        if self.earliest.at.is_some_and(|at| at <= now) {
            for (group, min) in self.groups.iter().enumerate() {
                if min.at.is_none_or(|at| at > now) {
                    continue;
                }
                let base = group * TIMER_GROUP;
                for (offset, timer) in self.timers[base..].iter().take(TIMER_GROUP).enumerate() {
                    if timer.is_some_and(|at| at <= now) {
                        self.dirty.insert(base + offset);
                    }
                }
            }
        }
    }

    // Once the batch fills, service only work that cannot wait for output.
    pub(super) fn next(&mut self, start: usize, writable: bool) -> Option<usize> {
        let id = self
            .dirty
            .first(writable.then_some(&self.deferred), start)?;
        self.clear(id);
        Some(id)
    }

    pub(super) fn clear(&mut self, id: usize) {
        self.dirty.remove(id);
        self.deferred.remove(id);
        self.cancel(id);
    }

    fn cancel(&mut self, id: usize) {
        if let Some(slot) = self.timers.get_mut(id)
            && let Some(at) = slot.take()
        {
            self.groups[id / TIMER_GROUP].cancel(at);
            self.earliest.cancel(at);
        }
    }

    pub(super) fn arm(&mut self, id: usize, at: Duration) {
        let group = id / TIMER_GROUP;
        if self.timers.len() <= id {
            self.timers.resize(id + 1, None);
            self.groups.resize(group + 1, Minimum::default());
        }
        if self.timers[id].is_some() {
            self.cancel(id);
        }
        self.timers[id] = Some(at);
        self.groups[group].arm(at);
        self.earliest.arm(at);
    }

    pub(super) fn deadline(&mut self) -> Option<Duration> {
        if self.earliest.stale {
            // Recompute only groups that lost their minimum, once per turn.
            let mut first = None;
            for (group, min) in self.groups.iter_mut().enumerate() {
                if min.stale {
                    min.at = self.timers[group * TIMER_GROUP..]
                        .iter()
                        .take(TIMER_GROUP)
                        .flatten()
                        .copied()
                        .min();
                    min.stale = false;
                }
                if let Some(at) = min.at
                    && first.is_none_or(|old| at < old)
                {
                    first = Some(at);
                }
            }
            self.earliest = Minimum {
                at: first,
                stale: false,
            };
        }
        self.earliest.at
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn driver_wait_covers_both_sides_of_registration() {
        use std::{
            sync::{
                Arc,
                atomic::{AtomicUsize, Ordering},
            },
            task::Wake,
        };

        #[derive(Default)]
        struct Counter(AtomicUsize);

        impl Wake for Counter {
            fn wake(self: Arc<Self>) {
                self.0.fetch_add(1, Ordering::Relaxed);
            }
        }

        let signal = Signal::default();
        let mut schedule = Schedule::default();
        let first = Arc::new(Counter::default());
        let next = Arc::new(Counter::default());
        let waker = Waker::from(next.clone());
        let cx = Context::from_waker(&waker);

        signal.wake(7);
        assert!(signal.notified(&cx));
        schedule.collect(&signal, Duration::ZERO);
        assert_eq!(schedule.next(0, true), Some(7));

        // Queue promotion or a different parent task replaces the waker.
        assert!(!signal.notified(&Context::from_waker(&Waker::from(first.clone()))));
        assert!(!signal.notified(&cx));
        signal.wake(8);
        signal.wake(9);
        assert_eq!(first.0.load(Ordering::Relaxed), 0);
        assert_eq!(next.0.load(Ordering::Relaxed), 1);
        schedule.collect(&signal, Duration::ZERO);
        assert_eq!(schedule.next(0, true), Some(8));
        assert_eq!(schedule.next(0, true), Some(9));

        // Control events survive a bitmap drain, including during shutdown.
        signal.wake_driver();
        schedule.collect(&signal, Duration::ZERO);
        assert!(signal.notified(&cx));
        assert!(!signal.notified(&cx));
        signal.wake_driver();
        assert_eq!(next.0.load(Ordering::Relaxed), 2);
        assert!(signal.notified(&cx));
        assert!(!signal.notified(&cx));
        signal.unregister();
        assert_eq!(Arc::strong_count(&next), 2);
    }

    #[test]
    fn round_robin_wraps_and_coalesces_all_slots() {
        let signal = Signal::default();
        for start in [0, 1, 63, 64, PAGE - 1, PAGE, MAX_FLOWS - 1] {
            let mut schedule = Schedule::default();
            for id in 0..MAX_FLOWS {
                signal.wake(id);
                schedule.dirty.insert(id);
                schedule.deferred.insert(id);
            }
            schedule.collect(&signal, Duration::ZERO);
            for offset in 0..MAX_FLOWS {
                let id = (start + offset) % MAX_FLOWS;
                assert_eq!(schedule.next(start, true), Some(id));
            }
            assert_eq!(schedule.next(start, true), None);
        }
    }

    #[test]
    fn output_only_wakes_coalesce_without_masking_control_or_timers() {
        let signal = Signal::default();
        let mut schedule = Schedule::default();
        let now = Duration::from_secs(3);
        let cx = Context::from_waker(Waker::noop());
        assert!(!signal.notified(&cx));
        signal.wake_output(1);
        assert!(signal.notified(&cx));
        schedule.collect(&signal, now);
        assert!(!signal.notified(&cx));
        assert_eq!(schedule.next(0, false), None);

        schedule.arm(2, now);
        signal.wake_output(2);
        signal.wake_output(3);
        signal.wake(3);
        signal.wake_output(1);
        schedule.collect(&signal, now);
        assert_eq!(schedule.next(0, false), Some(2));
        assert_eq!(schedule.next(0, false), Some(3));
        assert_eq!(schedule.next(0, false), None);
        assert_eq!(schedule.next(0, true), Some(1));
        assert_eq!(schedule.next(0, true), None);
    }

    #[test]
    fn blocked_output_does_not_hide_expiry_or_stream_work() {
        let signal = Signal::default();
        let mut schedule = Schedule::default();
        let now = Duration::from_secs(3);
        let later = now + Duration::from_secs(1);
        schedule.deferred.insert(2);
        schedule.arm(7, now);
        schedule.arm(9, now);
        schedule.cancel(9);
        schedule.arm(9, later);
        signal.wake(11);
        schedule.collect(&signal, now);
        assert_eq!(schedule.next(0, false), Some(7));
        assert_eq!(schedule.next(0, false), Some(11));
        assert_eq!(schedule.next(0, false), None);
        assert_eq!(schedule.deadline(), Some(later));
        schedule.collect(&signal, later);
        assert_eq!(schedule.next(0, true), Some(2));
        assert_eq!(schedule.next(0, true), Some(9));
        assert_eq!(schedule.deadline(), None);
    }

    #[test]
    fn sparse_slots_wrap_across_words() {
        let mut schedule = Schedule::default();
        schedule.dirty.insert(0);
        schedule.dirty.insert(255);
        schedule.dirty.insert(2048);
        schedule.dirty.insert(MAX_FLOWS - 1);
        schedule.deferred.insert(64);
        schedule.deferred.insert(2048);

        assert_eq!(schedule.next(2049, true), Some(MAX_FLOWS - 1));
        assert_eq!(schedule.next(2049, true), Some(0));
        assert_eq!(schedule.next(2049, true), Some(64));
        assert_eq!(schedule.next(2049, true), Some(255));
        assert_eq!(schedule.next(2049, true), Some(2048));
        assert_eq!(schedule.next(2049, true), None);
    }

    #[test]
    fn mixed_pages_wrap_only_after_visiting_later_slots() {
        let signal = Signal::default();
        let mut schedule = Schedule::default();
        signal.wake(1);
        signal.wake(PAGE + 1);
        schedule.deferred.insert(PAGE * 3);
        schedule.deferred.insert(MAX_FLOWS - 1);
        schedule.dirty.insert(PAGE - 1);
        schedule.collect(&signal, Duration::ZERO);
        for id in [PAGE * 3, MAX_FLOWS - 1, 1, PAGE - 1, PAGE + 1] {
            assert_eq!(schedule.next(PAGE + 2, true), Some(id));
        }
        assert_eq!(schedule.next(0, true), None);
    }

    #[test]
    fn cancelling_equal_minima_across_groups_keeps_the_next_expiry() {
        let signal = Signal::default();
        let mut schedule = Schedule::default();
        let now = Duration::from_secs(1);
        let last = MAX_FLOWS - 1;
        for id in [0, TIMER_GROUP, PAGE, last] {
            schedule.arm(id, now);
        }
        schedule.cancel(0);
        schedule.arm(TIMER_GROUP, now * 2);
        schedule.arm(PAGE, now * 3);
        assert_eq!(schedule.deadline(), Some(now));
        schedule.collect(&signal, now);
        assert_eq!(schedule.next(0, false), Some(last));
        assert_eq!(schedule.next(0, false), None);
        assert_eq!(schedule.deadline(), Some(now * 2));
        schedule.cancel(TIMER_GROUP);
        assert_eq!(schedule.deadline(), Some(now * 3));
    }

    #[test]
    fn rearming_earliest_keeps_other_deadlines_visible() {
        let signal = Signal::default();
        let mut schedule = Schedule::default();
        let mut expected = vec![None; MAX_FLOWS];
        for turn in 0..1024 {
            let now = Duration::from_millis(turn);
            for offset in [0, 3, 5, 11] {
                signal.wake((turn as usize * 97 + offset) % MAX_FLOWS);
            }
            schedule.collect(&signal, now);
            while let Some(id) = schedule.next(0, true) {
                expected[id] = None;
                if !(turn + id as u64).is_multiple_of(5) {
                    let at = now + Duration::from_millis(1 + (id % 17) as u64);
                    schedule.arm(id, at);
                    expected[id] = Some(at);
                }
            }
            assert!(expected.iter().flatten().all(|at| *at > now));
            assert_eq!(
                schedule.deadline(),
                expected.iter().flatten().copied().min()
            );
        }
    }
}
