//! Byte-counted congestion control and loss timers. Sequence intervals are
//! half-open and shorter than half the sequence space.

use super::Controller;
use std::{collections::VecDeque, time::Duration as Time};

pub(super) fn before(a: u32, b: u32) -> bool {
    (a.wrapping_sub(b) as i32) < 0
}

pub(super) fn between(n: u32, start: u32, end: u32) -> bool {
    n.wrapping_sub(start) <= end.wrapping_sub(start)
}

pub(super) const MAX_FLIGHT: usize = 256;

#[derive(Debug)]
pub(super) struct Flight {
    pub start: u32,
    pub end: u32,
    pub sent: Time,
    pub sent_high: u32,
    pub lost: bool,
    pub sacked: bool,
    pub retried: bool,
    pub distinct_retry_stamp: bool,
    pub timed_out: bool,
    pub later_repair: bool,
    probe_copy: bool,
    pub loss_accounted: bool,
}

impl Flight {
    pub(super) fn len(&self) -> u32 {
        self.end.wrapping_sub(self.start)
    }
}

#[derive(Debug)]
pub(super) struct Recovery {
    pub packets: VecDeque<Flight>,
    pub rto: Time,
    pub srtt: Option<Time>,
    variation: Time,
    min_rtt: Time,
    tail_end: Option<u32>,
    tail_retransmit: bool,
    tail_sample: bool,
    pub cwnd: u32,
    threshold: u32,
    credit: u64,
    algorithm: Controller,
    peak: u32,
    epoch: Option<Time>,
    pub recover: Option<u32>,
    ecn_until: Option<u32>,
    pub cwr: bool,
    duplicates: u8,
    limited: u8,
    pub timeout_recovery: bool,
    repair_acked: bool,
    pub full_delivery: bool,
    pub retry: Option<u32>,
    pub attempts: u8,
    pub timeout: Option<Time>,
    pub tail: Option<Time>,
    pub rack: Option<Time>,
    rack_high: u32,
    pub reorder_steps: u32,
    pub pace: Time,
}

impl Recovery {
    pub(super) fn new(algorithm: Controller, mss: u32) -> Self {
        Self {
            packets: VecDeque::new(),
            rto: Time::from_secs(1),
            srtt: None,
            variation: Time::ZERO,
            min_rtt: Time::MAX,
            tail_end: None,
            tail_retransmit: false,
            tail_sample: false,
            cwnd: (10 * mss).min((2 * mss).max(14600)),
            threshold: u32::MAX,
            credit: 0,
            algorithm,
            peak: 0,
            epoch: None,
            recover: None,
            ecn_until: None,
            cwr: false,
            duplicates: 0,
            limited: 0,
            timeout_recovery: false,
            repair_acked: false,
            full_delivery: false,
            retry: None,
            attempts: 0,
            timeout: None,
            tail: None,
            rack: None,
            rack_high: 0,
            reorder_steps: 1,
            pace: Time::ZERO,
        }
    }

    pub(super) fn sample(&mut self, rtt: Time) {
        self.min_rtt = self.min_rtt.min(rtt);
        let rtt = rtt.max(Time::from_millis(1));
        self.tail_sample = true;
        if let Some(old) = self.srtt {
            self.variation = (self.variation * 3 + old.abs_diff(rtt)) / 4;
            self.srtt = Some((old * 7 + rtt) / 8);
        } else {
            self.srtt = Some(rtt);
            self.variation = rtt / 2;
        }
        self.rto = (self.srtt.unwrap_or(rtt) + (4 * self.variation).max(Time::from_millis(1)))
            .clamp(Time::from_secs(1), Time::from_secs(60));
    }

    pub(super) fn backoff(&mut self, now: Time) {
        self.limited = 0;
        self.attempts = self.attempts.saturating_add(1);
        self.rto = (2 * self.rto).min(Time::from_secs(60));
        self.timeout = Some(now + self.rto);
        self.tail = None;
        self.tail_end = None;
        self.tail_retransmit = false;
        self.rack = None;
    }

    // RFC 5681 §§2, 3.2. Count new SACK evidence even when the
    // advertised window changes. Only grant Limited Transmit for
    // previously unseen deliveries, never for a replayed ACK.
    pub(super) fn duplicate_ack(&mut self, new_sack: bool, queued: bool) -> bool {
        if self.recover.is_some() {
            return false;
        }
        self.duplicates = self.duplicates.saturating_add(1);
        if self.duplicates < 3
            && new_sack
            && queued
            && self.attempts == 0
            && self.tail_end.is_none()
        {
            self.limited = self.limited.saturating_add(1).min(2);
        }
        self.duplicates == 3
    }

    pub(super) fn loss(&mut self, seq: u32, high: u32, mss: u32) {
        if self.recover.is_some() {
            return;
        }
        self.limited = 0;
        self.tail = None;
        // An ECN response already reduced the window covering these
        // bytes. Still repair the hole and enter recovery (RFC 3168 §6.1.2).
        if self.ecn_until.is_none_or(|end| !before(seq, end))
            || self
                .packets
                .iter()
                .any(|p| p.start == seq && p.retried && !p.loss_accounted)
        {
            self.reduce(high, mss);
        }
        self.recover = Some(high);
    }

    // A lost repair needs later packets to elicit SACKs. After a
    // reduction, allow half-SMSS openings in small windows (up to
    // twice the three-packet duplicate ACK threshold). Keep at least
    // the IPv4 default MSS per part and the real SMSS for congestion
    // control. A jumbo initial window can itself be just two packets.
    pub(super) fn bulk_segment_size(&self, mss: u32) -> u32 {
        if self.threshold != u32::MAX
            && !self.timeout_recovery
            && mss >= 2 * 536
            && (2 * mss..=6 * mss).contains(&self.cwnd)
        {
            mss.div_ceil(2)
        } else {
            mss
        }
    }

    pub(super) fn bulk_payload(&self, mss: u32, budget: u32) -> u32 {
        debug_assert!(budget < 2 * mss);
        // Preserve extra ACK opportunities in small windows. Above
        // five SMSS, prefer a full segment outside recovery. Use all
        // available sub-SMSS credit in either case outside recovery.
        if !self.fast_recovery() && (budget < mss || self.cwnd > 5 * mss) {
            return budget.min(mss);
        }
        let size = self.bulk_segment_size(mss);
        // Keep half segments for the smallest windows. Above four
        // SMSS, divide the opening evenly to avoid a third packet.
        if size == mss || self.cwnd <= 4 * mss {
            budget.min(size)
        } else if budget >= mss {
            budget.div_ceil(2)
        } else {
            budget
        }
    }

    pub(super) fn fast_recovery(&self) -> bool {
        self.recover.is_some() && !self.timeout_recovery
    }

    // RFC 8985 §6.2. One delivered segment can expose several holes.
    // Charge a repair again as soon as it goes back on the wire.
    pub(super) fn rack_expired(&mut self, now: Time, high: u32, mss: u32) -> Option<u32> {
        self.rack.take()?;
        let mut cutoff = self.rack_high;
        // A later SACK can expose additional holes. If recovery began
        // while waiting, their allowance may now be zero. Process them
        // in this tick instead of returning an already due deadline.
        if self
            .packets
            .iter()
            .rev()
            .find(|p| p.sacked)
            .is_some_and(|p| before(cutoff, p.end))
        {
            self.arm_rack(now);
            if self.rack == Some(now) {
                cutoff = self.rack_high;
                self.rack = None;
            }
        }
        let mut first = None;
        let mut lost_repair = false;
        for (i, p) in self.packets.iter_mut().enumerate() {
            if !p.sacked
                && !p.lost
                && (p.later_repair || before(p.sent_high, cutoff))
                && (!self.timeout_recovery || i == 0 || p.later_repair)
            {
                p.lost = true;
                p.probe_copy = false;
                lost_repair |= p.retried && !p.loss_accounted;
                first.get_or_insert(p.start);
            }
        }
        let seq = first?;
        if self.recover.is_none() {
            return Some(seq);
        }
        if lost_repair && !self.timeout_recovery {
            self.repair_loss(high, mss);
        }
        if self.timeout_recovery && self.repair_acked {
            return self.timeout_repair(now, mss);
        }
        if self.packets.front()?.start == seq {
            return Some(seq);
        }
        self.next_lost(high)
    }

    fn repair_loss(&mut self, high: u32, mss: u32) {
        // Never increase a one-segment loss window.
        let window = self.cwnd;
        self.reduce(high, mss);
        self.cwnd = self.cwnd.min(window);
        self.recover = Some(high);
    }

    fn first_lost(&self) -> Option<&Flight> {
        self.packets.iter().find(|p| p.lost)
    }

    // RFC 6675 §4. Repair known holes before sending fresh data.
    pub(super) fn next_lost(&self, high: u32) -> Option<u32> {
        let p = self.first_lost()?;
        let flight = high.wrapping_sub(self.packets.front()?.start);
        (self.pipe(flight) + p.len() <= self.cwnd).then_some(p.start)
    }

    pub(super) fn timeout_loss(&mut self, high: u32, flight: u32, mss: u32) {
        // RFC 5681 §3.1 and RFC 6582 §3.2. A second timeout of the
        // same segment backs off the timer without reducing ssthresh again.
        if self.attempts == 1 {
            self.cwnd = self.cwnd.min(flight);
            self.reduce(high, mss);
        }
        self.recover = Some(high);
        self.timeout_recovery = true;
        self.repair_acked = false;
        self.cwnd = mss;
        // The receiver may have reneged. Keep Karn's retransmission
        // history separate from the flight since the latest timeout.
        for packet in &mut self.packets {
            packet.lost = false;
            packet.sacked = false;
            packet.timed_out = true;
            packet.probe_copy = false;
            packet.later_repair = false;
        }
    }

    // RFC 6675 §5.1. After cumulative progress, use slow-start
    // credit for the next hole. Count every outstanding repair and
    // new segment since the RTO, including those sent on this tick.
    pub(super) fn timeout_repair(&self, now: Time, mss: u32) -> Option<u32> {
        if !self.timeout_recovery || !self.repair_acked {
            return None;
        }
        // A recent original can still be in flight (RFC 8985 §6.3).
        let age = self.srtt.unwrap_or(Time::from_secs(1)) + self.reorder_window(0);
        let mut credit = self.cwnd;
        let mut repair = None;
        for packet in &self.packets {
            if packet.sacked {
                continue;
            }
            let len = packet.end.wrapping_sub(packet.start);
            // Replace a RACK loss once, charging the replacement in
            // place of the packet that is no longer in flight.
            if packet.lost || (packet.timed_out && now.saturating_sub(packet.sent) >= age) {
                if repair.is_none() {
                    repair = Some(packet.start);
                    credit = credit.checked_sub(len.min(mss))?;
                }
            } else {
                // Charge the full interval even for a shortened repair.
                credit = credit.checked_sub(len)?;
            }
        }
        repair
    }

    pub(super) fn limited_transmit(&self) -> bool {
        self.limited != 0
    }

    pub(super) fn has_send_allowance(&self) -> bool {
        self.limited != 0 || self.fast_recovery()
    }

    pub(super) fn send_limit(&self, flight: u32, mss: u32) -> u32 {
        if self.limited_transmit() && self.recover.is_none() {
            return self.cwnd + 2 * mss;
        }
        if !self.fast_recovery() || self.retry.is_some() {
            return self.cwnd;
        }
        // The receive window counts sequence space. The congestion
        // window counts only bytes still in the network (RFC 6675).
        flight + self.cwnd.saturating_sub(self.pipe(flight))
    }

    fn pipe(&self, flight: u32) -> u32 {
        let delivered: u32 = self
            .packets
            .iter()
            .filter(|p| p.sacked || p.lost)
            .map(|p| p.end.wrapping_sub(p.start))
            .sum();
        // A probe of the last repair duplicates the head in flight.
        // Count both copies until the bytes are delivered or lost.
        let duplicate = self
            .packets
            .front()
            .filter(|p| p.probe_copy && !p.sacked && !p.lost)
            .map_or(0, |p| p.end.wrapping_sub(p.start));
        flight.saturating_sub(delivered) + duplicate
    }

    pub(super) fn marked(&mut self, ack: u32, high: u32, mss: u32) -> bool {
        if self.recover.is_some() || self.ecn_until.is_some_and(|end| !before(end, ack)) {
            return false;
        }
        self.limited = 0;
        self.reduce(high, mss);
        true
    }

    fn reduce(&mut self, high: u32, mss: u32) {
        // RFC 3168 §6.1.2. Signal any congestion response on the
        // next new data segment if ECN was negotiated.
        self.ecn_until = Some(high);
        self.cwr = true;
        // An ECN or loss response covers the outstanding tail probe
        // in this window. A later retransmission starts a new event.
        self.tail_retransmit = false;

        // RFC 8985 §9.3. React once per window even if separate
        // SACKs expose its lost repairs. A new transmission clears
        // the mark even when the clock and sequence frontier tie.
        for p in &mut self.packets {
            p.loss_accounted = p.retried;
        }
        self.peak = if self.algorithm == Controller::Cubic && self.cwnd < self.peak {
            self.cwnd * 85 / 100
        } else {
            self.cwnd
        };
        // RFC 5681 §3.1 and RFC 9438 §4.6. Use outstanding bytes for
        // the decrease, preserving the pre-event window for CUBIC's peak.
        let flight = self.packets.front().map_or(self.cwnd, |head| {
            high.wrapping_sub(head.start).min(self.cwnd)
        });
        self.threshold = match self.algorithm {
            Controller::NewReno => flight / 2,
            Controller::Cubic => flight * 7 / 10,
        }
        .max(2 * mss);
        self.cwnd = self.threshold;
        self.epoch = None;
        self.credit = 0;
    }

    fn grow(&mut self, now: Time, bytes: u32, mss: u32) {
        if self.cwnd < self.threshold {
            self.cwnd += bytes.min(mss);
            return;
        }
        self.credit += u64::from(bytes) * u64::from(mss);
        let mut increase = (self.credit / u64::from(self.cwnd)) as u32;
        self.credit %= u64::from(self.cwnd);
        if self.algorithm == Controller::Cubic {
            let t = now
                .saturating_sub(*self.epoch.get_or_insert(now))
                .as_secs_f64();
            let k =
                (f64::from(self.peak.saturating_sub(self.threshold)) / f64::from(mss) / 0.4).cbrt();
            let target = (0.4 * (t - k).powi(3)).mul_add(f64::from(mss), f64::from(self.peak));
            let step =
                ((target - f64::from(self.cwnd)) * f64::from(bytes) / f64::from(self.cwnd)) as u32;
            increase = increase.max(step.min(bytes / 2));
        }
        self.cwnd = (self.cwnd + increase).min(1 << 28);
    }

    pub(super) fn sent(&mut self, now: Time, start: u32, end: u32) {
        self.limited = self.limited.saturating_sub(1);
        self.packets.push_back(Flight {
            start,
            end,
            sent: now,
            sent_high: end,
            lost: false,
            sacked: false,
            retried: false,
            distinct_retry_stamp: false,
            timed_out: false,
            later_repair: false,
            probe_copy: false,
            loss_accounted: false,
        });
        self.timeout.get_or_insert(now + self.rto);
        self.arm_tail(now);
    }

    pub(super) fn arm_tail(&mut self, now: Time) {
        self.tail = None;
        if let Some(srtt) = self.srtt
            && !self.packets.is_empty()
            && self.rack.is_none()
            && !self.limited_transmit()
            && self.tail_sample
            && self.tail_end.is_none()
            && !self.timeout_recovery
            && self.retry.is_none()
        {
            let mut delay = 2 * srtt;
            if self.packets.len() == 1 {
                delay += Time::from_millis(40);
            }
            self.tail = Some(now + delay).filter(|t| Some(*t) < self.timeout);
        }
    }

    // RFC 8985 §7.2 normally leaves fast recovery to RACK. When a
    // repair and all following packets disappear, no ACK can restart
    // it. Allow one fresh-data probe (§§7.3, 9.3), sharing the usual
    // TLP guard. Charge it to pipe and leave the RTO unchanged.
    pub(super) fn recovery_probe_end(&self, flight: u32, mss: u32) -> Option<u32> {
        if !self.fast_recovery() || self.rack.is_some() || self.retry.is_some() {
            return None;
        }
        // Never add to an existing overcommit. With little or no
        // unused credit, send at most a quarter segment in total.
        let credit = self.cwnd.checked_sub(self.pipe(flight))?;
        // next_lost must repair the first hole in sequence order.
        // If it cannot fit, solicit feedback for the repaired head.
        if let Some(hole) = self.first_lost() {
            let head = self.packets.front()?;
            if !head.retried || head.lost || head.sacked || hole.len() <= credit {
                return None;
            }
        }
        Some(flight + credit.max(mss.div_ceil(4)))
    }

    // RFC 8985 §7.3. Require a fresh RTT sample and delivery of the
    // previous probe. We also accept a SACK of an original probe.
    pub(super) fn probed(&mut self, end: u32) {
        self.tail = None;
        self.tail_end = Some(end);
        self.tail_retransmit = false;
        self.tail_sample = false;
    }

    // RFC 8985 §7.2 normally suppresses PTO in recovery. If only a
    // repair is missing and all later data was SACKed, neither RACK
    // nor new data can elicit feedback. Allow one probe after 2 SRTTs,
    // with room for both copies and the independent RTO still armed.
    pub(super) fn can_probe_repair(&self, high: u32, mss: u32, window: u32) -> bool {
        let Some(head) = self.packets.front() else {
            return false;
        };
        let len = head.end.wrapping_sub(head.start);
        head.retried
            && !head.sacked
            && !head.probe_copy
            && head.sent_high == high
            && len <= mss.min(window).min(self.cwnd / 2)
            && self.packets.len() > 1
            && self
                .packets
                .iter()
                .skip(1)
                .all(|p| p.sacked && p.sent <= head.sent)
    }

    pub(super) fn probed_repair(&mut self, high: u32, mss: u32) {
        let head = &mut self.packets[0];
        let end = head.end;
        head.probe_copy = true;
        // Assume the previous repair was lost. The next ACK cannot
        // disambiguate the two copies (RFC 8985 §9.3).
        if !head.loss_accounted {
            self.repair_loss(high, mss);
        }
        debug_assert!(self.pipe(high.wrapping_sub(self.packets[0].start)) <= self.cwnd);
        self.probed(end);
    }

    pub(super) fn probed_tail(&mut self, end: u32) {
        self.probed(end);
        // A prior ECN response covers the original segment. If RACK
        // later proves the retry itself lost, it is a separate event.
        self.tail_retransmit = self.ecn_until.is_none_or(|high| before(high, end));
    }

    // RFC 8985 §7.4.2. An ACK exactly at the retransmitted tail
    // cannot distinguish a repair from delayed delivery. Wait for
    // duplicate evidence or an ACK of subsequent data.
    pub(super) fn acknowledge_tail(
        &mut self,
        ack: u32,
        high: u32,
        mss: u32,
        redundant: impl FnOnce(u32) -> bool,
    ) {
        if self.tail_retransmit
            && let Some(end) = self.tail_end
            && !before(ack, end)
        {
            if redundant(end) {
                self.tail_end = None;
                self.tail_retransmit = false;
            } else if ack != end {
                self.tail_end = None;
                self.reduce(high, mss);
            }
        }
    }

    #[cfg(test)]
    pub(super) fn sack(&mut self, now: Time, lo: u32, hi: u32) -> bool {
        self.sack_blocks(now, &[(lo, hi)], true, |_| true)
    }

    pub(super) fn sack_blocks(
        &mut self,
        now: Time,
        blocks: &[(u32, u32)],
        sample_rtt: bool,
        echo_allows: impl Fn(Time) -> bool,
    ) -> bool {
        let mut fresh = false;
        let mut later_delivered = false;
        let mut latest = None;
        let mut repair = None;
        for p in self.packets.iter_mut().rev() {
            if p.sacked {
                later_delivered = true;
            } else if blocks
                .iter()
                .any(|&(lo, hi)| between(p.start, lo, hi) && between(p.end, lo, hi))
            {
                if later_delivered && !p.retried {
                    self.reorder_steps = self.reorder_steps.max(2);
                }
                p.sacked = true;
                p.lost = false;
                if self.retry == Some(p.start) {
                    self.retry = None;
                }
                // Sequence order alone cannot identify the latest send.
                // Exclude ambiguous retransmissions (RFC 6298 §3).
                if !p.retried {
                    latest = latest.max(Some(p.sent));
                    // A SACK proves delivery of a new-data probe even
                    // before the cumulative ACK reaches it. Never release
                    // a retransmitted probe on ambiguous evidence.
                    if self.tail_end == Some(p.end) {
                        self.tail_end = None;
                    }
                } else if self.timeout_recovery
                    && !p.timed_out
                    && now.saturating_sub(p.sent) >= self.min_rtt
                    && echo_allows(p.sent)
                {
                    repair = repair.max(Some(p.sent));
                }
                fresh = true;
            } else if p.retried
                && !p.timed_out
                && self.rack.is_none()
                && repair.is_some_and(|sent| p.sent <= sent)
            {
                // RFC 8985 §6.2. Repairs share a send frontier. Descending
                // sequence order breaks ties between send timestamps.
                p.later_repair = true;
            }
        }
        if fresh {
            // One measurement per ACK. A timeout clears the scoreboard,
            // so old SACKs can reappear during timeout recovery.
            // Use immediate SACKs only when we need a fresh sample
            // after a probe, not as a continuous stream of short RTTs.
            if sample_rtt
                && !self.tail_sample
                && self.fast_recovery()
                && let Some(sent) = latest
            {
                self.sample(now.saturating_sub(sent));
            }
            self.tail = None;
            self.arm_rack(now);
            if self.fast_recovery() {
                self.arm_tail(now);
            }
        }
        fresh
    }

    fn arm_rack(&mut self, now: Time) {
        // Both copies of a SACKed segment postdate any transmission
        // whose send frontier was strictly below its original end.
        // Never infer an RTT from an ambiguous retransmission.
        let mut high = None;
        let mut hole = false;
        let mut repair_gap = false;
        let mut count = 0;
        for p in self.packets.iter().rev() {
            if p.sacked {
                count += 1;
                high.get_or_insert(p.end);
            } else if !p.lost
                && (p.later_repair || high.is_some_and(|end| before(p.sent_high, end)))
            {
                hole = true;
                repair_gap |= p.later_repair;
            }
        }
        if hole && let Some(end) = high {
            // A stream of SACKs must not keep postponing the first hole.
            // The SACK may describe an original. Give repairs another
            // RTT to arrive before acting on repair-to-repair evidence.
            let delay = if repair_gap {
                self.srtt.unwrap_or(self.rto)
            } else {
                self.reorder_window(count)
            };
            let at = now + delay;
            if self.rack.is_none_or(|old| at <= old) {
                self.rack_high = end;
                self.rack = Some(at);
            }
        } else {
            self.rack = None;
        }
    }

    // RFC 8985 §6.2. Wait from delivery to cover every earlier
    // transmission, including a hole immediately before the evidence.
    fn reorder_window(&self, sacked: usize) -> Time {
        if self.reorder_steps == 1 && (self.recover.is_some() || sacked >= 3) {
            return Time::ZERO;
        }
        let srtt = self.srtt.unwrap_or(Time::from_millis(100));
        let delay = self.min_rtt.min(srtt) / 4 * self.reorder_steps;
        // Allow the first two duplicate ACKs to elicit Limited Transmit
        // before declaring a loss on very short paths.
        delay.max(Time::from_micros(100)).min(srtt)
    }

    pub(super) fn hole(&self) -> Option<u32> {
        self.packets.iter().find(|p| !p.sacked).map(|p| p.start)
    }

    pub(super) fn progress(&mut self, now: Time, ack: u32, n: u32, mss: u32) {
        if !self.tail_retransmit && self.tail_end.is_some_and(|end| !before(ack, end)) {
            self.tail_end = None;
        }
        // An original filled a gap without retransmission. Preserve
        // a reordering allowance even during subsequent fast recovery.
        if self.rack.is_some()
            && self
                .packets
                .front()
                .is_some_and(|p| !p.retried && !p.sacked && before(p.sent_high, self.rack_high))
        {
            self.reorder_steps = self.reorder_steps.max(2);
        }
        let mut sample = None;
        let mut ambiguous = false;
        let mut full_delivery = self.full_delivery;
        while self.packets.front().is_some_and(|p| !before(ack, p.end)) {
            if let Some(p) = self.packets.pop_front() {
                if self.timeout_recovery && p.retried && !p.timed_out {
                    self.repair_acked = true;
                }
                ambiguous |= p.retried;
                full_delivery |= !p.retried && p.end.wrapping_sub(p.start) >= mss;
                sample = Some(now.saturating_sub(p.sent));
            }
        }
        let partial_repair = self.packets.front_mut().is_some_and(|p| {
            // Only restart a shortened repair after a full segment of
            // progress. Dividing one ACK must not multiply retries.
            let partial = p.retried && p.start != ack && n >= mss;
            if p.start != ack {
                p.distinct_retry_stamp = false;
                p.start = ack;
            }
            partial
        });
        if !ambiguous && let Some(rtt) = sample {
            self.sample(rtt)
        }
        self.duplicates = 0;
        self.limited = 0;
        self.attempts = 0;
        // ACKs of smaller segments do not erase MTU evidence. Forget
        // it once the flight drains or the path MTU changes.
        self.full_delivery = full_delivery && !self.packets.is_empty();
        self.retry = None;
        if self.rack.is_some() && !before(ack, self.rack_high) {
            self.rack = None;
            self.arm_rack(now);
        }
        self.timeout = (!self.packets.is_empty()).then_some(now + self.rto);

        if let Some(high) = self.recover {
            if self.timeout_recovery {
                self.cwnd = (self.cwnd + n.min(mss)).min(self.threshold);
            }
            if before(ack, high) {
                // A later original hole may already have been repaired
                // by RACK. Its ACK can still be on the way.
                self.retry = if self.timeout_recovery {
                    self.timeout_repair(now, mss)
                } else {
                    self.packets
                        .iter()
                        .find(|p| !p.sacked)
                        .filter(|p| !p.retried)
                        .map(|p| p.start)
                };
            } else {
                self.recover = None;
                self.timeout_recovery = false;
                // A loss beyond the old recovery point belongs to the
                // next window. Do not strand it waiting for another SACK.
                if let Some(seq) = self.packets.iter().find(|p| p.lost).map(|p| p.start)
                    && let Some(high) = self.packets.back().map(|p| p.end)
                {
                    self.loss(seq, high, mss);
                    self.retry = Some(seq);
                }
            }
        } else if !(self.tail_retransmit && self.tail_end == Some(ack))
            && self.ecn_until.is_none_or(|end| before(end, ack))
        {
            self.ecn_until = None;
            self.grow(now, n, mss)
        }
        if partial_repair {
            self.retry = self.hole();
        }
        self.arm_tail(now);
    }
}
