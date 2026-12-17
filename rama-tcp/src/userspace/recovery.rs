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
    pub sacked: bool,
    pub retried: bool,
}

#[derive(Debug)]
pub(super) struct Recovery {
    pub packets: VecDeque<Flight>,
    pub rto: Time,
    pub srtt: Option<Time>,
    variation: Time,
    min_rtt: Time,
    tail_end: Option<u32>,
    tail_sample: bool,
    pub cwnd: u32,
    threshold: u32,
    credit: u64,
    algorithm: Controller,
    peak: u32,
    epoch: Option<Time>,
    pub recover: Option<u32>,
    ecn_until: Option<u32>,
    pub duplicates: u8,
    pub retry: Option<u32>,
    pub attempts: u8,
    pub timeout: Option<Time>,
    pub tail: Option<Time>,
    pub rack: Option<Time>,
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
            tail_sample: false,
            cwnd: (10 * mss).min((2 * mss).max(14600)),
            threshold: u32::MAX,
            credit: 0,
            algorithm,
            peak: 0,
            epoch: None,
            recover: None,
            ecn_until: None,
            duplicates: 0,
            retry: None,
            attempts: 0,
            timeout: None,
            tail: None,
            rack: None,
            reorder_steps: 1,
            pace: Time::ZERO,
        }
    }

    pub(super) fn sample(&mut self, rtt: Time) {
        let rtt = rtt.max(Time::from_millis(1));
        self.min_rtt = self.min_rtt.min(rtt);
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
        self.attempts = self.attempts.saturating_add(1);
        self.rto = (2 * self.rto).min(Time::from_secs(60));
        self.timeout = Some(now + self.rto);
        self.tail = None;
        self.tail_end = None;
        self.rack = None;
    }

    pub(super) fn loss(&mut self, high: u32, mss: u32) {
        if self.recover.is_some() {
            return;
        }
        self.reduce(mss);
        self.recover = Some(high);
    }

    pub(super) fn marked(&mut self, ack: u32, high: u32, mss: u32) -> bool {
        if self.recover.is_some() || self.ecn_until.is_some_and(|end| !before(end, ack)) {
            return false;
        }
        self.reduce(mss);
        self.ecn_until = Some(high);
        true
    }

    fn reduce(&mut self, mss: u32) {
        self.peak = if self.algorithm == Controller::Cubic && self.cwnd < self.peak {
            self.cwnd * 85 / 100
        } else {
            self.cwnd
        };
        self.threshold = match self.algorithm {
            Controller::NewReno => self.cwnd / 2,
            Controller::Cubic => self.cwnd * 7 / 10,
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
        self.packets.push_back(Flight {
            start,
            end,
            sent: now,
            sacked: false,
            retried: false,
        });
        self.timeout.get_or_insert(now + self.rto);
        self.arm_tail(now);
    }

    fn arm_tail(&mut self, now: Time) {
        self.tail = None;
        if let Some(srtt) = self.srtt
            && !self.packets.is_empty()
            && self.rack.is_none()
            && self.tail_sample
            && self.tail_end.is_none()
            && self.recover.is_none()
        {
            let mut delay = 2 * srtt;
            if self.packets.len() == 1 {
                delay += Time::from_millis(40);
            }
            self.tail = Some(now + delay).filter(|t| Some(*t) < self.timeout);
        }
    }

    // RFC 8985 §7.3. Require both progress past the previous probe
    // and a fresh RTT measurement before sending another one.
    pub(super) fn probe_tail(&mut self) {
        self.tail = None;
        if let Some(p) = self.packets.iter().rev().find(|p| !p.sacked) {
            self.retry = Some(p.start);
            self.tail_end = Some(p.end);
            self.tail_sample = false;
        }
    }

    pub(super) fn sack(&mut self, lo: u32, hi: u32) {
        let mut latest = None;
        for p in &mut self.packets {
            if between(p.start, lo, hi) && between(p.end, lo, hi) && !p.sacked {
                p.sacked = true;
                latest = Some(p.sent);
            }
        }
        if let Some(t) = latest
            && let Some(hole) = self.packets.iter().find(|p| !p.sacked && p.sent <= t)
        {
            let rtt = self.srtt.unwrap_or(Time::from_millis(100));
            let allowance =
                (self.min_rtt.min(rtt) / 4 * self.reorder_steps).clamp(Time::from_millis(1), rtt);
            self.rack = Some(hole.sent + rtt + allowance);
            self.tail = None;
        }
    }

    pub(super) fn hole(&self) -> Option<u32> {
        self.packets.iter().find(|p| !p.sacked).map(|p| p.start)
    }

    pub(super) fn progress(&mut self, now: Time, ack: u32, n: u32, mss: u32) {
        if self.tail_end.is_some_and(|end| !before(ack, end)) {
            self.tail_end = None;
        }
        let mut sample = None;
        let mut ambiguous = false;
        while self.packets.front().is_some_and(|p| !before(ack, p.end)) {
            if let Some(p) = self.packets.pop_front() {
                ambiguous |= p.retried;
                sample = Some(now.saturating_sub(p.sent));
            }
        }
        if let Some(p) = self.packets.front_mut() {
            p.start = ack
        }
        if !ambiguous && let Some(rtt) = sample {
            self.sample(rtt)
        }
        self.duplicates = 0;
        self.attempts = 0;
        self.retry = None;
        self.rack = None;
        self.timeout = (!self.packets.is_empty()).then_some(now + self.rto);
        self.arm_tail(now);
        if let Some(high) = self.recover {
            if before(ack, high) {
                self.retry = self.hole()
            } else {
                self.recover = None;
                self.cwnd = self.threshold
            }
        } else if self.ecn_until.is_none_or(|end| before(end, ack)) {
            self.ecn_until = None;
            self.grow(now, n, mss)
        }
    }
}
