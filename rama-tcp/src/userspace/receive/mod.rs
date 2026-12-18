use super::recovery::before;
use std::collections::VecDeque;

const MAX_RANGES: usize = 32;

#[derive(Debug)]
struct Range {
    seq: u32,
    bytes: VecDeque<u8>,
    recent: u64,
}

#[derive(Debug, Default)]
pub(super) struct Receive {
    pub next: u32,
    pub ready: VecDeque<u8>,
    ranges: Vec<Range>,
    fin: Option<u32>,
    pub eof: bool,
    serial: u64,
}

impl Receive {
    pub(super) fn has_gap(&self) -> bool {
        !self.ranges.is_empty()
    }

    pub(super) fn sacks(&self, out: &mut [(u32, u32); 4]) -> usize {
        let mut order = [0; 4];
        for r in &self.ranges {
            let i = order.partition_point(|&v| v > r.recent);
            if i < 4 {
                order[i..].rotate_right(1);
                out[i..].rotate_right(1);
                order[i] = r.recent;
                out[i] = (r.seq, r.seq.wrapping_add(r.bytes.len() as u32));
            }
        }
        self.ranges.len().min(4)
    }

    /// Store the first copy of each byte. Offsets are relative to RCV.NXT,
    /// so wrap does not affect sorting or merging. The right edge is fixed
    /// by the unread contiguous bytes and the configured capacity.
    pub(super) fn insert(&mut self, mut seq: u32, mut data: &[u8], fin: bool, window: u32) {
        if self.eof {
            return;
        }
        if before(seq, self.next) {
            let trim = self.next.wrapping_sub(seq) as usize;
            if trim > data.len() {
                return;
            }
            data = &data[trim..];
            seq = self.next;
        }
        let lo = seq.wrapping_sub(self.next);
        if lo >= window {
            return;
        }
        let end = lo + data.len() as u32;
        if fin && lo == 0 && end < window && self.fin.is_none() {
            self.ranges.retain_mut(|r| {
                let start = r.seq.wrapping_sub(self.next);
                if start >= end {
                    return false;
                }
                r.bytes.truncate((end - start) as usize);
                true
            });
        }
        if fin
            && end < window
            && self.fin.is_none()
            && self
                .ranges
                .last()
                .is_none_or(|r| r.seq.wrapping_sub(self.next) + r.bytes.len() as u32 <= end)
        {
            self.fin = Some(self.next.wrapping_add(end));
        }
        let hi = end
            .min(window)
            .min(self.fin.map_or(window, |s| s.wrapping_sub(self.next)));
        if hi > lo {
            let i = self
                .ranges
                .partition_point(|r| r.seq.wrapping_sub(self.next) + (r.bytes.len() as u32) < lo);
            let j = self
                .ranges
                .partition_point(|r| r.seq.wrapping_sub(self.next) <= hi);
            if i == j && self.ranges.len() == MAX_RANGES && lo != 0 {
                return;
            }
            self.serial = self.serial.wrapping_add(1);
            if i == j && lo == 0 {
                self.ready.extend(&data[..hi as usize]);
                self.next = self.next.wrapping_add(hi);
            } else {
                // Retain the first range's allocation. Prefix and suffix insertion
                // amortize over the ring, even for an entire flight behind one hole.
                let mut range = if i < j {
                    self.ranges.remove(i)
                } else {
                    Range {
                        seq,
                        bytes: VecDeque::new(),
                        recent: 0,
                    }
                };
                range.recent = self.serial;
                let left = range.seq.wrapping_sub(self.next);
                if left > lo {
                    for &b in data[..(left - lo) as usize].iter().rev() {
                        range.bytes.push_front(b)
                    }
                    range.seq = seq;
                }
                let mut right = range.seq.wrapping_sub(self.next) + range.bytes.len() as u32;
                for _ in i + 1..j {
                    let other = self.ranges.remove(i);
                    let start = other.seq.wrapping_sub(self.next);
                    range
                        .bytes
                        .extend(&data[(right - lo) as usize..(start - lo) as usize]);
                    right = start + other.bytes.len() as u32;
                    range.bytes.extend(other.bytes);
                }
                if right < hi {
                    range
                        .bytes
                        .extend(&data[(right - lo) as usize..(hi - lo) as usize]);
                }
                if range.seq == self.next {
                    self.next = self.next.wrapping_add(range.bytes.len() as u32);
                    self.ready.extend(range.bytes)
                } else {
                    self.ranges.insert(i, range)
                }
            }
        }
        if self.fin == Some(self.next) {
            self.eof = true;
            self.next = self.next.wrapping_add(1)
        }
    }
}

#[cfg(test)]
mod tests;
