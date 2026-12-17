//! Randomized, non-repeating candidates for an ephemeral local port.

const FIRST: u16 = 49_152;

const COUNT: u16 = 16_384;

const MASK: u16 = COUNT - 1;

/// Visits each ephemeral port once, in a randomized order.
///
/// The odd stride is coprime to the power-of-two range, so every port is
/// visited before the sequence ends. Callers can probe this iterator in
/// batches without holding their port table lock for the entire cycle.
pub(super) struct Candidates {
    next: u16,
    stride: u16,
    remaining: u16,
}

impl Candidates {
    pub(super) fn new() -> Self {
        Self {
            next: rand::random::<u16>() & MASK,
            stride: (rand::random::<u16>() & MASK) | 1,
            remaining: COUNT,
        }
    }
}

impl Iterator for Candidates {
    type Item = u16;

    fn next(&mut self) -> Option<Self::Item> {
        if self.remaining == 0 {
            return None;
        }
        let port = FIRST + self.next;
        self.next = self.next.wrapping_add(self.stride) & MASK;
        self.remaining -= 1;
        Some(port)
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        let remaining = usize::from(self.remaining);
        (remaining, Some(remaining))
    }
}

impl ExactSizeIterator for Candidates {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn full_cycle_covers_boundaries_without_repeats() {
        for _ in 0..32 {
            let mut seen = [false; COUNT as usize];
            let mut candidates = Candidates::new();
            assert_eq!(candidates.len(), COUNT as usize);
            for port in &mut candidates {
                assert!((FIRST..=u16::MAX).contains(&port));
                let offset = usize::from(port - FIRST);
                assert!(!seen[offset], "duplicate port {port}");
                seen[offset] = true;
            }
            assert!(seen.iter().all(|visited| *visited));
            assert!(seen[0]);
            assert!(seen[MASK as usize]);
            assert_eq!(candidates.len(), 0);
            assert_eq!(candidates.next(), None);
        }
    }
}
