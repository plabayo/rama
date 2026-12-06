use std::{
    fmt,
    num::NonZeroUsize,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
};

/// A byte budget shared by datagram queues or other owners of receive storage.
#[derive(Clone)]
pub struct SharedQueueBudget(Arc<Counter>);

impl fmt::Debug for SharedQueueBudget {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SharedQueueBudget")
            .field("queued", &self.queued())
            .field("limit", &self.0.limit)
            .finish()
    }
}

impl SharedQueueBudget {
    /// A budget of `limit` bytes.
    #[must_use]
    #[inline(always)]
    pub fn new(limit: NonZeroUsize) -> Self {
        Self(Arc::new(Counter::new(limit.get())))
    }

    /// Bytes currently reserved, including reservations held outside a queue.
    #[must_use]
    #[inline(always)]
    pub fn queued(&self) -> usize {
        self.0.used.load(Ordering::Relaxed)
    }

    /// Reserve bytes immediately if they fit. Dropping the reservation releases them.
    #[must_use]
    #[inline(always)]
    pub fn try_reserve(&self, bytes: usize) -> Option<QueueBudgetReservation> {
        self.0.take(bytes).then(|| QueueBudgetReservation {
            counter: (bytes != 0).then(|| self.0.clone()),
            bytes,
        })
    }
}

/// A byte reservation released on drop.
#[derive(Debug)]
#[must_use]
pub struct QueueBudgetReservation {
    counter: Option<Arc<Counter>>,
    bytes: usize,
}

impl Drop for QueueBudgetReservation {
    #[inline(always)]
    fn drop(&mut self) {
        if let Some(counter) = &self.counter {
            counter.release(self.bytes);
        }
    }
}

#[derive(Debug)]
pub(crate) struct Counter {
    used: AtomicUsize,
    limit: usize,
}

impl Counter {
    #[inline(always)]
    pub(crate) const fn new(limit: usize) -> Self {
        Self {
            used: AtomicUsize::new(0),
            limit,
        }
    }

    #[inline]
    pub(crate) fn take(&self, amount: usize) -> bool {
        if amount == 0 {
            return true;
        }
        let Some(max_used) = self.limit.checked_sub(amount) else {
            return false;
        };
        let mut used = self.used.load(Ordering::Relaxed);
        loop {
            if used > max_used {
                return false;
            }
            match self.used.compare_exchange_weak(
                used,
                used + amount,
                Ordering::Relaxed,
                Ordering::Relaxed,
            ) {
                Ok(_) => return true,
                Err(current) => used = current,
            }
        }
    }

    #[inline(always)]
    pub(crate) fn release(&self, amount: usize) {
        if amount != 0 {
            self.used.fetch_sub(amount, Ordering::Relaxed);
        }
    }
}

// Pack the local counts when both configured limits fit. One CAS reserves both
// dimensions, and a receive releases both with one subtraction. Unusually large
// limits keep the full usize range through the separate counters.
pub(super) enum LocalBudget {
    Packed {
        used: AtomicUsize,
        entry_bits: u32,
        entry_mask: usize,
        entry_limit: usize,
        byte_limit: usize,
    },
    Split {
        entries: Counter,
        bytes: Counter,
    },
}

impl LocalBudget {
    pub(super) fn new(entries: NonZeroUsize, bytes: NonZeroUsize) -> Self {
        let entry_bits = entries.bit_width().get();
        if entry_bits <= bytes.leading_zeros() {
            Self::Packed {
                used: AtomicUsize::new(0),
                entry_bits,
                entry_mask: (1 << entry_bits) - 1,
                entry_limit: entries.get(),
                byte_limit: bytes.get(),
            }
        } else {
            Self::Split {
                entries: Counter::new(entries.get()),
                bytes: Counter::new(bytes.get()),
            }
        }
    }

    #[inline]
    pub(super) fn reserve(&self, len: usize) -> Result<(), AdmissionError> {
        match self {
            Self::Packed {
                used,
                entry_bits,
                entry_mask,
                entry_limit,
                byte_limit,
            } => {
                let mut current = used.load(Ordering::Relaxed);
                loop {
                    if current & entry_mask >= *entry_limit {
                        return Err(AdmissionError::Full);
                    }
                    if len > byte_limit - (current >> entry_bits) {
                        return Err(AdmissionError::AssociationBytes);
                    }
                    let next = current + (len << entry_bits) + 1;
                    match used.compare_exchange_weak(
                        current,
                        next,
                        Ordering::Relaxed,
                        Ordering::Relaxed,
                    ) {
                        Ok(_) => return Ok(()),
                        Err(value) => current = value,
                    }
                }
            }
            Self::Split { entries, bytes } => {
                if !entries.take(1) {
                    return Err(AdmissionError::Full);
                }
                if !bytes.take(len) {
                    entries.release(1);
                    return Err(AdmissionError::AssociationBytes);
                }
                Ok(())
            }
        }
    }

    #[inline]
    pub(super) fn release(&self, entries: usize, bytes: usize) {
        match self {
            Self::Packed {
                used, entry_bits, ..
            } => {
                used.fetch_sub((bytes << entry_bits) + entries, Ordering::Relaxed);
            }
            Self::Split {
                entries: entry_counter,
                bytes: byte_counter,
            } => {
                byte_counter.release(bytes);
                entry_counter.release(entries);
            }
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub(crate) enum AdmissionError {
    Full,
    AssociationBytes,
    DemuxBytes,
    SharedBytes,
    Closed,
    Invalid,
}

#[derive(Debug, Default)]
pub(crate) struct Charge {
    demux: Option<Arc<Counter>>,
    shared: Option<Arc<Counter>>,
    bytes: usize,
}

impl Drop for Charge {
    #[inline(always)]
    fn drop(&mut self) {
        if let Some(counter) = &self.demux {
            counter.release(self.bytes);
        }
        if let Some(counter) = &self.shared {
            counter.release(self.bytes);
        }
    }
}

#[derive(Debug, Clone, Default)]
pub(crate) struct QueueBudgets {
    pub(crate) demux: Option<SharedQueueBudget>,
    pub(crate) shared: Option<SharedQueueBudget>,
}

impl QueueBudgets {
    #[inline]
    pub(crate) fn reserve(&self, len: usize) -> Result<Charge, AdmissionError> {
        let mut charge = Charge::default();
        if len != 0 {
            charge.bytes = len;
            if let Some(budget) = &self.demux {
                if !budget.0.take(len) {
                    return Err(AdmissionError::DemuxBytes);
                }
                charge.demux = Some(budget.0.clone());
            }
            if let Some(budget) = &self.shared {
                if !budget.0.take(len) {
                    return Err(AdmissionError::SharedBytes);
                }
                charge.shared = Some(budget.0.clone());
            }
        }
        Ok(charge)
    }
}
