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
    pub fn new(limit: NonZeroUsize) -> Self {
        Self(Arc::new(Counter::new(limit.get())))
    }

    /// Bytes currently reserved, including reservations held outside a queue.
    #[must_use]
    pub fn queued(&self) -> usize {
        self.0.used.load(Ordering::Relaxed)
    }

    /// Reserve bytes immediately if they fit. Dropping the reservation releases them.
    #[must_use]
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
    pub(crate) const fn new(limit: usize) -> Self {
        Self {
            used: AtomicUsize::new(0),
            limit,
        }
    }

    pub(crate) fn take(&self, amount: usize) -> bool {
        if amount == 0 {
            return true;
        }
        let mut used = self.used.load(Ordering::Relaxed);
        loop {
            let Some(total) = used
                .checked_add(amount)
                .filter(|total| *total <= self.limit)
            else {
                return false;
            };
            match self
                .used
                .compare_exchange_weak(used, total, Ordering::Relaxed, Ordering::Relaxed)
            {
                Ok(_) => return true,
                Err(current) => used = current,
            }
        }
    }

    pub(crate) fn release(&self, amount: usize) {
        if amount != 0 {
            self.used.fetch_sub(amount, Ordering::Relaxed);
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
    _demux: Option<QueueBudgetReservation>,
    _shared: Option<QueueBudgetReservation>,
}

#[derive(Debug, Clone, Default)]
pub(crate) struct QueueBudgets {
    pub(crate) demux: Option<SharedQueueBudget>,
    pub(crate) shared: Option<SharedQueueBudget>,
}

impl QueueBudgets {
    pub(crate) fn reserve(&self, len: usize) -> Result<Charge, AdmissionError> {
        let demux = match &self.demux {
            Some(budget) => Some(budget.try_reserve(len).ok_or(AdmissionError::DemuxBytes)?),
            None => None,
        };
        let shared = match &self.shared {
            Some(budget) => Some(budget.try_reserve(len).ok_or(AdmissionError::SharedBytes)?),
            None => None,
        };
        Ok(Charge {
            _demux: demux,
            _shared: shared,
        })
    }
}
