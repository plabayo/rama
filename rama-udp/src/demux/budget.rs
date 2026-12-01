//! The bytes a demux holds queued: bounded per demux, per association and, when demuxes share
//! one, in total.

use std::{
    error::Error,
    fmt,
    num::NonZeroUsize,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
};

use super::DropCause;

/// The byte bounds of a [`DatagramDemux`](super::DatagramDemux), each within the next, so that
/// every association queues at least one datagram of the largest size the demux receives.
#[derive(Debug, Clone, Copy)]
pub struct DemuxBytes {
    receive: NonZeroUsize,
    association: NonZeroUsize,
    queued: NonZeroUsize,
}

impl DemuxBytes {
    /// Bounds for datagrams of up to `receive` bytes, of which an association holds up to
    /// `association` bytes queued and all associations together up to `queued`.
    pub fn new(
        receive: NonZeroUsize,
        association: NonZeroUsize,
        queued: NonZeroUsize,
    ) -> Result<Self, InvalidDemuxBytes> {
        if association < receive {
            return Err(InvalidDemuxBytes::AssociationBelowReceive);
        }
        if queued < association {
            return Err(InvalidDemuxBytes::QueuedBelowAssociation);
        }
        Ok(Self {
            receive,
            association,
            queued,
        })
    }

    /// Receive buffer of the listening socket, including a coalesced group: the largest
    /// datagram the demux queues.
    #[must_use]
    pub fn receive(&self) -> NonZeroUsize {
        self.receive
    }

    /// Payload bytes one association holds queued; a datagram beyond it is dropped, so a
    /// stalled association cannot keep the others from queueing.
    #[must_use]
    pub fn association(&self) -> NonZeroUsize {
        self.association
    }

    /// Payload bytes queued across all associations; a datagram beyond it is dropped.
    #[must_use]
    pub fn queued(&self) -> NonZeroUsize {
        self.queued
    }
}

/// Why [`DemuxBytes`] bounds are inconsistent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InvalidDemuxBytes {
    /// An association could not queue a datagram of the receive size.
    AssociationBelowReceive,
    /// The demux could not queue what one association may hold.
    QueuedBelowAssociation,
}

impl fmt::Display for InvalidDemuxBytes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::AssociationBelowReceive => "association bytes below the receive size",
            Self::QueuedBelowAssociation => "queued bytes below the association bytes",
        })
    }
}

impl Error for InvalidDemuxBytes {}

/// A byte budget several [`DatagramDemux`](super::DatagramDemux)es share, so that what they
/// queue together stays within one bound, as a proxy serving many flows needs.
#[derive(Clone)]
pub struct SharedQueueBudget(Arc<Shared>);

struct Shared {
    queued: AtomicUsize,
    limit: usize,
}

impl fmt::Debug for SharedQueueBudget {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SharedQueueBudget")
            .field("queued", &self.queued())
            .field("limit", &self.0.limit)
            .finish()
    }
}

impl SharedQueueBudget {
    /// A budget of `limit` bytes queued across every demux that shares it.
    #[must_use]
    pub fn new(limit: NonZeroUsize) -> Self {
        Self(Arc::new(Shared {
            queued: AtomicUsize::new(0),
            limit: limit.get(),
        }))
    }

    /// Payload bytes queued now, across every demux that shares this budget.
    #[must_use]
    pub fn queued(&self) -> usize {
        self.0.queued.load(Ordering::Relaxed)
    }
}

/// Add `len` to `counter` if the total stays within `limit`.
fn try_reserve(counter: &AtomicUsize, len: usize, limit: usize) -> bool {
    let mut queued = counter.load(Ordering::Acquire);
    loop {
        let Some(total) = queued.checked_add(len).filter(|total| *total <= limit) else {
            return false;
        };
        match counter.compare_exchange_weak(queued, total, Ordering::AcqRel, Ordering::Acquire) {
            Ok(_) => return true,
            Err(current) => queued = current,
        }
    }
}

/// The budget a datagram did not fit.
#[derive(Debug, Clone, Copy)]
pub(super) enum Full {
    Shared,
    Demux,
}

impl Full {
    pub(super) fn cause(self) -> DropCause {
        match self {
            Self::Shared => DropCause::SharedBudget,
            Self::Demux => DropCause::QueuedBytes,
        }
    }
}

/// One queued datagram's bytes, held against every budget it counts in until it is read or
/// dropped.
#[derive(Debug)]
pub(super) struct Charge {
    /// The demux's own queued bytes.
    queued: Arc<AtomicUsize>,
    shared: Option<SharedQueueBudget>,
    association: Option<Arc<AtomicUsize>>,
    len: usize,
}

impl Charge {
    /// Reserve `len` bytes within the demux's `budget` and the `shared` one, or name the one
    /// they do not fit.
    pub(super) fn try_new(
        queued: &Arc<AtomicUsize>,
        shared: Option<&SharedQueueBudget>,
        len: usize,
        budget: usize,
    ) -> Result<Self, Full> {
        if let Some(shared) = shared
            && !try_reserve(&shared.0.queued, len, shared.0.limit)
        {
            return Err(Full::Shared);
        }
        if !try_reserve(queued, len, budget) {
            if let Some(shared) = shared {
                shared.0.queued.fetch_sub(len, Ordering::AcqRel);
            }
            return Err(Full::Demux);
        }
        Ok(Self {
            queued: queued.clone(),
            shared: shared.cloned(),
            association: None,
            len,
        })
    }

    /// Count these bytes against `association` too, unless that would exceed its `limit`.
    pub(super) fn try_assign(&mut self, association: &Arc<AtomicUsize>, limit: usize) -> bool {
        // Only the demux adds to an association, so nothing grows it between check and add.
        if association.load(Ordering::Acquire).saturating_add(self.len) > limit {
            return false;
        }
        association.fetch_add(self.len, Ordering::AcqRel);
        self.association = Some(association.clone());
        true
    }
}

impl Drop for Charge {
    fn drop(&mut self) {
        self.queued.fetch_sub(self.len, Ordering::AcqRel);
        if let Some(shared) = &self.shared {
            shared.0.queued.fetch_sub(self.len, Ordering::AcqRel);
        }
        if let Some(association) = &self.association {
            association.fetch_sub(self.len, Ordering::AcqRel);
        }
    }
}
