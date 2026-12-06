//! The bytes a demux holds queued: bounded per demux, per association and, when demuxes share
//! one, in total.

use std::{error::Error, fmt, num::NonZeroUsize};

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
