use std::{io::IoSliceMut, num::NonZeroUsize};

use crate::{
    DatagramError, DatagramMetadata, DatagramSocket, DatagramSocketExt as _,
    QueueBudgetReservation, SharedQueueBudget,
};

const BATCH_SIZE: usize = 8;
const SCRATCH_BYTES: usize = 256 * 1024;
const EXTRA_SCRATCH_BYTES: usize = 512 * 1024;

#[inline(always)]
pub(super) fn scratch_budget() -> SharedQueueBudget {
    SharedQueueBudget::new(NonZeroUsize::new(EXTRA_SCRATCH_BYTES).unwrap_or(NonZeroUsize::MIN))
}

pub(super) struct ReceiveBatch {
    storage: Vec<u8>,
    stride: usize,
    metadata: [DatagramMetadata; BATCH_SIZE],
    _extra: Option<QueueBudgetReservation>,
}

impl ReceiveBatch {
    pub(super) fn new(stride: usize, batch: usize, scratch: &SharedQueueBudget) -> Self {
        let max_slots = batch
            .clamp(1, BATCH_SIZE)
            .min((SCRATCH_BYTES / stride).max(1));
        // A reply socket always has one receive slot, even if other readers hold the batch budget.
        let (slots, extra) = (2..=max_slots)
            .rev()
            .find_map(|slots| {
                scratch
                    .try_reserve((slots - 1) * stride)
                    .map(|charge| (slots, Some(charge)))
            })
            .unwrap_or((1, None));
        Self {
            storage: vec![0; stride * slots],
            stride,
            metadata: [DatagramMetadata::empty(); BATCH_SIZE],
            _extra: extra,
        }
    }

    pub(super) async fn recv(
        &mut self,
        socket: &mut impl DatagramSocket,
    ) -> Result<usize, DatagramError> {
        if self.storage.len() == self.stride {
            return socket
                .recv_batch(
                    &mut [IoSliceMut::new(&mut self.storage)],
                    &mut self.metadata[..1],
                )
                .await;
        }
        let count = self.storage.len() / self.stride;
        let mut buffers: [_; BATCH_SIZE] = std::array::from_fn(|_| IoSliceMut::new(&mut []));
        for (buffer, slot) in buffers
            .iter_mut()
            .zip(self.storage.chunks_exact_mut(self.stride))
        {
            *buffer = IoSliceMut::new(slot);
        }
        socket
            .recv_batch(&mut buffers[..count], &mut self.metadata[..count])
            .await
    }

    #[inline(always)]
    pub(super) fn entries(&self, count: usize) -> impl Iterator<Item = (DatagramMetadata, &[u8])> {
        self.metadata[..count]
            .iter()
            .copied()
            .zip(self.storage.chunks_exact(self.stride))
    }
}
