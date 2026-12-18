use std::io::IoSliceMut;

use rama_utils::{macros::nonzero, octets::kib};

use crate::{
    DatagramError, DatagramMetadata, DatagramSocket, QueueBudgetReservation, SharedQueueBudget,
};

const BATCH_SIZE: usize = 8;
const SCRATCH_BYTES: usize = kib(256);
const EXTRA_SCRATCH_BYTES: usize = kib(512);

#[inline(always)]
pub(super) fn scratch_budget() -> SharedQueueBudget {
    SharedQueueBudget::new(nonzero!(EXTRA_SCRATCH_BYTES))
}

pub(super) struct ReceiveBatch {
    storage: Vec<u8>,
    stride: usize,
    observations: [Option<Box<crate::userspace::Observation>>; BATCH_SIZE],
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
            observations: std::array::from_fn(|_| None),
            metadata: [DatagramMetadata::empty(); BATCH_SIZE],
            _extra: extra,
        }
    }

    pub(super) async fn recv(
        &mut self,
        socket: &mut impl DatagramSocket,
    ) -> Result<usize, DatagramError> {
        if self.storage.len() == self.stride {
            let n = std::future::poll_fn(|cx| {
                socket.poll_recv_observed(
                    cx,
                    &mut [IoSliceMut::new(&mut self.storage)],
                    &mut self.metadata[..1],
                    &mut self.observations[..1],
                )
            })
            .await?;
            crate::meta::validate_receive_count(n, 1)?;
            return Ok(n);
        }
        let count = self.storage.len() / self.stride;
        let mut buffers: [_; BATCH_SIZE] = std::array::from_fn(|_| IoSliceMut::new(&mut []));
        for (buffer, slot) in buffers
            .iter_mut()
            .zip(self.storage.chunks_exact_mut(self.stride))
        {
            *buffer = IoSliceMut::new(slot);
        }
        let n = std::future::poll_fn(|cx| {
            socket.poll_recv_observed(
                cx,
                &mut buffers[..count],
                &mut self.metadata[..count],
                &mut self.observations[..count],
            )
        })
        .await?;
        crate::meta::validate_receive_count(n, count)?;
        Ok(n)
    }

    #[inline(always)]
    pub(super) fn entries(
        &mut self,
        count: usize,
    ) -> impl Iterator<
        Item = (
            &DatagramMetadata,
            &[u8],
            Option<Box<crate::userspace::Observation>>,
        ),
    > {
        self.metadata[..count]
            .iter()
            .zip(self.storage.chunks_exact(self.stride))
            .zip(self.observations.iter_mut())
            .map(|((meta, buf), obs)| (meta, buf, obs.take()))
    }
}
