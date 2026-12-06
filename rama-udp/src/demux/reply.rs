//! Reply sockets bound at original destinations and shared by associations.

use std::sync::{Arc, Weak};

use ahash::HashMap;
use parking_lot::Mutex;
use rama_core::{
    bytes::Bytes, error::BoxError, graceful::Scope, service::BoxService, telemetry::tracing,
};
use rama_net::address::SocketAddress;
use tokio::sync::{mpsc, oneshot};

use super::{DemuxDrops, DropCause, OpeningPacket, ReceiveBatch};
use crate::{
    DatagramCapabilities, DatagramSocket, QueueBudgetReservation, RetainedDatagram,
    SharedQueueBudget, channel::budget::QueueBudgets,
};

pub(super) struct Bound<T> {
    pub(super) sender: Mutex<T>,
    pub(super) receive: DatagramCapabilities,
    _stop: oneshot::Sender<()>,
}

pub(super) type ReplyLease<T> = Arc<Bound<T>>;

pub(super) struct ReplySockets<S: DatagramSocket> {
    pub(super) bind: BoxService<SocketAddress, S, BoxError>,
    // Only the listener writes the table. The reader retires its entry after closing.
    pub(super) bound: HashMap<SocketAddress, Weak<Bound<S::Sender>>>,
    pub(super) reader: Reader,
}

#[cfg_attr(
    target_pointer_width = "64",
    expect(
        clippy::large_enum_variant,
        reason = "keep the bounded datagram event inline to avoid a per-packet allocation"
    )
)]
pub(super) enum ReplyEvent {
    Datagram(OpeningPacket, QueueBudgetReservation),
    Retired(SocketAddress),
}

#[derive(Clone)]
pub(super) struct Reader {
    pub(super) incoming: mpsc::UnboundedSender<ReplyEvent>,
    pub(super) budgets: QueueBudgets,
    pub(super) slots: SharedQueueBudget,
    pub(super) drops: DemuxDrops,
    pub(super) receive_bytes: usize,
    pub(super) scratch: SharedQueueBudget,
}

impl<S: DatagramSocket> ReplySockets<S> {
    pub(super) fn install(
        &mut self,
        local: SocketAddress,
        socket: S,
        scope: &Scope,
    ) -> ReplyLease<S::Sender> {
        let (stop, mut stopped) = oneshot::channel();
        let lease = Arc::new(Bound {
            sender: Mutex::new(socket.create_sender()),
            receive: socket.capabilities(),
            _stop: stop,
        });
        self.bound.insert(local, Arc::downgrade(&lease));
        let reader = self.reader.clone();
        scope.spawn_task(async move {
            read(socket, local, &reader, &mut stopped).await;
            let _retired = reader.incoming.send(ReplyEvent::Retired(local));
        });
        lease
    }
}

async fn read<S: DatagramSocket>(
    mut socket: S,
    local: SocketAddress,
    reader: &Reader,
    stopped: &mut oneshot::Receiver<()>,
) {
    let mut buffer = ReceiveBatch::new(
        reader.receive_bytes,
        socket.capabilities().max_receive_batch,
        &reader.scratch,
    );
    loop {
        let received = tokio::select! {
            received = buffer.recv(&mut socket) => received,
            _ = &mut *stopped => return,
            () = reader.incoming.closed() => return,
        };
        let count = match received {
            Ok(count) => count,
            Err(error) if error.is_destination_unreachable() => {
                tracing::trace!(%error, %local, "ignored unreachable peer of an earlier reply");
                continue;
            }
            Err(error) => {
                tracing::debug!(%error, %local, "datagram reply socket stopped reading");
                drop(socket);
                tokio::select! {
                    _ = &mut *stopped => {},
                    () = reader.incoming.closed() => {},
                }
                return;
            }
        };
        for (mut metadata, payload) in buffer.entries(count) {
            if let Err(error) = metadata.validate(payload.len()) {
                tracing::trace!(%error, %local, peer = %metadata.peer, "dropped invalid datagram");
                reader.drops.record(DropCause::Invalid, 1);
                continue;
            }
            let Some(slot) = reader.slots.try_reserve(1) else {
                reader
                    .drops
                    .record(DropCause::ReplyQueue, metadata.segment_count());
                continue;
            };
            let charge = match reader.budgets.reserve(metadata.len) {
                Ok(charge) => charge,
                Err(error) => {
                    reader.drops.record(error.into(), metadata.segment_count());
                    continue;
                }
            };
            metadata.local = local;
            metadata.original_destination = Some(local);
            let packet = OpeningPacket {
                datagram: RetainedDatagram {
                    payload: Bytes::copy_from_slice(&payload[..metadata.len]),
                    metadata,
                },
                charge,
            };
            if reader
                .incoming
                .send(ReplyEvent::Datagram(packet, slot))
                .is_err()
            {
                return;
            }
        }
    }
}
