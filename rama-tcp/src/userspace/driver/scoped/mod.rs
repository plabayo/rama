//! Drive an application and a small set of packet endpoints in one task.

use super::{Driver, Stack, State, Table, error};
use rama_core::futures::{future::try_join_all, repoll_on_wake};
use rama_net::ip::io::PacketReceiverOwned;
use std::{future::poll_fn, io, task::Poll, time::Duration};

// Limit each burst to 16 turns including the initial poll. Short exchanges
// amortize task handoffs while other ready tasks still get a turn.
const MAX_REPOLLS: usize = 15;

// Leave room for a retransmission at the minimum RTO, without waiting for
// the full TCP retry budget on a stalled link.
const FINISH_TIMEOUT: Duration = Duration::from_secs(3);

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) enum Drain {
    #[default]
    Open,
    Pending,
    Ready,
    Complete,
}

impl Drain {
    pub(super) fn active(self) -> bool {
        self != Self::Open
    }
}

impl Stack {
    fn finish(&self) {
        let mut table = self.table.lock();
        table.drain = Drain::Pending;
        table.listeners.clear();
        let Table {
            flows, schedule, ..
        } = &mut *table;
        for (id, flow) in flows.iter() {
            let mut shared = flow.shared.lock();
            if matches!(
                shared.conn.events().state,
                State::SynSent | State::SynReceived
            ) {
                shared.conn.abort();
            } else {
                shared.conn.shutdown();
            }
            schedule.dirty.insert(id);
        }
        drop(table);
        self.signal.wake_driver();
    }
}

impl<R: PacketReceiverOwned> Driver<R> {
    pub(super) fn update_drain(&self) -> io::Result<bool> {
        let mut table = self.stack.table.lock();
        if let Some(failure) = table.finish_error {
            return Err(error(failure));
        }
        let ready = self.pending.is_none()
            && table.replies.is_empty()
            && table
                .flows
                .iter()
                .all(|(_, f)| f.shared.lock().conn.output_finished());
        table.drain = if ready { Drain::Ready } else { Drain::Pending };
        Ok(ready)
    }

    /// Drive a small set of endpoints and their application in one task.
    /// For independent busy queues use [Self::run_group].
    ///
    /// A clean EOF retires one driver. A driver error cancels the application.
    /// When the application returns, all streams on these stacks close, including
    /// any held elsewhere. Allow three seconds to acknowledge data and FINs or
    /// send resets. A close error replaces a successful result. Neither peer
    /// shutdown nor TIME-WAIT expiry is required. Dropping a stream with
    /// unread data resets its peer, which can fail an otherwise successful
    /// exchange with [io::ErrorKind::ConnectionReset]. Dropping this future cancels
    /// the drivers immediately.
    ///
    /// With [rama_core::graceful::Scope], use [rama_core::graceful::Scope::spawn_task]
    /// and let the application return on graceful cancellation. The hard phase
    /// interrupts the drain.
    pub async fn run_until<T>(
        drivers: impl IntoIterator<Item = Self>,
        application: impl Future<Output = io::Result<T>>,
    ) -> io::Result<T> {
        let drivers = drivers.into_iter();
        let mut stacks = Vec::with_capacity(drivers.size_hint().0);
        let mut io = std::pin::pin!(try_join_all(drivers.map(|driver| {
            stacks.push(driver.stack.clone());
            driver.drive::<true>(super::POLL_BUDGET)
        })));
        let result = {
            let mut work = std::pin::pin!(application);
            // Keep the driver futures alive for the drain. Clean device EOF
            // does not impose a deadline on unrelated application work.
            let result = repoll_on_wake(
                async {
                    tokio::select! {
                        biased;
                        result = &mut work => Ok(Some(result)),
                        done = &mut io => done.map(|_| None),
                    }
                },
                MAX_REPOLLS,
            )
            .await?;
            let Some(result) = result else {
                return work.await;
            };
            result
        };
        for stack in &stacks {
            stack.finish();
        }
        // A driver whose FIN was acknowledged can still owe another driver
        // in this scope an ACK. Keep polling every link until all are ready.
        let drain = poll_fn(|cx| {
            if let Poll::Ready(result) = io.as_mut().poll(cx) {
                return Poll::Ready(result);
            }
            if stacks.iter().all(|stack| {
                let table = stack.table.lock();
                table.closed || table.drain == Drain::Ready
            }) {
                for stack in &stacks {
                    stack.table.lock().drain = Drain::Complete;
                    stack.signal.wake_driver();
                }
                return io.as_mut().poll(cx);
            }
            Poll::Pending
        });
        let drained = tokio::time::timeout(FINISH_TIMEOUT, drain).await;
        let value = result?;
        drained.map_err(|elapsed| io::Error::new(io::ErrorKind::TimedOut, elapsed))??;
        Ok(value)
    }
}

#[cfg(test)]
mod tests;
