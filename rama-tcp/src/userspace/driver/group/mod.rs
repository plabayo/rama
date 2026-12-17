//! Run independent receive queues on demand without moving TCP state.

use super::{Arc, Driver, Mutex, Table};
use rama_core::futures::{StreamExt as _, stream::FuturesUnordered};
use rama_net::ip::io::PacketReceiverOwned;
use std::{future::poll_fn, io, pin::Pin, task::Poll, time::Duration};
use tokio::{task::JoinSet, time::Instant};

// Use pending polls as a scheduling hint independent of packet size and
// link batching. A short burst promotes quickly. A longer quiet interval
// avoids task churn between bursts. Neither threshold controls TCP timers.
const BURST: usize = 8;

const WINDOW: Duration = Duration::from_millis(10);

const IDLE: Duration = Duration::from_millis(250);

impl<R: PacketReceiverOwned + Send + 'static> Driver<R> {
    /// Drive queues that already have independent TCP ownership. Quiet queues
    /// share the calling task. Busy queues run on additional Tokio tasks.
    ///
    /// The caller must steer both directions of each tuple, including ICMP
    /// quotes and retransmissions, to the same stack for its full lifetime
    /// including TIME-WAIT. Disjoint local addresses are a simple partition.
    /// This does not split a single packet receiver or coordinate port allocation.
    ///
    /// A clean EOF retires one queue. An error stops the group.
    pub async fn run_group(drivers: impl IntoIterator<Item = Self>) -> io::Result<()> {
        let mut drivers = drivers.into_iter();
        let Some(first) = drivers.next() else {
            return Ok(());
        };
        let Some(second) = drivers.next() else {
            return first.run().await;
        };
        let all = [first, second].into_iter().chain(drivers);
        let parallel = tokio::runtime::Handle::current().runtime_flavor()
            == tokio::runtime::RuntimeFlavor::MultiThread;
        let queues = all.map(|driver| {
            let table = driver.stack.table.clone();
            Queue::new(driver.drive::<false>(super::GROUP_POLL_BUDGET), table)
        });
        run(queues, parallel).await
    }
}

struct Queue<F> {
    driver: Pin<Box<F>>,
    table: Arc<Mutex<Table>>,
}

impl<F> Queue<F> {
    fn new(driver: F, table: Arc<Mutex<Table>>) -> Self {
        Self {
            driver: Box::pin(driver),
            table,
        }
    }

    fn set_promoted(&self, promoted: bool) {
        let mut table = self.table.lock();
        table.queue_promoted = promoted;
        let counters = &mut table.counters;
        let count = if promoted {
            &mut counters.queue_promotions
        } else {
            &mut counters.queue_returns
        };
        *count = count.saturating_add(1);
    }
}

// Hand off the same pinned future, including any in-flight owned batch.
// Each new owner polls it immediately to register its own waker.
async fn shared<F: Future<Output = io::Result<()>>>(
    mut queue: Queue<F>,
    parallel: bool,
) -> io::Result<Option<Queue<F>>> {
    let mut since = Instant::now();
    let mut polls = 0;
    poll_fn(|cx| {
        if let Poll::Ready(result) = queue.driver.as_mut().poll(cx) {
            return Poll::Ready(result.map(|()| false));
        }
        if !parallel {
            return Poll::Pending;
        }
        polls += 1;
        if polls >= BURST {
            let now = Instant::now();
            if now.duration_since(since) <= WINDOW {
                return Poll::Ready(Ok(true));
            }
            since = now;
            polls = 0;
        }
        Poll::Pending
    })
    .await
    .map(|busy| busy.then_some(queue))
}

async fn busy<F: Future<Output = io::Result<()>>>(
    mut queue: Queue<F>,
) -> io::Result<Option<Queue<F>>> {
    let mut idle = std::pin::pin!(tokio::time::sleep(IDLE));
    let mut polls = 0;
    poll_fn(|cx| {
        if let Poll::Ready(result) = queue.driver.as_mut().poll(cx) {
            return Poll::Ready(result.map(|()| false));
        }
        while idle.as_mut().poll(cx).is_ready() {
            if polls < BURST {
                return Poll::Ready(Ok(true));
            }
            polls = 0;
            idle.as_mut().reset(Instant::now() + IDLE);
        }
        polls += 1;
        Poll::Pending
    })
    .await
    .map(|quiet| quiet.then_some(queue))
}

async fn run<F>(drivers: impl Iterator<Item = Queue<F>>, parallel: bool) -> io::Result<()>
where
    F: Future<Output = io::Result<()>> + Send + 'static,
{
    let mut local: FuturesUnordered<_> = drivers.map(|f| shared(f, parallel)).collect();
    let mut tasks = JoinSet::new();
    while !local.is_empty() || !tasks.is_empty() {
        let result = tokio::select! {
            Some(result) = local.next(), if !local.is_empty() => result.map(|driver| {
                if let Some(driver) = driver {
                    driver.set_promoted(true);
                    tasks.spawn(busy(driver));
                }
            }),
            Some(joined) = tasks.join_next(), if !tasks.is_empty() => match joined {
                Ok(Ok(driver)) => {
                    if let Some(driver) = driver {
                        driver.set_promoted(false);
                        local.push(shared(driver, parallel));
                    }
                    Ok(())
                }
                Ok(Err(err)) => Err(err),
                Err(err) => Err(io::Error::other(err)),
            },
        };
        if let Err(error) = result {
            tasks.shutdown().await;
            return Err(error);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests;
