use std::{
    future::{Future, poll_fn},
    io,
    num::NonZeroUsize,
    pin::pin,
    task::Poll,
    time::Duration,
};

use rama_core::graceful::WeakScope;
use rama_utils::time::deadline_after;
use tokio::time::{Instant, sleep_until};

use crate::{DatagramError, DatagramSocket, batch::DISCARD_BATCH, idle::MAX_TIMEOUT};

/// Consume the exclusive receive side of an association until idle, closed, or cancelled.
///
/// The count is in receive entries, including empty and truncated datagrams and coalesced
/// groups. Each discarded batch restarts the quiet interval. Other receive errors propagate.
pub async fn drain_until_idle<S: DatagramSocket>(
    mut socket: S,
    idle: Duration,
    scope: &WeakScope,
) -> Result<u64, DatagramError> {
    const LIMIT: NonZeroUsize = NonZeroUsize::new(DISCARD_BATCH).unwrap();
    let mut cancelled = pin!(scope.cancelled());
    let idle = idle.min(MAX_TIMEOUT);
    let mut last = Instant::now();
    let mut timer = pin!(sleep_until(deadline_after(last, idle)));
    let mut total = 0_u64;

    poll_fn(|cx| {
        for _ in 0..4 {
            if cancelled.as_mut().poll(cx).is_ready() {
                return Poll::Ready(Ok(total));
            }
            // Keep the timer inline in this future and rearm it only when it fires.
            while timer.as_mut().poll(cx).is_ready() {
                let deadline = deadline_after(last, idle);
                if deadline <= Instant::now() {
                    return Poll::Ready(Ok(total));
                }
                timer.as_mut().reset(deadline);
            }
            match socket.poll_discard(cx, LIMIT) {
                Poll::Ready(Ok(n @ 1..=DISCARD_BATCH)) => {
                    total = total.saturating_add(n as u64);
                    last = Instant::now();
                }
                Poll::Ready(Ok(_)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "invalid datagram discard count",
                    )
                    .into()));
                }
                Poll::Ready(Err(DatagramError::Closed)) => return Poll::Ready(Ok(total)),
                Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                Poll::Pending => return Poll::Pending,
            }
        }
        // A continuously ready association must let other tasks run.
        cx.waker().wake_by_ref();
        Poll::Pending
    })
    .await
}

#[cfg(test)]
mod tests;
