//! Observe selected connector, adaptation or forwarding attempts without
//! retaining errors, endpoints or request data in a shared collector.

use std::time::{Duration, Instant};

/// Events for one operation. An observed start without a terminal event
/// means the future is pending or was dropped, for example by a deadline.
#[derive(Debug)]
pub enum AttemptEvent<'a, E> {
    Started,
    Completed {
        elapsed: Duration,
        result: Result<(), &'a E>,
    },
}

/// Observe a single operation without changing its return value or retry
/// policy. Capture the target and stage in the callback. A candidate never
/// polled produces no events. Observers execute synchronously and should
/// avoid blocking. The original error is borrowed only during delivery.
pub async fn observe_attempt<T, E>(
    operation: impl Future<Output = Result<T, E>>,
    mut observe: impl FnMut(AttemptEvent<'_, E>),
) -> Result<T, E> {
    observe(AttemptEvent::Started);
    let start = Instant::now();
    let result = operation.await;
    observe(AttemptEvent::Completed {
        elapsed: start.elapsed(),
        result: result.as_ref().map(|_| ()),
    });
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        future::{pending, ready},
        task::{Context, Waker},
    };

    #[tokio::test]
    async fn cancellation_is_distinct_from_failure_and_untried_candidates() {
        let mut events = Vec::new();
        let mut record = |event: AttemptEvent<'_, u8>| {
            events.push(match event {
                AttemptEvent::Started => None,
                AttemptEvent::Completed { result, .. } => Some(result.map_err(|&code| code)),
            })
        };
        drop(observe_attempt(ready(Ok(())), &mut record));
        {
            let mut never =
                std::pin::pin!(observe_attempt(pending::<Result<(), u8>>(), &mut record));
            assert!(
                never
                    .as_mut()
                    .poll(&mut Context::from_waker(Waker::noop()))
                    .is_pending()
            );
        }
        assert_eq!(
            observe_attempt(ready(Err::<(), _>(42)), &mut record).await,
            Err(42)
        );
        assert_eq!(observe_attempt(ready(Ok(7)), &mut record).await, Ok(7));
        assert_eq!(events, [None, None, Some(Err(42)), None, Some(Ok(()))]);
    }
}
