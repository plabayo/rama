use crate::std::{sync::Arc, task::Wake};
use core::{
    future::poll_fn,
    sync::atomic::{AtomicU8, Ordering},
    task::{Context, Poll, Waker},
};

/// Poll a future again in the same task turn when it wakes during a poll.
///
/// Useful for joined futures that repeatedly wake each other. While pending,
/// wakes from any thread either trigger another poll or wake the caller.
/// Each turn permits at most `max_repolls` extra polls. Zero disables them.
///
/// Self-wakes, including those from an exhausted cooperative budget, can
/// trigger an immediate repoll. Avoid wrapping CPU-heavy futures that rely
/// on those wakes to yield to other tasks.
pub async fn repoll_on_wake<F: Future>(future: F, max_repolls: usize) -> F::Output {
    let mut future = core::pin::pin!(future);
    let mut relay: Option<Arc<Relay>> = None;
    poll_fn(|cx| {
        let parent = cx.waker();
        if relay.as_ref().is_some_and(|r| !r.parent.will_wake(parent)) {
            relay = None;
        }
        let relay = relay.get_or_insert_with(|| {
            Arc::new(Relay {
                parent: parent.clone(),
                state: AtomicU8::new(IDLE),
            })
        });
        let waker = Waker::from(relay.clone());
        let mut inner = Context::from_waker(&waker);
        relay.poll(max_repolls, || future.as_mut().poll(&mut inner))
    })
    .await
}

const IDLE: u8 = 0;

const POLLING: u8 = 1;

const NOTIFIED: u8 = 2;

struct Relay {
    parent: Waker,
    state: AtomicU8,
}

impl Relay {
    fn poll<T>(&self, max_repolls: usize, mut turn: impl FnMut() -> Poll<T>) -> Poll<T> {
        self.state.swap(POLLING, Ordering::Acquire);
        let mut result = Poll::Pending;
        for i in 0..=max_repolls {
            result = turn();
            if result.is_ready()
                || i == max_repolls
                || self.state.swap(POLLING, Ordering::Acquire) != NOTIFIED
            {
                break;
            }
        }
        // A racing wake either preceded this swap (we forward it here)
        // or observes IDLE and schedules the parent itself.
        if self.state.swap(IDLE, Ordering::AcqRel) == NOTIFIED && result.is_pending() {
            self.parent.wake_by_ref();
        }
        result
    }
}

impl Wake for Relay {
    fn wake(self: Arc<Self>) {
        self.wake_by_ref();
    }

    fn wake_by_ref(self: &Arc<Self>) {
        if self.state.swap(NOTIFIED, Ordering::AcqRel) == IDLE {
            self.parent.wake_by_ref();
        }
    }
}
