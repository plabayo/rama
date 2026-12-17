use super::{DelayStream, FutureExt as _, GracefulStream, StreamExt as _, maybe, stream};

use std::time::Duration;
use tokio::time;

#[tokio::test]
async fn delays_first_item_only() {
    time::pause();

    let dur = Duration::from_millis(10);
    let mut s = core::pin::pin!(DelayStream::new(dur, stream::iter([1u8, 2, 3])));

    tokio::time::sleep(Duration::from_micros(100)).await;
    assert_eq!(s.next().now_or_never(), None);

    tokio::time::sleep(Duration::from_millis(10)).await;
    assert_eq!(s.next().await, Some(1));
    assert_eq!(s.next().await, Some(2));
    assert_eq!(s.next().await, Some(3));
    assert_eq!(s.next().await, None);
}

#[tokio::test]
async fn immediate_when_duration_zero() {
    let mut s = core::pin::pin!(DelayStream::new(Duration::ZERO, stream::iter([10u8, 20])));

    assert_eq!(s.next().now_or_never().unwrap(), Some(10));
    assert_eq!(s.next().now_or_never().unwrap(), Some(20));
    assert_eq!(s.next().now_or_never().unwrap(), None);
}

#[tokio::test]
async fn graceful_stream_cancels_pending_stream() {
    time::pause();

    let (tx, rx) = tokio::sync::oneshot::channel::<()>();
    let cancel = async move {
        _ = rx.await;
    };

    let delayed = DelayStream::new(Duration::from_secs(10), stream::iter([1u8, 2, 3]));
    let mut s = core::pin::pin!(GracefulStream::new(cancel, delayed));

    tokio::time::sleep(Duration::from_millis(1)).await;
    assert_eq!(s.next().now_or_never(), None);

    _ = tx.send(());
    assert_eq!(s.next().await, None);
    assert_eq!(s.next().await, None);
}

#[tokio::test]
async fn graceful_stream_stops_after_cancel_even_if_stream_has_more_items() {
    let (tx, rx) = tokio::sync::oneshot::channel::<()>();
    let cancel = async move {
        _ = rx.await;
    };
    let mut s = core::pin::pin!(GracefulStream::new(cancel, stream::iter([1u8, 2, 3])));

    assert_eq!(s.next().await, Some(1));
    _ = tx.send(());
    assert_eq!(s.next().await, None);
    assert_eq!(s.next().await, None);
}

#[tokio::test(start_paused = true)]
async fn maybe_resolves_some() {
    assert_eq!(maybe(Some(async { 7u8 })).await, 7);
}

#[tokio::test(start_paused = true)]
async fn maybe_pends_on_none() {
    let none: Option<core::future::Ready<()>> = None;
    assert!(
        time::timeout(Duration::from_hours(1), maybe(none))
            .await
            .is_err()
    );
}

#[test]
fn repoll_forwards_a_wake_at_the_budget_boundary() {
    use std::{
        future::poll_fn,
        sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
        },
        task::{Context, Poll, Wake, Waker},
    };

    struct Count(AtomicUsize);

    impl Wake for Count {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, Ordering::Relaxed);
        }
    }

    for limit in [0, 1, 7] {
        let parent = Arc::new(Count(AtomicUsize::new(0)));
        let waker = Waker::from(parent.clone());
        let mut cx = Context::from_waker(&waker);
        let polls = std::cell::Cell::new(0);
        let work = poll_fn(|cx| {
            polls.set(polls.get() + 1);
            if polls.get() > limit + 1 {
                return Poll::Ready(());
            }
            cx.waker().wake_by_ref();
            cx.waker().wake_by_ref();
            Poll::Pending
        });
        let mut task = std::pin::pin!(super::repoll_on_wake(work, limit));
        assert!(task.as_mut().poll(&mut cx).is_pending());
        assert_eq!(polls.get(), limit + 1);
        assert_eq!(parent.0.load(Ordering::Relaxed), 1);
        assert!(task.as_mut().poll(&mut cx).is_ready());
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn repoll_accepts_cross_thread_wakes() {
    let (tx, mut rx) = tokio::sync::mpsc::channel(1);
    let send = tokio::spawn(async move {
        for i in 0..4096 {
            tx.send(i).await.unwrap();
        }
    });
    let recv = super::repoll_on_wake(
        async {
            for i in 0..4096 {
                assert_eq!(rx.recv().await, Some(i));
            }
        },
        4,
    );
    time::timeout(Duration::from_secs(5), recv).await.unwrap();
    send.await.unwrap();
}
