use super::*;
use tokio::sync::{mpsc, oneshot};

#[tokio::test(start_paused = true)]
async fn burst_idle_burst_preserves_pending_work() {
    // The test driver records the owning task on demand. A quiet queue
    // must share the supervisor again without losing its pending receive.
    let (tx, mut rx) = mpsc::channel::<oneshot::Sender<tokio::task::Id>>(1);
    let queue = async move {
        while let Some(reply) = rx.recv().await {
            reply.send(tokio::task::id()).unwrap();
        }
        Ok(())
    };
    let table = Arc::new(Mutex::new(Table::default()));
    let queue = Queue::new(queue, table.clone());
    let supervisor = tokio::spawn(run(std::iter::once(queue), true));
    let probe = || async {
        let (reply, owner) = oneshot::channel();
        tx.send(reply).await.unwrap();
        owner.await.unwrap()
    };
    for _ in 0..3 {
        assert_eq!(probe().await, supervisor.id());
        for _ in 0..BURST * 2 {
            probe().await;
        }
        assert_ne!(probe().await, supervisor.id());
        assert!(table.lock().queue_promoted);
        tokio::time::sleep(IDLE * 3).await;
    }
    assert_eq!(probe().await, supervisor.id());
    let counters = table.lock().counters;
    assert!(!table.lock().queue_promoted);
    assert_eq!(counters.queue_promotions, 3);
    assert_eq!(counters.queue_returns, 3);
    drop(tx);
    supervisor.await.unwrap().unwrap();
}

#[tokio::test]
async fn queue_failure_cancels_the_other_owners() {
    let (hold, rx) = oneshot::channel::<()>();
    let (tx, gate) = oneshot::channel::<()>();
    let queues: Vec<Pin<Box<dyn Future<Output = io::Result<()>> + Send>>> = vec![
        Box::pin(async move {
            for _ in 0..BURST * 2 {
                tokio::task::yield_now().await;
            }
            tx.send(()).unwrap();
            let _result = rx.await;
            Ok(())
        }),
        Box::pin(async move {
            gate.await.unwrap();
            Err(io::ErrorKind::BrokenPipe.into())
        }),
    ];
    let error = run(
        queues
            .into_iter()
            .map(|driver| Queue::new(driver, Default::default())),
        true,
    )
    .await
    .unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::BrokenPipe);
    assert!(hold.is_closed());
}
