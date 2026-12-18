use super::{MAX_RECEIVE_BATCH, ReceiveBatch};

#[test]
fn receive_slots_follow_demand_and_reuse_storage() {
    for limit in [1, 7, 17, MAX_RECEIVE_BATCH, MAX_RECEIVE_BATCH + 1] {
        let mut batch = ReceiveBatch::new(limit, 1500);
        assert_eq!(batch.as_mut().len(), limit.min(8));
        for _ in 0..4 {
            batch.adjust(batch.width());
        }
        let peak = limit.min(MAX_RECEIVE_BATCH);
        assert_eq!(batch.as_mut().len(), peak);
        let last = batch.as_mut()[peak - 1].as_ptr();
        batch.adjust(1);
        assert_eq!(batch.as_mut().len(), peak.min(2));
        for _ in 0..5 {
            batch.adjust(batch.width());
        }
        assert_eq!(batch.as_mut()[peak - 1].as_ptr(), last);
    }
}

#[tokio::test]
async fn driver_turn_budget_bounds_both_scheduling_modes() {
    check_turn_budget::<false>(super::POLL_BUDGET).await;
    check_turn_budget::<false>(super::GROUP_POLL_BUDGET).await;
    check_turn_budget::<true>(super::POLL_BUDGET).await;
}

async fn check_turn_budget<const SCOPED: bool>(budget: usize) {
    use rama_net::ip::io::{PacketReceiver, PacketSenderExt, memory::linked_pair};
    use std::{
        sync::{
            Arc,
            atomic::{AtomicBool, Ordering},
        },
        task::{Context, Wake, Waker},
    };

    #[derive(Default)]
    struct WakeFlag(AtomicBool);

    impl Wake for WakeFlag {
        fn wake(self: Arc<Self>) {
            self.0.store(true, Ordering::Relaxed);
        }
    }

    let (link, peer) = linked_pair(256.try_into().unwrap(), 1500.try_into().unwrap());
    let mut tx = peer.create_sender().unwrap();
    let (stack, driver) = super::Stack::new(link, super::Policy::default()).unwrap();
    let mut driver = std::pin::pin!(driver.drive::<SCOPED>(budget));
    let flag = Arc::new(WakeFlag::default());
    let waker = Waker::from(flag.clone());
    let mut cx = Context::from_waker(&waker);

    // Truncated packets count as receive work without generating replies.
    // Ignore the wake from the sender and observe only the driver's poll.
    for n in 1..=16 {
        tx.send(&[0x45]).await.unwrap();
        flag.0.store(false, Ordering::Relaxed);
        assert!(driver.as_mut().poll(&mut cx).is_pending());
        assert_eq!(stack.counters().malformed_ip, n);
        let handoff = !SCOPED && n.is_multiple_of(8);
        assert_eq!(flag.0.load(Ordering::Relaxed), handoff, "turn {n}");
    }

    // A continuously readable link must reschedule before draining the burst.
    let start = stack.counters().malformed_ip;
    for _ in 0..(2 * budget + MAX_RECEIVE_BATCH) {
        tx.send(&[0x45]).await.unwrap();
    }
    flag.0.store(false, Ordering::Relaxed);
    assert!(driver.as_mut().poll(&mut cx).is_pending());
    let consumed = stack.counters().malformed_ip - start;
    assert!((1..(budget + MAX_RECEIVE_BATCH) as u64).contains(&consumed));
    assert!(flag.0.load(Ordering::Relaxed));

    // The receive batch has grown to full width. With the link still
    // saturated, the next poll must yield at the packet limit.
    let before = stack.counters().malformed_ip;
    flag.0.store(false, Ordering::Relaxed);
    assert!(driver.as_mut().poll(&mut cx).is_pending());
    assert_eq!(stack.counters().malformed_ip - before, budget as u64);
    assert!(flag.0.load(Ordering::Relaxed));
}

#[tokio::test(start_paused = true)]
async fn driver_timer_tracks_earlier_and_later_deadlines() {
    use std::{
        task::{Context, Waker},
        time::Duration,
    };
    use tokio::time::{Instant, advance};

    let mut timer = std::pin::pin!(None);
    let mut cx = Context::from_waker(Waker::noop());
    let start = Instant::now();
    let early = start + Duration::from_secs(1);
    let late = start + Duration::from_secs(3);

    assert!(!super::poll_deadline(timer.as_mut(), &mut cx, Some(late)));
    assert!(!super::poll_deadline(timer.as_mut(), &mut cx, Some(early)));
    assert_eq!(timer.as_ref().as_pin_ref().unwrap().deadline(), early);

    // A postponed deadline can reuse the earlier wake. The next pump
    // must be able to arm the later deadline again.
    assert!(!super::poll_deadline(timer.as_mut(), &mut cx, Some(late)));
    advance(Duration::from_millis(1100)).await;
    assert!(super::poll_deadline(timer.as_mut(), &mut cx, Some(late)));
    assert!(!super::poll_deadline(timer.as_mut(), &mut cx, Some(late)));
    assert_eq!(timer.as_ref().as_pin_ref().unwrap().deadline(), late);
    assert!(!super::poll_deadline(timer.as_mut(), &mut cx, None));
    assert!(timer.is_none());
}

#[test]
fn sequence_offsets_bind_both_endpoints_in_network_order() {
    let key = super::SequenceKey(rama_crypto::hmac::HmacSha2::new_256(&[0x42; 32]));
    for (local, peer, expected) in [
        (
            "192.0.2.1:40000",
            "198.51.100.2:443",
            (0x9160_2d78, 0x8732_2aec),
        ),
        (
            "[2001:db8::1]:40000",
            "[2001:db8::2]:443",
            (0x5d74_b782, 0x58da_9005),
        ),
    ] {
        let endpoints = (local.parse().unwrap(), peer.parse().unwrap());
        assert_eq!(key.offsets(endpoints), expected);
        assert_ne!(key.offsets((endpoints.1, endpoints.0)), expected);
    }
}

#[tokio::test(start_paused = true)]
async fn shutdown_renews_the_stall_deadline_on_each_output_prefix() {
    use rama_net::ip::io::{PacketReceiverExt as _, memory::linked_pair};
    use std::time::Duration;

    let (link, mut peer) = linked_pair(1.try_into().unwrap(), 1500.try_into().unwrap());
    let (stack, driver) = super::Stack::new(link, super::Policy::default()).unwrap();
    stack
        .table
        .lock()
        .replies
        .extend((1..=5).map(|id| vec![id]));
    stack.shutdown();
    let task = tokio::spawn(driver.run());
    for id in 1..=5 {
        tokio::time::sleep(Duration::from_millis(60)).await;
        let mut buf = [0; 1500];
        peer.recv(&mut buf).await.unwrap();
        assert_eq!(buf[0], id);
    }
    task.await.unwrap().unwrap();
}
