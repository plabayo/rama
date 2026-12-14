//! Taking idle and broken connections out without scanning the pool.

use super::*;

const TIMEOUT: Duration = Duration::from_millis(100);

fn stored_ids(pool: &MultiplexPool<Conn, TestId>) -> Vec<u32> {
    let mut ids: Vec<_> = pool.storage.lock().by_id.keys().map(|id| id.0).collect();
    ids.sort_unstable();
    ids
}

/// Every stored connection is linked once, in order of idle start.
fn assert_linked_matches_storage(pool: &MultiplexPool<Conn, TestId>) {
    let linked = pool.reaper.linked();
    assert!(
        linked.windows(2).all(|pair| pair[0].1 <= pair[1].1),
        "front first by idle start: {linked:?}"
    );
    let mut linked: Vec<u64> = linked.into_iter().map(|(seq, _)| seq).collect();
    linked.sort_unstable();
    let mut stored: Vec<u64> = pool
        .storage
        .lock()
        .by_id
        .values()
        .flat_map(IdBucket::conns)
        .map(|conn| conn.seq)
        .collect();
    stored.sort_unstable();
    assert_eq!(linked, stored);
}

#[tokio::test(start_paused = true)]
async fn a_busy_connection_at_the_front_expires_a_timeout_after_it_goes_idle() {
    let pool = MultiplexPool::new().with_idle_timeout(TIMEOUT);
    let busy = fresh(&pool, 0).await;
    drop(fresh(&pool, 1).await);
    tokio::time::advance(Duration::from_millis(150)).await;
    drop(fresh(&pool, 2).await);
    assert_eq!(
        stored_ids(&pool),
        [0, 2],
        "the idle one expired, the busy one moved back"
    );
    assert_linked_matches_storage(&pool);
    drop(busy);
    tokio::time::advance(Duration::from_millis(60)).await;
    drop(fresh(&pool, 3).await);
    assert!(stored_ids(&pool).contains(&0), "idle for 60ms only");
    tokio::time::advance(Duration::from_millis(60)).await;
    drop(fresh(&pool, 4).await);
    assert!(!stored_ids(&pool).contains(&0), "idle for 120ms");
    assert_linked_matches_storage(&pool);
}

#[tokio::test(start_paused = true)]
async fn a_connection_used_again_restarts_its_idle_deadline() {
    let pool = MultiplexPool::new().with_idle_timeout(TIMEOUT);
    drop(fresh(&pool, 0).await);
    tokio::time::advance(Duration::from_millis(80)).await;
    let reused = pool.get_conn(&TestId(0), &EMPTY_INPUT, None).await;
    assert_matches!(reused, Ok(ConnectionResult::Connection(_)));
    drop(reused);
    tokio::time::advance(Duration::from_millis(70)).await;
    drop(fresh(&pool, 1).await);
    assert!(
        stored_ids(&pool).contains(&0),
        "idle for 70ms since its reuse"
    );
    tokio::time::advance(Duration::from_millis(40)).await;
    drop(fresh(&pool, 2).await);
    assert!(
        !stored_ids(&pool).contains(&0),
        "idle for 110ms since its reuse"
    );
    assert_linked_matches_storage(&pool);
}

#[tokio::test(start_paused = true)]
async fn connections_taken_out_leave_the_idle_list() {
    let pool = MultiplexPool::new().with_idle_timeout(TIMEOUT);
    let mut held = Vec::new();
    for id in 0..8 {
        held.push(fresh(&pool, id).await);
    }
    for handout in held.iter().step_by(2) {
        handout
            .extensions()
            .get_ref::<ConnectionHealthWatcher>()
            .unwrap()
            .mark_broken();
    }
    drop(held);
    drop(fresh(&pool, 100).await);
    assert_eq!(stored_ids(&pool), [1, 3, 5, 7, 100]);
    assert_linked_matches_storage(&pool);
    tokio::time::advance(Duration::from_millis(150)).await;
    drop(fresh(&pool, 200).await);
    assert_eq!(stored_ids(&pool), [200]);
    assert_linked_matches_storage(&pool);
}

#[tokio::test(start_paused = true)]
async fn a_burst_of_breaks_is_taken_out_a_few_per_checkout() {
    let pool = MultiplexPool::new();
    let mut held = Vec::new();
    for id in 0..64 {
        held.push(fresh(&pool, id).await);
    }
    // All at once, as an outage breaks them.
    for handout in &held {
        handout
            .extensions()
            .get_ref::<ConnectionHealthWatcher>()
            .unwrap()
            .mark_broken();
    }
    drop(held);
    drop(fresh(&pool, 1000).await);
    assert_eq!(pool.storage.lock().by_id.len(), 64 - REAP_BUDGET + 1);
    while pool.storage.lock().by_id.len() > 1 {
        let reused = pool.get_conn(&TestId(1000), &EMPTY_INPUT, None).await;
        assert_matches!(reused, Ok(ConnectionResult::Connection(_)));
    }
    assert_linked_matches_storage(&pool);
}

#[tokio::test(start_paused = true)]
async fn without_an_idle_timeout_idle_connections_stay() {
    let pool = MultiplexPool::new();
    drop(fresh(&pool, 0).await);
    tokio::time::advance(Duration::from_hours(1)).await;
    drop(fresh(&pool, 1).await);
    assert_eq!(stored_ids(&pool), [0, 1]);
    assert_linked_matches_storage(&pool);
}

#[tokio::test(start_paused = true)]
async fn a_checkout_with_nothing_due_takes_no_reaping_step() {
    let pool = MultiplexPool::new().with_idle_timeout(TIMEOUT);
    drop(fresh(&pool, 0).await);
    // The first step learns when the front is due.
    drop(fresh(&pool, 1).await);
    assert!(!pool.reaper.is_due(now_monotonic_nanos()));
    tokio::time::advance(Duration::from_millis(150)).await;
    assert!(pool.reaper.is_due(now_monotonic_nanos()));
}

#[tokio::test]
async fn a_connection_a_look_sweeps_out_leaves_the_idle_list() {
    let pool = MultiplexPool::new();
    let handout = fresh(&pool, 0).await;
    // A break its listener never hears: a second watcher, not subscribed.
    let replaced = ConnectionHealthWatcher::default();
    replaced.mark_broken();
    handout.extensions().insert(replaced);
    drop(handout);
    drop(fresh(&pool, 1).await);
    let lanes = pool.request_lanes(&TestId(0), &EMPTY_INPUT);
    let mut swept = Swept::default();
    drop(pool.snapshot(
        &mut pool.storage.lock(),
        &TestId(0),
        &lanes,
        &mut swept,
        &mut Look::New,
    ));
    pool.settle(swept);
    assert_eq!(stored_ids(&pool), [1]);
    assert_linked_matches_storage(&pool);
}

/// A look's sweep of the bucket of `id`: when it found the first expiry.
fn sweep(pool: &MultiplexPool<Conn, TestId>, id: u32) -> u64 {
    let lanes = pool.request_lanes(&TestId(id), &EMPTY_INPUT);
    let mut swept = Swept::default();
    drop(pool.snapshot(
        &mut pool.storage.lock(),
        &TestId(id),
        &lanes,
        &mut swept,
        &mut Look::New,
    ));
    let next_expiry = swept.next_expiry;
    pool.settle(swept);
    next_expiry
}

/// The connections stored for `id`.
fn stored_conns(pool: &MultiplexPool<Conn, TestId>, id: u32) -> usize {
    let storage = pool.storage.lock();
    storage
        .by_id
        .get(&TestId(id))
        .map_or(0, |bucket| bucket.conns().count())
}

#[tokio::test]
async fn a_bucket_swept_clean_is_swept_again_once_a_connection_is_stored() {
    let pool = MultiplexPool::new().with_max_connections_total(NonZeroUsize::new(8).unwrap());
    drop(fresh(&pool, 0).await);
    sweep(&pool, 0);
    // Broken before the pool listens to it: no change tells of it.
    let conn = Conn {
        serial: 1,
        extensions: Extensions::new(),
    };
    let health = ConnectionHealthWatcher::default();
    health.mark_broken();
    conn.extensions.insert(health);
    drop(
        pool.create(TestId(0), conn, pool.test_slot(), &EMPTY_INPUT)
            .await
            .unwrap(),
    );
    assert_eq!(stored_conns(&pool, 0), 2);
    sweep(&pool, 0);
    assert_eq!(stored_conns(&pool, 0), 1);
}

#[tokio::test(start_paused = true)]
async fn a_look_at_a_clean_bucket_learns_when_to_look_again() {
    let pool = MultiplexPool::new().with_idle_timeout(TIMEOUT);
    let busy = fresh(&pool, 0).await;
    assert_eq!(sweep(&pool, 0), u64::MAX, "nothing idle to expire");
    // It may go idle right after: no later look may wait past the timeout.
    let by = now_monotonic_nanos() + nanos(TIMEOUT);
    assert_eq!(sweep(&pool, 0), by);
    drop(busy);
}

#[tokio::test]
async fn a_bucket_swept_clean_is_swept_again_once_a_connection_breaks() {
    let pool = MultiplexPool::new();
    let handout = fresh(&pool, 0).await;
    let health = handout
        .extensions()
        .get_arc::<ConnectionHealthWatcher>()
        .unwrap();
    drop(handout);
    sweep(&pool, 0);
    assert_eq!(stored_ids(&pool), [0]);
    health.mark_broken();
    sweep(&pool, 0);
    assert!(stored_ids(&pool).is_empty());
    assert_linked_matches_storage(&pool);
}

#[tokio::test(start_paused = true)]
async fn a_bucket_swept_clean_is_swept_again_once_a_connection_expires() {
    let pool = MultiplexPool::new().with_idle_timeout(TIMEOUT);
    drop(fresh(&pool, 0).await);
    sweep(&pool, 0);
    assert_eq!(stored_ids(&pool), [0]);
    tokio::time::advance(TIMEOUT * 2).await;
    sweep(&pool, 0);
    assert!(stored_ids(&pool).is_empty());
    assert_linked_matches_storage(&pool);
}

#[tokio::test(start_paused = true)]
async fn a_connection_broken_before_it_opens_a_lane_is_reaped() {
    let pool = MultiplexPool::new().with_max_connections_total(NonZeroUsize::new(8).unwrap());
    let conn = Conn {
        serial: 1,
        extensions: Extensions::new(),
    };
    let health = ConnectionHealthWatcher::default();
    health.mark_broken();
    conn.extensions.insert(health);
    drop(
        pool.create(TestId(0), conn, pool.test_slot(), &EMPTY_INPUT)
            .await
            .unwrap(),
    );
    drop(fresh(&pool, 1).await);
    assert_eq!(
        stored_ids(&pool),
        [1],
        "the first of its lane, still reaped"
    );
    assert_linked_matches_storage(&pool);
}

#[tokio::test(start_paused = true)]
async fn a_break_told_again_is_queued_once() {
    let pool = MultiplexPool::new();
    let handout = fresh(&pool, 0).await;
    let stored_conn = handout.inner.clone();
    handout
        .extensions()
        .get_ref::<ConnectionHealthWatcher>()
        .unwrap()
        .mark_broken();
    for _ in 0..16 {
        ChangeListener::changed(&*stored_conn, Change::Other);
    }
    assert_eq!(pool.reaper.broken_queued(), 1, "however often it is told");
    drop((handout, stored_conn));
    drop(fresh(&pool, 1).await);
    assert_eq!(stored_ids(&pool), [1]);
    assert_eq!(pool.reaper.broken_queued(), 0);
}

#[tokio::test(start_paused = true)]
async fn a_break_while_unlinked_is_queued_as_it_is_linked_again() {
    let pool = MultiplexPool::new();
    let handout = fresh(&pool, 0).await;
    let stored_conn = handout.inner.clone();
    drop(handout);
    // As a rekey moves it: unlinked, broken meanwhile, linked again.
    pool.reaper.unlink(&stored_conn);
    stored_conn
        .conn
        .extensions()
        .get_ref::<ConnectionHealthWatcher>()
        .unwrap()
        .mark_broken();
    assert_eq!(pool.reaper.broken_queued(), 0, "nothing to queue unlinked");
    pool.reaper.link(&stored_conn);
    assert_eq!(pool.reaper.broken_queued(), 1, "queued as it is linked");
    drop(stored_conn);
    drop(fresh(&pool, 1).await);
    assert_eq!(stored_ids(&pool), [1]);
}

#[tokio::test(start_paused = true)]
async fn a_step_finding_every_connection_busy_is_due_as_the_front_is() {
    let pool = MultiplexPool::new().with_idle_timeout(TIMEOUT);
    let busy = [fresh(&pool, 0).await, fresh(&pool, 1).await];
    tokio::time::advance(Duration::from_millis(150)).await;
    let now = now_monotonic_nanos();
    let reaped = pool.reaper.step(pool.idle_timeout, now, REAP_BUDGET);
    assert!(reaped.expired.is_empty() && reaped.expiring.is_empty());
    assert_eq!(
        reaped.next_expiry,
        now + nanos(TIMEOUT),
        "the front moved back now, due a timeout later"
    );
    assert!(!pool.reaper.is_due(now));
    drop(busy);
}

#[tokio::test(start_paused = true)]
async fn a_step_looks_at_a_connection_once() {
    let pool = MultiplexPool::new()
        .with_max_connections_total(NonZeroUsize::new(8).unwrap())
        .with_idle_timeout(Duration::ZERO);
    let mut states = Vec::new();
    for id in 0..4 {
        let (conn, state) = admission_connection(&pool, 4);
        drop(
            pool.create(TestId(id), conn, pool.test_slot(), &EMPTY_INPUT)
                .await
                .unwrap(),
        );
        states.push(state);
    }
    tokio::time::advance(Duration::from_millis(1)).await;
    let reaped = pool
        .reaper
        .step(pool.idle_timeout, now_monotonic_nanos(), REAP_BUDGET);
    assert_eq!(
        reaped.expiring.len(),
        4,
        "each once, however soon due again"
    );
}
