use super::*;
use std::sync::Barrier;

#[test]
fn terminal_close_releases_submission_before_joining_demand() {
    let foreign_session = Arc::new(parking_lot::Mutex::new(()));
    let callback_session = foreign_session.clone();
    let (demand_started_tx, demand_started_rx) = std::sync::mpsc::channel();
    let (continue_tx, continue_rx) = std::sync::mpsc::channel();
    let (callback_result_tx, callback_result_rx) = std::sync::mpsc::channel();
    let flow = UdpIngressFlowControl::new(
        100,
        Arc::new(UdpIngressBudget::new(100)),
        Arc::new(move |_| {
            demand_started_tx.send(()).expect("demand entered");
            // Model an ACK waiting for the session-entry lock held by
            // ingress. Every mock lock wait is bounded even on failure.
            let session = callback_session.try_lock_for(Duration::from_secs(3));
            callback_result_tx
                .send(session.is_some())
                .expect("record ACK lock availability");
        }),
    );
    let ingress_flow = flow.clone();
    let (ingress_started_tx, ingress_started_rx) = std::sync::mpsc::channel();
    let ingress = std::thread::spawn(move || {
        let _session = foreign_session.lock();
        ingress_started_tx
            .send(())
            .expect("ingress owns session lock");
        let resumed = continue_rx.recv_timeout(Duration::from_secs(3)).is_ok();
        let submission = ingress_flow
            .submission_gate
            .try_lock_for(Duration::from_secs(1));
        (
            resumed,
            submission.is_some(),
            ingress_flow.state.load(Ordering::Acquire) == INGRESS_CLOSED,
        )
    });
    ingress_started_rx
        .recv_timeout(Duration::from_secs(2))
        .expect("ingress entry active");
    let demand_flow = flow.clone();
    let demand = std::thread::spawn(move || demand_flow.request_read());
    demand_started_rx
        .recv_timeout(Duration::from_secs(2))
        .expect("demand active");
    let (closed_tx, closed_rx) = std::sync::mpsc::channel();
    let closers: Vec<_> = (0..2)
        .map(|_| {
            let closing_flow = flow.clone();
            let closed_tx = closed_tx.clone();
            std::thread::spawn(move || {
                closing_flow.close();
                _ = closed_tx.send(());
            })
        })
        .collect();
    let deadline = std::time::Instant::now() + Duration::from_secs(1);
    while flow.state.load(Ordering::Acquire) != INGRESS_CLOSED
        && std::time::Instant::now() < deadline
    {
        std::thread::yield_now();
    }
    let closed_before_demand_join = flow.state.load(Ordering::Acquire) == INGRESS_CLOSED;
    let returned_before_demand_join = closed_rx.try_recv().is_ok();
    continue_tx
        .send(())
        .expect("let ingress observe closed admission");
    let ingress_result = ingress.join().expect("ingress returned");
    let ack_completed = callback_result_rx
        .recv_timeout(Duration::from_secs(2))
        .expect("callback completed");
    demand.join().expect("demand returned");
    for closer in closers {
        closer.join().expect("close returned");
    }
    assert!(
        closed_before_demand_join,
        "close must seal submission before joining demand"
    );
    assert!(
        !returned_before_demand_join,
        "each close must still join the active demand"
    );
    assert_eq!(
        ingress_result,
        (true, true, true),
        "ingress must acquire submission and observe CLOSED"
    );
    assert!(
        ack_completed,
        "ACK must finish once closed ingress releases the foreign lock"
    );
    assert!(flow.begin_submission().is_none());
}

#[test]
fn byte_pressure_demand_runs_after_submission_guard_is_released() {
    for global_pressure in [false, true] {
        let global = Arc::new(UdpIngressBudget::new(100));
        let owner = UdpIngressFlowControl::new(100, global.clone(), Arc::new(|_| {}));
        let held = owner
            .try_copy_payload(&[0; 90])
            .expect("retained occupancy");
        let flow_slot = Arc::new(std::sync::OnceLock::<Weak<UdpIngressFlowControl>>::new());
        let callback_flow = flow_slot.clone();
        let callbacks = Arc::new(AtomicUsize::new(0));
        let callback_count = callbacks.clone();
        let flow = UdpIngressFlowControl::new(
            if global_pressure { 100 } else { 10 },
            global.clone(),
            Arc::new(move |_| {
                let flow = callback_flow
                    .get()
                    .expect("installed flow")
                    .upgrade()
                    .expect("live flow");
                assert!(
                    flow.submission_gate.try_lock().is_some(),
                    "demand held submission gate"
                );
                callback_count.fetch_add(1, Ordering::Relaxed);
            }),
        );
        flow_slot
            .set(Arc::downgrade(&flow))
            .expect("install flow once");
        assert!(flow.try_copy_payload(&[0; 20]).is_none());
        if global_pressure {
            // The partial discovery lease calls demand from the paced
            // coordinator after failed ingress admission has returned.
            global.wake_fitting_batch(tokio::time::Instant::now());
        }
        assert_eq!(callbacks.load(Ordering::Relaxed), 1);
        flow.close();
        assert!(flow.begin_submission().is_none());
        assert!(flow.try_copy_payload(&[0]).is_none());
        drop(held);
        assert_eq!(global.snapshot().charged_bytes, 0);
    }
}

#[test]
fn concurrent_global_reservations_never_cross_the_cap() {
    const WORKERS: usize = 16;
    const GLOBAL_SLOTS: usize = 4;
    let global = Arc::new(UdpIngressBudget::new(
        MAX_UDP_DATAGRAM_PAYLOAD_SIZE * GLOBAL_SLOTS,
    ));
    let barrier = Arc::new(Barrier::new(WORKERS));
    let mut workers = Vec::with_capacity(WORKERS);

    for _ in 0..WORKERS {
        let global = global.clone();
        let barrier = barrier.clone();
        workers.push(std::thread::spawn(move || {
            let control =
                UdpIngressFlowControl::new(MAX_UDP_DATAGRAM_PAYLOAD_SIZE, global, Arc::new(|_| {}));
            let bytes = vec![0xA5; MAX_UDP_DATAGRAM_PAYLOAD_SIZE];
            barrier.wait();
            let payload = control.try_copy_payload(&bytes);
            (control, payload)
        }));
    }

    let results: Vec<_> = workers
        .into_iter()
        .map(|worker| worker.join().expect("reservation worker"))
        .collect();
    let accepted = results
        .iter()
        .filter(|(_, payload)| payload.is_some())
        .count();
    assert_eq!(accepted, GLOBAL_SLOTS);
    let snapshot = global.snapshot();
    assert_eq!(
        snapshot.retained_bytes,
        MAX_UDP_DATAGRAM_PAYLOAD_SIZE * GLOBAL_SLOTS
    );
    assert_eq!(snapshot.peak_retained_bytes, snapshot.retained_bytes);

    for (control, _) in &results {
        control.close();
    }
    drop(results);
    let snapshot = global.snapshot();
    assert_eq!(snapshot.retained_bytes, 0);
    assert_eq!(snapshot.global_waiters, 0);
}

#[test]
fn count_full_release_before_pause_publication_resumes_once() {
    let demand_count = Arc::new(AtomicUsize::new(0));
    let demand_count_for_sink = demand_count.clone();
    let global = Arc::new(UdpIngressBudget::new(DEFAULT_UDP_INGRESS_GLOBAL_MAX_BYTES));
    let control = UdpIngressFlowControl::new(
        DEFAULT_UDP_INGRESS_PER_FLOW_MAX_BYTES,
        global.clone(),
        Arc::new(move |_| {
            demand_count_for_sink.fetch_add(1, Ordering::Relaxed);
        }),
    );

    // The capacity probe must run only after pause publication. `true`
    // models the receiver freeing the slot in the former
    // snapshot-to-publication race window.
    control.reject_count_full(|| {
        assert_eq!(control.state.load(Ordering::Acquire), INGRESS_PAUSED_COUNT);
        true
    });
    assert_eq!(demand_count.load(Ordering::Relaxed), 1);
    assert_eq!(global.snapshot().paused_transitions, 1);
    assert_eq!(global.snapshot().resumed_transitions, 1);
    control.close();
}

#[test]
fn coordinator_wakes_a_fitting_waiter_not_the_newest_waiter() {
    let global = Arc::new(UdpIngressBudget::new(100));
    let holder = UdpIngressFlowControl::new(100, global.clone(), Arc::new(|_| {}));
    let held_small = holder.try_copy_payload(&[0; 10]).expect("reserve 10");
    let held_large = holder.try_copy_payload(&[0; 90]).expect("reserve 90");

    let small_demands = Arc::new(AtomicUsize::new(0));
    let small_demands_sink = small_demands.clone();
    let small = UdpIngressFlowControl::new(
        100,
        global.clone(),
        Arc::new(move |_| {
            small_demands_sink.fetch_add(1, Ordering::Relaxed);
        }),
    );
    let large_demands = Arc::new(AtomicUsize::new(0));
    let large_demands_sink = large_demands.clone();
    let large = UdpIngressFlowControl::new(
        100,
        global.clone(),
        Arc::new(move |_| {
            large_demands_sink.fetch_add(1, Ordering::Relaxed);
        }),
    );

    assert!(small.try_copy_payload(&[0; 10]).is_none());
    assert!(large.try_copy_payload(&[0; 80]).is_none());
    assert_eq!(global.snapshot().global_waiters, 2);

    drop(held_small);
    assert_eq!(
        small_demands.load(Ordering::Relaxed),
        0,
        "payload drop must not synchronously dispatch demand"
    );
    assert_eq!(global.wake_fitting_batch(tokio::time::Instant::now()), 1);
    assert_eq!(small_demands.load(Ordering::Relaxed), 1);
    assert_eq!(large_demands.load(Ordering::Relaxed), 0);
    assert_eq!(global.snapshot().global_waiters, 1);

    small.close();
    large.close();
    holder.close();
    drop(held_large);
    assert_eq!(global.snapshot().retained_bytes, 0);
}

#[test]
fn coordinator_never_over_wakes_and_acked_delivery_advances_fifo() {
    let global = Arc::new(UdpIngressBudget::new(20));
    let holder = UdpIngressFlowControl::new(20, global.clone(), Arc::new(|_| {}));
    let released = holder
        .try_copy_payload(&[0; 10])
        .expect("reserve first half");
    let retained = holder
        .try_copy_payload(&[0; 10])
        .expect("reserve second half");
    let order = Arc::new(parking_lot::Mutex::new(Vec::new()));

    let mut flows = Vec::new();
    for index in 0..GLOBAL_WAKE_BATCH + 2 {
        let order = order.clone();
        let flow = UdpIngressFlowControl::new(
            20,
            global.clone(),
            Arc::new(move |probe_id| order.lock().push((index, probe_id))),
        );
        assert!(flow.try_copy_payload(&[0; 10]).is_none());
        flows.push(flow);
    }

    drop(released);
    assert!(order.lock().is_empty(), "release must only atomically kick");
    let mut now = tokio::time::Instant::now();
    assert_eq!(global.wake_fitting_batch(now), 1);
    assert_eq!(order.lock().len(), 1);
    assert_eq!(global.snapshot().provisional_probe_bytes, 10);
    assert_eq!(global.snapshot().provisional_probe_count, 1);
    assert_eq!(global.snapshot().charged_bytes, 20);

    // The same 10 bytes of headroom cannot provision another 10-byte
    // callback until the exact first lease is acknowledged and consumed
    // by its owner's delivered payload.
    assert_eq!(global.wake_fitting_batch(now), 0);
    for expected_index in 0..GLOBAL_WAKE_BATCH + 2 {
        let (index, probe_id) = order.lock()[expected_index];
        assert_eq!(index, expected_index);
        assert_ne!(probe_id, 0);
        assert!(global.acknowledge_probe_lease(&flows[index], probe_id, now));
        assert_eq!(global.snapshot().charged_bytes, 20);
        let delivered = flows[index]
            .try_copy_payload(&[0; 10])
            .expect("ACKed owner consumes its exact lease");
        assert_eq!(global.snapshot().provisional_probe_count, 0);
        assert_eq!(global.snapshot().retained_bytes, 20);
        assert_eq!(global.snapshot().charged_bytes, 20);
        drop(delivered);
        assert_eq!(global.snapshot().retained_bytes, 10);
        assert_eq!(global.snapshot().charged_bytes, 10);
        if expected_index + 1 < GLOBAL_WAKE_BATCH + 2 {
            assert_eq!(global.wake_fitting_batch(now), 0);
            now += GLOBAL_WAKE_RETRY;
            assert_eq!(global.wake_fitting_batch(now), 1);
        }
    }
    assert_eq!(global.snapshot().global_waiters, 0);
    assert_eq!(global.snapshot().provisional_probe_bytes, 0);
    assert_eq!(global.snapshot().charged_bytes, 10);

    for flow in flows {
        flow.close();
    }
    holder.close();
    drop(retained);
    assert_eq!(global.snapshot().retained_bytes, 0);
}

#[tokio::test(start_paused = true)]
async fn partial_discovery_lease_admits_small_datagram_after_large_drop() {
    let global = Arc::new(UdpIngressBudget::new(100));
    let holder = UdpIngressFlowControl::new(100, global.clone(), Arc::new(|_| {}));
    let retained = holder.try_copy_payload(&[0; 90]).expect("reserve 90");
    let demands = Arc::new(AtomicUsize::new(0));
    let demands_sink = demands.clone();
    let waiter = UdpIngressFlowControl::new(
        100,
        global.clone(),
        Arc::new(move |_| {
            demands_sink.fetch_add(1, Ordering::Relaxed);
        }),
    );
    assert!(waiter.try_copy_payload(&[0; 80]).is_none());
    assert!(
        global.coordinator_signal.pending.load(Ordering::Acquire),
        "partial headroom at registration must schedule discovery"
    );

    let now = tokio::time::Instant::now();
    assert_eq!(demands.load(Ordering::Relaxed), 0);
    assert_eq!(global.wake_fitting_batch(now), 1);
    assert_eq!(demands.load(Ordering::Relaxed), 1);
    assert_eq!(global.snapshot().global_waiters, 0);
    assert_eq!(global.snapshot().provisional_probe_bytes, 10);
    assert_eq!(global.snapshot().charged_bytes, 100);

    let probe_id = waiter.global_probe_id.load(Ordering::Acquire);
    assert_ne!(probe_id, 0);

    // Consumption reads Tokio time internally. Exercise the last instant before expiry.
    let before_expiry = DEFAULT_UDP_INGRESS_PROBE_LEASE
        .checked_sub(Duration::from_nanos(1))
        .expect("positive probe lease");
    tokio::time::advance(before_expiry).await;
    let now = tokio::time::Instant::now();
    assert_eq!(
        global.try_consume_probe_lease(&waiter, probe_id, 5),
        ProbeLeaseConsumption::AwaitingAck,
        "delivery cannot consume a lease before its exact read-complete ACK"
    );
    assert!(global.acknowledge_probe_lease(&waiter, probe_id, now));
    let small = waiter
        .try_copy_payload(&[0; 5])
        .expect("a smaller next datagram consumes and refunds the discovery credit");
    let snapshot = global.snapshot();
    assert_eq!(snapshot.provisional_probe_count, 0);
    assert_eq!(snapshot.retained_bytes, 95);
    assert_eq!(snapshot.charged_bytes, 95);
    drop(small);

    waiter.close();
    holder.close();
    drop(retained);
    assert_eq!(global.snapshot().retained_bytes, 0);
    assert_eq!(global.snapshot().charged_bytes, 0);
}

#[test]
fn repeated_large_global_discovery_is_lease_paced_without_spin() {
    let global = Arc::new(UdpIngressBudget::new(100));
    let holder = UdpIngressFlowControl::new(100, global.clone(), Arc::new(|_| {}));
    let retained = holder.try_copy_payload(&[0; 90]).expect("retain 90");
    let demands = Arc::new(AtomicUsize::new(0));
    let demands_sink = demands.clone();
    let waiter = UdpIngressFlowControl::new(
        100,
        global.clone(),
        Arc::new(move |_| {
            demands_sink.fetch_add(1, Ordering::Relaxed);
        }),
    );
    assert!(waiter.try_copy_payload(&[0; 80]).is_none());

    let now = tokio::time::Instant::now();
    assert_eq!(global.wake_fitting_batch(now), 1);
    let probe_id = waiter.global_probe_id.load(Ordering::Acquire);
    assert!(global.acknowledge_probe_lease(&waiter, probe_id, now));
    assert!(waiter.try_copy_payload(&[0; 80]).is_none());
    assert_eq!(demands.load(Ordering::Relaxed), 1);
    assert_eq!(global.snapshot().provisional_probe_bytes, 10);
    assert_eq!(global.snapshot().charged_bytes, 100);
    assert_eq!(global.snapshot().global_waiters, 1);

    assert_eq!(
        global.wake_fitting_batch(now + GLOBAL_WAKE_RETRY),
        0,
        "same unchanged headroom cannot trigger a millisecond retry loop"
    );
    assert_eq!(demands.load(Ordering::Relaxed), 1);
    assert_eq!(
        global.wake_fitting_batch(now + DEFAULT_UDP_INGRESS_PROBE_LEASE + Duration::from_millis(1)),
        0,
        "default lease expiry cannot create a 100Hz nonfitting read loop"
    );
    assert_eq!(demands.load(Ordering::Relaxed), 1);
    assert_eq!(
        global
            .wake_fitting_batch(now + GLOBAL_ACKED_PROBE_DELIVERY_GRACE + Duration::from_millis(1)),
        1,
        "the delivery grace provides the bounded next discovery"
    );
    assert_eq!(demands.load(Ordering::Relaxed), 2);
    assert_eq!(global.snapshot().provisional_probe_count, 1);
    assert_eq!(global.snapshot().charged_bytes, 100);

    waiter.close();
    holder.close();
    drop(retained);
    assert_eq!(global.snapshot().charged_bytes, 0);
}

#[tokio::test(start_paused = true)]
async fn already_leased_waiters_quiesce_until_earliest_lease_expiry() {
    let global = Arc::new(UdpIngressBudget::new(100));
    let holder = UdpIngressFlowControl::new(100, global.clone(), Arc::new(|_| {}));
    let released = holder
        .try_copy_payload(&[0; 90])
        .expect("reserve released capacity");
    let retained = holder.try_copy_payload(&[0; 10]).expect("retain occupancy");
    let observed = Arc::new(parking_lot::Mutex::new(Vec::new()));
    let mut flows = Vec::with_capacity(GLOBAL_WAKE_BATCH);
    for index in 0..GLOBAL_WAKE_BATCH {
        let observed = observed.clone();
        let flow = UdpIngressFlowControl::new(
            30,
            global.clone(),
            Arc::new(move |probe_id| observed.lock().push((index, probe_id))),
        );
        assert!(flow.try_copy_payload(&[0; 20]).is_none());
        flows.push(flow);
    }

    drop(released);
    let issued_at = tokio::time::Instant::now();
    assert_eq!(global.wake_fitting_batch(issued_at), GLOBAL_WAKE_BATCH);
    let initial = observed.lock().clone();
    assert_eq!(initial.len(), GLOBAL_WAKE_BATCH);
    for &(index, probe_id) in &initial {
        assert!(global.acknowledge_probe_lease(&flows[index], probe_id, issued_at));
    }

    let owner_payload = flows[0]
        .try_copy_payload(&[0; 30])
        .expect("first owner grows into final headroom");
    for flow in flows.iter().skip(1) {
        assert!(flow.try_copy_payload(&[0; 30]).is_none());
    }
    let snapshot = global.snapshot();
    assert_eq!(snapshot.global_waiters, GLOBAL_WAKE_BATCH - 1);
    assert_eq!(snapshot.provisional_probe_count, GLOBAL_WAKE_BATCH - 1);
    assert_eq!(snapshot.provisional_probe_bytes, 60);
    assert_eq!(snapshot.charged_bytes, 100);

    let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
    let task = tokio::spawn(run_udp_ingress_coordinator(
        Arc::downgrade(&global),
        global.coordinator_signal.clone(),
        async move {
            _ = stop_rx.await;
        },
    ));
    let before_release = snapshot.coordinator_waiter_inspections;
    drop(owner_payload);
    tokio::time::advance(GLOBAL_WAKE_RETRY).await;
    tokio::task::yield_now().await;
    let after_quiescing_scan = global.snapshot().coordinator_waiter_inspections;
    assert_eq!(
        after_quiescing_scan - before_release,
        (GLOBAL_WAKE_BATCH - 1) as u64
    );
    assert_eq!(observed.lock().len(), GLOBAL_WAKE_BATCH);
    assert_eq!(
        global.next_coordinator_deadline(tokio::time::Instant::now()),
        Some(issued_at + GLOBAL_ACKED_PROBE_DELIVERY_GRACE)
    );

    const QUIET_MILLISECOND_TURNS: u64 = 64;
    for _ in 0..QUIET_MILLISECOND_TURNS {
        tokio::time::advance(GLOBAL_WAKE_RETRY).await;
        tokio::task::yield_now().await;
        assert_eq!(
            global.snapshot().coordinator_waiter_inspections,
            after_quiescing_scan,
            "active insufficient leases must not trigger per-millisecond rescans"
        );
    }
    let remaining_before_expiry = GLOBAL_ACKED_PROBE_DELIVERY_GRACE
        .checked_sub(GLOBAL_WAKE_RETRY + Duration::from_millis(QUIET_MILLISECOND_TURNS + 1))
        .expect("delivery grace exceeds the paced quiet test window");
    tokio::time::advance(remaining_before_expiry).await;
    tokio::task::yield_now().await;
    assert_eq!(
        global.snapshot().coordinator_waiter_inspections,
        after_quiescing_scan,
        "active insufficient leases must not trigger per-millisecond rescans"
    );
    assert_eq!(observed.lock().len(), GLOBAL_WAKE_BATCH);

    tokio::time::advance(Duration::from_millis(1)).await;
    tokio::task::yield_now().await;
    assert_eq!(observed.lock().len(), GLOBAL_WAKE_BATCH * 2 - 1);
    assert_eq!(
        global.snapshot().coordinator_waiter_inspections,
        after_quiescing_scan + (GLOBAL_WAKE_BATCH - 1) as u64,
        "lease expiry must start one bounded progress pass"
    );
    let snapshot = global.snapshot();
    assert_eq!(snapshot.global_waiters, 0);
    assert_eq!(snapshot.provisional_probe_count, GLOBAL_WAKE_BATCH - 1);
    assert_eq!(snapshot.provisional_probe_bytes, 90);
    assert_eq!(snapshot.charged_bytes, 100);

    for flow in &flows {
        flow.close();
    }
    holder.close();
    drop(retained);
    _ = stop_tx.send(());
    task.await.expect("coordinator task");
    let snapshot = global.snapshot();
    assert_eq!(snapshot.provisional_probe_count, 0);
    assert_eq!(snapshot.charged_bytes, 0);
    assert_eq!(snapshot.global_waiters, 0);
}

#[tokio::test(start_paused = true)]
async fn active_lease_blocks_barging_until_exact_acked_owner_consumes_it() {
    let global = Arc::new(UdpIngressBudget::new(10));
    let holder = UdpIngressFlowControl::new(10, global.clone(), Arc::new(|_| {}));
    let retained = holder.try_copy_payload(&[0; 10]).expect("fill budget");
    let waiter = UdpIngressFlowControl::new(10, global.clone(), Arc::new(|_| {}));
    let thief_demands = Arc::new(AtomicUsize::new(0));
    let thief_demands_sink = thief_demands.clone();
    let thief = UdpIngressFlowControl::new(
        10,
        global.clone(),
        Arc::new(move |_| {
            thief_demands_sink.fetch_add(1, Ordering::Relaxed);
        }),
    );
    assert!(waiter.try_copy_payload(&[0; 10]).is_none());

    drop(retained);
    let now = tokio::time::Instant::now();
    assert_eq!(global.wake_fitting_batch(now), 1);
    let probe_id = waiter.global_probe_id.load(Ordering::Acquire);
    assert_ne!(probe_id, 0);
    assert_eq!(global.snapshot().charged_bytes, 10);
    assert!(
        thief.try_copy_payload(&[0; 10]).is_none(),
        "unleased flow must not steal capacity charged to the selected owner"
    );
    assert_eq!(global.snapshot().retained_bytes, 0);
    assert_eq!(global.snapshot().charged_bytes, 10);
    assert_eq!(global.snapshot().global_waiters, 1);
    assert!(!global.acknowledge_probe_lease(&thief, probe_id, now));
    assert_eq!(
        global.try_consume_probe_lease(&waiter, probe_id, 10),
        ProbeLeaseConsumption::AwaitingAck
    );

    assert!(global.acknowledge_probe_lease(&waiter, probe_id, now));
    let delivered = waiter
        .try_copy_payload(&[0; 10])
        .expect("exact ACKed owner consumes promised capacity");
    assert!(!global.acknowledge_probe_lease(&waiter, probe_id, now));
    let snapshot = global.snapshot();
    assert_eq!(snapshot.retained_bytes, 10);
    assert_eq!(snapshot.charged_bytes, 10);
    assert_eq!(snapshot.provisional_probe_count, 0);

    drop(delivered);
    assert_eq!(global.snapshot().charged_bytes, 0);
    assert_eq!(global.wake_fitting_batch(now), 0);
    assert_eq!(
        global.wake_fitting_batch(now + GLOBAL_WAKE_RETRY),
        1,
        "the barred flow receives the next paced opportunity"
    );
    assert_eq!(thief_demands.load(Ordering::Relaxed), 1);

    waiter.close();
    thief.close();
    holder.close();
    assert_eq!(global.snapshot().charged_bytes, 0);
}

#[test]
fn queued_oldest_blocks_continuous_newcomers_before_lease_selection() {
    let global = Arc::new(UdpIngressBudget::new(10));
    let holder = UdpIngressFlowControl::new(10, global.clone(), Arc::new(|_| {}));
    let retained = holder.try_copy_payload(&[0; 10]).expect("fill budget");
    let order = Arc::new(parking_lot::Mutex::new(Vec::new()));
    let oldest_order = order.clone();
    let oldest = UdpIngressFlowControl::new(
        10,
        global.clone(),
        Arc::new(move |_| oldest_order.lock().push("oldest")),
    );
    assert!(oldest.try_copy_payload(&[0; 10]).is_none());
    drop(retained);

    for attempt in 0..128 {
        assert!(
            !global.try_reserve(10),
            "unleased newcomer {attempt} stole released capacity before selection"
        );
    }
    assert_eq!(global.snapshot().charged_bytes, 0);

    let newcomer_order = order.clone();
    let newcomer = UdpIngressFlowControl::new(
        10,
        global.clone(),
        Arc::new(move |_| newcomer_order.lock().push("newcomer")),
    );
    assert!(newcomer.try_copy_payload(&[0; 10]).is_none());
    assert_eq!(global.snapshot().global_waiters, 2);

    assert_eq!(global.wake_fitting_batch(tokio::time::Instant::now()), 1);
    assert_eq!(&*order.lock(), &["oldest"]);
    assert_eq!(global.snapshot().charged_bytes, 10);

    oldest.close();
    newcomer.close();
    holder.close();
    assert_eq!(global.snapshot().charged_bytes, 0);
}

#[test]
fn waiter_publication_racing_after_charge_rolls_back_and_kicks() {
    let global = Arc::new(UdpIngressBudget::new(10));
    let demands = Arc::new(AtomicUsize::new(0));
    let demands_sink = demands.clone();
    let waiter = UdpIngressFlowControl::new(
        10,
        global.clone(),
        Arc::new(move |_| {
            demands_sink.fetch_add(1, Ordering::Relaxed);
        }),
    );
    assert!(waiter.pause(INGRESS_PAUSED_GLOBAL_BYTES, 10));

    assert!(
        !global.try_charge_without_barging_after(10, || {
            global.register_waiter(&waiter);
        }),
        "reservation charged before publication must roll back after publication wins"
    );
    let snapshot = global.snapshot();
    assert_eq!(snapshot.charged_bytes, 0);
    assert_eq!(snapshot.global_waiters, 1);
    assert!(
        global.coordinator_signal.pending.load(Ordering::Acquire),
        "rollback must publish the newly available capacity"
    );

    assert_eq!(global.wake_fitting_batch(tokio::time::Instant::now()), 1);
    assert_eq!(demands.load(Ordering::Relaxed), 1);
    assert_eq!(global.snapshot().charged_bytes, 10);

    waiter.close();
    assert_eq!(global.snapshot().charged_bytes, 0);
}

#[test]
fn acked_owner_can_grow_lease_into_unclaimed_headroom() {
    let global = Arc::new(UdpIngressBudget::new(20));
    let holder = UdpIngressFlowControl::new(20, global.clone(), Arc::new(|_| {}));
    let released = holder.try_copy_payload(&[0; 15]).expect("reserve 15");
    let retained = holder.try_copy_payload(&[0; 5]).expect("reserve 5");
    let waiter = UdpIngressFlowControl::new(20, global.clone(), Arc::new(|_| {}));
    assert!(waiter.try_copy_payload(&[0; 10]).is_none());

    drop(released);
    let now = tokio::time::Instant::now();
    assert_eq!(global.wake_fitting_batch(now), 1);
    let probe_id = waiter.global_probe_id.load(Ordering::Acquire);
    assert!(global.acknowledge_probe_lease(&waiter, probe_id, now));
    assert_eq!(global.snapshot().charged_bytes, 15);
    let delivered = waiter
        .try_copy_payload(&[0; 15])
        .expect("owner atomically charges only the five-byte lease delta");
    let snapshot = global.snapshot();
    assert_eq!(snapshot.provisional_probe_count, 0);
    assert_eq!(snapshot.retained_bytes, 20);
    assert_eq!(snapshot.charged_bytes, 20);

    drop(delivered);
    waiter.close();
    holder.close();
    drop(retained);
    assert_eq!(global.snapshot().charged_bytes, 0);
}

#[tokio::test(start_paused = true)]
async fn zero_length_delivery_only_consumes_an_acked_lease() {
    let global = Arc::new(UdpIngressBudget::new(10));
    let holder = UdpIngressFlowControl::new(10, global.clone(), Arc::new(|_| {}));
    let retained = holder.try_copy_payload(&[0; 10]).expect("fill budget");
    let waiter = UdpIngressFlowControl::new(10, global.clone(), Arc::new(|_| {}));
    assert!(waiter.try_copy_payload(&[0; 10]).is_none());
    drop(retained);

    let now = tokio::time::Instant::now();
    assert_eq!(global.wake_fitting_batch(now), 1);
    let probe_id = waiter.global_probe_id.load(Ordering::Acquire);
    assert!(waiter.try_copy_payload(&[]).is_some());
    assert_eq!(global.snapshot().provisional_probe_bytes, 10);
    assert_eq!(global.snapshot().charged_bytes, 10);

    assert!(global.acknowledge_probe_lease(&waiter, probe_id, now));
    assert!(waiter.try_copy_payload(&[]).is_some());
    assert_eq!(global.snapshot().provisional_probe_count, 0);
    assert_eq!(global.snapshot().retained_bytes, 0);
    assert_eq!(global.snapshot().charged_bytes, 0);

    waiter.close();
    holder.close();
}

#[test]
fn republished_waiter_kicks_after_release_in_pop_gap() {
    let global = Arc::new(UdpIngressBudget::new(10));
    let holder = UdpIngressFlowControl::new(10, global.clone(), Arc::new(|_| {}));
    let retained = holder.try_copy_payload(&[0; 10]).expect("fill budget");
    let demands = Arc::new(AtomicUsize::new(0));
    let demands_for_sink = demands.clone();
    let waiter = UdpIngressFlowControl::new(
        10,
        global.clone(),
        Arc::new(move |_| {
            demands_for_sink.fetch_add(1, Ordering::Relaxed);
        }),
    );
    assert!(waiter.try_copy_payload(&[0; 10]).is_none());

    {
        let mut coordinator = global.coordinator.lock();
        let ((sequence, _needed), candidate) =
            coordinator.waiters.pop_first().expect("registered waiter");
        coordinator.fitting_waiters.remove(sequence);
        let selected = candidate.upgrade().expect("live waiter");
        assert!(Arc::ptr_eq(&selected, &waiter));
        waiter
            .global_waiter_sequence
            .store(NO_GLOBAL_WAITER, Ordering::Release);
        global.waiter_count.fetch_sub(1, Ordering::SeqCst);
    }

    // Model the release landing after selection but before re-publication.
    // With no registered waiter this edge cannot issue demand itself.
    drop(retained);
    assert_eq!(demands.load(Ordering::Relaxed), 0);
    global.register_waiter(&waiter);
    assert!(global.coordinator_signal.pending.load(Ordering::Acquire));
    assert_eq!(global.wake_fitting_batch(tokio::time::Instant::now()), 1);
    assert_eq!(demands.load(Ordering::Relaxed), 1);
    assert_eq!(global.snapshot().global_waiters, 0);

    waiter.close();
    holder.close();
}

#[test]
fn resume_never_clobbers_a_new_waiter_blocked_size() {
    let global = Arc::new(UdpIngressBudget::new(10));
    let holder = UdpIngressFlowControl::new(10, global.clone(), Arc::new(|_| {}));
    let retained = holder.try_copy_payload(&[0; 10]).expect("fill budget");
    let waiter = UdpIngressFlowControl::new(10, global.clone(), Arc::new(|_| {}));
    assert!(waiter.try_copy_payload(&[0; 7]).is_none());
    assert_eq!(waiter.blocked_bytes.load(Ordering::Acquire), 7);

    global.remove_waiter(&waiter);
    assert!(waiter.resume(INGRESS_PAUSED_GLOBAL_BYTES, 0));
    assert_eq!(
        waiter.blocked_bytes.load(Ordering::Acquire),
        7,
        "open state must not clear a concurrently publishable waiter key"
    );

    assert!(waiter.pause(INGRESS_PAUSED_GLOBAL_BYTES, 9));
    global.register_waiter(&waiter);
    assert_eq!(waiter.blocked_bytes.load(Ordering::Acquire), 9);
    waiter.close();
    assert_eq!(global.snapshot().global_waiters, 0);

    holder.close();
    drop(retained);
    assert_eq!(global.snapshot().retained_bytes, 0);
}

#[test]
fn flow_byte_pause_self_resumes_after_release_before_publication() {
    let demands = Arc::new(AtomicUsize::new(0));
    let demands_for_sink = demands.clone();
    let global = Arc::new(UdpIngressBudget::new(100));
    let control = UdpIngressFlowControl::new(
        10,
        global.clone(),
        Arc::new(move |_| {
            demands_for_sink.fetch_add(1, Ordering::Relaxed);
        }),
    );
    let retained = control
        .try_copy_payload(&[0; 10])
        .expect("fill flow budget");

    // Model the payload release winning after a failed reservation but
    // before PAUSED_FLOW_BYTES is published. The release sees OPEN and
    // cannot wake; the post-publication marker must observe its capacity.
    drop(retained);
    assert_eq!(demands.load(Ordering::Relaxed), 0);
    assert!(control.pause(INGRESS_PAUSED_FLOW_BYTES, 7));
    control.resume_flow_bytes_if_capacity();
    assert_eq!(demands.load(Ordering::Relaxed), 1);
    assert_eq!(control.state.load(Ordering::Acquire), INGRESS_OPEN);

    control.close();
    assert_eq!(global.snapshot().retained_bytes, 0);
}

#[test]
fn flow_release_wakes_are_deduplicated_fifo_bounded_and_unlinked_on_close() {
    const FLOW_COUNT: usize = FLOW_RELEASE_WAKE_BATCH * 3 + 1;
    let global = Arc::new(UdpIngressBudget::new(FLOW_COUNT * 2));
    let observed = Arc::new(parking_lot::Mutex::new(Vec::new()));
    let mut controls = Vec::new();
    for id in 0..FLOW_COUNT {
        let observed = observed.clone();
        let control = UdpIngressFlowControl::new(
            2,
            global.clone(),
            Arc::new(move |_| observed.lock().push(id)),
        );
        let first = control.try_copy_payload(&[1]).expect("first retained byte");
        let second = control
            .try_copy_payload(&[2])
            .expect("second retained byte");
        assert!(control.try_copy_payload(&[3]).is_none());
        drop(first);
        drop(second);
        controls.push(control);
    }
    assert!(
        observed.lock().is_empty(),
        "release must never dispatch inline"
    );
    assert_eq!(global.coordinator.lock().released_flows.len(), FLOW_COUNT);

    // Cancellation unlinks the entry without waiting for a coordinator
    // turn, and repeated close cannot refund or dispatch it a second time.
    controls[1].close();
    controls[1].close();
    assert_eq!(
        global.coordinator.lock().released_flows.len(),
        FLOW_COUNT - 1
    );
    let expected: Vec<_> = (0..FLOW_COUNT).filter(|id| *id != 1).collect();
    let mut now = tokio::time::Instant::now();
    for completed in (FLOW_RELEASE_WAKE_BATCH..FLOW_COUNT).step_by(FLOW_RELEASE_WAKE_BATCH) {
        assert_eq!(
            global.wake_released_flow_batch(now),
            FLOW_RELEASE_WAKE_BATCH
        );
        assert_eq!(*observed.lock(), expected[..completed]);
        assert_eq!(global.wake_released_flow_batch(now), 0);
        if completed < expected.len() {
            assert_eq!(
                global.next_coordinator_deadline(now),
                Some(now + GLOBAL_WAKE_RETRY)
            );
        }
        now += GLOBAL_WAKE_RETRY;
    }
    assert!(global.coordinator.lock().released_flows.is_empty());
    assert_eq!(global.next_coordinator_deadline(now), None);
    for control in controls {
        control.close();
    }
    assert_eq!(global.snapshot().retained_bytes, 0);
}

#[tokio::test]
async fn shutdown_discards_pending_flow_releases_and_rejects_late_releases() {
    let global = Arc::new(UdpIngressBudget::new(4));
    let demands = Arc::new(AtomicUsize::new(0));
    let demands_for_sink = demands.clone();
    let control = UdpIngressFlowControl::new(
        2,
        global.clone(),
        Arc::new(move |_| {
            demands_for_sink.fetch_add(1, Ordering::Relaxed);
        }),
    );
    let first = control.try_copy_payload(&[1]).expect("first retained byte");
    let last = control.try_copy_payload(&[2]).expect("last retained byte");
    assert!(control.try_copy_payload(&[3]).is_none());
    drop(first);
    assert_eq!(global.coordinator.lock().released_flows.len(), 1);
    run_udp_ingress_coordinator(
        Arc::downgrade(&global),
        global.coordinator_signal.clone(),
        std::future::ready(()),
    )
    .await;
    assert!(global.coordinator.lock().released_flows.is_empty());
    assert_eq!(
        control.release_waiter_sequence.load(Ordering::Acquire),
        NO_RELEASE_WAITER
    );

    drop(last);
    assert!(global.coordinator.lock().released_flows.is_empty());
    assert_eq!(
        global.wake_released_flow_batch(tokio::time::Instant::now()),
        0
    );
    assert_eq!(demands.load(Ordering::Relaxed), 0);
    assert_eq!(global.snapshot().retained_bytes, 0);
    control.close();
}

#[test]
fn flow_byte_partial_discovery_is_once_per_release_epoch_and_admits_next_small() {
    let demands = Arc::new(AtomicUsize::new(0));
    let demands_for_sink = demands.clone();
    let global = Arc::new(UdpIngressBudget::new(1_000));
    let control = UdpIngressFlowControl::new(
        100,
        global.clone(),
        Arc::new(move |_| {
            demands_for_sink.fetch_add(1, Ordering::Relaxed);
        }),
    );
    let retained_large = control
        .try_copy_payload(&[0; 80])
        .expect("retain 80 flow bytes");
    let retained_small = control
        .try_copy_payload(&[0; 10])
        .expect("retain another 10 flow bytes");

    assert!(control.try_copy_payload(&[0; 80]).is_none());
    assert_eq!(
        demands.load(Ordering::Relaxed),
        1,
        "initial partial headroom grants one discovery"
    );
    assert_eq!(control.state.load(Ordering::Acquire), INGRESS_OPEN);

    assert!(control.try_copy_payload(&[0; 80]).is_none());
    assert_eq!(
        demands.load(Ordering::Relaxed),
        1,
        "same capacity epoch cannot create a demand/drop loop"
    );
    assert_eq!(
        control.state.load(Ordering::Acquire),
        INGRESS_PAUSED_FLOW_BYTES
    );

    drop(retained_small);
    assert_eq!(demands.load(Ordering::Relaxed), 1);
    assert_eq!(
        global.wake_released_flow_batch(tokio::time::Instant::now()),
        1
    );
    assert_eq!(demands.load(Ordering::Relaxed), 2);
    assert_eq!(control.state.load(Ordering::Acquire), INGRESS_OPEN);
    let next_small = control
        .try_copy_payload(&[0; 5])
        .expect("small control packet fits after the paced discovery");

    drop(next_small);
    drop(retained_large);
    control.close();
    assert_eq!(global.snapshot().retained_bytes, 0);
    assert_eq!(global.snapshot().charged_bytes, 0);
}

#[test]
fn closed_global_waiter_is_removed_and_never_receives_late_demand() {
    let demand_count = Arc::new(AtomicUsize::new(0));
    let demand_count_for_sink = demand_count.clone();
    let global = Arc::new(UdpIngressBudget::new(MAX_UDP_DATAGRAM_PAYLOAD_SIZE));
    let retaining_control = UdpIngressFlowControl::new(
        MAX_UDP_DATAGRAM_PAYLOAD_SIZE,
        global.clone(),
        Arc::new(|_| {}),
    );
    let waiting_control = UdpIngressFlowControl::new(
        MAX_UDP_DATAGRAM_PAYLOAD_SIZE,
        global.clone(),
        Arc::new(move |_| {
            demand_count_for_sink.fetch_add(1, Ordering::Relaxed);
        }),
    );
    let bytes = vec![0xA5; MAX_UDP_DATAGRAM_PAYLOAD_SIZE];

    let retained = retaining_control
        .try_copy_payload(&bytes)
        .expect("first flow reserves the global budget");
    assert!(waiting_control.try_copy_payload(&bytes).is_none());
    assert_eq!(global.snapshot().global_waiters, 1);

    waiting_control.close();
    assert_eq!(global.snapshot().global_waiters, 0);
    drop(retained);
    assert_eq!(demand_count.load(Ordering::Relaxed), 0);
    assert_eq!(global.snapshot().retained_bytes, 0);
    retaining_control.close();
}

#[test]
fn stale_probe_ack_cannot_release_a_newer_lease() {
    let global = Arc::new(UdpIngressBudget::new(10));
    let holder = UdpIngressFlowControl::new(10, global.clone(), Arc::new(|_| {}));
    let retained = holder.try_copy_payload(&[0; 10]).expect("fill budget");
    let first_id = Arc::new(AtomicU64::new(0));
    let first_id_sink = first_id.clone();
    let first = UdpIngressFlowControl::new(
        10,
        global.clone(),
        Arc::new(move |id| first_id_sink.store(id, Ordering::Release)),
    );
    let second_id = Arc::new(AtomicU64::new(0));
    let second_id_sink = second_id.clone();
    let second = UdpIngressFlowControl::new(
        10,
        global.clone(),
        Arc::new(move |id| second_id_sink.store(id, Ordering::Release)),
    );
    assert!(first.try_copy_payload(&[0; 10]).is_none());
    assert!(second.try_copy_payload(&[0; 10]).is_none());
    drop(retained);
    let now = tokio::time::Instant::now();
    assert_eq!(global.wake_fitting_batch(now), 1);
    let old_id = first_id.load(Ordering::Acquire);
    assert_ne!(old_id, 0);
    assert!(global.acknowledge_probe_lease(&first, old_id, now));
    let first_payload = first
        .try_copy_payload(&[0; 10])
        .expect("first ACKed owner consumes lease");
    drop(first_payload);
    assert_eq!(global.wake_fitting_batch(now), 0);
    assert_eq!(global.wake_fitting_batch(now + GLOBAL_WAKE_RETRY), 1);
    let new_id = second_id.load(Ordering::Acquire);
    assert_ne!(new_id, 0);
    assert_ne!(new_id, old_id);

    assert!(!global.acknowledge_probe_lease(&first, old_id, now + GLOBAL_WAKE_RETRY));
    assert!(!global.acknowledge_probe_lease(&first, new_id, now + GLOBAL_WAKE_RETRY));
    assert_eq!(global.snapshot().provisional_probe_count, 1);
    assert_eq!(global.snapshot().provisional_probe_bytes, 10);
    assert_eq!(global.snapshot().charged_bytes, 10);
    assert!(global.acknowledge_probe_lease(&second, new_id, now + GLOBAL_WAKE_RETRY));
    let second_payload = second
        .try_copy_payload(&[0; 10])
        .expect("new exact owner still consumes after wrong and stale ACKs");
    assert_eq!(global.snapshot().provisional_probe_count, 0);
    assert_eq!(global.snapshot().charged_bytes, 10);
    drop(second_payload);

    first.close();
    second.close();
    holder.close();
    assert_eq!(global.snapshot().charged_bytes, 0);
}

#[test]
fn close_releases_an_active_probe_once_and_advances_fifo() {
    let global = Arc::new(UdpIngressBudget::new(10));
    let holder = UdpIngressFlowControl::new(10, global.clone(), Arc::new(|_| {}));
    let retained = holder.try_copy_payload(&[0; 10]).expect("fill budget");
    let first = UdpIngressFlowControl::new(10, global.clone(), Arc::new(|_| {}));
    let second_demands = Arc::new(AtomicUsize::new(0));
    let second_demands_sink = second_demands.clone();
    let second = UdpIngressFlowControl::new(
        10,
        global.clone(),
        Arc::new(move |_| {
            second_demands_sink.fetch_add(1, Ordering::Relaxed);
        }),
    );
    assert!(first.try_copy_payload(&[0; 10]).is_none());
    assert!(second.try_copy_payload(&[0; 10]).is_none());
    drop(retained);
    let now = tokio::time::Instant::now();
    assert_eq!(global.wake_fitting_batch(now), 1);
    assert_eq!(global.snapshot().provisional_probe_count, 1);
    assert_eq!(global.snapshot().charged_bytes, 10);

    first.close();
    first.close();
    assert_eq!(global.snapshot().provisional_probe_count, 0);
    assert_eq!(global.snapshot().charged_bytes, 0);
    assert_eq!(global.wake_fitting_batch(now), 0);
    assert_eq!(global.wake_fitting_batch(now + GLOBAL_WAKE_RETRY), 1);
    assert_eq!(second_demands.load(Ordering::Relaxed), 1);

    second.close();
    assert_eq!(global.snapshot().provisional_probe_count, 0);
    assert_eq!(global.snapshot().charged_bytes, 0);
    holder.close();
}

#[test]
fn close_racing_expiry_removes_once_and_advances_one_waiter() {
    for _ in 0..64 {
        let global = Arc::new(UdpIngressBudget::new(10));
        let holder = UdpIngressFlowControl::new(10, global.clone(), Arc::new(|_| {}));
        let retained = holder.try_copy_payload(&[0; 10]).expect("fill budget");
        let owner = UdpIngressFlowControl::new(10, global.clone(), Arc::new(|_| {}));
        let next_demands = Arc::new(AtomicUsize::new(0));
        let next_demands_sink = next_demands.clone();
        let next = UdpIngressFlowControl::new(
            10,
            global.clone(),
            Arc::new(move |_| {
                next_demands_sink.fetch_add(1, Ordering::Relaxed);
            }),
        );
        assert!(owner.try_copy_payload(&[0; 10]).is_none());
        assert!(next.try_copy_payload(&[0; 10]).is_none());
        drop(retained);

        let issued_at = tokio::time::Instant::now();
        assert_eq!(global.wake_fitting_batch(issued_at), 1);
        let stale_id = owner.global_probe_id.load(Ordering::Acquire);
        assert!(global.acknowledge_probe_lease(&owner, stale_id, issued_at));
        let expires_at = issued_at + GLOBAL_ACKED_PROBE_DELIVERY_GRACE;

        let barrier = Arc::new(Barrier::new(3));
        let close_barrier = barrier.clone();
        let close_owner = owner.clone();
        let close_thread = std::thread::spawn(move || {
            close_barrier.wait();
            close_owner.close();
        });
        let expiry_barrier = barrier.clone();
        let expiry_global = global.clone();
        let expiry_thread = std::thread::spawn(move || {
            expiry_barrier.wait();
            expiry_global.wake_fitting_batch(expires_at)
        });
        barrier.wait();
        close_thread.join().expect("close race thread");
        _ = expiry_thread.join().expect("expiry race thread");

        assert_eq!(next_demands.load(Ordering::Relaxed), 1);
        assert_eq!(
            global.try_consume_probe_lease(&owner, stale_id, 10),
            ProbeLeaseConsumption::NoLease
        );
        let snapshot = global.snapshot();
        assert_eq!(snapshot.provisional_probe_count, 1);
        assert_eq!(snapshot.provisional_probe_bytes, 10);
        assert_eq!(snapshot.charged_bytes, 10);
        assert_eq!(snapshot.global_waiters, 0);

        owner.close();
        next.close();
        holder.close();
        let snapshot = global.snapshot();
        assert_eq!(snapshot.provisional_probe_count, 0);
        assert_eq!(snapshot.charged_bytes, 0);
        assert_eq!(snapshot.global_waiters, 0);
    }
}

#[test]
fn acked_undelivered_lease_expires_once_after_delivery_grace() {
    let probe_lease = Duration::from_millis(20);
    let global = Arc::new(UdpIngressBudget::new_with_probe_lease(10, probe_lease));
    let holder = UdpIngressFlowControl::new(10, global.clone(), Arc::new(|_| {}));
    let retained = holder.try_copy_payload(&[0; 10]).expect("fill budget");
    let waiter = UdpIngressFlowControl::new(10, global.clone(), Arc::new(|_| {}));
    assert!(waiter.try_copy_payload(&[0; 10]).is_none());
    drop(retained);

    let now = tokio::time::Instant::now();
    assert_eq!(global.wake_fitting_batch(now), 1);
    let probe_id = waiter.global_probe_id.load(Ordering::Acquire);
    assert!(global.acknowledge_probe_lease(&waiter, probe_id, now));
    assert!(
        !global.acknowledge_probe_lease(&waiter, probe_id, now + Duration::from_millis(100)),
        "duplicate ACK must not extend the delivery deadline"
    );
    assert_eq!(
        global
            .wake_fitting_batch(now + GLOBAL_ACKED_PROBE_DELIVERY_GRACE - Duration::from_millis(1)),
        0
    );
    assert_eq!(global.snapshot().charged_bytes, 10);
    assert_eq!(
        global.wake_fitting_batch(now + GLOBAL_ACKED_PROBE_DELIVERY_GRACE),
        0
    );
    assert_eq!(global.snapshot().provisional_probe_count, 0);
    assert_eq!(global.snapshot().charged_bytes, 0);
    assert!(!global.acknowledge_probe_lease(
        &waiter,
        probe_id,
        now + GLOBAL_ACKED_PROBE_DELIVERY_GRACE
    ));

    waiter.close();
    waiter.close();
    holder.close();
    assert_eq!(global.snapshot().charged_bytes, 0);
}

#[tokio::test(start_paused = true)]
async fn late_empty_read_ack_retires_expired_lease_and_wakes_next_waiter() {
    let global = Arc::new(UdpIngressBudget::new(10));
    let holder = UdpIngressFlowControl::new(10, global.clone(), Arc::new(|_| {}));
    let retained = holder.try_copy_payload(&[0; 10]).expect("fill budget");
    let first_id = Arc::new(AtomicU64::new(0));
    let first_id_sink = first_id.clone();
    let first = UdpIngressFlowControl::new(
        10,
        global.clone(),
        Arc::new(move |probe_id| first_id_sink.store(probe_id, Ordering::Release)),
    );
    let second_id = Arc::new(AtomicU64::new(0));
    let second_id_sink = second_id.clone();
    let second = UdpIngressFlowControl::new(
        10,
        global.clone(),
        Arc::new(move |probe_id| second_id_sink.store(probe_id, Ordering::Release)),
    );
    assert!(first.try_copy_payload(&[0; 10]).is_none());
    assert!(second.try_copy_payload(&[0; 10]).is_none());
    drop(retained);

    let issued_at = tokio::time::Instant::now();
    assert_eq!(global.wake_fitting_batch(issued_at), 1);
    let expired_id = first_id.load(Ordering::Acquire);
    assert_ne!(expired_id, 0);
    global.coordinator_signal.coalesce_before_probe();
    assert!(!global.coordinator_signal.pending.load(Ordering::Acquire));

    tokio::time::advance(DEFAULT_UDP_INGRESS_PROBE_LEASE + Duration::from_millis(1)).await;
    assert!(
        !global.acknowledge_probe_lease(&first, expired_id, tokio::time::Instant::now()),
        "an empty read completed after expiry must not ACK stale credit"
    );
    let snapshot = global.snapshot();
    assert_eq!(snapshot.provisional_probe_count, 0);
    assert_eq!(snapshot.charged_bytes, 0);
    assert_eq!(snapshot.global_waiters, 1);
    assert_eq!(first.global_probe_id.load(Ordering::Acquire), 0);
    assert!(
        global.coordinator_signal.pending.load(Ordering::Acquire),
        "late exact-owner ACK must signal the newly released opportunity"
    );

    // Start the coordinator only after the late ACK. The next waiter must
    // advance from that release signal; no lease-expiry timer existed.
    let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
    let task = tokio::spawn(run_udp_ingress_coordinator(
        Arc::downgrade(&global),
        global.coordinator_signal.clone(),
        async move {
            _ = stop_rx.await;
        },
    ));
    tokio::task::yield_now().await;
    assert_ne!(second_id.load(Ordering::Acquire), 0);
    let snapshot = global.snapshot();
    assert_eq!(snapshot.provisional_probe_count, 1);
    assert_eq!(snapshot.charged_bytes, 10);
    assert_eq!(snapshot.global_waiters, 0);

    first.close();
    second.close();
    holder.close();
    _ = stop_tx.send(());
    task.await.expect("coordinator task");
    let snapshot = global.snapshot();
    assert_eq!(snapshot.provisional_probe_count, 0);
    assert_eq!(snapshot.charged_bytes, 0);
    assert_eq!(snapshot.global_waiters, 0);
}

#[tokio::test(start_paused = true)]
async fn late_owner_payload_cannot_consume_expired_lease_without_coordinator_tick() {
    let global = Arc::new(UdpIngressBudget::new(10));
    let holder = UdpIngressFlowControl::new(10, global.clone(), Arc::new(|_| {}));
    let retained = holder.try_copy_payload(&[0; 10]).expect("fill budget");
    let first_id = Arc::new(AtomicU64::new(0));
    let first_id_sink = first_id.clone();
    let first = UdpIngressFlowControl::new(
        10,
        global.clone(),
        Arc::new(move |probe_id| first_id_sink.store(probe_id, Ordering::Release)),
    );
    let second_id = Arc::new(AtomicU64::new(0));
    let second_id_sink = second_id.clone();
    let second = UdpIngressFlowControl::new(
        10,
        global.clone(),
        Arc::new(move |probe_id| second_id_sink.store(probe_id, Ordering::Release)),
    );
    assert!(first.try_copy_payload(&[0; 10]).is_none());
    assert!(second.try_copy_payload(&[0; 10]).is_none());
    drop(retained);

    let issued_at = tokio::time::Instant::now();
    assert_eq!(global.wake_fitting_batch(issued_at), 1);
    let expired_id = first_id.load(Ordering::Acquire);
    assert_ne!(expired_id, 0);
    assert!(global.acknowledge_probe_lease(&first, expired_id, issued_at));

    tokio::time::advance(GLOBAL_ACKED_PROBE_DELIVERY_GRACE + Duration::from_millis(1)).await;
    assert!(
        first.try_copy_payload(&[0; 10]).is_none(),
        "late owner must not consume credit after its bounded grace"
    );
    let snapshot = global.snapshot();
    assert_eq!(snapshot.provisional_probe_count, 0);
    assert_eq!(snapshot.charged_bytes, 0);
    assert_eq!(snapshot.global_waiters, 2);
    assert_eq!(first.global_probe_id.load(Ordering::Acquire), 0);

    assert_eq!(global.wake_fitting_batch(tokio::time::Instant::now()), 1);
    assert_ne!(second_id.load(Ordering::Acquire), 0);
    assert_eq!(first_id.load(Ordering::Acquire), expired_id);

    first.close();
    second.close();
    holder.close();
    let snapshot = global.snapshot();
    assert_eq!(snapshot.provisional_probe_count, 0);
    assert_eq!(snapshot.charged_bytes, 0);
    assert_eq!(snapshot.global_waiters, 0);
}

#[test]
fn configured_long_probe_lease_is_the_minimum_acked_delivery_grace() {
    let probe_lease = Duration::from_millis(500);
    let global = Arc::new(UdpIngressBudget::new_with_probe_lease(10, probe_lease));
    let holder = UdpIngressFlowControl::new(10, global.clone(), Arc::new(|_| {}));
    let retained = holder.try_copy_payload(&[0; 10]).expect("fill budget");
    let waiter = UdpIngressFlowControl::new(10, global.clone(), Arc::new(|_| {}));
    assert!(waiter.try_copy_payload(&[0; 10]).is_none());
    drop(retained);

    let now = tokio::time::Instant::now();
    assert_eq!(global.wake_fitting_batch(now), 1);
    let probe_id = waiter.global_probe_id.load(Ordering::Acquire);
    assert!(global.acknowledge_probe_lease(&waiter, probe_id, now));
    assert_eq!(
        global.wake_fitting_batch(now + probe_lease - Duration::from_millis(1)),
        0
    );
    assert_eq!(global.snapshot().charged_bytes, 10);
    assert_eq!(global.wake_fitting_batch(now + probe_lease), 0);
    assert_eq!(global.snapshot().charged_bytes, 0);

    waiter.close();
    holder.close();
}

#[tokio::test(start_paused = true)]
async fn coordinator_eventually_visits_500_quiet_waiters_at_bounded_rate() {
    const FLOW_COUNT: usize = 500;
    let global = Arc::new(UdpIngressBudget::new(50));
    let holder = UdpIngressFlowControl::new(50, global.clone(), Arc::new(|_| {}));
    let released = holder
        .try_copy_payload(&[0; 40])
        .expect("reserve released headroom");
    let retained = holder
        .try_copy_payload(&[0; 10])
        .expect("reserve retained half");
    let order = Arc::new(parking_lot::Mutex::new(Vec::with_capacity(FLOW_COUNT)));
    let mut flows = Vec::with_capacity(FLOW_COUNT);

    for index in 0..FLOW_COUNT {
        let order = order.clone();
        let flow = UdpIngressFlowControl::new(
            20,
            global.clone(),
            Arc::new(move |_| order.lock().push(index)),
        );
        assert!(flow.try_copy_payload(&[0; 10]).is_none());
        flows.push(flow);
    }
    assert_eq!(global.snapshot().global_waiters, FLOW_COUNT);

    let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
    let task = tokio::spawn(run_udp_ingress_coordinator(
        Arc::downgrade(&global),
        global.coordinator_signal.clone(),
        async move {
            _ = stop_rx.await;
        },
    ));

    drop(released);
    assert!(
        order.lock().is_empty(),
        "normal payload drop must not run callbacks"
    );
    tokio::task::yield_now().await;
    assert_eq!(order.lock().len(), GLOBAL_WAKE_BATCH);
    assert_eq!(global.snapshot().provisional_probe_count, GLOBAL_WAKE_BATCH);

    let Some(before_probe_expiry) =
        DEFAULT_UDP_INGRESS_PROBE_LEASE.checked_sub(Duration::from_millis(1))
    else {
        panic!("UDP probe lease must exceed one millisecond");
    };
    tokio::time::advance(before_probe_expiry).await;
    tokio::task::yield_now().await;
    assert_eq!(
        order.lock().len(),
        GLOBAL_WAKE_BATCH,
        "quiet callbacks must not accumulate beyond the engine-wide lease cap"
    );

    let turns = FLOW_COUNT.div_ceil(GLOBAL_WAKE_BATCH);
    for completed_turns in 1..turns {
        let before = order.lock().len();
        let advance = if completed_turns == 1 {
            Duration::from_millis(1)
        } else {
            DEFAULT_UDP_INGRESS_PROBE_LEASE
        };
        tokio::time::advance(advance).await;
        tokio::task::yield_now().await;
        let after = order.lock().len();
        assert!(
            after - before <= GLOBAL_WAKE_BATCH,
            "turn {completed_turns} resumed {} flows, above batch {GLOBAL_WAKE_BATCH}",
            after - before
        );
        assert!(global.snapshot().provisional_probe_count <= GLOBAL_WAKE_BATCH);
    }

    let observed = order.lock().clone();
    assert_eq!(observed.len(), FLOW_COUNT);
    assert_eq!(observed, (0..FLOW_COUNT).collect::<Vec<_>>());
    assert_eq!(global.snapshot().global_waiters, 0);
    assert_eq!(
        global.snapshot().resumed_global_bytes_full,
        FLOW_COUNT as u64
    );

    _ = stop_tx.send(());
    task.await.expect("coordinator task");
    for flow in flows {
        flow.close();
    }
    holder.close();
    drop(retained);
    assert_eq!(global.snapshot().retained_bytes, 0);
}

#[test]
fn coordinator_8192_waiters_are_fifo_constant_inspection_and_four_per_millisecond() {
    const FLOW_COUNT: usize = 8_192;
    let global = Arc::new(UdpIngressBudget::new(GLOBAL_WAKE_BATCH));
    let holder = UdpIngressFlowControl::new(GLOBAL_WAKE_BATCH, global.clone(), Arc::new(|_| {}));
    let retained = holder
        .try_copy_payload(&[0; GLOBAL_WAKE_BATCH])
        .expect("fill global budget");
    let observed = Arc::new(parking_lot::Mutex::new(Vec::with_capacity(FLOW_COUNT)));
    let mut flows = Vec::with_capacity(FLOW_COUNT);

    for index in 0..FLOW_COUNT {
        let observed = observed.clone();
        let flow = UdpIngressFlowControl::new(
            1,
            global.clone(),
            Arc::new(move |probe_id| observed.lock().push((index, probe_id))),
        );
        assert!(flow.try_copy_payload(&[0]).is_none());
        flows.push(flow);
    }
    drop(retained);

    let mut now = tokio::time::Instant::now();
    for turn in 0..FLOW_COUNT.div_ceil(GLOBAL_WAKE_BATCH) {
        let before_len = observed.lock().len();
        let before_inspections = global.snapshot().coordinator_waiter_inspections;
        assert_eq!(global.wake_fitting_batch(now), GLOBAL_WAKE_BATCH);
        let after_inspections = global.snapshot().coordinator_waiter_inspections;
        assert_eq!(
            after_inspections - before_inspections,
            GLOBAL_WAKE_BATCH as u64,
            "turn {turn} inspected more waiters than it could issue"
        );
        let issued = observed.lock()[before_len..].to_vec();
        assert_eq!(issued.len(), GLOBAL_WAKE_BATCH);
        for (expected, (index, probe_id)) in ((turn * GLOBAL_WAKE_BATCH)..).zip(issued) {
            assert_eq!(index, expected);
            assert!(global.acknowledge_probe_lease(&flows[index], probe_id, now));
            let delivered = flows[index]
                .try_copy_payload(&[0])
                .expect("ACKed owner consumes one-byte lease");
            drop(delivered);
        }
        assert_eq!(
            global.wake_fitting_batch(now),
            0,
            "immediate ACKs bypassed the coordinator cooldown"
        );
        now += GLOBAL_WAKE_RETRY;
    }

    assert_eq!(observed.lock().len(), FLOW_COUNT);
    let snapshot = global.snapshot();
    assert_eq!(snapshot.global_waiters, 0);
    assert_eq!(snapshot.provisional_probe_count, 0);
    assert_eq!(snapshot.charged_bytes, 0);
    assert_eq!(
        snapshot.coordinator_waiter_inspections, FLOW_COUNT as u64,
        "strict FIFO selection must inspect each waiter exactly once"
    );
    for flow in flows {
        flow.close();
    }
    holder.close();
}

#[test]
fn mixed_size_releases_preserve_bounded_partial_discovery() {
    const FLOW_COUNT: usize = 64;
    let global = Arc::new(UdpIngressBudget::new(100));
    let holder = UdpIngressFlowControl::new(100, global.clone(), Arc::new(|_| {}));
    let retained = holder.try_copy_payload(&[0; 90]).expect("retain occupancy");
    let observed = Arc::new(parking_lot::Mutex::new(Vec::new()));
    let mut flows = Vec::with_capacity(FLOW_COUNT);
    for index in 0..FLOW_COUNT {
        let observed = observed.clone();
        let flow = UdpIngressFlowControl::new(
            20,
            global.clone(),
            Arc::new(move |probe_id| observed.lock().push((index, probe_id))),
        );
        let blocked_size = if index % 2 == 0 { 20 } else { 1 };
        assert!(flow.try_copy_payload(&vec![0; blocked_size]).is_none());
        flows.push(flow);
    }

    let mut now = tokio::time::Instant::now();
    let mut large_hint_probed = [false; FLOW_COUNT / 2];
    // Far more than a full FIFO rotation. Small flows keep releasing real
    // capacity and immediately need another read. A discarded large
    // packet is only a size hint: its next packet can be a small QUIC ACK.
    for _ in 0..FLOW_COUNT * 8 {
        let before = global.snapshot().coordinator_waiter_inspections;
        global.wake_fitting_batch(now);
        assert!(
            global.snapshot().coordinator_waiter_inspections - before <= GLOBAL_SCAN_BATCH as u64
        );
        let issued = std::mem::take(&mut *observed.lock());
        for (index, probe_id) in issued {
            assert!(global.acknowledge_probe_lease(&flows[index], probe_id, now));
            let payload = flows[index]
                .try_copy_payload(&[0])
                .expect("the next small datagram fits the acknowledged probe");
            drop(payload);
            if index % 2 == 0 {
                large_hint_probed[index / 2] = true;
                flows[index].close();
            } else {
                assert!(flows[index].try_copy_payload(&[0]).is_none());
            }
        }
        if large_hint_probed.iter().all(|probed| *probed) {
            break;
        }
        now += GLOBAL_WAKE_RETRY;
    }

    for flow in &flows {
        flow.close();
    }
    holder.close();
    drop(retained);
    assert_eq!(global.snapshot().charged_bytes, 0);
    assert!(
        large_hint_probed.iter().all(|probed| *probed),
        "continuous fitting releases must not indefinitely restart the nonfit discovery pass; probed {} of {} large-hint flows",
        large_hint_probed.iter().filter(|probed| **probed).count(),
        large_hint_probed.len(),
    );
}

#[test]
fn exact_capacity_fitting_retries_do_not_starve_partial_discovery() {
    let global = Arc::new(UdpIngressBudget::new(100));
    let holder = UdpIngressFlowControl::new(100, global.clone(), Arc::new(|_| {}));
    let retained = holder.try_copy_payload(&[0; 90]).expect("retain occupancy");
    let observed = Arc::new(parking_lot::Mutex::new(Vec::new()));
    let large = {
        let observed = observed.clone();
        UdpIngressFlowControl::new(
            20,
            global.clone(),
            Arc::new(move |probe_id| observed.lock().push((0, probe_id))),
        )
    };
    let fitting = {
        let observed = observed.clone();
        UdpIngressFlowControl::new(
            10,
            global.clone(),
            Arc::new(move |probe_id| observed.lock().push((1, probe_id))),
        )
    };
    assert!(large.try_copy_payload(&[0; 20]).is_none());
    assert!(fitting.try_copy_payload(&[0; 10]).is_none());

    let mut now = tokio::time::Instant::now();
    let mut discovered_large_hint = false;
    for _ in 0..16 {
        let before = global.snapshot().coordinator_waiter_inspections;
        _ = global.wake_fitting_batch(now);
        assert!(
            global.snapshot().coordinator_waiter_inspections - before <= GLOBAL_SCAN_BATCH as u64
        );
        for (index, probe_id) in std::mem::take(&mut *observed.lock()) {
            if index == 0 {
                assert!(global.acknowledge_probe_lease(&large, probe_id, now));
                let payload = large
                    .try_copy_payload(&[0])
                    .expect("the next small packet consumes the discovery lease");
                drop(payload);
                discovered_large_hint = true;
            } else {
                assert!(global.acknowledge_probe_lease(&fitting, probe_id, now));
                let payload = fitting
                    .try_copy_payload(&[0; 10])
                    .expect("the fitting flow consumes all free capacity");
                assert_eq!(
                    global.next_coordinator_deadline(now),
                    None,
                    "owed discovery must not schedule turns while all capacity is retained"
                );
                drop(payload);
                assert!(fitting.try_copy_payload(&[0; 10]).is_none());
            }
        }
        if discovered_large_hint {
            break;
        }
        now += GLOBAL_WAKE_RETRY;
    }

    large.close();
    fitting.close();
    holder.close();
    drop(retained);
    assert_eq!(global.snapshot().charged_bytes, 0);
    assert!(
        discovered_large_hint,
        "a fitting flow repeatedly consuming the last free byte must not erase owed discovery"
    );
}

#[test]
fn exhausted_capacity_discovery_survives_fitter_expiry_and_oldest_cancellation() {
    let global = Arc::new(UdpIngressBudget::new(100));
    let holder = UdpIngressFlowControl::new(100, global.clone(), Arc::new(|_| {}));
    let retained = holder.try_copy_payload(&[0; 90]).expect("retain occupancy");
    let observed = Arc::new(parking_lot::Mutex::new(Vec::new()));
    let mut flows = Vec::new();
    for (index, size) in [20, 20, 10].into_iter().enumerate() {
        let observed = observed.clone();
        let flow = UdpIngressFlowControl::new(
            size,
            global.clone(),
            Arc::new(move |probe_id| observed.lock().push((index, probe_id))),
        );
        assert!(flow.try_copy_payload(&vec![0; size]).is_none());
        flows.push(flow);
    }

    let now = tokio::time::Instant::now();
    assert_eq!(global.wake_fitting_batch(now), 1);
    assert_eq!(
        observed.lock()[0].0,
        2,
        "the exact fit gets the first grant"
    );
    flows[0].close();
    assert_eq!(
        global.next_coordinator_deadline(now),
        Some(now + DEFAULT_UDP_INGRESS_PROBE_LEASE),
        "full capacity must wait for the existing lease, not a scan timer"
    );

    let expired_at = now + DEFAULT_UDP_INGRESS_PROBE_LEASE;
    assert_eq!(global.wake_fitting_batch(expired_at), 1);
    let (index, probe_id) = observed.lock()[1];
    assert_eq!(
        index, 1,
        "cancellation must preserve the next owed discovery"
    );
    assert!(global.acknowledge_probe_lease(&flows[index], probe_id, expired_at));
    let payload = flows[index]
        .try_copy_payload(&[0])
        .expect("smaller packet consumes the credit released by expiry");
    drop(payload);
    assert_eq!(global.wake_fitting_batch(expired_at), 0);
    for flow in flows {
        flow.close();
    }
    holder.close();
    drop(retained);
    assert_eq!(global.snapshot().charged_bytes, 0);
}

#[test]
fn partial_discovery_total_work_is_linear_across_released_small_packets() {
    for flow_count in [128, 256, 8_192] {
        assert_partial_discovery_total_work_is_linear(flow_count, true);
    }
}

#[test]
fn partial_discovery_total_work_is_linear_across_nonfitting_reparks() {
    for flow_count in [128, 256, 8_192] {
        assert_partial_discovery_total_work_is_linear(flow_count, false);
    }
}

#[tokio::test(start_paused = true)]
async fn fitting_retries_progress_during_256_nonfitting_discoveries() {
    assert_fitting_retries_progress_during_discovery(256).await;
}

#[tokio::test(start_paused = true)]
async fn fitting_retries_progress_during_8192_nonfitting_discoveries() {
    assert_fitting_retries_progress_during_discovery(8_192).await;
}

#[tokio::test(start_paused = true)]
async fn older_medium_fitter_precedes_recurring_tiny_fitter_during_128_discoveries() {
    assert_older_medium_fitter_progresses_during_discovery(128).await;
}

#[tokio::test(start_paused = true)]
async fn older_medium_fitter_precedes_recurring_tiny_fitter_during_8192_discoveries() {
    assert_older_medium_fitter_progresses_during_discovery(8_192).await;
}

async fn assert_older_medium_fitter_progresses_during_discovery(flow_count: usize) {
    let global = Arc::new(UdpIngressBudget::new(100));
    let holder = UdpIngressFlowControl::new(100, global.clone(), Arc::new(|_| {}));
    let retained = holder.try_copy_payload(&[0; 90]).expect("retain occupancy");
    let observed = Arc::new(parking_lot::Mutex::new(Vec::new()));
    let mut flows = Vec::with_capacity(flow_count + 2);
    for index in 0..flow_count {
        let observed = observed.clone();
        let flow = UdpIngressFlowControl::new(
            20,
            global.clone(),
            Arc::new(move |probe_id| observed.lock().push((index, probe_id))),
        );
        assert!(flow.try_copy_payload(&[0; 20]).is_none());
        flows.push(flow);
    }
    for _ in 0..flow_count.div_ceil(GLOBAL_SCAN_BATCH) + 1 {
        let now = tokio::time::Instant::now();
        _ = global.wake_fitting_batch(now);
        if !observed.lock().is_empty() {
            break;
        }
        tokio::time::advance(GLOBAL_WAKE_RETRY).await;
    }
    let (index, probe_id) = observed.lock().remove(0);
    assert_eq!(index, 0);
    assert!(global.acknowledge_probe_lease(&flows[index], probe_id, tokio::time::Instant::now()));
    assert!(flows[index].try_copy_payload(&[0; 20]).is_none());

    // Both fitting flows arrive after the finite discovery frontier. The
    // older medium packet fits the ten bytes refunded by the first lease;
    // a newer one-byte retry must not repeatedly take those opportunities.
    for (index, size) in [(flow_count, 10), (flow_count + 1, 1)] {
        let observed = observed.clone();
        let flow = UdpIngressFlowControl::new(
            20,
            global.clone(),
            Arc::new(move |probe_id| observed.lock().push((index, probe_id))),
        );
        assert!(flow.try_copy_payload(&vec![0; size]).is_none());
        flows.push(flow);
    }
    let mut medium_served = false;
    let mut tiny_grants = 0;
    for _ in 0..8 {
        let now = tokio::time::Instant::now();
        let deadline = global
            .next_coordinator_deadline(now)
            .expect("lease or paced retry");
        tokio::time::advance(deadline.saturating_duration_since(now)).await;
        let now = tokio::time::Instant::now();
        let before = global.snapshot().coordinator_waiter_inspections;
        _ = global.wake_fitting_batch(now);
        assert!(
            global.snapshot().coordinator_waiter_inspections - before <= GLOBAL_SCAN_BATCH as u64
        );
        for (index, probe_id) in std::mem::take(&mut *observed.lock()) {
            assert!(global.acknowledge_probe_lease(&flows[index], probe_id, now));
            if index == flow_count {
                drop(
                    flows[index]
                        .try_copy_payload(&[0; 10])
                        .expect("older medium fits"),
                );
                medium_served = true;
            } else if index == flow_count + 1 {
                drop(
                    flows[index]
                        .try_copy_payload(&[0])
                        .expect("tiny packet fits"),
                );
                assert!(flows[index].try_copy_payload(&[0]).is_none());
                tiny_grants += 1;
                assert!(
                    tiny_grants <= 1,
                    "{flow_count} stale hints let recurring tiny traffic starve the older medium fitter"
                );
            } else {
                assert!(flows[index].try_copy_payload(&[0; 20]).is_none());
            }
            assert!(global.snapshot().charged_bytes <= 100);
        }
        if medium_served {
            break;
        }
    }
    assert!(
        medium_served,
        "older fitting traffic must not wait for the cohort to end"
    );
    assert_eq!(
        tiny_grants, 0,
        "the oldest currently fitting waiter receives the opportunity"
    );
    assert!(
        global.snapshot().coordinator_waiter_inspections <= (flow_count + GLOBAL_SCAN_BATCH) as u64
    );
    for flow in flows {
        flow.close();
    }
    holder.close();
    drop(retained);
    assert_eq!(global.snapshot().charged_bytes, 0);
    assert!(global.coordinator.lock().fitting_waiters.is_empty());
}

#[tokio::test(start_paused = true)]
async fn oldest_fitting_index_survives_mixed_waiter_lifecycles() {
    const FLOW_COUNT: usize = 128;
    let global = Arc::new(UdpIngressBudget::new(100));
    let holder = UdpIngressFlowControl::new(100, global.clone(), Arc::new(|_| {}));
    let retained = holder.try_copy_payload(&[0; 90]).expect("retain occupancy");
    let observed = Arc::new(parking_lot::Mutex::new(Vec::new()));
    let make_flow = |index, size| {
        let observed = observed.clone();
        let flow = UdpIngressFlowControl::new(
            100,
            global.clone(),
            Arc::new(move |probe_id| observed.lock().push((index, probe_id))),
        );
        assert!(flow.try_copy_payload(&vec![0; size]).is_none());
        flow
    };
    let mut sizes: Vec<_> = (0..FLOW_COUNT).map(|index| 11 + index * 37 % 90).collect();
    let mut flows: Vec<_> = sizes
        .iter()
        .enumerate()
        .map(|(index, &size)| make_flow(index, size))
        .collect();

    // Exercise deletion through the coordinator's real cancellation path
    // while the indexed node has two children, then register its replacement.
    let sequence = {
        let coordinator = global.coordinator.lock();
        let root = coordinator
            .fitting_waiters
            .root
            .as_ref()
            .expect("populated index");
        assert!(root.left.is_some() && root.right.is_some());
        root.sequence
    };
    let index = flows
        .iter()
        .position(|flow| flow.global_waiter_sequence.load(Ordering::Acquire) == sequence)
        .expect("root's live waiter");
    flows[index].close();
    flows[index] = make_flow(index, sizes[index]);
    assert_fitting_index_matches_waiters(&global);

    for turn in 0..512 {
        let index = (turn * 73 + 19) % FLOW_COUNT;
        if turn % 4 == 0 {
            flows[index].close();
            sizes[index] = 11 + (turn * 43) % 90;
            flows[index] = make_flow(index, sizes[index]);
        } else if flows[index].state.load(Ordering::Acquire) == INGRESS_OPEN {
            // A callback deliberately left unacknowledged below can expire
            // before the next read arrives and re-registers a fresh waiter.
            assert!(
                flows[index]
                    .try_copy_payload(&vec![0; sizes[index]])
                    .is_none()
            );
        }
        let now = tokio::time::Instant::now();
        let deadline = global
            .next_coordinator_deadline(now)
            .unwrap_or(now + GLOBAL_WAKE_RETRY);
        tokio::time::advance(deadline.saturating_duration_since(now)).await;
        let now = tokio::time::Instant::now();
        let before = global.snapshot().coordinator_waiter_inspections;
        _ = global.wake_fitting_batch(now);
        assert!(
            global.snapshot().coordinator_waiter_inspections - before <= GLOBAL_SCAN_BATCH as u64
        );
        for (index, probe_id) in std::mem::take(&mut *observed.lock()) {
            if index % 3 == 0 {
                continue;
            }
            assert!(global.acknowledge_probe_lease(&flows[index], probe_id, now));
            if index % 3 == 2 {
                // An empty completion consumes/refunds its exact lease;
                // the later nonfit re-registers without an active lease.
                drop(
                    flows[index]
                        .try_copy_payload(&[])
                        .expect("empty ACKed delivery"),
                );
            }
            // Otherwise this insufficient delivery re-parks with a lease,
            // and expiry must restore its eligibility in the derived index.
            assert!(
                flows[index]
                    .try_copy_payload(&vec![0; sizes[index]])
                    .is_none()
            );
        }
        assert_fitting_index_matches_waiters(&global);
        assert!(global.snapshot().charged_bytes <= 100);
    }

    let oldest = {
        let coordinator = global.coordinator.lock();
        coordinator
            .waiters
            .iter()
            .find_map(|(_, candidate)| {
                let flow = candidate.upgrade()?;
                (flow.global_probe_id.load(Ordering::Acquire) == 0).then_some(flow)
            })
            .expect("an unleased waiter remains after churn")
    };
    let oldest_index = flows
        .iter()
        .position(|flow| Arc::ptr_eq(flow, &oldest))
        .expect("oldest flow slot");
    for flow in &flows {
        if !Arc::ptr_eq(flow, &oldest) {
            flow.close();
        }
    }
    drop(retained);
    for _ in 0..GLOBAL_SCAN_BATCH {
        tokio::time::advance(GLOBAL_WAKE_RETRY).await;
        _ = global.wake_fitting_batch(tokio::time::Instant::now());
        if !observed.lock().is_empty() {
            break;
        }
    }
    let callbacks = std::mem::take(&mut *observed.lock());
    assert_eq!(
        callbacks.len(),
        1,
        "only the oldest surviving waiter receives demand"
    );
    let (index, probe_id) = callbacks[0];
    assert_eq!(index, oldest_index);
    assert!(global.acknowledge_probe_lease(&oldest, probe_id, tokio::time::Instant::now()));
    drop(
        oldest
            .try_copy_payload(&vec![0; sizes[index]])
            .expect("oldest waiter consumes refunded capacity"),
    );
    oldest.close();
    holder.close();
    assert_fitting_index_matches_waiters(&global);
    assert_eq!(global.snapshot().charged_bytes, 0);
    assert!(global.coordinator.lock().fitting_waiters.is_empty());
    assert_eq!(
        global.next_coordinator_deadline(tokio::time::Instant::now()),
        None
    );
}

fn assert_fitting_index_matches_waiters(global: &UdpIngressBudget) {
    fn visit(node: Option<&UdpIngressFittingNode>, entries: &mut Vec<(u64, usize)>) -> (u8, usize) {
        let Some(node) = node else {
            return (0, usize::MAX);
        };
        let (left_height, left_minimum) = visit(node.left.as_deref(), entries);
        entries.push((node.sequence, node.needed_bytes));
        let (right_height, right_minimum) = visit(node.right.as_deref(), entries);
        assert!(
            left_height.abs_diff(right_height) <= 1,
            "index updates retain logarithmic depth"
        );
        let height = 1 + left_height.max(right_height);
        let minimum = node.needed_bytes.min(left_minimum).min(right_minimum);
        assert_eq!(node.height, height);
        assert_eq!(node.minimum_bytes, minimum);
        (height, minimum)
    }
    let coordinator = global.coordinator.lock();
    let expected: Vec<_> = coordinator
        .waiters
        .iter()
        .filter_map(|(&key, candidate)| {
            let flow = candidate.upgrade()?;
            (flow.global_probe_id.load(Ordering::Acquire) == 0).then_some(key)
        })
        .collect();
    let mut entries = Vec::new();
    _ = visit(coordinator.fitting_waiters.root.as_deref(), &mut entries);
    assert_eq!(
        entries, expected,
        "derived index agrees with every live unleased waiter"
    );
    for available in 0..=100 {
        assert_eq!(
            coordinator.fitting_waiters.oldest_fitting(available),
            expected
                .iter()
                .copied()
                .find(|(_, needed)| *needed <= available),
            "oldest-fitting lookup agrees with the FIFO oracle at capacity {available}"
        );
    }
}

async fn assert_fitting_retries_progress_during_discovery(flow_count: usize) {
    let global = Arc::new(UdpIngressBudget::new(100));
    let holder = UdpIngressFlowControl::new(100, global.clone(), Arc::new(|_| {}));
    let retained = holder.try_copy_payload(&[0; 90]).expect("retain occupancy");
    let observed = Arc::new(parking_lot::Mutex::new(Vec::new()));
    let mut flows = Vec::with_capacity(flow_count + 1);
    for index in 0..=flow_count {
        let observed = observed.clone();
        let flow = UdpIngressFlowControl::new(
            20,
            global.clone(),
            Arc::new(move |probe_id| observed.lock().push((index, probe_id))),
        );
        let size = if index == flow_count { 10 } else { 20 };
        assert!(flow.try_copy_payload(&vec![0; size]).is_none());
        flows.push(flow);
    }

    let mut discovered = 0;
    let mut fitting_grants = 0;
    let mut discovery_since_fitting = 0;
    for _ in 0..flow_count * 4 {
        let now = tokio::time::Instant::now();
        let before = global.snapshot().coordinator_waiter_inspections;
        _ = global.wake_fitting_batch(now);
        assert!(
            global.snapshot().coordinator_waiter_inspections - before <= GLOBAL_SCAN_BATCH as u64
        );
        for (index, probe_id) in std::mem::take(&mut *observed.lock()) {
            assert!(global.acknowledge_probe_lease(&flows[index], probe_id, now));
            if index == flow_count {
                let payload = flows[index]
                    .try_copy_payload(&[0; 10])
                    .expect("the fitting retry consumes its reserved capacity");
                drop(payload);
                assert!(flows[index].try_copy_payload(&[0; 10]).is_none());
                fitting_grants += 1;
                discovery_since_fitting = 0;
            } else {
                assert_eq!(index, discovered, "discovery retains FIFO opportunity");
                assert!(flows[index].try_copy_payload(&[0; 20]).is_none());
                discovered += 1;
                discovery_since_fitting += 1;
                assert!(
                    discovery_since_fitting <= 1,
                    "{flow_count} nonfitting flows deferred a fitting retry behind multiple discovery leases"
                );
            }
            assert!(global.snapshot().charged_bytes <= 100);
        }
        if discovered == flow_count {
            break;
        }
        let deadline = global
            .next_coordinator_deadline(now)
            .expect("unfinished fitting and discovery work remains scheduled");
        tokio::time::advance(deadline.saturating_duration_since(now)).await;
    }
    assert_eq!(discovered, flow_count);
    assert_eq!(fitting_grants, flow_count);
    let inspections = global.snapshot().coordinator_waiter_inspections;
    assert!(
        inspections <= (flow_count * 3 + 1) as u64,
        "{flow_count} flows required {inspections} inspections; fitting progress must not restart the discovery cohort"
    );
    eprintln!(
        "{flow_count} nonfitting discoveries with {fitting_grants} fitting grants: {inspections} inspections"
    );
    for flow in flows {
        flow.close();
    }
    holder.close();
    drop(retained);
    assert_eq!(global.snapshot().charged_bytes, 0);
    assert!(global.coordinator.lock().fitting_waiters.is_empty());
    assert_eq!(
        global.next_coordinator_deadline(tokio::time::Instant::now()),
        None
    );
}

fn assert_partial_discovery_total_work_is_linear(flow_count: usize, small_next_packet: bool) {
    let global = Arc::new(UdpIngressBudget::new(100));
    let holder = UdpIngressFlowControl::new(100, global.clone(), Arc::new(|_| {}));
    let retained = holder.try_copy_payload(&[0; 90]).expect("retain occupancy");
    let observed = Arc::new(parking_lot::Mutex::new(Vec::new()));
    let mut flows = Vec::with_capacity(flow_count);
    for index in 0..flow_count {
        let observed = observed.clone();
        let flow = UdpIngressFlowControl::new(
            20,
            global.clone(),
            Arc::new(move |probe_id| observed.lock().push((index, probe_id))),
        );
        assert!(flow.try_copy_payload(&[0; 20]).is_none());
        flows.push(flow);
    }

    let mut now = tokio::time::Instant::now();
    let mut served = 0;
    for _ in 0..flow_count * flow_count {
        let before = global.snapshot().coordinator_waiter_inspections;
        _ = global.wake_fitting_batch(now);
        assert!(
            global.snapshot().coordinator_waiter_inspections - before <= GLOBAL_SCAN_BATCH as u64
        );
        for (index, probe_id) in std::mem::take(&mut *observed.lock()) {
            assert_eq!(
                index, served,
                "partial discovery preserves FIFO opportunity"
            );
            assert!(global.acknowledge_probe_lease(&flows[index], probe_id, now));
            if small_next_packet {
                let payload = flows[index]
                    .try_copy_payload(&[0])
                    .expect("the next small packet fits the partial lease");
                flows[index].close();
                drop(payload);
            } else {
                assert!(flows[index].try_copy_payload(&[0; 20]).is_none());
            }
            served += 1;
        }
        if served == flow_count {
            break;
        }
        now += if small_next_packet {
            GLOBAL_WAKE_RETRY
        } else {
            GLOBAL_ACKED_PROBE_DELIVERY_GRACE
        };
    }
    let inspections = global.snapshot().coordinator_waiter_inspections;
    for flow in flows {
        flow.close();
    }
    holder.close();
    drop(retained);
    assert_eq!(global.snapshot().charged_bytes, 0);
    assert_eq!(served, flow_count);
    eprintln!(
        "{flow_count} flows, small_next_packet={small_next_packet}: {inspections} inspections"
    );
    assert!(
        inspections <= (flow_count * 2) as u64,
        "{flow_count} flows required {inspections} waiter inspections; one exact-fit pass plus one discovery traversal must suffice"
    );
}

#[test]
fn bounded_rotation_reaches_small_waiter_behind_nonfitting_oldest() {
    let global = Arc::new(UdpIngressBudget::new(2));
    let holder = UdpIngressFlowControl::new(2, global.clone(), Arc::new(|_| {}));
    let released = holder
        .try_copy_payload(&[0])
        .expect("reserve released byte");
    let retained = holder
        .try_copy_payload(&[0])
        .expect("reserve retained byte");
    let order = Arc::new(parking_lot::Mutex::new(Vec::new()));
    let large_order = order.clone();
    let large = UdpIngressFlowControl::new(
        2,
        global.clone(),
        Arc::new(move |_| large_order.lock().push("large")),
    );
    let small_order = order.clone();
    let small = UdpIngressFlowControl::new(
        1,
        global.clone(),
        Arc::new(move |_| small_order.lock().push("small")),
    );
    assert!(large.try_copy_payload(&[0; 2]).is_none());
    assert!(small.try_copy_payload(&[0]).is_none());
    drop(released);

    let before = global.snapshot().coordinator_waiter_inspections;
    assert_eq!(global.wake_fitting_batch(tokio::time::Instant::now()), 1);
    assert_eq!(&*order.lock(), &["small"]);
    assert_eq!(
        global.snapshot().coordinator_waiter_inspections - before,
        2,
        "one bounded turn must rotate the nonfit head then reach the fitting waiter"
    );

    large.close();
    small.close();
    holder.close();
    drop(retained);
}

#[test]
fn all_nonfitting_8192_waiters_get_one_bounded_discovery_after_full_pass() {
    const FLOW_COUNT: usize = 8_192;
    let global = Arc::new(UdpIngressBudget::new(100));
    let holder = UdpIngressFlowControl::new(100, global.clone(), Arc::new(|_| {}));
    let retained = holder.try_copy_payload(&[0; 90]).expect("retain occupancy");
    let observed = Arc::new(parking_lot::Mutex::new(Vec::new()));
    let mut flows = Vec::with_capacity(FLOW_COUNT);
    for index in 0..FLOW_COUNT {
        let observed = observed.clone();
        let flow = UdpIngressFlowControl::new(
            20,
            global.clone(),
            Arc::new(move |probe_id| observed.lock().push((index, probe_id))),
        );
        assert!(flow.try_copy_payload(&[0; 20]).is_none());
        flows.push(flow);
    }

    let mut now = tokio::time::Instant::now();
    let turns = FLOW_COUNT.div_ceil(GLOBAL_SCAN_BATCH);
    for turn in 0..turns {
        let before = global.snapshot().coordinator_waiter_inspections;
        assert_eq!(
            global.wake_fitting_batch(now),
            usize::from(turn + 1 == turns),
            "discovery must wait for the complete no-fit pass"
        );
        assert!(
            global.snapshot().coordinator_waiter_inspections - before <= GLOBAL_SCAN_BATCH as u64
        );
        now += GLOBAL_WAKE_RETRY;
    }
    let inspections = global.snapshot().coordinator_waiter_inspections;
    assert_eq!(inspections, FLOW_COUNT as u64);
    assert_eq!(observed.lock().len(), 1);
    assert_eq!(observed.lock()[0].0, 0, "oldest nonfit gets discovery");
    assert_ne!(observed.lock()[0].1, 0);
    assert_eq!(global.snapshot().global_waiters, FLOW_COUNT - 1);
    assert_eq!(global.snapshot().provisional_probe_count, 1);
    assert_eq!(global.snapshot().provisional_probe_bytes, 10);
    assert_eq!(global.snapshot().charged_bytes, 100);
    assert_eq!(global.wake_fitting_batch(now), 0);
    assert_eq!(
        global.snapshot().coordinator_waiter_inspections,
        inspections
    );
    assert_eq!(
        global.next_coordinator_deadline(now),
        Some(now - GLOBAL_WAKE_RETRY + DEFAULT_UDP_INGRESS_PROBE_LEASE)
    );

    for flow in flows {
        flow.close();
    }
    holder.close();
    drop(retained);
    assert_eq!(global.snapshot().charged_bytes, 0);
}

#[tokio::test(start_paused = true)]
async fn vanished_discovery_sample_continues_with_bounded_fifo_cursor() {
    const FLOW_COUNT: usize = GLOBAL_SCAN_BATCH * 3;
    let global = Arc::new(UdpIngressBudget::new(100));
    let holder = UdpIngressFlowControl::new(100, global.clone(), Arc::new(|_| {}));
    let retained = holder.try_copy_payload(&[0; 90]).expect("retain occupancy");
    let observed = Arc::new(parking_lot::Mutex::new(Vec::new()));
    let mut flows = Vec::with_capacity(FLOW_COUNT);
    for index in 0..FLOW_COUNT {
        let observed = observed.clone();
        let flow = UdpIngressFlowControl::new(
            20,
            global.clone(),
            Arc::new(move |probe_id| observed.lock().push((index, probe_id))),
        );
        assert!(flow.try_copy_payload(&[0; 20]).is_none());
        flows.push(flow);
    }

    let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
    let task = tokio::spawn(run_udp_ingress_coordinator(
        Arc::downgrade(&global),
        global.coordinator_signal.clone(),
        async move {
            _ = stop_rx.await;
        },
    ));
    tokio::task::yield_now().await;
    assert_eq!(
        global.snapshot().coordinator_waiter_inspections,
        GLOBAL_SCAN_BATCH as u64
    );
    assert!(observed.lock().is_empty());

    // The first turn sampled these oldest four flows. Remove every sample
    // while the remaining two turns of the original pass are pending.
    for flow in flows.iter().take(GLOBAL_WAKE_BATCH) {
        flow.close();
    }
    assert_eq!(
        global.snapshot().global_waiters,
        FLOW_COUNT - GLOBAL_WAKE_BATCH
    );

    let remaining_turns = (FLOW_COUNT - GLOBAL_SCAN_BATCH).div_ceil(GLOBAL_SCAN_BATCH) + 1;
    for _ in 0..remaining_turns {
        let before = global.snapshot().coordinator_waiter_inspections;
        tokio::time::advance(GLOBAL_WAKE_RETRY).await;
        tokio::task::yield_now().await;
        assert!(
            global.snapshot().coordinator_waiter_inspections - before <= GLOBAL_SCAN_BATCH as u64,
            "candidate replenishment exceeded the bounded turn"
        );
    }

    {
        let observed = observed.lock();
        assert_eq!(observed.len(), 1);
        assert_eq!(observed[0].0, GLOBAL_WAKE_BATCH);
        assert_ne!(observed[0].1, 0);
    }
    assert!(
        global.snapshot().coordinator_waiter_inspections <= (FLOW_COUNT + 1) as u64,
        "the completed pass must continue at the next live FIFO node without rescanning"
    );
    assert_eq!(global.snapshot().provisional_probe_count, 1);

    for flow in &flows {
        flow.close();
    }
    holder.close();
    drop(retained);
    _ = stop_tx.send(());
    task.await.expect("coordinator task");
    let snapshot = global.snapshot();
    assert_eq!(snapshot.provisional_probe_count, 0);
    assert_eq!(snapshot.charged_bytes, 0);
    assert_eq!(snapshot.global_waiters, 0);
}

#[test]
fn deadline_capacity_release_preserves_in_progress_discovery() {
    const FLOW_COUNT: usize = GLOBAL_SCAN_BATCH * 2;
    let global = Arc::new(UdpIngressBudget::new(100));
    let holder = UdpIngressFlowControl::new(100, global.clone(), Arc::new(|_| {}));
    let released = holder
        .try_copy_payload(&[0])
        .expect("reserve release opportunity");
    let retained = holder.try_copy_payload(&[0; 89]).expect("retain occupancy");
    let observed = Arc::new(parking_lot::Mutex::new(Vec::new()));
    let mut flows = Vec::with_capacity(FLOW_COUNT);
    for index in 0..FLOW_COUNT {
        let observed = observed.clone();
        let flow = UdpIngressFlowControl::new(
            20,
            global.clone(),
            Arc::new(move |probe_id| observed.lock().push((index, probe_id))),
        );
        assert!(flow.try_copy_payload(&[0; 20]).is_none());
        flows.push(flow);
    }

    let mut now = tokio::time::Instant::now();
    assert_eq!(global.wake_fitting_batch(now), 0);
    assert_eq!(
        global.snapshot().coordinator_waiter_inspections,
        GLOBAL_SCAN_BATCH as u64
    );

    // A real release lands after selection but before deadline
    // calculation. Preserve the original finite pass and its oldest
    // discovery candidate instead of starting over at each release.
    drop(released);
    assert_eq!(
        global.next_coordinator_deadline(now),
        Some(now + GLOBAL_WAKE_RETRY)
    );
    for _ in 0..(FLOW_COUNT - GLOBAL_SCAN_BATCH).div_ceil(GLOBAL_SCAN_BATCH) {
        now += GLOBAL_WAKE_RETRY;
        _ = global.wake_fitting_batch(now);
    }

    let observed = observed.lock();
    assert_eq!(observed.len(), 1);
    assert_eq!(observed[0].0, 0);
    assert_ne!(observed[0].1, 0);
    drop(observed);
    assert_eq!(
        global.snapshot().coordinator_waiter_inspections,
        FLOW_COUNT as u64,
        "capacity release must not restart an in-progress bounded pass"
    );

    for flow in &flows {
        flow.close();
    }
    holder.close();
    drop(retained);
    let snapshot = global.snapshot();
    assert_eq!(snapshot.provisional_probe_count, 0);
    assert_eq!(snapshot.charged_bytes, 0);
    assert_eq!(snapshot.global_waiters, 0);
}

#[test]
fn newcomer_registrations_do_not_restart_a_bounded_nonfit_pass() {
    const INITIAL_WAITERS: usize = GLOBAL_SCAN_BATCH * 3;
    let global = Arc::new(UdpIngressBudget::new(100));
    let holder = UdpIngressFlowControl::new(100, global.clone(), Arc::new(|_| {}));
    let retained = holder.try_copy_payload(&[0; 90]).expect("retain occupancy");
    let observed = Arc::new(parking_lot::Mutex::new(Vec::new()));
    let mut flows = Vec::with_capacity(INITIAL_WAITERS + 2);
    for index in 0..INITIAL_WAITERS {
        let observed = observed.clone();
        let flow = UdpIngressFlowControl::new(
            20,
            global.clone(),
            Arc::new(move |_| observed.lock().push(index)),
        );
        assert!(flow.try_copy_payload(&[0; 20]).is_none());
        flows.push(flow);
    }

    let mut now = tokio::time::Instant::now();
    assert_eq!(global.wake_fitting_batch(now), 0);
    assert_eq!(
        global.snapshot().coordinator_waiter_inspections,
        GLOBAL_SCAN_BATCH as u64
    );

    for newcomer_index in INITIAL_WAITERS..INITIAL_WAITERS + 2 {
        let observed = observed.clone();
        let flow = UdpIngressFlowControl::new(
            20,
            global.clone(),
            Arc::new(move |_| observed.lock().push(newcomer_index)),
        );
        assert!(flow.try_copy_payload(&[0; 20]).is_none());
        flows.push(flow);
        now += GLOBAL_WAKE_RETRY;
        assert_eq!(
            global.wake_fitting_batch(now),
            usize::from(newcomer_index + 1 == INITIAL_WAITERS + 2),
            "tail arrivals must not reset the finite pass"
        );
    }

    assert_eq!(
        global.snapshot().coordinator_waiter_inspections,
        INITIAL_WAITERS as u64,
        "the pass must finish its original bounded inspection budget"
    );
    assert_eq!(&*observed.lock(), &[0], "oldest nonfit gets discovery");
    assert_eq!(global.snapshot().provisional_probe_bytes, 10);

    for flow in flows {
        flow.close();
    }
    holder.close();
    drop(retained);
    assert_eq!(global.snapshot().charged_bytes, 0);
}

#[tokio::test(start_paused = true)]
async fn acknowledged_probe_keeps_credit_until_bounded_delivery_grace() {
    const FLOW_COUNT: usize = GLOBAL_WAKE_BATCH * 2;
    let global = Arc::new(UdpIngressBudget::new(GLOBAL_WAKE_BATCH));
    let holder = UdpIngressFlowControl::new(GLOBAL_WAKE_BATCH, global.clone(), Arc::new(|_| {}));
    let retained = holder
        .try_copy_payload(&[0; GLOBAL_WAKE_BATCH])
        .expect("fill budget");
    let callbacks = Arc::new(AtomicUsize::new(0));
    let mut flows = Vec::with_capacity(FLOW_COUNT);
    for _ in 0..FLOW_COUNT {
        let callbacks = callbacks.clone();
        let flow = UdpIngressFlowControl::new(
            1,
            global.clone(),
            Arc::new(move |_| {
                callbacks.fetch_add(1, Ordering::Relaxed);
            }),
        );
        assert!(flow.try_copy_payload(&[0]).is_none());
        flows.push(flow);
    }
    drop(retained);

    let now = tokio::time::Instant::now();
    assert_eq!(global.wake_fitting_batch(now), GLOBAL_WAKE_BATCH);
    assert_eq!(callbacks.load(Ordering::Relaxed), GLOBAL_WAKE_BATCH);
    // ACK reads Tokio's clock internally. Keep it on the same paused
    // timeline as lease issuance and the explicit expiry checks below.
    for flow in &flows {
        flow.acknowledge_probe(flow.global_probe_id.load(Ordering::Acquire));
    }
    assert_eq!(global.snapshot().provisional_probe_count, GLOBAL_WAKE_BATCH);
    assert_eq!(global.snapshot().charged_bytes, GLOBAL_WAKE_BATCH);
    assert_eq!(global.wake_fitting_batch(now), 0);
    assert_eq!(global.wake_fitting_batch(now + GLOBAL_WAKE_RETRY), 0);
    assert_eq!(callbacks.load(Ordering::Relaxed), GLOBAL_WAKE_BATCH);
    assert_eq!(
        global
            .wake_fitting_batch(now + GLOBAL_ACKED_PROBE_DELIVERY_GRACE + Duration::from_millis(1)),
        GLOBAL_WAKE_BATCH
    );
    assert_eq!(callbacks.load(Ordering::Relaxed), FLOW_COUNT);
    assert_eq!(global.snapshot().provisional_probe_count, GLOBAL_WAKE_BATCH);
    assert_eq!(global.snapshot().charged_bytes, GLOBAL_WAKE_BATCH);

    for flow in flows {
        flow.close();
    }
    holder.close();
    assert_eq!(global.snapshot().provisional_probe_count, 0);
    assert_eq!(global.snapshot().charged_bytes, 0);
}

#[test]
#[expect(
    clippy::print_stdout,
    reason = "emits telemetry for the Swift contract test"
)]
fn overload_telemetry_is_power_of_two_sampled() {
    let sampled: Vec<_> = (1..=17).filter(|total| telemetry_sample(*total)).collect();
    assert_eq!(sampled, [1, 2, 4, 8, 16]);
    assert!(!telemetry_sample(0));
    assert!(telemetry_sample(1_u64 << 63));
    let capture = crate::tproxy::engine::tests::common::Capture::default();
    capture.record(|| {
        let budget = UdpIngressBudget::new(2);
        for (reason, state) in [
            (UdpIngressDropReason::Count, INGRESS_PAUSED_COUNT),
            (UdpIngressDropReason::FlowBytes, INGRESS_PAUSED_FLOW_BYTES),
            (
                UdpIngressDropReason::GlobalBytes,
                INGRESS_PAUSED_GLOBAL_BYTES,
            ),
        ] {
            budget.record_drop(41, reason);
            budget.record_recovery(41, state);
        }
    });
    let events = capture.0.lock();
    // The first drop and resumption of each pressure are always sampled.
    let sampled: Vec<_> = events
        .iter()
        .map(|event| {
            let kind = if event.get("cumulative_drops").is_some_and(|n| n == "1") {
                "drop"
            } else if event
                .get("cumulative_resumptions")
                .is_some_and(|n| n == "1")
            {
                "resumption"
            } else {
                "unexpected"
            };
            (event["flow_id"].as_str(), event["pressure"].as_str(), kind)
        })
        .collect();
    assert_eq!(
        sampled,
        [
            ("41", r#""channel_count""#, "drop"),
            ("41", r#""channel_count""#, "resumption"),
            ("41", r#""flow_bytes""#, "drop"),
            ("41", r#""flow_bytes""#, "resumption"),
            ("41", r#""global_bytes""#, "drop"),
            ("41", r#""global_bytes""#, "resumption"),
        ],
    );
    for event in events.iter() {
        println!("RAMA_PRESSURE_TELEMETRY {}", event["message"]);
    }
}
