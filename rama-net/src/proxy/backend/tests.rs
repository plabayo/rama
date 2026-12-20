use super::*;

fn member(id: u64) -> Backend<u16> {
    Backend {
        id: BackendId {
            backend: id,
            incarnation: 1,
        },
        target: 80,
        capabilities: vec![TransportProtocol::Tcp, TransportProtocol::Udp],
    }
}

#[tokio::test(start_paused = true)]
async fn rollout() {
    let p = BackendPool::new(
        NonZeroUsize::MIN,
        ProbePolicy {
            timeout: Duration::from_secs(1),
            successes: NonZeroUsize::new(2).unwrap(),
            failures: NonZeroUsize::MIN,
        },
    );
    let a = member(1);
    let b = member(2);
    let tcp = TransportProtocol::Tcp;
    assert!(p.reconcile(1, vec![a.clone()]));
    assert!(p.select(tcp).is_none());
    for ready in [false, true] {
        assert_eq!(p.probe(a.id, tcp, |_| async { true }).await, Some(ready));
    }
    let flow = p.select(tcp).unwrap();
    assert!(p.reconcile(2, vec![a.clone(), b.clone()]));
    assert_eq!(
        p.probe(b.id, tcp, |_| std::future::pending()).await,
        Some(false)
    );
    assert_eq!(p.select(tcp).unwrap().id, a.id);
    assert!(p.reconcile(3, vec![a.clone()]));
    assert!(!p.reconcile(2, vec![]));
    assert!(p.reconcile(4, vec![a.clone(), b.clone()]));
    for _ in 0..2 {
        p.probe(b.id, tcp, |_| async { true }).await;
    }
    let late = p
        .probe(a.id, tcp, |_| async {
            p.drain(a.id);
            true
        })
        .await;
    assert_eq!(late, None);
    let d = p.drain(a.id).unwrap();
    d.wait(Duration::from_secs(2)).await.unwrap_err();
    assert_eq!(p.select(tcp).unwrap().id, b.id);
    assert!(p.select(TransportProtocol::Udp).is_none());
    d.force();
    flow.forced().await;
    drop(flow);
    d.wait(Duration::ZERO).await.unwrap();
    assert!(p.reconcile(5, vec![b.clone()]));
    assert_eq!(p.active(b.id), Some(0));
    let task = tokio::spawn({
        let guard = p.select(tcp).unwrap();
        async move { guard.forced().await }
    });
    task.abort();
    assert!(task.await.is_err());
    assert_eq!(p.active(b.id), Some(0));
    assert!(p.reconcile(
        6,
        vec![Backend {
            id: BackendId {
                backend: 2,
                incarnation: 2
            },
            ..b
        }]
    ));
    assert!(p.select(tcp).is_none());
}

#[tokio::test(start_paused = true)]
async fn overlapping_probes_and_snapshot_races() {
    let policy = ProbePolicy {
        timeout: Duration::from_secs(2),
        successes: NonZeroUsize::MIN,
        failures: NonZeroUsize::new(2).unwrap(),
    };
    let p = BackendPool::new(NonZeroUsize::new(2).unwrap(), policy);
    let a = member(7);
    let tcp = TransportProtocol::Tcp;
    assert!(p.reconcile(0, vec![a.clone()]));
    assert!(!p.reconcile(1, vec![a.clone(), a.clone()]));
    assert!(!p.reconcile(
        1,
        vec![Backend {
            target: 81,
            ..a.clone()
        }]
    ));
    let stale = p
        .probe(a.id, tcp, |_| async {
            assert_eq!(p.probe(a.id, tcp, |_| async { false }).await, Some(false));
            true
        })
        .await;
    assert_eq!(stale, None);
    assert!(p.select(tcp).is_none());
    assert_eq!(p.probe(a.id, tcp, |_| async { true }).await, Some(true));
    let flow = p.select(tcp).unwrap();
    assert_eq!(p.probe(a.id, tcp, |_| async { false }).await, Some(true));
    assert_eq!(
        p.probe(a.id, tcp, |_| std::future::pending()).await,
        Some(false)
    );
    assert!(p.select(tcp).is_none());
    assert!(!flow.is_forced());
    let stale = p
        .probe(a.id, tcp, |_| async {
            assert!(p.reconcile(
                1,
                vec![Backend {
                    id: BackendId {
                        backend: 7,
                        incarnation: 2
                    },
                    ..a.clone()
                }]
            ));
            true
        })
        .await;
    assert_eq!(stale, None);
    assert!(flow.is_forced());
    assert!(p.select(tcp).is_none());
    assert_eq!(p.counters(), (3, 2));
}

#[tokio::test]
async fn filtered_round_robin_keeps_protocol_cursors_independent() {
    use TransportProtocol::{Tcp, Udp};

    let pool = BackendPool::new(
        NonZeroUsize::MIN,
        ProbePolicy {
            timeout: Duration::from_secs(1),
            successes: NonZeroUsize::MIN,
            failures: NonZeroUsize::MIN,
        },
    );
    let a = member(1);
    let b = member(2);
    assert!(pool.reconcile(1, vec![a.clone(), b.clone()]));
    for id in [a.id, b.id] {
        for protocol in [Tcp, Udp] {
            assert_eq!(
                pool.probe(id, protocol, |_| async { true }).await,
                Some(true)
            );
        }
    }
    for (protocol, id) in [
        (Tcp, a.id),
        (Udp, a.id),
        (Udp, b.id),
        (Udp, a.id),
        (Tcp, b.id),
    ] {
        assert_eq!(pool.select(protocol).unwrap().id, id);
    }
    let only_b = rama_core::matcher::match_fn(move |m: &Backend<u16>| m.id == b.id);
    let flow = pool.select_where(Tcp, &only_b).unwrap();
    assert_eq!(flow.id, b.id);
    assert_eq!(pool.active(b.id), Some(1));
    pool.drain(b.id).unwrap();
    assert!(pool.select_where(Tcp, &only_b).is_none());
    assert_eq!(pool.select(Udp).unwrap().id, a.id);
    drop(flow);
    assert_eq!(pool.active(b.id), Some(0));
    assert_eq!(pool.counters(), (1, 4));
}

#[tokio::test(start_paused = true)]
async fn drain_interrupts_a_stalled_probe_and_releases_capacity() {
    let pool = BackendPool::new(
        NonZeroUsize::MIN,
        ProbePolicy {
            timeout: Duration::from_secs(60),
            successes: NonZeroUsize::MIN,
            failures: NonZeroUsize::MIN,
        },
    );
    let a = member(1);
    let b = member(2);
    assert!(pool.reconcile(1, vec![a.clone(), b.clone()]));
    let tcp = TransportProtocol::Tcp;
    let start = Instant::now();
    let mut pending = std::pin::pin!(pool.probe(a.id, tcp, |_| std::future::pending()));
    tokio::select! {
        biased;
        _ = &mut pending => panic!("probe should remain pending"),
        _ = tokio::task::yield_now() => {}
    }
    assert_eq!(pool.probe(b.id, tcp, |_| async { true }).await, None);
    pool.drain(a.id).unwrap();
    assert_eq!(pending.await, None);
    assert_eq!(start.elapsed(), Duration::ZERO);
    assert_eq!(pool.probe(b.id, tcp, |_| async { true }).await, Some(true));
}

#[tokio::test]
async fn snapshots_keep_drains_sticky_and_reset_only_changed_protocols() {
    use TransportProtocol::{Tcp, Udp};

    let pool = BackendPool::new(
        NonZeroUsize::MIN,
        ProbePolicy {
            timeout: Duration::from_secs(1),
            successes: NonZeroUsize::MIN,
            failures: NonZeroUsize::MIN,
        },
    );
    let a = member(1);
    let b = member(2);
    assert!(pool.reconcile(0, vec![a.clone(), b.clone()]));
    for id in [a.id, b.id] {
        for protocol in [Tcp, Udp] {
            assert_eq!(
                pool.probe(id, protocol, |_| async { true }).await,
                Some(true)
            );
        }
    }
    let old = pool.select(Tcp).unwrap();
    pool.drain(a.id).unwrap();
    assert!(pool.reconcile(
        1,
        vec![
            Backend {
                capabilities: vec![Tcp],
                ..b.clone()
            },
            a.clone(),
        ]
    ));
    assert!(!old.is_forced());
    assert_eq!(pool.probe(b.id, Udp, |_| async { true }).await, None);
    assert!(pool.select(Udp).is_none());
    assert!(pool.reconcile(2, vec![b.clone(), a.clone()]));
    assert_eq!(pool.probe(a.id, Tcp, |_| async { true }).await, None);
    assert_eq!(pool.select(Tcp).unwrap().id, b.id);
    assert!(pool.select(Udp).is_none());
    assert_eq!(pool.probe(b.id, Udp, |_| async { true }).await, Some(true));
    assert_eq!(pool.select(Udp).unwrap().id, b.id);
    assert!(pool.reconcile(3, vec![]));
    assert!(old.is_forced());
    assert!(pool.select(Tcp).is_none());
}

#[tokio::test]
async fn service_probes_apply_thresholds_to_errors_and_negative_results() {
    use rama_core::service::service_fn;

    let pool = BackendPool::new(
        NonZeroUsize::MIN,
        ProbePolicy {
            timeout: Duration::from_secs(1),
            successes: NonZeroUsize::MIN,
            failures: NonZeroUsize::new(2).unwrap(),
        },
    );
    let backend = member(1);
    let id = backend.id;
    pool.reconcile(1, vec![backend]);
    let tcp = TransportProtocol::Tcp;
    let check = service_fn(|port: u16| async move { Ok::<_, ()>(port == 80) });
    let unavailable = service_fn(|_: u16| async { Ok::<_, ()>(false) });
    let failed = service_fn(|_: u16| async { Err::<bool, _>("offline") });
    assert_eq!(pool.probe_service(id, tcp, &check).await, Some(true));
    assert_eq!(pool.probe_service(id, tcp, &unavailable).await, Some(true));
    assert_eq!(pool.probe_service(id, tcp, &failed).await, Some(false));
    assert!(pool.select(tcp).is_none());
}

#[tokio::test]
async fn custom_picker_sees_only_eligible_members_and_cannot_bypass_drain() {
    struct LeastBusy;

    impl<T> BackendPicker<T> for LeastBusy {
        fn pick<'a>(
            &self,
            _: TransportProtocol,
            candidates: impl Iterator<Item = (&'a Backend<T>, usize)>,
        ) -> Option<BackendId>
        where
            T: 'a,
        {
            candidates
                .min_by_key(|(_, active)| *active)
                .map(|(backend, _)| backend.id)
        }
    }

    struct Stale(BackendId);

    impl<T> BackendPicker<T> for Stale {
        fn pick<'a>(
            &self,
            _: TransportProtocol,
            _: impl Iterator<Item = (&'a Backend<T>, usize)>,
        ) -> Option<BackendId>
        where
            T: 'a,
        {
            Some(self.0)
        }
    }

    let pool = BackendPool::new(
        NonZeroUsize::MIN,
        ProbePolicy {
            timeout: Duration::from_secs(1),
            successes: NonZeroUsize::MIN,
            failures: NonZeroUsize::MIN,
        },
    );
    let a = member(1);
    let b = member(2);
    let tcp = TransportProtocol::Tcp;
    pool.reconcile(1, vec![a.clone(), b.clone()]);
    pool.probe(a.id, tcp, |_| async { true }).await;
    let first = pool
        .select_with(tcp, &Arc::new(Box::new(LeastBusy)))
        .unwrap();
    assert_eq!(first.id, a.id);
    assert!(pool.select_with(tcp, &Stale(b.id)).is_none());
    pool.probe(b.id, tcp, |_| async { true }).await;
    assert_eq!(pool.select_with(tcp, &LeastBusy).unwrap().id, b.id);
    assert_eq!(pool.select(tcp).unwrap().id, a.id);
    pool.drain(a.id).unwrap();
    drop(first);
    assert!(pool.select_with(tcp, &Stale(a.id)).is_none());
    assert!(
        pool.select_with(TransportProtocol::Udp, &LeastBusy)
            .is_none()
    );
    assert_eq!(pool.select_with(tcp, &LeastBusy).unwrap().id, b.id);
    assert_eq!(pool.counters(), (3, 2));
}

#[tokio::test(start_paused = true)]
async fn readiness_follows_service_keys_and_drain_covers_all_services() {
    #[derive(Debug, Copy, Clone, PartialEq, Eq)]
    enum Listener {
        Http,
        Https,
        H3,
    }

    use Listener::{H3, Http, Https};

    let one = NonZeroUsize::MIN;
    let pool = BackendPool::new(
        one,
        ProbePolicy {
            timeout: Duration::from_secs(1),
            successes: one,
            failures: one,
        },
    );
    let id = member(1).id;
    let snapshot = |capabilities| {
        vec![Backend {
            id,
            target: "west",
            capabilities,
        }]
    };
    assert!(pool.reconcile(1, snapshot(vec![Http, Https, H3])));
    assert_eq!(pool.probe(id, Http, |_| async { true }).await, Some(true));
    assert_eq!(
        pool.probe(id, Https, |_| async { false }).await,
        Some(false)
    );
    assert_eq!(pool.probe(id, H3, |_| async { true }).await, Some(true));
    assert!(!pool.reconcile(2, snapshot(vec![Http, Http])));
    assert!(pool.reconcile(2, snapshot(vec![H3, Http, Https])));
    assert!(pool.select(Https).is_none());
    let a = pool.select(Http).unwrap();
    let b = pool.select(H3).unwrap();
    let drain = pool.drain(id).unwrap();
    tokio::time::advance(Duration::from_secs(1)).await;
    assert!(pool.reconcile(3, snapshot(vec![H3, Http])));
    assert!(pool.select(Http).is_none());
    assert!(pool.select(H3).is_none());
    drop(a);
    drain.wait(Duration::ZERO).await.unwrap_err();
    drop(b);
    let elapsed = pool.drain(id).unwrap().wait(Duration::ZERO).await.unwrap();
    assert!(elapsed >= Duration::from_secs(1));
}
