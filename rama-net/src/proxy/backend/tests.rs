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
    let picker = Arc::new(Box::new(LeastConnectionsPicker::new()));
    let first = pool.select_with(tcp, &picker).unwrap();
    assert_eq!(first.id, a.id);
    let custom = BalancePolicy::custom(Stale(a.id));
    assert_eq!(custom.select(&pool, tcp, None, [0; 16]).unwrap().id, a.id);
    assert!(pool.select_with(tcp, &Stale(b.id)).is_none());
    pool.probe(b.id, tcp, |_| async { true }).await;
    assert_eq!(pool.select_with(tcp, &picker).unwrap().id, b.id);
    assert_eq!(pool.select(tcp).unwrap().id, a.id);
    pool.drain(a.id).unwrap();
    drop(first);
    assert!(custom.select(&pool, tcp, None, [0; 16]).is_none());
    assert!(pool.select_with(tcp, &Stale(a.id)).is_none());
    assert!(pool.select_with(TransportProtocol::Udp, &picker).is_none());
    assert_eq!(pool.select_with(tcp, &picker).unwrap().id, b.id);
    assert_eq!(pool.counters(), (4, 2));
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

#[test]
fn least_connections_rotates_equal_minima_and_wraps_after_removal() {
    let members = [member(1), member(2), member(3)];
    let picker = LeastConnectionsPicker::new();
    let pick = |counts: &[usize]| {
        picker.pick(
            TransportProtocol::Tcp,
            members.iter().zip(counts.iter().copied()),
        )
    };
    assert_eq!(pick(&[]), None);
    assert_eq!(pick(&[1, 4, 1]), Some(members[0].id));
    assert_eq!(pick(&[1, 4, 1]), Some(members[2].id));
    assert_eq!(pick(&[0, 0]), Some(members[0].id));
    assert_eq!(pick(&[2, 1, 2]), Some(members[1].id));
    assert_eq!(pick(&[0, 2, 1]), Some(members[0].id));
}

#[tokio::test]
async fn client_ip_affinity_survives_reordering_and_respects_admission() {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    let pool = BackendPool::new(
        NonZeroUsize::MIN,
        ProbePolicy {
            timeout: Duration::from_secs(1),
            successes: NonZeroUsize::MIN,
            failures: NonZeroUsize::MIN,
        },
    );
    let [a, b, c] = [member(1), member(2), member(3)];
    let tcp = TransportProtocol::Tcp;
    let pick = |ip| {
        pool.select_with(tcp, &ClientIpHashPicker::new(ip))
            .map(|flow| flow.id)
    };
    let ip = IpAddr::V6(Ipv6Addr::LOCALHOST);
    pool.reconcile(1, vec![a.clone(), b.clone(), c.clone()]);
    assert_eq!(pick(ip), None);
    for id in [a.id, b.id, c.id] {
        pool.probe(id, tcp, |_| async { true }).await;
    }
    // Pin placement across architectures and process generations.
    let placements = (1..=8)
        .map(|i| {
            let client = Ipv4Addr::new(192, 0, 2, i);
            let keyed = ClientIpHashPicker::with_key(client.into(), [42; 16]);
            pool.select_with(tcp, &keyed).unwrap().id.backend
        })
        .collect::<Vec<_>>();
    assert_eq!(placements, [1, 3, 1, 3, 2, 1, 1, 3]);
    let chosen = pick(ip).unwrap();
    let clients: Vec<_> = (1..=64)
        .map(|i| {
            let v4 = Ipv4Addr::new(192, 0, 2, i);
            let id = pick(v4.into()).unwrap();
            assert_eq!(pick(v4.to_ipv6_mapped().into()), Some(id));
            (v4, id)
        })
        .collect();
    for target in [a.id, b.id, c.id] {
        assert!(clients.iter().any(|&(_, id)| id == target));
    }
    assert!(pool.reconcile(2, vec![c, b, a]));
    assert_eq!(pick(ip), Some(chosen));
    pool.probe(chosen, tcp, |_| async { false }).await;
    let fallback = pick(ip).unwrap();
    assert_ne!(fallback, chosen);
    pool.probe(chosen, tcp, |_| async { true }).await;
    assert_eq!(pick(ip), Some(chosen));
    pool.drain(chosen).unwrap();
    assert_eq!(pick(ip), Some(fallback));
    for (client, id) in clients {
        let current = pick(client.into()).unwrap();
        assert_ne!(current, chosen);
        if id != chosen {
            assert_eq!(current, id);
        }
    }
}

#[test]
fn client_ip_affinity_tracks_logical_backends_across_generations() {
    let a = member(1);
    let b = member(2);
    let picker = ClientIpHashPicker::new(std::net::Ipv4Addr::LOCALHOST.into());
    let pick = |members: [&Backend<u16>; 2]| {
        picker
            .pick(TransportProtocol::Tcp, members.into_iter().map(|m| (m, 0)))
            .unwrap()
    };
    let original = pick([&a, &b]);
    let other = if original == a.id { &b } else { &a };
    let mut replacement = member(original.backend);
    replacement.id.incarnation += 1;
    assert_eq!(pick([other, &replacement]), replacement.id);
    assert_eq!(
        pick([&replacement, &member(original.backend)]),
        replacement.id
    );
}

#[tokio::test]
async fn passive_failure_supersedes_an_unfinished_probe() {
    let tcp = TransportProtocol::Tcp;

    for probe_result in [true, false] {
        let pool = BackendPool::new(
            NonZeroUsize::MIN,
            ProbePolicy {
                timeout: Duration::from_secs(3),
                successes: NonZeroUsize::MIN,
                failures: NonZeroUsize::new(3).unwrap(),
            },
        );
        let backend = member(1);
        let id = backend.id;
        assert!(pool.reconcile(1, vec![backend]));
        assert_eq!(pool.probe(id, tcp, |_| async { true }).await, Some(true));

        let flow = pool.select(tcp).unwrap();
        let result = pool
            .probe(id, tcp, |_| async {
                assert!(pool.report_failure(&flow, tcp));
                assert!(pool.select(tcp).is_none());
                probe_result
            })
            .await;

        assert_eq!(result, None);
        assert!(pool.select(tcp).is_none());
        assert_eq!(pool.probe(id, tcp, |_| async { true }).await, Some(true));
        assert!(!pool.report_failure(&flow, tcp));
    }
}

#[tokio::test]
async fn probe_started_before_assignment_cannot_mask_a_later_refusal() {
    let tcp = TransportProtocol::Tcp;
    let pool = BackendPool::new(
        NonZeroUsize::MIN,
        ProbePolicy {
            timeout: Duration::from_secs(3),
            successes: NonZeroUsize::MIN,
            failures: NonZeroUsize::MIN,
        },
    );
    let backend = member(1);
    let id = backend.id;
    assert!(pool.reconcile(1, vec![backend]));
    pool.probe(id, tcp, |_| async { true }).await;

    let mut during = None;
    pool.probe(id, tcp, |_| async {
        during = pool.select(tcp);
        true
    })
    .await;

    assert!(pool.report_failure(&during.unwrap(), tcp));
    assert!(pool.select(tcp).is_none());
    pool.probe(id, tcp, |_| async { true }).await;
    let old = pool.select(tcp).unwrap();

    let mut udp_only = member(1);
    udp_only.capabilities = vec![TransportProtocol::Udp];
    assert!(pool.reconcile(2, vec![udp_only]));
    assert!(pool.reconcile(3, vec![member(1)]));
    assert!(!pool.report_failure(&old, tcp));

    pool.probe(id, tcp, |_| async { true }).await;

    assert!(!pool.report_failure(&old, tcp));
    assert!(pool.select(tcp).is_some());
}

#[tokio::test]
async fn passive_failure_respects_probe_generation_and_capability() {
    use TransportProtocol::{Tcp, Udp};

    let pool = BackendPool::new(
        NonZeroUsize::MIN,
        ProbePolicy {
            timeout: Duration::from_secs(1),
            successes: NonZeroUsize::MIN,
            failures: NonZeroUsize::MIN,
        },
    );
    let backend = member(1);
    let id = backend.id;
    assert!(pool.reconcile(1, vec![backend]));
    for key in [Tcp, Udp] {
        assert_eq!(pool.probe(id, key, |_| async { true }).await, Some(true));
    }
    let old = pool.select(Tcp).unwrap();
    pool.probe(id, Tcp, |_| async { true }).await;
    assert!(!pool.report_failure(&old, Tcp));
    let current = pool.select(Tcp).unwrap();
    assert!(!pool.report_failure(&current, Udp));
    assert!(pool.report_failure(&current, Tcp));
    assert!(pool.select(Tcp).is_none());
    assert!(pool.select(Udp).is_some());
    pool.probe(id, Tcp, |_| async { true }).await;
    assert!(pool.select(Tcp).is_some());
}

#[tokio::test]
async fn metrics_follow_the_lease_and_backend_incarnation() {
    let pool = BackendPool::new(
        NonZeroUsize::MIN,
        ProbePolicy {
            timeout: Duration::from_secs(1),
            successes: NonZeroUsize::MIN,
            failures: NonZeroUsize::MIN,
        },
    );
    let mut origin = member(7);
    let tcp = TransportProtocol::Tcp;
    assert!(pool.reconcile(1, vec![origin.clone()]));
    assert!(!pool.metrics(tcp)[0].ready);
    assert_eq!(
        pool.probe(origin.id, tcp, |_| async { true }).await,
        Some(true)
    );
    let first = pool.select(tcp).unwrap();
    let second = pool.select(tcp).unwrap();
    first.record_failure();
    drop(first);
    let snapshot = pool.metrics(tcp);
    let stats = &snapshot[0];
    assert!(stats.ready);
    assert_eq!((stats.active, stats.assignments, stats.failures), (1, 2, 1));
    assert!(!pool.metrics(TransportProtocol::Udp)[0].ready);
    assert!(pool.report_failure(&second, tcp));
    assert!(!pool.metrics(tcp)[0].ready);
    origin.id.incarnation += 1;
    assert!(pool.reconcile(2, vec![origin.clone()]));
    second.record_failure();
    drop(second);
    let stats = pool
        .metrics(tcp)
        .into_iter()
        .find(|m| m.id == origin.id)
        .unwrap();
    assert_eq!((stats.active, stats.assignments, stats.failures), (0, 0, 0));
}

#[tokio::test]
async fn fixed_pool_only_admits_the_probed_capability() {
    use crate::address::SocketAddress;
    use TransportProtocol::{Tcp, Udp};
    use rama_core::graceful::Scope;

    let scope = Scope::new();
    let target = SocketAddress::local_ipv4(5353);
    let pool = BackendPool::fixed(
        Udp,
        [target],
        None,
        ProbePolicy::default(),
        scope.clone_weak(),
        move |addr| async move { addr == target },
    )
    .await
    .unwrap();

    assert!(pool.select(Tcp).is_none());
    assert!(pool.select(Udp).is_some());
    let duplicate = BackendPool::fixed(
        Udp,
        [target, target].into_iter().filter(|_| true),
        None,
        ProbePolicy::default(),
        scope.clone_weak(),
        |_| async { true },
    )
    .await
    .unwrap_err();
    assert!(duplicate.to_string().contains("duplicate backend"));
}
