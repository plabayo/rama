use super::{QuicBackendRouter as Router, RoutedConnectionIdGenerator as Issuer, *};

fn identity(backend: u64) -> BackendId {
    BackendId {
        backend,
        incarnation: 1,
    }
}

#[test]
fn retry_rotation_and_retirement() {
    let now = Instant::now();
    let mut a = Issuer::from_key(&[1; 32]);
    let b = Issuer::from_key(&[2; 32]);
    let mut r = Router::new(1, Duration::from_secs(30));
    assert!(r.register(identity(1), a.clone()));
    assert!(!r.register(identity(1), b.clone()));
    assert!(r.register(identity(2), b));
    let mut initial = vec![0; 1200];
    initial[..6].copy_from_slice(&[0xc0, 0, 0, 0, 1, 8]);
    initial[16..18].copy_from_slice(&[0x44, 0x9e]);
    assert_eq!(
        r.route(&initial, now, || Some(identity(1))),
        Some(identity(1))
    );
    assert_eq!(
        r.route(&initial, now, || Some(identity(2))),
        Some(identity(1))
    );
    initial[6] = 1;
    assert_eq!(r.route(&initial, now, || Some(identity(2))), None);
    let mut short = vec![0x40; 40];
    for _ in 0..4 {
        short[1..21].copy_from_slice(&a.generate_cid());
        assert_eq!(r.route(&short, now, || None), Some(identity(1)));
    }
    r.retire(identity(1));
    assert_eq!(r.route(&short, now, || Some(identity(2))), None);
    let after_expiry = now + Duration::from_secs(31);
    assert_eq!(
        r.route(&initial, after_expiry, || Some(identity(2))),
        Some(identity(2))
    );
    assert_eq!(r.counters(), (1, 1, 1));
}

#[test]
fn coalescing_version_and_incarnation() {
    let now = Instant::now();
    let mut issuer = Issuer::from_key(&[9; 32]);
    let mut router = Router::new(4, Duration::from_secs(30));
    router.register(identity(7), issuer.clone());
    let mut datagram = vec![0; 1200];
    for start in [0, 600] {
        datagram[start..start + 6].copy_from_slice(&[0xc0, 0, 0, 0, 1, 8]);
        datagram[start + 16..start + 18].copy_from_slice(&[0x42, 0x46]);
    }
    datagram[606] = 1;
    assert_eq!(router.route(&datagram, now, || Some(identity(7))), None);
    datagram[606] = 0;
    datagram[4] = 99;
    assert_eq!(router.route(&datagram, now, || Some(identity(7))), None);
    assert_eq!(router.active(), 0);
    datagram[4] = 1;
    assert_eq!(
        router.route(&datagram, now, || Some(identity(7))),
        Some(identity(7))
    );
    let mut short = [0x40; 40];
    short[1..21].copy_from_slice(&issuer.generate_cid());
    let mut restarted = Router::new(4, Duration::from_secs(30));
    restarted.register(identity(7), issuer);
    assert_eq!(restarted.route(&short, now, || None), Some(identity(7)));
    let replacement = BackendId {
        incarnation: 2,
        ..identity(7)
    };
    router.retire(identity(7));
    router.register(replacement, Issuer::from_key(&[8; 32]));
    assert_eq!(router.route(&short, now, || Some(replacement)), None);
    assert_eq!(router.route(&datagram, now, || Some(replacement)), None);
}

#[tokio::test]
async fn relay_rejects_unregistered_and_forced_endpoints_in_both_directions() {
    use rama_net::{
        address::SocketAddress,
        proxy::backend::{Backend, BackendPool, ProbePolicy},
    };
    use rama_udp::proxy::DatagramRouter as _;
    use std::{num::NonZeroUsize, sync::Arc};

    let one = NonZeroUsize::MIN;
    let pool = Arc::new(BackendPool::new(
        one,
        ProbePolicy {
            timeout: Duration::from_secs(1),
            successes: one,
            failures: one,
        },
    ));
    let id = identity(1);
    let backend = SocketAddress::local_ipv4(8080);
    let client = SocketAddress::local_ipv4(5000);
    pool.reconcile(
        1,
        vec![Backend {
            id,
            target: backend,
            capabilities: vec![()],
        }],
    );
    pool.probe(id, (), |_| async { true }).await;
    let mut relay = QuicBackendRelay::new(
        Router::new(8, Duration::from_secs(10)),
        |_| pool.select(()),
        |a| *a,
    );
    let mut initial = [0; 1200];
    initial[..6].copy_from_slice(&[0xc0, 0, 0, 0, 1, 8]);
    initial[16..18].copy_from_slice(&[0x44, 0x9e]);
    assert_eq!(
        relay
            .to_egress(client, SocketAddress::local_ipv4(443), &initial)
            .map(|p| p.destination()),
        None
    );
    assert_eq!(pool.active(id), Some(0));
    assert!(!relay.accepts_reply(backend));
    assert!(relay.register(id, Issuer::from_key(&[1; 32])));
    assert_eq!(
        relay
            .to_egress(client, SocketAddress::local_ipv4(443), &initial)
            .map(|p| p.destination()),
        Some(backend)
    );
    // Restart the edge without a new Initial. Only the original key and
    // a live endpoint lease can resume routing established packets.
    drop(relay);
    let mut issuer = Issuer::from_key(&[1; 32]);
    let mut established = [0x40; 40];
    established[1..21].copy_from_slice(&issuer.generate_cid());
    let mut relay = QuicBackendRelay::new(
        Router::new(8, Duration::from_secs(10)),
        |_| pool.select(()),
        |a| *a,
    );
    assert!(relay.restore(pool.select(()).unwrap(), issuer.clone()));
    assert!(!relay.restore(pool.select(()).unwrap(), issuer));
    assert_eq!(pool.active(id), Some(1));
    let drain = pool.drain(id).unwrap();
    assert_eq!(
        relay
            .to_egress(client, SocketAddress::local_ipv4(443), &established)
            .map(|p| p.destination()),
        Some(backend)
    );
    assert!(relay.accepts_reply(backend));
    assert!(
        relay
            .to_ingress(backend, SocketAddress::local_ipv4(443), b"opaque")
            .is_none()
    );
    assert!(!relay.accepts_reply(client));
    drain.force();
    assert_eq!(
        relay
            .to_egress(client, SocketAddress::local_ipv4(443), &established)
            .map(|p| p.destination()),
        None
    );
    assert!(!relay.accepts_reply(backend));
    relay.expire(Instant::now());
    assert_eq!(pool.active(id), Some(0));
}

#[test]
fn server_cid_cache_collisions_are_exact_and_retirement_invalidates_hits() {
    let now = Instant::now();
    let mut routes = Router::new(1, Duration::from_secs(30));
    let mut a = Issuer::from_key(&[1; 32]);
    let mut b = Issuer::from_key(&[2; 32]);
    routes.register(identity(1), a.clone());
    routes.register(identity(2), b.clone());
    let mut first = [0x40; 40];
    first[1..21].copy_from_slice(&a.generate_cid());
    let mut second = first;
    second[1..21].copy_from_slice(&b.generate_cid());
    let mut unknown = first;
    unknown[20] ^= 1;
    for _ in 0..2 {
        assert_eq!(routes.route(&first, now, || None), Some(identity(1)));
        assert_eq!(routes.route(&unknown, now, || None), None);
        assert_eq!(routes.route(&second, now, || None), Some(identity(2)));
        assert_eq!(routes.route(&second, now, || None), Some(identity(2)));
    }
    routes.retire(identity(2));
    assert_eq!(routes.route(&second, now, || None), None);
    assert_eq!(routes.route(&first, now, || None), Some(identity(1)));
    assert_eq!(routes.active(), 0);
}

#[tokio::test]
async fn reused_backend_address_does_not_inherit_the_previous_incarnation() {
    use rama_net::{
        address::SocketAddress,
        proxy::backend::{Backend, BackendPool, ProbePolicy},
    };
    use rama_udp::proxy::DatagramRouter as _;
    use std::num::NonZeroUsize;

    let one = NonZeroUsize::MIN;
    let pool = BackendPool::new(
        one,
        ProbePolicy {
            timeout: Duration::from_secs(1),
            successes: one,
            failures: one,
        },
    );
    let backend = SocketAddress::local_ipv4(8080);
    let listener = SocketAddress::local_ipv4(443);
    let client = SocketAddress::local_ipv4(5000);
    let migrated = SocketAddress::local_ipv4(5001);
    let old = identity(7);
    let new = BackendId {
        incarnation: 2,
        ..old
    };
    let snapshot = |id| {
        vec![Backend {
            id,
            target: backend,
            capabilities: vec![()],
        }]
    };
    let mut relay = QuicBackendRelay::new(
        Router::new(8, Duration::from_secs(30)),
        |_| pool.select(()),
        |a| *a,
    );
    let mut issuer = Issuer::from_key(&[3; 32]);
    let mut initial = [0; 1200];
    initial[..6].copy_from_slice(&[0xc0, 0, 0, 0, 1, 8]);
    initial[16..18].copy_from_slice(&[0x44, 0x9e]);
    let mut established = [0x40; 40];
    established[1..21].copy_from_slice(&issuer.generate_cid());
    assert!(pool.reconcile(1, snapshot(old)));
    assert!(relay.register(old, issuer));
    pool.probe(old, (), |_| async { true }).await;
    assert!(relay.to_egress(client, listener, &initial).is_some());
    assert!(relay.to_egress(client, listener, &established).is_some());
    let drain = pool.drain(old).unwrap();
    assert!(relay.to_egress(migrated, listener, &established).is_some());
    relay.retire(old);
    drain.wait(Duration::ZERO).await.unwrap();
    assert!(!relay.accepts_reply(backend));

    assert!(pool.reconcile(2, snapshot(new)));
    let mut replacement = Issuer::from_key(&[4; 32]);
    assert!(relay.register(new, replacement.clone()));
    let mut fresh = initial;
    fresh[6] = 1;
    pool.probe(new, (), |_| async { false }).await;
    assert!(relay.to_egress(client, listener, &fresh).is_none());
    pool.probe(new, (), |_| async { true }).await;
    assert!(relay.to_egress(client, listener, &initial).is_none());
    assert_eq!(pool.active(new), Some(0));
    assert!(relay.to_egress(client, listener, &fresh).is_some());
    assert!(relay.to_egress(migrated, listener, &established).is_none());
    assert!(relay.to_egress(migrated, listener, &initial).is_none());
    established[1..21].copy_from_slice(&replacement.generate_cid());
    assert_eq!(
        relay
            .to_egress(migrated, listener, &established)
            .unwrap()
            .destination(),
        backend
    );
    assert_eq!(pool.active(new), Some(1));
}

#[test]
fn repeated_initial_saturation_keeps_established_routes_live_and_reclaims_pins() {
    let lifetime = Duration::from_secs(10);
    let mut now = Instant::now();
    let mut routes = Router::new(64, lifetime);
    let mut issuer = Issuer::from_key(&[5; 32]);
    let id = identity(1);
    routes.register(id, issuer.clone());
    let mut packet = [0; 1200];
    packet[..6].copy_from_slice(&[0xc0, 0, 0, 0, 1, 8]);
    packet[16..18].copy_from_slice(&[0x44, 0x9e]);
    let mut established = [0x40; 40];
    for epoch in 0..128_u64 {
        for index in 0..128 {
            packet[6..14].copy_from_slice(&(128 * epoch + index).to_be_bytes());
            assert_eq!(
                routes.route(&packet, now, || Some(id)),
                (index < 64).then_some(id)
            );
        }
        assert_eq!(routes.active(), 64);
        established[1..21].copy_from_slice(&issuer.generate_cid());
        assert_eq!(routes.route(&established, now, || None), Some(id));
        now += lifetime;
        routes.expire(now);
        assert_eq!(routes.active(), 0);
        assert_eq!(routes.route(&established, now, || None), Some(id));
    }
    assert_eq!(routes.counters(), (8192, 8192, 0));
}
