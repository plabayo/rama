use super::*;
use rama_core::{
    extensions::{Extension, ExtensionsRef},
    graceful::{Cause, Scope, attach_scope, enter_scope, scope_context},
    service::service_fn,
};
use rama_net::{address::SocketAddress, stream::SocketInfo};
use std::{sync::Arc, time::Duration};

#[derive(Clone, Copy, Debug, Extension)]
#[extension(tags(dns))]
struct ManagedClient;

fn request(scope: &Scope) -> ServiceInput<Bytes> {
    let input = ServiceInput::new(query(SITE, RecordType::A));
    input.extensions.insert(SocketInfo::new(
        Some((ALLOWED, 53).into()),
        (BLOCKED, 1234).into(),
    ));
    attach_scope(&input.extensions, scope);
    input
}

#[tokio::test]
async fn endpoints_and_client_partition_survive_follow_up() {
    let scope = Scope::new();
    let managed = DnsRules::new([deny_ips()]);
    let select = DnsPolicyLayer::with_fn(move |input| {
        if input.extensions().get_ref::<ManagedClient>().is_some() {
            managed.clone()
        } else {
            DnsRules::default()
        }
    });
    let managed_hops = Arc::new(AtomicUsize::new(0));
    let hops = managed_hops.clone();
    let server = select.layer(service_fn(move |input: ServiceInput<Bytes>| {
        let hops = hops.clone();
        async move {
            let socket = input.extensions.get_ref::<SocketInfo>().unwrap();
            assert_eq!(socket.local_addr(), Some((ALLOWED, 53).into()));
            assert_eq!(socket.peer_addr(), SocketAddress::from((BLOCKED, 1234)));
            // The resolver must retain the trusted partition on each hop.
            if input.extensions.get_ref::<ManagedClient>().is_some() {
                hops.fetch_add(1, Ordering::Relaxed);
            }
            assert!(scope_context(&input.extensions).is_some());
            if input.input == query(SITE, RecordType::A) {
                Ok::<_, Infallible>(response(
                    SITE,
                    RecordType::A,
                    &[record(RecordType::CNAME, name("edge").as_wire())],
                ))
            } else {
                assert_eq!(input.input, query("edge", RecordType::A));
                Ok(response(
                    "edge",
                    RecordType::A,
                    &[record(RecordType::A, &BLOCKED)],
                ))
            }
        }
    }));
    let managed = request(&scope);
    managed.extensions.insert(ManagedClient);
    assert_refusal(server.resolve(managed).await.unwrap());
    assert_eq!(managed_hops.load(Ordering::Relaxed), 2);

    let ordinary = request(&scope);
    let result = reply(server.resolve(ordinary).await.unwrap());
    assert_eq!(result.answers().len(), 1);
    assert_eq!(managed_hops.load(Ordering::Relaxed), 2);
}

#[tokio::test]
async fn cancellation_between_ready_exchanges_prevents_another_dispatch() {
    let scope = Scope::new();
    let calls = Arc::new(AtomicUsize::new(0));
    let count = calls.clone();
    let server = DnsPolicyLayer::new(DnsRules::default()).layer(service_fn(
        move |input: ServiceInput<Bytes>| {
            count.fetch_add(1, Ordering::Relaxed);
            scope_context(&input.extensions)
                .unwrap()
                .cancel(Cause::Owner);
            async {
                Ok::<_, Infallible>(response(
                    SITE,
                    RecordType::A,
                    &[record(RecordType::CNAME, name("edge").as_wire())],
                ))
            }
        },
    ));
    assert!(matches!(
        server.resolve(request(&scope)).await,
        Err(DnsPolicyError::Cancelled)
    ));
    assert!(matches!(
        server.serve(request(&scope)).await,
        Err(DnsPolicyError::Cancelled)
    ));
    assert_eq!(calls.load(Ordering::Relaxed), 1);
}

#[tokio::test(start_paused = true)]
async fn absolute_deadline_drops_pending_exchange_even_after_alias() {
    let scope = Scope::new().with_hard_timeout(Duration::from_secs(3));
    let active = Arc::new(());
    let tracker = active.clone();
    let server = DnsPolicyLayer::new(DnsRules::default()).layer(service_fn(
        move |input: ServiceInput<Bytes>| {
            let guard = tracker.clone();
            async move {
                let _guard = guard;
                if input.input == query(SITE, RecordType::A) {
                    tokio::time::sleep(Duration::from_secs(2)).await;
                    return Ok::<_, Infallible>(response(
                        SITE,
                        RecordType::A,
                        &[record(RecordType::CNAME, name("edge").as_wire())],
                    ));
                }
                core::future::pending().await
            }
        },
    ));
    let start = tokio::time::Instant::now();
    assert!(matches!(
        server.resolve(request(&scope)).await,
        Err(DnsPolicyError::Cancelled)
    ));
    assert_eq!(start.elapsed(), Duration::from_secs(3));
    assert_eq!(Arc::strong_count(&active), 2);
}

#[tokio::test]
async fn transport_failure_stays_distinct_from_dns_refusal() {
    let server = DnsPolicyLayer::new(DnsRules::default()).layer(service_fn(
        async |_: ServiceInput<Bytes>| Err::<Bytes, _>("offline"),
    ));
    assert!(matches!(
        server
            .serve(ServiceInput::new(query(SITE, RecordType::A)))
            .await,
        Err(DnsPolicyError::Upstream("offline"))
    ));
}

#[tokio::test]
async fn graceful_shutdown_drains_the_active_exchange_only() {
    let scope = Scope::new();
    let server = DnsPolicyLayer::new(DnsRules::default()).layer(service_fn(
        async |input: ServiceInput<Bytes>| {
            scope_context(&input.extensions)
                .unwrap()
                .cancel(Cause::Owner);
            tokio::task::yield_now().await;
            Ok::<_, Infallible>(response(
                SITE,
                RecordType::A,
                &[record(RecordType::A, &ALLOWED)],
            ))
        },
    ));
    assert_eq!(
        reply(server.serve(request(&scope)).await.unwrap())
            .answers()
            .len(),
        1
    );
    assert!(matches!(
        server.serve(request(&scope)).await,
        Err(DnsPolicyError::Cancelled)
    ));
}

#[tokio::test]
async fn resolver_hops_are_siblings_under_the_original_scope() {
    #[derive(Debug, Extension)]
    struct AliasHop;

    let scope = Scope::new();
    let server = DnsPolicyLayer::new(DnsRules::default()).layer(service_fn(
        async |input: ServiceInput<Bytes>| {
            assert!(input.extensions.get_ref::<AliasHop>().is_none());
            input.extensions.insert(AliasHop);
            let local = enter_scope(&input.extensions).unwrap();
            local.cancel(Cause::Owner);
            if input.input == query(SITE, RecordType::A) {
                Ok::<_, Infallible>(response(
                    SITE,
                    RecordType::A,
                    &[record(RecordType::CNAME, name("edge").as_wire())],
                ))
            } else {
                Ok(response(
                    "edge",
                    RecordType::A,
                    &[record(RecordType::A, &ALLOWED)],
                ))
            }
        },
    ));
    let input = request(&scope);
    let parent = input.extensions.clone();
    assert_eq!(
        reply(server.resolve(input).await.unwrap()).answers().len(),
        1
    );
    assert!(parent.get_ref::<AliasHop>().is_none());
    assert!(!scope.is_cancelled());
}

#[tokio::test]
async fn cancellation_inside_provider_prevents_dispatch() {
    for abort in [false, true] {
        let scope = Scope::new();
        let layer = DnsPolicyLayer::with_fn(move |input| {
            let active = scope_context(input.extensions()).unwrap();
            if abort {
                active.abort(Cause::Owner);
            } else {
                active.cancel(Cause::Owner);
            }
            DnsRules::default()
        });
        let server = layer.layer(Exchange::default());
        assert!(matches!(
            server.serve(request(&scope)).await,
            Err(DnsPolicyError::Cancelled)
        ));
        assert_eq!(server.get_ref().calls(), 0);
    }
}
