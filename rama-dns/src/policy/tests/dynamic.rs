use super::*;
use crate::policy::{DnsDestination, DnsNameAccess, DnsPolicyProvider};
use arc_swap::ArcSwap;
use rama_core::service::service_fn;
use std::sync::Arc;

#[tokio::test]
async fn reload_during_alias_resolution_takes_effect_on_the_next_lookup() {
    let current = Arc::new(ArcSwap::from_pointee(DnsRules::new([deny_ips()])));
    let reader = current.clone();
    let select = move |_: &ServiceInput<Bytes>| reader.load_full();

    // Replace the rules after admission but before the alias target is known.
    let server =
        DnsPolicyLayer::new(select.clone()).layer(service_fn(move |input: ServiceInput<Bytes>| {
            let reply = if input.input == query(SITE, RecordType::A) {
                current.store(Arc::new(DnsRules::default()));
                response(
                    SITE,
                    RecordType::A,
                    &[record(RecordType::CNAME, name("edge").as_wire())],
                )
            } else {
                assert_eq!(input.input, query("edge", RecordType::A));
                response("edge", RecordType::A, &[record(RecordType::A, &BLOCKED)])
            };
            core::future::ready(Ok::<_, Infallible>(reply))
        }));

    let ask = || ServiceInput::new(query(SITE, RecordType::A));
    assert_refusal(server.resolve(ask()).await.unwrap());
    let latest = select.policy_for(&ask());
    assert!(allows_destination(&latest, &name("edge"), BLOCKED.into()));
    let answer = reply(server.resolve(ask()).await.unwrap());
    assert_eq!(
        answer.answers()[0].value().data().ip_addr(),
        Some(BLOCKED.into())
    );
}

#[derive(Debug)]
struct ManagedPolicy;

impl DnsPolicy for ManagedPolicy {
    fn name_access(&self, name: &Name) -> DnsNameAccess {
        if name.as_wire().eq_ignore_ascii_case(b"\x05local\0") {
            DnsNameAccess::local_address(ALLOWED.into(), 15).unwrap()
        } else if name.as_wire().eq_ignore_ascii_case(b"\x04edge\0") {
            DnsNameAccess::ALLOW
        } else {
            DnsNameAccess::deny_family(IpFamily::V6)
        }
    }

    fn destination_action(&self, destination: &DnsDestination<'_>) -> DnsRuleAction {
        if destination.ip() == IpAddr::from(BLOCKED) {
            DnsRuleAction::Deny
        } else {
            DnsRuleAction::Allow
        }
    }
}

#[tokio::test]
async fn custom_policy_checks_local_answers_and_mapped_destinations() {
    let policy: Arc<dyn DnsPolicy> = Arc::new(ManagedPolicy);
    let server = DnsPolicyLayer::new(policy.clone()).layer(Exchange::default());
    let ask = |owner, ty| server.serve(ServiceInput::new(query(owner, ty)));
    assert_refusal(ask(SITE, RecordType::AAAA).await.unwrap());
    let local = reply(ask("Local", RecordType::A).await.unwrap());
    assert_eq!(
        local.answers()[0].value().data().ip_addr(),
        Some(ALLOWED.into())
    );
    assert_eq!(server.get_ref().calls(), 0);

    let mapped = Ipv4Addr::from(BLOCKED).to_ipv6_mapped();
    let allowed = Ipv4Addr::from(ALLOWED).to_ipv6_mapped();
    assert!(!allows_destination(&policy, &name("local"), mapped.into()));
    assert!(allows_destination(&policy, &name("local"), allowed.into()));
    assert!(!allows_destination(&policy, &name(SITE), allowed.into()));
}

#[tokio::test]
async fn shared_policy_and_egress_check_the_same_canonical_address() {
    let owner = name("edge");
    let policy: Arc<dyn DnsPolicy> = Arc::new(ManagedPolicy);
    let blocked = Ipv4Addr::from(BLOCKED).to_ipv6_mapped();
    let allowed = Ipv4Addr::from(ALLOWED).to_ipv6_mapped();
    for (ip, expected) in [(blocked, false), (allowed, true)] {
        assert_eq!(
            allows_destination(&ManagedPolicy, &owner, ip.into()),
            expected
        );
        assert_eq!(allows_destination(&policy, &owner, ip.into()), expected);
        assert_eq!(
            allows_destination(policy.as_ref(), &owner, ip.into()),
            expected
        );
    }

    let ty = RecordType::AAAA;
    let request = query("edge", ty);
    let exchange = Exchange::new([Step {
        expected: request.clone(),
        reply: response(
            "edge",
            ty,
            &[record(ty, &blocked.octets()), record(ty, &allowed.octets())],
        ),
    }]);
    let server = DnsPolicyLayer::new(policy).layer(exchange);
    let filtered = reply(server.serve(ServiceInput::new(request)).await.unwrap());
    assert_eq!(filtered.answers().len(), 1);
    assert_eq!(
        filtered.answers()[0].value().data().ip_addr(),
        Some(allowed.into())
    );
}

#[test]
fn layer_debug_omits_the_provider() {
    let layer = DnsPolicyLayer::new(Arc::new(ManagedPolicy));
    assert!(!format!("{layer:?}").contains("ManagedPolicy"));
    let dynamic = DnsPolicyLayer::with_fn(|_| ManagedPolicy);
    assert_eq!(format!("{layer:?}"), format!("{dynamic:?}"));
}
