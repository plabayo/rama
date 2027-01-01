use super::*;
use crate::policy::{DnsAddressSource, DnsDestination, DnsNameAccess, allows_service_target};
use std::sync::Arc;

// This address is reserved for one origin using one particular edge.
// A different question, including a direct lookup of the edge, cannot
// borrow that permission from a previous lookup.
struct ReservedEdge {
    origin: Name,
    target: Name,
}

impl DnsPolicy for ReservedEdge {
    fn name_access(&self, owner: &Name) -> DnsNameAccess {
        if owner == &name("local") {
            DnsNameAccess::local_address(BLOCKED.into(), 30).unwrap()
        } else {
            DnsNameAccess::ALLOW
        }
    }

    fn destination_action(&self, candidate: &DnsDestination<'_>) -> DnsRuleAction {
        if candidate.ip() != IpAddr::from(BLOCKED) {
            return DnsRuleAction::Allow;
        }

        if candidate.source() == DnsAddressSource::Hint {
            assert_eq!(candidate.owner(), &self.origin);
        } else {
            assert_eq!(
                Some(candidate.owner()),
                candidate.canonical_targets().next()
            );
        }

        if candidate.origin() == &self.origin
            && candidate
                .canonical_targets()
                .all(|target| target == &self.target)
        {
            DnsRuleAction::Allow
        } else {
            DnsRuleAction::Deny
        }
    }
}

fn reserved_edge() -> Arc<ReservedEdge> {
    Arc::new(ReservedEdge {
        origin: name(SITE),
        target: name("edge"),
    })
}

#[test]
fn standalone_hint_checks_keep_the_original_address_family() {
    let policy = reserved_edge();
    let ip = IpAddr::V6(Ipv4Addr::from(BLOCKED).to_ipv6_mapped());
    let hint = DnsDestination::new(
        &policy.origin,
        &policy.origin,
        &policy.target,
        ip,
        DnsAddressSource::Hint,
    );

    assert_eq!(hint.original_ip(), ip);
    assert!(hint.canonical_targets().eq([&policy.target]));
    assert_eq!(policy.destination_action(&hint), DnsRuleAction::Allow);
    let networks = DnsRules::new([deny_ips()]);
    assert_eq!(networks.destination_action(&hint), DnsRuleAction::Deny);
}

#[derive(Default)]
struct CountNetworkChecks(AtomicUsize);

impl DnsPolicy for CountNetworkChecks {
    fn name_access(&self, _: &Name) -> DnsNameAccess {
        DnsNameAccess::ALLOW
    }

    fn destination_action(&self, _: &DnsDestination<'_>) -> DnsRuleAction {
        self.0.fetch_add(1, Ordering::Relaxed);
        DnsRuleAction::Allow
    }
}

#[tokio::test]
async fn network_only_policies_check_each_address_once_across_aliases() {
    let policy = Arc::new(CountNetworkChecks::default());
    let input = query(SITE, RecordType::A);
    let answers = [
        record(RecordType::CNAME, name("mid").as_wire()),
        record_wire(
            name("mid").as_wire(),
            RecordType::CNAME,
            1,
            60,
            name("last").as_wire(),
        ),
        record_wire(name("last").as_wire(), RecordType::A, 1, 60, &ALLOWED),
        record_wire(name("last").as_wire(), RecordType::A, 1, 60, &BLOCKED),
    ];
    let server = DnsPolicyLayer::new(policy.clone()).layer(Exchange::new([Step {
        expected: input.clone(),
        reply: response(SITE, RecordType::A, &answers),
    }]));

    let answer = reply(server.serve(ServiceInput::new(input)).await.unwrap());
    assert_eq!(answer.answers().len(), answers.len());
    assert_eq!(policy.0.load(Ordering::Relaxed), 2);
}

#[tokio::test]
async fn aliases_keep_the_original_name_across_exchanges_and_egress() {
    let policy = reserved_edge();
    let ty = RecordType::A;
    let edge = || Step {
        expected: query("edge", ty),
        reply: response("edge", ty, &[record(ty, &BLOCKED)]),
    };
    let server = DnsPolicyLayer::new(policy.clone()).layer(Exchange::new([
        Step {
            expected: query(SITE, ty),
            reply: response(
                SITE,
                ty,
                &[record(RecordType::CNAME, name("edge").as_wire())],
            ),
        },
        edge(),
        edge(),
    ]));

    let input = |owner| ServiceInput::new(query(owner, ty));
    let answer = reply(server.resolve(input(SITE)).await.unwrap());
    assert_eq!(answer.answers().len(), 1);
    assert_refusal(server.serve(input("edge")).await.unwrap());
    assert_refusal(server.serve(input("local")).await.unwrap());
    assert_eq!(server.get_ref().calls(), 3);

    let ip = IpAddr::from(BLOCKED);
    assert!(allows_service_target(
        &policy,
        &name(SITE),
        &name("edge"),
        ip
    ));
    assert!(!allows_service_target(
        &policy,
        &name("other"),
        &name("edge"),
        ip
    ));
    assert!(!allows_destination(&policy, &name("edge"), ip));

    for denied in [SITE, "edge"] {
        let rules = DnsRules::new([DnsRule::exact(name(denied), DnsRuleAction::Deny)]);
        assert!(!allows_service_target(
            &rules,
            &name(SITE),
            &name("edge"),
            ip
        ));
    }
}

#[tokio::test]
async fn a_hint_and_its_glue_share_permission_only_when_reachable() {
    let ty = RecordType::HTTPS;
    let mut body = question(SITE, ty);
    for target in ["edge", "."] {
        body.extend(record(
            ty,
            &binding(1, name(target).as_wire(), &[(4, &BLOCKED)]),
        ));
    }
    // A non-root target uses the service origin. An unrelated record
    // must use its own origin even if the question is permitted.
    for owner in ["edge", "other"] {
        body.extend(record_wire(
            name(owner).as_wire(),
            RecordType::A,
            1,
            60,
            &BLOCKED,
        ));
    }
    let input = query(SITE, ty);
    let server = DnsPolicyLayer::new(reserved_edge()).layer(Exchange::new([Step {
        expected: input.clone(),
        reply: dns_message(ID, 0x8180, [1, 2, 0, 2], &body).into(),
    }]));
    let answer = reply(server.serve(ServiceInput::new(input)).await.unwrap());
    let hints = |i: usize| {
        answer.answers()[i]
            .value()
            .data()
            .as_service_binding()
            .unwrap()
            .ipv4_hints()
    };
    assert_eq!(hints(0).unwrap(), &[Ipv4Addr::from(BLOCKED)]);
    assert!(hints(1).is_none());
    assert_eq!(answer.additional().len(), 1);
    assert_eq!(answer.additional()[0].value().name(), &name("edge"));
}

struct DenyTarget(Name);

impl DnsPolicy for DenyTarget {
    fn name_access(&self, _: &Name) -> DnsNameAccess {
        DnsNameAccess::ALLOW
    }

    fn destination_action(&self, candidate: &DnsDestination<'_>) -> DnsRuleAction {
        if candidate.ip() == IpAddr::from(BLOCKED)
            && candidate
                .canonical_targets()
                .any(|target| target == &self.0)
        {
            DnsRuleAction::Deny
        } else {
            DnsRuleAction::Allow
        }
    }
}

#[tokio::test]
async fn hints_and_addresses_check_every_canonical_target() {
    let ty = RecordType::HTTPS;
    let mut body = question(SITE, ty);
    body.extend(record(
        ty,
        &binding(1, name("edge").as_wire(), &[(4, &BLOCKED)]),
    ));
    body.extend(record_wire(
        name("last").as_wire(),
        RecordType::A,
        1,
        60,
        &BLOCKED,
    ));
    for (from, to) in [("edge", "mid"), ("mid", "last")] {
        body.extend(record_wire(
            name(from).as_wire(),
            RecordType::CNAME,
            1,
            60,
            name(to).as_wire(),
        ));
    }

    for denied in ["edge", "mid", "last", "unrelated"] {
        let input = query(SITE, ty);
        let server =
            DnsPolicyLayer::new(Arc::new(DenyTarget(name(denied)))).layer(Exchange::new([Step {
                expected: input.clone(),
                reply: dns_message(ID, 0x8180, [1, 1, 0, 3], &body).into(),
            }]));
        let answer = reply(server.serve(ServiceInput::new(input)).await.unwrap());
        let binding = answer.answers()[0]
            .value()
            .data()
            .as_service_binding()
            .unwrap();
        let allowed = denied == "unrelated";
        assert_eq!(binding.ipv4_hints().is_some(), allowed, "{denied}");
        assert_eq!(
            answer.additional().len(),
            if allowed { 3 } else { 2 },
            "{denied}"
        );
    }
}
