use super::*;
use crate::{
    policy::{DnsDestination, DnsNameAccess, allows_service_target},
    wire::EncodeError,
};
use rama_utils::collections::{NonEmptyVec, non_empty_vec};
use std::sync::Arc;

const FIRST: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 10);
const SECOND: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 11);
const THIRD: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 12);

fn assert_set(answer: &CompleteMessage, expected: &[IpAddr], ttl: u32) {
    assert_eq!(answer.header().response_code(), ResponseCode::NoError);
    assert_eq!(answer.answers().len(), expected.len());
    for (record, &ip) in answer.answers().iter().zip(expected) {
        let rr = record.value();
        assert_eq!(rr.name(), answer.question().unwrap().name());
        assert_eq!(rr.record_type(), answer.question().unwrap().record_type());
        assert_eq!(rr.data().ip_addr(), Some(ip));
        assert_eq!(rr.ttl(), ttl);
    }
}

#[tokio::test]
async fn each_family_answers_with_its_own_complete_set() {
    let v6 = Ipv6Addr::from(2);
    let policy = DnsRules::new([
        DnsRule::local_ipv4(name(SITE), non_empty_vec![SECOND, FIRST, SECOND, FIRST], 30).unwrap(),
        DnsRule::local_ipv6(name(SITE), non_empty_vec![Ipv6Addr::LOCALHOST, v6], 90).unwrap(),
        // The first matching set wins as a whole.
        DnsRule::local_address(name(SITE), THIRD.into(), 60).unwrap(),
    ]);
    let server = DnsPolicyLayer::new(policy).layer(Exchange::default());
    let ask = |ty| server.serve(ServiceInput::new(query(SITE, ty)));

    let a = reply(ask(RecordType::A).await.unwrap());
    assert_set(&a, &[SECOND.into(), FIRST.into()], 30);
    let aaaa = reply(ask(RecordType::AAAA).await.unwrap());
    assert_set(&aaaa, &[Ipv6Addr::LOCALHOST.into(), v6.into()], 90);
    assert_eq!(server.get_ref().calls(), 0);
}

#[tokio::test]
async fn filter_each_candidate_and_refuse_an_exhausted_set() {
    let blocked = Ipv4Addr::from(BLOCKED);
    let policy = DnsRules::new([
        DnsRule::local_ipv4(name(SITE), non_empty_vec![FIRST, blocked, SECOND], 0).unwrap(),
        DnsRule::local_ipv6(
            name(SITE),
            non_empty_vec![
                blocked.to_ipv6_mapped(),
                Ipv4Addr::LOCALHOST.to_ipv6_mapped(),
                THIRD.to_ipv6_mapped(),
                FIRST.to_ipv6_mapped()
            ],
            45,
        )
        .unwrap(),
        DnsRule::local_ipv4(name("denied"), non_empty_vec![blocked, THIRD], 60).unwrap(),
        DnsRule::network(THIRD.to_string().parse().unwrap(), DnsRuleAction::Deny),
        deny_ips(),
    ]);
    assert!(allows_destination(&policy, &name(SITE), SECOND.into()));
    assert!(!allows_destination(&policy, &name(SITE), blocked.into()));
    assert!(!allows_destination(&policy, &name(SITE), THIRD.into()));

    let server = DnsPolicyLayer::new(policy).layer(Exchange::default());
    let ask = |owner, ty| server.serve(ServiceInput::new(query(owner, ty)));
    let a = reply(ask(SITE, RecordType::A).await.unwrap());
    assert_set(&a, &[FIRST.into(), SECOND.into()], 0);
    let aaaa = reply(ask(SITE, RecordType::AAAA).await.unwrap());
    assert_set(&aaaa, &[FIRST.to_ipv6_mapped().into()], 45);
    assert_refusal(ask("denied", RecordType::A).await.unwrap());
    assert_eq!(server.get_ref().calls(), 0);
}

#[test]
fn overlapping_policies_keep_only_common_addresses_in_first_set_order() {
    let left = DnsNameAccess::local_ipv4(non_empty_vec![SECOND, FIRST, THIRD], 25).unwrap();
    let right = DnsNameAccess::local_ipv4(non_empty_vec![FIRST, SECOND], 50).unwrap();
    let both = left.intersect(right);
    let other = DnsNameAccess::local_address(THIRD.into(), 10).unwrap();
    assert_eq!(
        both.intersect(other),
        DnsNameAccess::deny_family(IpFamily::V4)
    );

    let combined =
        both.intersect(DnsNameAccess::local_address(Ipv6Addr::LOCALHOST.into(), 80).unwrap());
    assert_eq!(combined.intersect(combined.clone()), combined);
    let rules = DnsRules::new([
        DnsRule::local_ipv4(name(SITE), non_empty_vec![SECOND, FIRST], 25).unwrap(),
        DnsRule::local_address(name(SITE), Ipv6Addr::LOCALHOST.into(), 80).unwrap(),
    ]);
    assert_eq!(combined, rules.name_access(&name(SITE)));
}

#[tokio::test]
async fn service_hints_and_egress_must_match_both_sets() {
    let policy = DnsRules::new([
        DnsRule::local_ipv4(name(SITE), non_empty_vec![FIRST, SECOND], 10).unwrap(),
        DnsRule::local_ipv4(name("edge"), non_empty_vec![SECOND, THIRD], 20).unwrap(),
    ]);
    let ty = RecordType::HTTPS;
    let ips = [FIRST.octets(), SECOND.octets(), THIRD.octets()].concat();
    let data = binding(1, name("edge").as_wire(), &[(4, &ips)]);
    let packet = response(SITE, ty, &[record(ty, &data)]);
    let answer = reply(forward(policy.clone(), query(SITE, ty), packet).await);
    let binding = answer.answers()[0]
        .value()
        .data()
        .as_service_binding()
        .unwrap();
    assert_eq!(binding.ipv4_hints().unwrap(), &[SECOND]);

    for ip in [FIRST, SECOND, THIRD] {
        assert_eq!(
            allows_service_target(&policy, &name(SITE), &name("edge"), ip.into()),
            ip == SECOND,
        );
    }
}

#[tokio::test]
async fn an_alias_only_response_can_finish_locally_without_a_second_exchange() {
    let policy =
        DnsRules::new([
            DnsRule::local_ipv4(name("edge"), non_empty_vec![SECOND, FIRST], 30).unwrap(),
        ]);
    let input = query(SITE, RecordType::A);
    let server = DnsPolicyLayer::new(policy).layer(Exchange::new([Step {
        expected: input.clone(),
        reply: response(
            SITE,
            RecordType::A,
            &[record(RecordType::CNAME, name("edge").as_wire())],
        ),
    }]));
    let answer = reply(server.resolve(ServiceInput::new(input)).await.unwrap());
    assert_eq!(answer.question().unwrap().name(), &name("edge"));
    assert_set(&answer, &[SECOND.into(), FIRST.into()], 30);
    assert_eq!(server.get_ref().calls(), 1);
}

#[tokio::test]
async fn local_only_names_answer_both_families_even_when_one_is_empty() {
    let v6 = Ipv6Addr::LOCALHOST;
    let policy = DnsRules::new([
        DnsRule::local_ipv4(name(SITE), non_empty_vec![FIRST, SECOND], 10).unwrap(),
        DnsRule::local_no_data(name(SITE), IpFamily::V6),
        DnsRule::local_no_data(name("other"), IpFamily::V4),
        DnsRule::local_address(name("other"), v6.into(), 60).unwrap(),
    ]);
    assert!(!allows_destination(&policy, &name(SITE), v6.into()));
    assert!(!allows_destination(
        &policy,
        &name("other"),
        FIRST.to_ipv6_mapped().into()
    ));
    assert_eq!(
        policy.name_access(&name(SITE)),
        DnsNameAccess::local_ipv4(non_empty_vec![FIRST, SECOND], 10)
            .unwrap()
            .intersect(DnsNameAccess::local_no_data(IpFamily::V6))
    );

    let server = DnsPolicyLayer::new(policy).layer(Exchange::default());
    let ask = |owner, ty| server.serve(ServiceInput::new(query(owner, ty)));
    for (owner, ty) in [(SITE, RecordType::AAAA), ("other", RecordType::A)] {
        let empty = reply(ask(owner, ty).await.unwrap());
        assert_eq!(empty.header().response_code(), ResponseCode::NoError);
        assert!(empty.answers().is_empty());
        assert!(empty.authority().is_empty());
        assert_eq!(empty.question().unwrap().record_type(), ty);
    }
    let a = reply(ask(SITE, RecordType::A).await.unwrap());
    assert_set(&a, &[FIRST.into(), SECOND.into()], 10);
    let aaaa = reply(ask("other", RecordType::AAAA).await.unwrap());
    assert_set(&aaaa, &[v6.into()], 60);
    assert_eq!(server.get_ref().calls(), 0);
}

#[tokio::test]
async fn exact_rules_include_the_owner_and_options_in_the_size_limit() {
    // At "a" the question takes seven octets and each compressed A
    // record takes sixteen. Leave eleven octets for an empty OPT.
    let addresses =
        |len| NonEmptyVec::from_vec((1u32..=len).map(Ipv4Addr::from).collect()).unwrap();
    let rule = DnsRule::local_ipv4(name("a"), addresses(4094), 10).unwrap();
    let server = DnsPolicyLayer::new(DnsRules::new([rule])).layer(Exchange::default());
    let request = QueryBuilder::new(ID, &name("a"), RecordType::A)
        .with_edns(u16::MAX, EdnsFlags::DNSSEC_OK)
        .encode()
        .unwrap();
    let answer = reply(server.serve(ServiceInput::new(request)).await.unwrap());
    assert_eq!(answer.answers().len(), 4094);
    assert!(answer.edns().unwrap().dnssec_ok());
    assert_eq!(server.get_ref().calls(), 0);

    assert_eq!(
        DnsRule::local_ipv4(name("a"), addresses(4095), 10).unwrap_err(),
        EncodeError::TooLong
    );
    DnsRule::local_ipv4(name("."), addresses(4100), 10).unwrap();
}

#[tokio::test]
async fn a_dynamic_set_that_exceeds_the_actual_reply_limit_fails_closed() {
    struct Dynamic(DnsNameAccess);
    impl DnsPolicy for Dynamic {
        fn name_access(&self, _: &Name) -> DnsNameAccess {
            self.0.clone()
        }

        fn destination_action(&self, _: &DnsDestination<'_>) -> DnsRuleAction {
            DnsRuleAction::Allow
        }
    }

    // Dynamic policies can reuse a set for owners of different lengths.
    let addresses = NonEmptyVec::from_vec((1u32..=4100).map(Ipv4Addr::from).collect()).unwrap();
    let policy = Arc::new(Dynamic(DnsNameAccess::local_ipv4(addresses, 10).unwrap()));
    let server = DnsPolicyLayer::new(policy).layer(Exchange::default());
    assert_refusal(
        server
            .serve(ServiceInput::new(query(SITE, RecordType::A)))
            .await
            .unwrap(),
    );
    assert_eq!(server.get_ref().calls(), 0);
}

#[test]
fn validate_size_and_lifetime_before_installing_a_rule() {
    let v4 = NonEmptyVec::from_vec((1u32..=4500).map(Ipv4Addr::from).collect()).unwrap();
    let v6 = NonEmptyVec::from_vec((1u128..=2500).map(Ipv6Addr::from).collect()).unwrap();
    assert_eq!(DnsNameAccess::local_ipv4(v4, 60), Err(EncodeError::TooLong));
    assert_eq!(DnsNameAccess::local_ipv6(v6, 60), Err(EncodeError::TooLong));
    assert_eq!(
        DnsNameAccess::local_ipv4(non_empty_vec![FIRST, SECOND], 1 << 31),
        Err(EncodeError::InvalidTtl)
    );
    assert_eq!(
        DnsRule::local_ipv6(name(SITE), non_empty_vec![Ipv6Addr::LOCALHOST], 1 << 31).unwrap_err(),
        EncodeError::InvalidTtl
    );
}
