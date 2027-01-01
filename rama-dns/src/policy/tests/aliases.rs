use super::*;
use rama_utils::macros::nonzero;

fn step(owner: &str, ty: RecordType, record: Vec<u8>) -> Step {
    Step {
        expected: query(owner, ty),
        reply: response(owner, ty, &[record]),
    }
}

fn cname(owner: &str, target: &str) -> Step {
    step(
        owner,
        RecordType::A,
        record(RecordType::CNAME, name(target).as_wire()),
    )
}

async fn resolve(policy: DnsRules, steps: Vec<Step>) -> DnsResponse {
    resolve_with_layer(DnsPolicyLayer::new(policy), steps).await
}

async fn resolve_with_layer(layer: DnsPolicyLayer<DnsRules>, steps: Vec<Step>) -> DnsResponse {
    let count = steps.len();
    let input = ServiceInput::new(steps[0].expected.clone());
    let server = layer.layer(Exchange::new(steps));
    let decision = server.resolve(input).await.unwrap();
    assert_eq!(server.get_ref().calls(), count);
    decision
}

#[tokio::test]
async fn separate_queries_recheck_aliases_and_final_addresses() {
    let policy = DnsRules::new([
        DnsRule::exact_for(name("blocked"), IpFamily::V4, DnsRuleAction::Deny),
        deny_ips(),
    ]);
    let denied = resolve(
        policy.clone(),
        vec![cname(SITE, "one"), cname("one", "blocked")],
    )
    .await;
    assert_refusal(denied);

    let last = step("edge", RecordType::A, record(RecordType::A, &BLOCKED));
    assert_refusal(resolve(policy.clone(), vec![cname(SITE, "edge"), last]).await);

    let last = step("edge", RecordType::A, record(RecordType::A, &ALLOWED));
    let terminal = reply(resolve(policy, vec![cname(SITE, "edge"), last]).await);
    assert_eq!(terminal.questions()[0].value().name(), &name("edge"));
    assert_eq!(
        terminal.answers()[0].value().data(),
        &RecordData::A(ALLOWED.into())
    );
}

#[tokio::test]
async fn loops_and_hop_limit_span_packets() {
    assert_refusal(
        resolve(
            DnsRules::default(),
            vec![cname(SITE, "a"), cname("a", "WWW.EXAMPLE.")],
        )
        .await,
    );
    for (policy, limit) in [
        (DnsPolicyLayer::new(DnsRules::default()), 16),
        (
            DnsPolicyLayer::new(DnsRules::default()).with_alias_limit(nonzero!(1)),
            1,
        ),
        (
            DnsPolicyLayer::new(DnsRules::default()).with_alias_limit(nonzero!(24)),
            24,
        ),
    ] {
        let chain = || (0..limit).map(|i| cname(&i.to_string(), &(i + 1).to_string()));
        let last = limit.to_string();
        let over = chain().chain([cname(&last, "extra")]).collect();
        assert_refusal(resolve_with_layer(policy.clone(), over).await);

        let terminal = step(&last, RecordType::A, record(RecordType::A, &ALLOWED));
        let steps = chain().chain([terminal]).collect();
        assert_eq!(
            reply(resolve_with_layer(policy, steps).await)
                .answers()
                .len(),
            1
        );
    }
}

#[tokio::test]
async fn relay_checks_every_target_without_charging_direct_offers_as_aliases() {
    let ty = RecordType::HTTPS;
    let mut offers: Vec<_> = (0..128)
        .map(|i| record(ty, &binding(1, name(&format!("edge{i}")).as_wire(), &[])))
        .collect();
    let wide = response(SITE, ty, &offers);
    let policy = DnsPolicyLayer::new(DnsRules::default()).with_alias_limit(nonzero!(1));
    let unchanged = forward_with_layer(policy.clone(), query(SITE, ty), wide.clone()).await;
    assert_eq!(unchanged, DnsResponse::Reply(wide.clone()));

    let restricted = DnsRules::new([DnsRule::exact(name("edge127"), DnsRuleAction::Deny)]);
    assert_refusal(forward(restricted, query(SITE, ty), wide).await);

    // One of the targets actually redirects. Repeated offers consume
    // the same path once. A second redirect exceeds this relay's budget.
    offers.push(offers[0].clone());
    for (owner, target) in [("edge0", "mid"), ("mid", "last")] {
        offers.push(record_wire(
            name(owner).as_wire(),
            RecordType::CNAME,
            1,
            60,
            name(target).as_wire(),
        ));
        let packet = response(SITE, ty, &offers);
        let decision = forward_with_layer(policy.clone(), query(SITE, ty), packet.clone()).await;
        if target == "mid" {
            assert_eq!(decision, DnsResponse::Reply(packet));
        } else {
            assert_refusal(decision);
        }
    }
}

#[tokio::test]
async fn relay_applies_subtree_aliases_to_service_targets() {
    let ty = RecordType::HTTPS;
    let packet = response(
        SITE,
        ty,
        &[
            record(ty, &binding(1, name("edge.old").as_wire(), &[])),
            record_wire(
                name("OLD").as_wire(),
                RecordType::DNAME,
                1,
                60,
                name("new").as_wire(),
            ),
        ],
    );
    let denied = DnsRules::new([DnsRule::exact(name("edge.new"), DnsRuleAction::Deny)]);
    assert_refusal(forward(denied, query(SITE, ty), packet).await);
}

#[tokio::test]
async fn relay_depth_limit_applies_within_one_packet() {
    let ty = RecordType::A;
    let packet = response(
        SITE,
        ty,
        &[
            record(RecordType::CNAME, name("first").as_wire()),
            record_wire(
                name("first").as_wire(),
                RecordType::CNAME,
                1,
                60,
                name("last").as_wire(),
            ),
            record_wire(name("last").as_wire(), ty, 1, 60, &ALLOWED),
        ],
    );
    let shallow = DnsPolicyLayer::new(DnsRules::default()).with_alias_limit(nonzero!(1));
    assert_refusal(forward_with_layer(shallow, query(SITE, ty), packet.clone()).await);
    let allowed = DnsPolicyLayer::new(DnsRules::default()).with_alias_limit(nonzero!(2));
    assert_eq!(
        forward_with_layer(allowed, query(SITE, ty), packet.clone()).await,
        DnsResponse::Reply(packet)
    );
}

#[tokio::test]
async fn subtree_substitution_and_synthesized_cname_must_agree() {
    let subtree = || {
        record_wire(
            name("Example").as_wire(),
            RecordType::DNAME,
            1,
            80,
            name("new").as_wire(),
        )
    };
    let policy = DnsRules::new([DnsRule::exact_for(
        name("www.new"),
        IpFamily::V4,
        DnsRuleAction::Deny,
    )]);
    assert_refusal(resolve(policy, vec![step(SITE, RecordType::A, subtree())]).await);

    let first = Step {
        expected: query(SITE, RecordType::A),
        reply: response(
            SITE,
            RecordType::A,
            &[
                record(RecordType::CNAME, name("www.new").as_wire()),
                subtree(),
            ],
        ),
    };
    let last = step("www.new", RecordType::A, record(RecordType::A, &ALLOWED));
    assert_eq!(
        reply(resolve(DnsRules::default(), vec![first, last]).await)
            .answers()
            .len(),
        1
    );

    let answer = response(
        SITE,
        RecordType::A,
        &[
            subtree(),
            record(RecordType::CNAME, name("other").as_wire()),
        ],
    );
    assert_refusal(forward(DnsRules::default(), query(SITE, RecordType::A), answer).await);

    // DNAME leaves its owner alone.
    let answer = response("example", RecordType::A, &[subtree()]);
    assert_eq!(
        forward(
            DnsRules::default(),
            query("example", RecordType::A),
            answer.clone()
        )
        .await,
        DnsResponse::Reply(answer)
    );
}

#[tokio::test]
async fn alias_mode_carries_original_family_without_poisoning_another_client() {
    let ty = RecordType::HTTPS;
    let alias = record(ty, &binding(0, name("edge").as_wire(), &[]));
    let service = record(ty, &binding(1, b"\0", &[(4, &ALLOWED)]));
    let policy = DnsRules::new([DnsRule::exact_for(
        name(SITE),
        IpFamily::V4,
        DnsRuleAction::Deny,
    )]);
    let result = reply(
        resolve(
            policy.clone(),
            vec![step(SITE, ty, alias), step("edge", ty, service.clone())],
        )
        .await,
    );
    let RecordData::ServiceBinding(binding) = result.answers()[0].value().data() else {
        panic!("expected binding")
    };
    assert!(binding.ipv4_hints().is_none());

    let direct = response("edge", ty, &[service]);
    assert_eq!(
        forward(policy, query("edge", ty), direct.clone()).await,
        DnsResponse::Reply(direct)
    );
}

#[tokio::test]
async fn reversed_any_binding_chain_checks_service_target() {
    let ty = RecordType::ANY;
    let alias = name("alias");
    let target = name("target");
    let mut body = question(SITE, ty);
    body.extend(record_wire(
        alias.as_wire(),
        RecordType::HTTPS,
        1,
        60,
        &binding(1, target.as_wire(), &[]),
    ));
    body.extend(record(RecordType::HTTPS, &binding(0, alias.as_wire(), &[])));
    body.extend(record_wire(
        target.as_wire(),
        RecordType::A,
        1,
        60,
        &ALLOWED,
    ));
    let answer = Bytes::from(dns_message(ID, 0x8180, [1, 2, 0, 1], &body));

    let restricted = DnsRules::new([DnsRule::exact_for(
        name(SITE),
        IpFamily::V4,
        DnsRuleAction::Deny,
    )]);
    let result = reply(forward(restricted, query(SITE, ty), answer.clone()).await);
    assert_eq!(result.answers().len(), 2);
    assert!(result.additional().is_empty());

    let denied = DnsRules::new([DnsRule::exact(target, DnsRuleAction::Deny)]);
    assert_refusal(forward(denied, query(SITE, ty), answer).await);
}

#[tokio::test]
async fn additional_aliases_never_trigger_resolution_or_hide_last_answer() {
    for count in [0, 1] {
        let mut body = question(SITE, RecordType::A);
        if count == 1 {
            body.extend(record(RecordType::A, &BLOCKED));
        }
        body.extend(record(RecordType::CNAME, name("other").as_wire()));
        let answer = Bytes::from(dns_message(ID, 0x8180, [1, count, 0, 1], &body));
        let result = resolve(
            DnsRules::new([deny_ips()]),
            vec![Step {
                expected: query(SITE, RecordType::A),
                reply: answer.clone(),
            }],
        )
        .await;
        if count == 0 {
            assert_eq!(result, DnsResponse::Reply(answer));
        } else {
            assert_refusal(result);
        }
    }
}

#[tokio::test]
async fn alias_mode_does_not_redirect_independent_address_answers() {
    for ty in [RecordType::A, RecordType::ANY] {
        let target = name("edge");
        let mut body = question(SITE, ty);
        body.extend(record(RecordType::A, &ALLOWED));
        body.extend(record(
            RecordType::HTTPS,
            &binding(0, target.as_wire(), &[]),
        ));
        body.extend(record_wire(
            target.as_wire(),
            RecordType::A,
            1,
            55,
            &ALLOWED,
        ));
        let packet = dns_message(ID, 0x8180, [1, 1, 0, 2], &body);
        let policy = DnsRules::new([DnsRule::exact_for(
            target,
            IpFamily::V4,
            DnsRuleAction::Deny,
        )]);
        let result = reply(forward(policy, query(SITE, ty), packet.into()).await);
        assert_eq!(result.answers().len(), 1);
        assert_eq!(result.answers()[0].value().name(), &name(SITE));
        assert_eq!(result.additional().len(), 1);
        assert_eq!(
            result.additional()[0].value().record_type(),
            RecordType::HTTPS
        );
    }
}

#[tokio::test]
async fn conflicting_ancillary_alias_at_an_intermediate_owner() {
    let mid = name("mid");
    let end = name("end");
    let mut body = question(SITE, RecordType::A);
    body.extend(record(RecordType::CNAME, mid.as_wire()));
    body.extend(record_wire(
        mid.as_wire(),
        RecordType::CNAME,
        1,
        30,
        end.as_wire(),
    ));
    body.extend(record_wire(end.as_wire(), RecordType::A, 1, 30, &ALLOWED));
    body.extend(record_wire(
        mid.as_wire(),
        RecordType::CNAME,
        1,
        30,
        name("denied").as_wire(),
    ));
    let answer = dns_message(ID, 0x8180, [1, 3, 0, 1], &body);
    let policy = DnsRules::new([DnsRule::exact(name("denied"), DnsRuleAction::Deny)]);
    assert_refusal(forward(policy, query(SITE, RecordType::A), answer.into()).await);
}

#[tokio::test]
async fn alias_mode_only_constrains_addresses_downstream() {
    for ty in [RecordType::HTTPS, RecordType::ANY] {
        let middle = name("middle");
        let target = name("last");
        let mut body = question(SITE, ty);
        body.extend(record(
            RecordType::HTTPS,
            &binding(0, middle.as_wire(), &[]),
        ));
        body.extend(record_wire(
            middle.as_wire(),
            RecordType::HTTPS,
            1,
            55,
            &binding(0, target.as_wire(), &[]),
        ));
        body.extend(record(RecordType::A, &ALLOWED));
        body.extend(record_wire(
            middle.as_wire(),
            RecordType::A,
            1,
            55,
            &ALLOWED,
        ));
        body.extend(record_wire(
            target.as_wire(),
            RecordType::A,
            1,
            55,
            &ALLOWED,
        ));
        let packet = dns_message(ID, 0x8180, [1, 2, 0, 3], &body);
        let policy = DnsRules::new([DnsRule::exact_for(
            target,
            IpFamily::V4,
            DnsRuleAction::Deny,
        )]);
        let result = reply(forward(policy, query(SITE, ty), packet.into()).await);
        assert_eq!(result.additional().len(), 2);
        assert_eq!(result.additional()[0].value().name(), &name(SITE));
        assert_eq!(result.additional()[1].value().name(), &middle);
    }
}

#[tokio::test]
async fn address_and_cname_at_the_same_owner_are_not_an_alias_only_reply() {
    let packet = response(
        SITE,
        RecordType::A,
        &[
            record(RecordType::A, &BLOCKED),
            record(RecordType::CNAME, name("other").as_wire()),
        ],
    );
    let result = resolve(
        DnsRules::new([deny_ips()]),
        vec![Step {
            expected: query(SITE, RecordType::A),
            reply: packet,
        }],
    )
    .await;
    assert_refusal(result);
}

#[tokio::test]
async fn canonical_target_restrictions_reach_hints_at_the_alias() {
    let edge = name("edge");
    let canonical = name("canonical");
    let mut body = question(SITE, RecordType::HTTPS);
    body.extend(record(
        RecordType::HTTPS,
        &binding(1, edge.as_wire(), &[(4, &ALLOWED)]),
    ));
    body.extend(record_wire(
        edge.as_wire(),
        RecordType::CNAME,
        1,
        50,
        canonical.as_wire(),
    ));
    let answer = dns_message(ID, 0x8180, [1, 1, 0, 1], &body);
    let policy = DnsRules::new([DnsRule::exact_for(
        canonical,
        IpFamily::V4,
        DnsRuleAction::Deny,
    )]);
    let result = reply(forward(policy, query(SITE, RecordType::HTTPS), answer.into()).await);
    let RecordData::ServiceBinding(service) = result.answers()[0].value().data() else {
        panic!("expected binding");
    };
    assert!(service.ipv4_hints().is_none());
}

#[tokio::test]
async fn fresh_target_query_keeps_limits_without_replaying_client_options() {
    let ty = RecordType::A;
    let mut body = question(SITE, ty);
    body.extend(record_wire(
        b"\0",
        RecordType::OPT,
        1232,
        0x8000,
        b"\xfd\x01\0\x01x",
    ));
    let first = Step {
        expected: dns_message(ID, 0x0010, [1, 0, 0, 1], &body).into(),
        reply: response(
            SITE,
            ty,
            &[record(RecordType::CNAME, name("edge").as_wire())],
        ),
    };
    let second = Step {
        expected: QueryBuilder::new(ID, &name("edge"), ty)
            .with_recursion_desired(false)
            .with_checking_disabled(true)
            .with_edns(1232, EdnsFlags::DNSSEC_OK)
            .encode()
            .unwrap(),
        reply: response("edge", ty, &[record(ty, &ALLOWED)]),
    };
    assert_eq!(
        reply(resolve(DnsRules::default(), vec![first, second]).await)
            .answers()
            .len(),
        1
    );
}
