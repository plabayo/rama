use super::*;

#[test]
fn exceptions_and_whole_label_boundaries() {
    let policy = DnsRules::new([
        DnsRule::exact_for(name("ok.example"), IpFamily::V4, DnsRuleAction::Allow),
        DnsRule::suffix(name("Example."), DnsRuleAction::Deny),
        DnsRule::suffix_for(name("EXAMPLE"), IpFamily::V4, DnsRuleAction::Deny),
    ]);
    let v4 = IpAddr::from(ALLOWED);
    let v6 = IpAddr::V6(Ipv6Addr::LOCALHOST);
    let allowed = |site, ip| allows_destination(&policy, &name(site), ip);

    assert!(allowed("OK.EXAMPLE.", v4));
    assert!(!allowed("ok.example", v6));
    assert!(!allowed("example", v4));
    assert!(!allowed("x.ok.example", v4));
    assert!(allowed("notexample", v4));
    assert!(allowed(r"x\007example", v4));
    assert!(!allows_destination(&policy, &name(SITE), v4));
    assert!(!allowed(SITE, v6));
}

#[test]
fn network_boundaries_and_precedence() {
    let policy = DnsRules::new([
        DnsRule::network(
            "192.0.2.9\n2001:db8::9".parse().unwrap(),
            DnsRuleAction::Allow,
        ),
        DnsRule::network(
            "192.0.2.8/30\n2001:db8::8/126".parse().unwrap(),
            DnsRuleAction::Deny,
        ),
    ]);
    for prefix in ["192.0.2.", "2001:db8::", "::ffff:192.0.2."] {
        for tail in 7..=12 {
            let text = if prefix.ends_with('.') {
                format!("{prefix}{tail}")
            } else {
                format!("{prefix}{tail:x}")
            };
            assert_eq!(
                allows_destination(&policy, &name(SITE), text.parse().unwrap()),
                matches!(tail, 7 | 9 | 12),
                "{text}"
            );
        }
    }
}

#[tokio::test]
async fn ipv6_filter_retains_order_ttls_and_unrelated_opaque_data() {
    let ty = RecordType::AAAA;
    let blocked = "2001:db8:1::1".parse::<Ipv6Addr>().unwrap();
    let allowed = "2001:db8:2::1".parse::<Ipv6Addr>().unwrap();
    let unknown = RecordType::from(65400);
    let mut body = question(SITE, ty);
    body.extend(record_wire(OWNER, ty, 1, 33, &allowed.octets()));
    body.extend(record(ty, &blocked.octets()));
    body.extend(record(unknown, b"\xc0\x0c"));
    body.extend(record(ty, &Ipv6Addr::LOCALHOST.octets()));
    body.extend(record(RecordType::A, &BLOCKED));
    body.extend(record_wire(
        name("other").as_wire(),
        RecordType::A,
        1,
        78,
        &ALLOWED,
    ));
    let packet = dns_message(ID, 0x85a0, [1, 4, 1, 1], &body);
    let result = reply(forward(DnsRules::new([deny_ips()]), query(SITE, ty), packet.into()).await);
    assert_eq!(result.header().flags().bits(), 0x8180);
    assert_eq!(result.answers().len(), 3);
    assert_eq!(result.answers()[0].value().ttl(), 33);
    assert_eq!(
        result.answers()[0].value().data(),
        &RecordData::Aaaa(allowed)
    );
    assert_eq!(
        result.answers()[1].value().data(),
        &RecordData::Opaque(Bytes::from_static(b"\xc0\x0c"))
    );
    assert_eq!(
        result.answers()[2].value().data(),
        &RecordData::Aaaa(Ipv6Addr::LOCALHOST)
    );
    assert!(result.authority().is_empty());
    assert_eq!(result.additional()[0].value().name(), &name("other"));
    assert_eq!(result.additional()[0].value().ttl(), 78);
}

#[tokio::test]
async fn one_family_denial_strips_optional_hints_and_related_glue_only() {
    let policy = DnsRules::new([DnsRule::exact_for(
        name(SITE),
        IpFamily::V4,
        DnsRuleAction::Deny,
    )]);
    for ty in [RecordType::HTTPS, RecordType::SVCB, RecordType::ANY] {
        let target = name("edge");
        let v6 = Ipv6Addr::LOCALHOST.octets();
        let data = binding(1, target.as_wire(), &[(4, &ALLOWED), (6, &v6)]);
        let mut body = question(SITE, ty);
        body.extend(record(
            if ty == RecordType::ANY {
                RecordType::HTTPS
            } else {
                ty
            },
            &data,
        ));
        body.extend(record_wire(
            target.as_wire(),
            RecordType::A,
            1,
            23,
            &ALLOWED,
        ));
        body.extend(record_wire(target.as_wire(), RecordType::AAAA, 1, 23, &v6));
        body.extend(record_wire(
            name("other").as_wire(),
            RecordType::A,
            1,
            23,
            &ALLOWED,
        ));
        let packet = dns_message(ID, 0x8180, [1, 1, 0, 3], &body);
        let result = reply(forward(policy.clone(), query(SITE, ty), packet.into()).await);
        let RecordData::ServiceBinding(service) = result.answers()[0].value().data() else {
            panic!("expected binding")
        };
        assert_eq!(service.ipv4_hints(), None);
        assert_eq!(service.ipv6_hints().unwrap(), &[Ipv6Addr::LOCALHOST]);
        assert_eq!(result.additional().len(), 2);
        assert_eq!(
            result.additional()[0].value().record_type(),
            RecordType::AAAA
        );
        assert_eq!(result.additional()[1].value().name(), &name("other"));
    }
}

#[tokio::test]
async fn unsafe_edits_never_release_the_original() {
    let policy = DnsRules::new([deny_ips()]);
    let mut signature = [0; 20];
    signature[1] = 1; // RRSIG covering A
    for extra in [
        record(RecordType::RRSIG, &signature),
        record(RecordType::MX, b"\0\x02\xc0\x0c"),
    ] {
        let answer = response(
            SITE,
            RecordType::A,
            &[
                record(RecordType::A, &BLOCKED),
                record(RecordType::A, &ALLOWED),
                extra,
            ],
        );
        assert_refusal(forward(policy.clone(), query(SITE, RecordType::A), answer).await);
    }

    let mandatory = binding(1, b"\0", &[(0, b"\0\x04"), (4, &BLOCKED)]);
    let answer = response(
        SITE,
        RecordType::HTTPS,
        &[record(RecordType::HTTPS, &mandatory)],
    );
    assert_refusal(forward(policy, query(SITE, RecordType::HTTPS), answer).await);
}

#[tokio::test]
async fn negative_and_unknown_answers_stay_byte_exact() {
    let ty = RecordType::from(65400);
    let policy = DnsRules::new([deny_ips()]);
    let opaque = response(SITE, ty, &[record(ty, b"\x80\xff")]);
    assert_eq!(
        forward(policy.clone(), query(SITE, ty), opaque.clone()).await,
        DnsResponse::Reply(opaque)
    );

    for code in [ResponseCode::NoError, ResponseCode::NXDomain] {
        let mut body = question(SITE, RecordType::A);
        let mut soa = [0; 22];
        soa[21] = 30;
        body.extend(record_wire(
            name("example").as_wire(),
            RecordType::SOA,
            1,
            90,
            &soa,
        ));
        let packet = Bytes::from(dns_message(
            ID,
            0x81a0 | u16::from(u8::from(code)),
            [1, 0, 1, 0],
            &body,
        ));
        let result =
            reply(forward(policy.clone(), query(SITE, RecordType::A), packet.clone()).await);
        assert_eq!(result.as_wire(), packet.as_ref());
        let rr = result.authority()[0].value();
        let RecordData::Soa(soa) = rr.data() else {
            panic!("expected SOA")
        };
        assert_eq!(rr.ttl().min(soa.minimum()), 30);
    }
}

#[test]
fn indexed_and_small_rule_sets_agree_on_order_and_binary_labels() {
    let rules = [
        DnsRule::suffix_for(name("Example."), IpFamily::V6, DnsRuleAction::Deny),
        DnsRule::exact_for(name("EXAMPLE"), IpFamily::V4, DnsRuleAction::Deny),
        DnsRule::exact(name("ok.example"), DnsRuleAction::Allow),
        DnsRule::suffix_for(name("example"), IpFamily::V4, DnsRuleAction::Deny),
        DnsRule::suffix_for(name("."), IpFamily::V6, DnsRuleAction::Deny),
        // Later matches in the same bucket cannot replace either family.
        DnsRule::suffix(name("ok.example"), DnsRuleAction::Deny),
        DnsRule::suffix(name("example"), DnsRuleAction::Allow),
        DnsRule::suffix(name("example"), DnsRuleAction::Deny),
    ];
    let small = DnsRules::new(rules.clone());
    let indexed = DnsRules::new(rules.into_iter().chain(
        (0..100).map(|i| DnsRule::exact(name(&format!("host{i}.test")), DnsRuleAction::Deny)),
    ));
    for site in [
        ".",
        "EXAMPLE",
        "ok.Example.",
        SITE,
        "example.net",
        r"x\007example",
    ] {
        let owner = name(site);
        for ip in [IpAddr::from(ALLOWED), IpAddr::V6(Ipv6Addr::LOCALHOST)] {
            assert_eq!(
                allows_destination(&indexed, &owner, ip),
                allows_destination(&small, &owner, ip),
                "{site}"
            );
        }
    }
    assert!(!allows_destination(
        &indexed,
        &name("HOST99.TEST"),
        IpAddr::from(ALLOWED)
    ));
}

#[tokio::test]
async fn v6_denial_is_independent_and_network_rules_also_cover_local_answers() {
    let v6 = "2001:db8:1::1".parse::<Ipv6Addr>().unwrap();
    let policy = DnsRules::new([
        DnsRule::exact_for(name(SITE), IpFamily::V6, DnsRuleAction::Deny),
        DnsRule::local_address(name(SITE), ALLOWED.into(), 15).unwrap(),
        DnsRule::local_address(name("local"), IpAddr::V6(v6), 15).unwrap(),
        deny_ips(),
    ]);
    let server = DnsPolicyLayer::new(policy.clone()).layer(Exchange::default());
    let ask = |owner: &str, ty| server.serve(ServiceInput::new(query(owner, ty)));
    assert_refusal(ask(SITE, RecordType::AAAA).await.unwrap());
    assert_refusal(ask("local", RecordType::AAAA).await.unwrap());
    assert_eq!(
        reply(ask(SITE, RecordType::A).await.unwrap())
            .answers()
            .len(),
        1
    );
    assert_eq!(server.get_ref().calls(), 0);

    let data = binding(
        1,
        b"\0",
        &[(4, &ALLOWED), (6, &Ipv6Addr::LOCALHOST.octets())],
    );
    let answer = response(SITE, RecordType::HTTPS, &[record(RecordType::HTTPS, &data)]);
    let msg = reply(forward(policy, query(SITE, RecordType::HTTPS), answer).await);
    let RecordData::ServiceBinding(service) = msg.answers()[0].value().data() else {
        panic!("expected binding");
    };
    assert!(service.ipv6_hints().is_none());
    assert_eq!(service.ipv4_hints().unwrap(), &[Ipv4Addr::from(ALLOWED)]);

    let denied = response(
        SITE,
        RecordType::AAAA,
        &[record(RecordType::AAAA, &v6.octets())],
    );
    assert_refusal(
        forward(
            DnsRules::new([deny_ips()]),
            query(SITE, RecordType::AAAA),
            denied,
        )
        .await,
    );
}

#[tokio::test]
async fn ipv4_mapped_addresses_must_pass_both_family_checks() {
    let v4 = Ipv4Addr::from(ALLOWED);
    let mapped = v4.to_ipv6_mapped();
    let policy = DnsRules::new([DnsRule::exact_for(
        name(SITE),
        IpFamily::V4,
        DnsRuleAction::Deny,
    )]);
    assert!(!allows_destination(&policy, &name(SITE), mapped.into()));
    assert!(allows_destination(
        &policy,
        &name(SITE),
        Ipv6Addr::LOCALHOST.into()
    ));

    let packet = response(
        SITE,
        RecordType::AAAA,
        &[record(RecordType::AAAA, &mapped.octets())],
    );
    assert_refusal(forward(policy.clone(), query(SITE, RecordType::AAAA), packet).await);
    let hints = binding(1, b"\0", &[(6, &mapped.octets())]);
    let packet = response(
        SITE,
        RecordType::HTTPS,
        &[record(RecordType::HTTPS, &hints)],
    );
    let msg = reply(forward(policy, query(SITE, RecordType::HTTPS), packet).await);
    let RecordData::ServiceBinding(service) = msg.answers()[0].value().data() else {
        panic!("expected binding");
    };
    assert!(service.ipv6_hints().is_none());

    let v6_denied = DnsRules::new([DnsRule::exact_for(
        name(SITE),
        IpFamily::V6,
        DnsRuleAction::Deny,
    )]);
    assert!(!allows_destination(&v6_denied, &name(SITE), mapped.into()));
    assert!(allows_destination(&v6_denied, &name(SITE), v4.into()));
}

#[tokio::test]
async fn local_override_constrains_other_replies_and_egress() {
    let policy = DnsRules::new([DnsRule::local_address(name(SITE), ALLOWED.into(), 15).unwrap()]);
    assert!(!allows_destination(&policy, &name(SITE), BLOCKED.into()));
    assert!(allows_destination(&policy, &name(SITE), ALLOWED.into()));
    let data = binding(1, b"\0", &[(4, &BLOCKED)]);
    let packet = response(
        SITE,
        RecordType::ANY,
        &[
            record(RecordType::A, &BLOCKED),
            record(RecordType::HTTPS, &data),
            record(RecordType::AAAA, &Ipv6Addr::LOCALHOST.octets()),
        ],
    );
    let msg = reply(forward(policy.clone(), query(SITE, RecordType::ANY), packet).await);
    assert_eq!(msg.answers().len(), 2);
    let RecordData::ServiceBinding(service) = msg.answers()[0].value().data() else {
        panic!("expected binding");
    };
    assert!(service.ipv4_hints().is_none());
    assert_eq!(msg.answers()[1].value().record_type(), RecordType::AAAA);

    let packet = response(
        "origin",
        RecordType::A,
        &[
            record(RecordType::CNAME, name(SITE).as_wire()),
            record_wire(name(SITE).as_wire(), RecordType::A, 1, 15, &BLOCKED),
        ],
    );
    assert_refusal(forward(policy, query("origin", RecordType::A), packet).await);
}

#[test]
fn suffix_rules_include_port_prefixed_services() {
    let service = name("_8443._https.www.example");
    for (rule, allowed) in [
        (DnsRule::exact(name(SITE), DnsRuleAction::Deny), true),
        (DnsRule::suffix(name(SITE), DnsRuleAction::Deny), false),
    ] {
        assert_eq!(
            allows_destination(&DnsRules::new([rule]), &service, ALLOWED.into()),
            allowed
        );
    }
}
