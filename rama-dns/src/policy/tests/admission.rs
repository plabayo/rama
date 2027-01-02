use super::*;
use crate::wire::EncodeError;

fn extra(request: &[u8], records: &[Vec<u8>]) -> Bytes {
    let mut packet = request.to_vec();
    packet[10..12].copy_from_slice(&(records.len() as u16).to_be_bytes());
    for record in records {
        packet.extend(record);
    }
    packet.into()
}

#[tokio::test]
async fn errors_and_probes_never_dispatch() {
    let server = DnsPolicyLayer::new(DnsRules::default()).layer(Exchange::default());
    let ask = |input| server.serve(ServiceInput::new(input));
    let q = question(SITE, RecordType::A);
    let opt = record_wire(b"\0", RecordType::OPT, 4096, 0x8000, &[]);
    let probe = dns_message(ID, 0x0110, [0; 4], &[]);

    for packet in [
        Bytes::copy_from_slice(&probe),
        extra(&probe, std::slice::from_ref(&opt)),
    ] {
        let has_opt = packet.len() > MessageHeader::WIRE_LEN;
        let msg = reply(ask(packet).await.unwrap());
        assert_eq!(msg.header().flags().bits(), 0x8110);
        assert!(msg.questions().is_empty());
        assert_eq!(msg.edns().is_some(), has_opt);
        if let Some(edns) = msg.edns() {
            assert_eq!(edns.udp_payload_size(), 512);
            assert!(edns.dnssec_ok());
        }
    }

    for packet in [
        dns_message(ID, 0, [2, 0, 0, 0], &q.repeat(2)).into(),
        dns_message(ID, 0, [1, 0, 0, 0], b"\xc0\x0c").into(),
        dns_message(ID, 0x0200, [1, 0, 0, 0], &q).into(),
        extra(&probe, &[opt.clone(), opt.clone()]),
        query(SITE, RecordType::A).slice(..14),
    ] {
        let msg = reply(ask(packet).await.unwrap());
        assert_eq!(msg.header().response_code(), ResponseCode::FormErr);
        assert!(msg.questions().is_empty());
    }
    for flags in [0x2000, 0x2800, 0x7800] {
        let DnsResponse::Reply(bytes) = ask(dns_message(ID, flags, [1, 0, 0, 0], &q).into())
            .await
            .unwrap()
        else {
            panic!("expected NOTIMP")
        };
        assert_eq!(bytes.as_ref(), dns_message(ID, flags | 0x8004, [0; 4], &[]));
    }
    for ty in [RecordType::AXFR, RecordType::IXFR] {
        assert_refusal(ask(query(SITE, ty)).await.unwrap());
    }
    let unsupported = extra(
        &probe,
        &[record_wire(b"\0", RecordType::OPT, 1232, 1 << 16, &[])],
    );
    let msg = reply(ask(unsupported).await.unwrap());
    assert_eq!(
        msg.response_code().maybe_response_code(),
        Some(ResponseCode::BADVERS)
    );
    assert_eq!(msg.edns().unwrap().version(), 0);

    for packet in [
        Bytes::new(),
        response(SITE, RecordType::A, &[]),
        Bytes::from(vec![0; 65536]),
    ] {
        assert_eq!(ask(packet).await.unwrap(), DnsResponse::NoResponse);
    }
    assert_eq!(server.get_ref().calls(), 0);
}

#[tokio::test]
async fn signed_transactions_cannot_receive_unsigned_local_results() {
    let server = DnsPolicyLayer::new(DnsRules::new([
        DnsRule::local_address(name("local"), Ipv4Addr::LOCALHOST.into(), 5).unwrap(),
        DnsRule::local_no_data(name("local"), IpFamily::V6),
        DnsRule::exact(name(SITE), DnsRuleAction::Deny),
    ]))
    .layer(Exchange::default());
    for signature in [
        record(RecordType::TSIG, &[0; 17]),
        record(RecordType::SIG, &[0; 20]),
    ] {
        let opt = record_wire(b"\0", RecordType::OPT, 512, 0, &[]);
        for packet in [
            extra(
                &query(SITE, RecordType::A),
                std::slice::from_ref(&signature),
            ),
            extra(
                &query("local", RecordType::A),
                std::slice::from_ref(&signature),
            ),
            extra(
                &query("local", RecordType::AAAA),
                std::slice::from_ref(&signature),
            ),
            extra(
                &query(SITE, RecordType::AXFR),
                std::slice::from_ref(&signature),
            ),
            extra(
                &dns_message(ID, 0x2800, [1, 0, 0, 0], &question(SITE, RecordType::A)),
                std::slice::from_ref(&signature),
            ),
            extra(
                &query(SITE, RecordType::A),
                &[opt.clone(), opt, signature.clone()],
            ),
        ] {
            assert_eq!(
                server.serve(ServiceInput::new(packet)).await.unwrap(),
                DnsResponse::NoResponse
            );
        }

        let request = extra(
            &query(SITE, RecordType::A),
            std::slice::from_ref(&signature),
        );
        let answer = extra(
            &response(SITE, RecordType::A, &[record(RecordType::A, &BLOCKED)]),
            &[signature],
        );
        assert_eq!(
            forward(DnsRules::default(), request.clone(), answer.clone()).await,
            DnsResponse::Reply(answer.clone())
        );
        assert_eq!(
            forward(DnsRules::new([deny_ips()]), request, answer).await,
            DnsResponse::NoResponse
        );
    }
    assert_eq!(server.get_ref().calls(), 0);
}

#[tokio::test]
async fn reject_malformed_uncorrelated_or_truncated_replies() {
    let request = query(SITE, RecordType::A);
    for invalid in [
        Bytes::new(),
        request.clone(),
        response("other", RecordType::A, &[]),
        response("WWW.EXAMPLE", RecordType::A, &[]),
        extra(
            &response(SITE, RecordType::A, &[record(RecordType::A, &BLOCKED)]),
            &[record(RecordType::TSIG, &[0; 17])],
        ),
        response(SITE, RecordType::AAAA, &[]),
        dns_message(ID + 1, 0x8002, [0; 4], &[]).into(),
        dns_message(ID, 0x8200, [1, 0, 0, 0], &question(SITE, RecordType::A)).into(),
        dns_message(
            ID,
            0x8002,
            [0, 0, 0, 1],
            &record_wire(b"\0", RecordType::A, 1, 1, &ALLOWED),
        )
        .into(),
    ] {
        let server = DnsPolicyLayer::new(DnsRules::default()).layer(Exchange::new([Step {
            expected: request.clone(),
            reply: invalid,
        }]));
        assert!(matches!(
            server.serve(ServiceInput::new(request.clone())).await,
            Err(DnsPolicyError::InvalidResponse)
        ));
    }
    let error = Bytes::from(dns_message(ID, 0x8002, [0; 4], &[]));
    assert_eq!(
        forward(DnsRules::default(), request, error.clone()).await,
        DnsResponse::Reply(error)
    );
}

#[tokio::test]
async fn local_answers_copy_only_safe_fields() {
    let q = QueryBuilder::new(ID, &name(SITE), RecordType::A)
        .with_checking_disabled(true)
        .with_edns(4096, EdnsFlags::DNSSEC_OK)
        .encode()
        .unwrap();
    let server = DnsPolicyLayer::new(DnsRules::new([DnsRule::local_address(
        name(SITE),
        IpAddr::from(ALLOWED),
        35,
    )
    .unwrap()]))
    .layer(Exchange::default());
    let msg = reply(server.serve(ServiceInput::new(q)).await.unwrap());
    assert_eq!(msg.header().flags().bits(), 0x8110);
    assert_eq!(msg.edns().unwrap().udp_payload_size(), 512);
    assert!(msg.edns().unwrap().dnssec_ok());
    assert_eq!(msg.answers()[0].value().ttl(), 35);
    assert_eq!(
        DnsRule::local_address(name(SITE), IpAddr::from(ALLOWED), 1 << 31).unwrap_err(),
        EncodeError::InvalidTtl
    );
}

#[tokio::test]
async fn local_recursion_flag_and_unassigned_request_flags() {
    let server = DnsPolicyLayer::new(DnsRules::new([
        DnsRule::local_address(name(SITE), ALLOWED.into(), 60).unwrap(),
        DnsRule::exact(name("denied"), DnsRuleAction::Deny),
    ]))
    .with_recursion_available(true)
    .layer(Exchange::default());
    for input in [
        Bytes::from(dns_message(
            ID,
            0x0040,
            [1, 0, 0, 0],
            &question(SITE, RecordType::A),
        )),
        query("denied", RecordType::A),
        dns_message(ID, 0x0040, [0; 4], &[]).into(),
        dns_message(ID, 0, [2, 0, 0, 0], &[]).into(),
    ] {
        let msg = reply(server.serve(ServiceInput::new(input)).await.unwrap());
        assert!(msg.header().is_recursion_available());
        assert!(!msg.header().flags().has_reserved_bit());
    }
    assert_eq!(server.get_ref().calls(), 0);
    let request = Bytes::from(dns_message(
        ID,
        0x0040,
        [1, 0, 0, 0],
        &question(SITE, RecordType::A),
    ));
    let packet = response(SITE, RecordType::A, &[record(RecordType::A, &ALLOWED)]);
    assert_eq!(
        forward(DnsRules::default(), request, packet.clone()).await,
        DnsResponse::Reply(packet)
    );
}
