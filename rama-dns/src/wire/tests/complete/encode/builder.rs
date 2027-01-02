use super::*;

pub(super) fn edns_query() -> Bytes {
    QueryBuilder::new(
        0x1234,
        &Name::from_presentation("WwW.Example").unwrap(),
        RecordType::A,
    )
    .with_edns(1232, EdnsFlags::DNSSEC_OK)
    .with_checking_disabled(true)
    .encode()
    .unwrap()
}

pub(super) fn local() -> Bytes {
    let request = CompleteMessage::parse_bytes(&edns_query()).unwrap();
    request
        .reply()
        .unwrap()
        .answer(60, &RecordData::A(Ipv4Addr::new(192, 0, 2, 7)))
        .unwrap()
        .encode()
        .unwrap()
}

#[test]
fn query_and_unsigned_local_answer() {
    assert_eq!(
        edns_query().as_ref(),
        b"\x12\x34\x01\x10\0\x01\0\0\0\0\0\x01\
        \x03WwW\x07Example\0\0\x01\0\x01\0\0\x29\x04\xd0\0\0\x80\0\0\0"
    );
    assert_eq!(
        local().as_ref(),
        b"\x12\x34\x81\x10\0\x01\0\x01\0\0\0\x01\
        \x03WwW\x07Example\0\0\x01\0\x01\
        \xc0\x0c\0\x01\0\x01\0\0\0\x3c\0\x04\xc0\0\x02\x07\
        \0\0\x29\x02\0\0\0\x80\0\0\0"
    );

    let msg = CompleteMessage::parse(QUERY).unwrap();
    assert_matches!(
        msg.reply()
            .unwrap()
            .answer(30, &RecordData::A(Ipv4Addr::LOCALHOST)),
        Err(EncodeError::WrongRecordType)
    );
    let query = QueryBuilder::new(1, &Name::root(), RecordType::Unknown(65400))
        .with_recursion_desired(false)
        .encode()
        .unwrap();
    assert_eq!(
        query.as_ref(),
        b"\0\x01\0\0\0\x01\0\0\0\0\0\0\0\xff\x78\0\x01"
    );
    for ty in [
        RecordType::Unknown(1),
        RecordType::OPT,
        RecordType::Reserved,
    ] {
        assert_eq!(
            QueryBuilder::new(0, &Name::root(), ty).encode(),
            Err(EncodeError::UnsupportedOperation)
        );
    }
}

#[test]
fn errors_never_echo_untrusted_sections_or_claims() {
    let malformed = dns_message(42, 0x07f0, [2, 1, 1, 1], &QUERY[12..]);
    assert_eq!(
        CompleteMessage::parse(&malformed).unwrap_err().kind(),
        &Kind::MultipleQuestions
    );
    let header = MessageHeader::parse(&malformed).unwrap();
    assert_eq!(
        header
            .error_response(ResponseCode::FormErr)
            .encode()
            .unwrap()
            .as_ref(),
        b"\0\x2a\x81\x11\0\0\0\0\0\0\0\0"
    );

    let unknown = MessageHeader::parse(&dns_message(7, 0x7800, [0; 4], &[])).unwrap();
    assert_eq!(
        unknown
            .error_response(ResponseCode::NotImp)
            .encode()
            .unwrap()
            .as_ref(),
        b"\0\x07\xf8\x04\0\0\0\0\0\0\0\0"
    );
    assert_eq!(
        unknown.error_response(ResponseCode::BADVERS).encode(),
        Err(EncodeError::UnsupportedOperation)
    );

    let request = CompleteMessage::parse(QUERY).unwrap();
    for (code, flags) in [
        (ResponseCode::Refused, 0x8105),
        (ResponseCode::ServFail, 0x8102),
    ] {
        assert_eq!(
            request.error_response(code).encode().unwrap().as_ref(),
            dns_message(0x1234, flags, [1, 0, 0, 0], &QUERY[12..])
        );
    }
    let response = CompleteMessage::parse_bytes(&local()).unwrap();
    assert_eq!(
        response.error_response(ResponseCode::Refused).encode(),
        Err(EncodeError::InvalidRequest)
    );
    assert_matches!(response.reply(), Err(EncodeError::InvalidRequest));
    assert_matches!(request.edit_response(), Err(EncodeError::InvalidResponse));
}

#[test]
fn literal_targets_and_compressible_suffixes() {
    for ty in [RecordType::DNAME, RecordType::CNAME, RecordType::SVCB] {
        let name = Name::from_presentation("Example.").unwrap();
        let target = Name::from_presentation("svc.Example.").unwrap();
        let query = QueryBuilder::new(9, &name, ty).encode().unwrap();
        let request = CompleteMessage::parse_bytes(&query).unwrap();
        let (data, expected): (_, &[u8]) = match ty {
            RecordType::CNAME => (RecordData::Cname(target), b"\x03svc\xc0\x0c"),
            RecordType::DNAME => (RecordData::Dname(target), b"\x03svc\x07Example\0"),
            _ => (
                RecordData::ServiceBinding(ServiceBinding::from_parts(1, target, vec![]).unwrap()),
                b"\0\x01\x03svc\x07Example\0",
            ),
        };
        let response = request
            .reply()
            .unwrap()
            .answer(10, &data)
            .unwrap()
            .encode()
            .unwrap();
        let parsed = CompleteMessage::parse_bytes(&response).unwrap();
        assert_eq!(&response[parsed.answers()[0].rdata_range()], expected);
        assert_eq!(parsed.answers()[0].value().data(), &data);
    }
}

#[test]
fn fresh_replies_drop_request_options_and_unsupported_claims() {
    let mut body = QUERY[12..].to_vec();
    body.extend(record_wire(
        b"\0",
        RecordType::OPT,
        4096,
        0xffff,
        b"\xfd\xe9\0\x03abc",
    ));
    let request = CompleteMessage::parse(&dns_message(7, 0x05b0, [1, 0, 0, 1], &body)).unwrap();
    let wire = request
        .error_response(ResponseCode::Refused)
        .encode()
        .unwrap();
    let clean = CompleteMessage::parse_bytes(&wire).unwrap();
    assert_eq!(clean.header().flags().bits(), 0x8115);
    assert_eq!(clean.questions(), request.questions());
    let opt = clean.edns().unwrap();
    assert_eq!(opt.flags(), EdnsFlags::DNSSEC_OK);
    assert_eq!(opt.options().count(), 0);

    let reserved =
        CompleteMessage::parse(&dns_message(1, 0x0040, [1, 0, 0, 0], &QUERY[12..])).unwrap();
    let wire = reserved.reply().unwrap().encode().unwrap();
    assert_eq!(MessageHeader::parse(&wire).unwrap().flags().bits(), 0x8000);

    for wire in [
        dns_message(1, 0, [0; 4], &[]),
        dns_message(
            1,
            0,
            [1, 0, 0, 0],
            &question_wire(b"\0", RecordType::OPT, 1),
        ),
        dns_message(1, 0x0200, [1, 0, 0, 0], &QUERY[12..]),
    ] {
        let request = CompleteMessage::parse(&wire).unwrap();
        assert_matches!(request.reply(), Err(EncodeError::InvalidRequest));
        let reply = request
            .error_response(ResponseCode::FormErr)
            .encode()
            .unwrap();
        assert_eq!(reply.as_ref(), b"\0\x01\x80\x01\0\0\0\0\0\0\0\0");
    }
}

pub(super) fn error_corpus() -> [(&'static str, Bytes); 5] {
    let bad = MessageHeader::parse(&dns_message(42, 0x0100, [2, 0, 0, 0], &[])).unwrap();
    let unknown = MessageHeader::parse(&dns_message(7, 0x7800, [0; 4], &[])).unwrap();
    let request = CompleteMessage::parse_bytes(&edns_query()).unwrap();
    let mut future = edns_query().to_vec();
    // In this fixture, the OPT version precedes flags and option length.
    future[35] = 1;
    let unsupported = CompleteMessage::parse(&future).unwrap();
    assert_matches!(unsupported.reply(), Err(EncodeError::InvalidRequest));
    let ordinary = CompleteMessage::parse(QUERY).unwrap();

    [
        (
            "formerr",
            bad.error_response(ResponseCode::FormErr).encode().unwrap(),
        ),
        (
            "notimp",
            unknown
                .error_response(ResponseCode::NotImp)
                .encode()
                .unwrap(),
        ),
        (
            "refused",
            request
                .error_response(ResponseCode::Refused)
                .with_recursion_available(true)
                .encode()
                .unwrap(),
        ),
        (
            "badvers",
            unsupported
                .error_response(ResponseCode::BADVERS)
                .encode()
                .unwrap(),
        ),
        (
            "empty",
            ordinary
                .reply()
                .unwrap()
                .with_recursion_available(true)
                .encode()
                .unwrap(),
        ),
    ]
}

#[test]
fn local_empty_answers_and_errors_advertise_only_configured_recursion() {
    let request = CompleteMessage::parse(QUERY).unwrap();
    let plain = request.reply().unwrap().encode().unwrap();
    assert_eq!(
        plain.as_ref(),
        dns_message(0x1234, 0x8100, [1, 0, 0, 0], &QUERY[12..])
    );
    let [_, _, (_, refused), (_, badvers), (_, empty)] = error_corpus();
    assert_eq!(
        empty.as_ref(),
        dns_message(0x1234, 0x8180, [1, 0, 0, 0], &QUERY[12..])
    );
    assert_eq!(
        refused.as_ref(),
        b"\x12\x34\x81\x95\0\x01\0\0\0\0\0\x01\
        \x03WwW\x07Example\0\0\x01\0\x01\0\0\x29\x02\0\0\0\x80\0\0\0"
    );
    assert_eq!(
        badvers.as_ref(),
        b"\x12\x34\x81\x10\0\x01\0\0\0\0\0\x01\
        \x03WwW\x07Example\0\0\x01\0\x01\0\0\x29\x02\0\x01\0\x80\0\0\0"
    );
    let parsed = CompleteMessage::parse_bytes(&badvers).unwrap();
    assert_eq!(
        parsed.response_code().maybe_response_code(),
        Some(ResponseCode::BADVERS)
    );
    assert_eq!(
        request.error_response(ResponseCode::BADVERS).encode(),
        Err(EncodeError::UnsupportedOperation)
    );
}

#[test]
fn streamed_addresses_check_family_and_ttl() {
    let name = Name::from_presentation("WwW.Example").unwrap();
    let mut query = QueryBuilder::new(0x1234, &name, RecordType::A);
    query
        .set_recursion_desired(true)
        .set_checking_disabled(true)
        .set_edns(1232, EdnsFlags::DNSSEC_OK);
    let bytes = query.encode().unwrap();
    assert_eq!(bytes, edns_query());
    let request = CompleteMessage::parse_bytes(&bytes).unwrap();
    let mut reply = request.reply().unwrap();
    reply.set_recursion_available(true);
    for last in 1..=3 {
        reply = reply
            .address(0x7fff_ffff, IpAddr::V4(Ipv4Addr::new(192, 0, 2, last)))
            .unwrap();
    }
    let wire = reply.encode().unwrap();
    let parsed = CompleteMessage::parse_bytes(&wire).unwrap();
    assert!(parsed.header().is_recursion_available());
    assert_eq!(parsed.answers().len(), 3);
    assert_eq!(parsed.answers()[2].value().ttl(), 0x7fff_ffff);
    assert_eq!(
        parsed.answers()[2].value().data(),
        &RecordData::A(Ipv4Addr::new(192, 0, 2, 3))
    );
    assert_matches!(
        request
            .reply()
            .unwrap()
            .address(0, IpAddr::V4(Ipv4Addr::LOCALHOST))
            .unwrap()
            .answer(60, &RecordData::A(Ipv4Addr::UNSPECIFIED)),
        Err(EncodeError::InvalidTtl)
    );
    assert_matches!(
        request
            .reply()
            .unwrap()
            .address(1, IpAddr::V6(Ipv6Addr::LOCALHOST)),
        Err(EncodeError::WrongRecordType)
    );
    assert_matches!(
        request
            .reply()
            .unwrap()
            .answer(0x8000_0000, &RecordData::A(Ipv4Addr::LOCALHOST)),
        Err(EncodeError::InvalidTtl)
    );
}
