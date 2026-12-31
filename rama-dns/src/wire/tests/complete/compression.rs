use super::*;

#[test]
fn original_ranges_preserve_compression_and_opaque_values() {
    let bytes = mixed_response();
    let msg = CompleteMessage::parse_bytes(&bytes).unwrap();
    let mut offset = msg.questions()[0].range().end;
    for entry in msg
        .answers()
        .iter()
        .chain(msg.authority())
        .chain(msg.additional())
    {
        assert_eq!(entry.range().start, offset);
        offset = entry.range().end;
        assert!(points_into(&msg.as_wire()[entry.rdata_range()], &bytes));
    }
    assert_eq!(offset, bytes.len());

    let opt = msg.edns().unwrap();
    assert_eq!(opt.udp_payload_size(), 1232);
    assert!(opt.dnssec_ok());
    assert_eq!(
        opt.options().collect::<Vec<_>>(),
        [(65001, b"abc".as_slice()), (65001, b"")]
    );

    let opaque = CompleteMessage::parse(OPAQUE).unwrap();
    assert_matches!(
        opaque.answers()[0].value().data(),
        RecordData::Opaque(v) if v.as_ref() == b"\xc0\x0c\0"
    );
    assert!(!opaque.has_transaction_signature());
}

#[test]
fn packet_limits_and_compression_boundaries() {
    let counts = CompleteMessage::parse(&impossible_counts()).unwrap_err();
    assert_eq!((counts.section(), counts.offset()), (Section::Answer, 12));

    let cycle = CompleteMessage::parse(&compression_cycle()).unwrap_err();
    assert_eq!((cycle.section(), cycle.offset()), (Section::Question, 12));

    let into_header = dns_message(0, 0, [1, 0, 0, 0], b"\xc0\0\0\x01\0\x01");
    CompleteMessage::parse(&into_header).unwrap_err();
    Message::parse_strict(&into_header).unwrap();
    let largest = one_answer(RecordType::Unknown(65400), 1, &vec![0; 65535 - 23]);
    assert_eq!(largest.len(), 65535);
    CompleteMessage::parse(&largest).unwrap();
    assert_eq!(
        CompleteMessage::parse(&vec![0; 65536]).unwrap_err().kind(),
        &Kind::TooLong
    );
}

#[test]
fn compression_budget_applies_across_sections() {
    // Each owner points to the preceding owner, starting with the question.
    let mut body = question_wire(FOO_EXAMPLE_COM, RecordType::A, DNS_CLASS_IN);
    let mut previous = MessageHeader::WIRE_LEN;
    for step in 0..128 {
        let start = MessageHeader::WIRE_LEN + body.len();
        let pointer = (0xc000 | u16::try_from(previous).unwrap()).to_be_bytes();
        // The last name has a split prefix, so the extra hop below
        // exercises the cache and must still count the original 128 hops.
        let mut owner = Vec::new();
        if step == 127 {
            owner.extend(b"\x01x");
        }
        owner.extend(pointer);
        body.extend(record_wire(
            &owner,
            RecordType::A,
            DNS_CLASS_IN,
            60,
            &[192, 0, 2, 1],
        ));
        previous = start;
    }
    let valid = dns_message(1, 0x8180, [1, 128, 0, 0], &body);
    let msg = CompleteMessage::parse(&valid).unwrap();
    assert_eq!(
        msg.answers().last().unwrap().value().name().as_wire(),
        [b"\x01x".as_slice(), FOO_EXAMPLE_COM].concat()
    );

    let pointer = (0xc000 | u16::try_from(previous).unwrap()).to_be_bytes();
    body.extend(record_wire(
        &pointer,
        RecordType::A,
        DNS_CLASS_IN,
        60,
        &[192, 0, 2, 2],
    ));
    let packet = dns_message(1, 0x8180, [1, 128, 0, 1], &body);
    let err = CompleteMessage::parse(&packet).unwrap_err();
    assert_eq!(
        (err.section(), err.offset()),
        (Section::Additional, valid.len())
    );
    assert_matches!(err.kind(), Kind::Name(_));
}

#[test]
fn name_boundaries_distinguish_bad_offsets_from_packet_truncation() {
    // Inside this label, the byte at offset 13 looks like a 16-byte label
    // length. Following it would consume part of the referring record.
    let mut body = question_wire(b"\x01\x10\0", RecordType::A, 1);
    body.extend(record_wire(b"\xc0\x0d", RecordType::NULL, 1, 0, &[]));
    let packet = dns_message(0, 0, [1, 1, 0, 0], &body);
    Message::parse_strict(&packet).unwrap();
    let err = CompleteMessage::parse(&packet).unwrap_err();
    assert_eq!((err.section(), err.offset()), (Section::Answer, 19));
    assert_matches!(err.kind(), Kind::Name(_));

    // Either name can be missing within a fully received SOA.
    for (rdata, offset) in [(b"".as_slice(), 23), (b"\0", 24)] {
        let soa = one_answer(RecordType::SOA, 1, rdata);
        let err = CompleteMessage::parse(&soa).unwrap_err();
        assert_eq!(err.offset(), offset);
        assert_matches!(
            err.kind(),
            Kind::Rdata {
                record_type: RecordType::SOA,
                source: RdataError::Name(_)
            }
        );
    }
}

#[test]
fn dense_compressed_aliases_share_the_long_question_name() {
    let mut name = Vec::new();
    for length in [63, 63, 63, 61] {
        name.push(length);
        name.extend(std::iter::repeat_n(b'a', usize::from(length)));
    }
    name.push(0);
    assert_eq!(name.len(), Name::MAX_WIRE_LEN);

    let mut body = question_wire(&name, RecordType::CNAME, 1);
    let alias = record_wire(b"\xc0\x0c", RecordType::CNAME, 1, 60, b"\xc0\x0c");
    body.extend(alias.repeat(4661));
    let wire = Bytes::from(dns_message(1, 0x8180, [1, 4661, 0, 0], &body));
    let msg = CompleteMessage::parse_bytes(&wire).unwrap();
    assert_eq!(msg.answers().len(), 4661);
    let mut expanded = 0;
    for entry in msg.answers() {
        let RecordData::Cname(target) = entry.value().data() else {
            panic!()
        };
        for decoded in [entry.value().name(), target] {
            assert_eq!(decoded.as_wire().as_ptr(), wire[12..].as_ptr());
            expanded += decoded.as_wire().len();
        }
    }
    assert_eq!(expanded, 2 * 4661 * 255);
    assert_eq!(msg.into_wire().as_ptr(), wire.as_ptr());
}

#[test]
fn dname_target_and_opaque_values_share_packet_storage() {
    let packet = Bytes::from(one_answer(RecordType::DNAME, 1, b"\x04edge\0"));
    let msg = CompleteMessage::parse_bytes(&packet).unwrap();
    let entry = &msg.answers()[0];
    assert!(!entry.owner_is_compressed());
    let RecordData::Dname(target) = entry.value().data() else {
        panic!()
    };
    assert_eq!(target.to_string(), "edge.");
    assert_eq!(
        target.as_wire().as_ptr(),
        packet[entry.rdata_range()].as_ptr()
    );

    let packet = Bytes::from(one_answer(RecordType::MX, 1, b"\0\x0a\xc0\x0c"));
    let msg = CompleteMessage::parse_bytes(&packet).unwrap();
    let entry = &msg.answers()[0];
    let RecordData::Opaque(value) = entry.value().data() else {
        panic!()
    };
    assert_eq!(value.as_ptr(), packet[entry.rdata_range()].as_ptr());
}
