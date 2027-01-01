use super::*;

fn remove_first(packet: &CompleteMessage) -> Result<Bytes, EncodeError> {
    packet
        .edit_response()?
        .remove_address(&packet.answers()[0])?
        .encode()
}

fn with_tail(ty: RecordType, class: u16, data: &[u8]) -> CompleteMessage {
    let mut body = record_wire(b"\x03www\0", RecordType::A, 1, 60, &[192, 0, 2, 1]);
    body.extend(record_wire(b"\x03WWW\0", ty, class, 60, data));
    CompleteMessage::parse(&dns_message(1, 0x8180, [0, 2, 0, 0], &body)).unwrap()
}

#[test]
fn unsafe_tail_aborts_the_whole_transaction() {
    let mx = with_tail(RecordType::MX, 1, b"\0\x0a\xc0\x0c");
    let before = mx.as_wire().to_vec();
    assert_eq!(
        remove_first(&mx),
        Err(EncodeError::UnsafeRelocation(RecordType::MX))
    );
    assert_eq!(mx.as_wire(), before);
    assert_eq!(
        mx.edit_response().unwrap().encode().unwrap().as_ptr(),
        mx.as_wire().as_ptr()
    );

    let other = mx.clone();
    assert_matches!(
        mx.edit_response()
            .unwrap()
            .remove_address(&other.answers()[0]),
        Err(EncodeError::ForeignRecord)
    );
    assert_matches!(
        mx.edit_response().unwrap().remove_address(&mx.answers()[1]),
        Err(EncodeError::WrongRecordType)
    );
    let chaos = with_tail(RecordType::A, DNS_CLASS_CH, b"\xc0\x0c");
    assert_eq!(
        remove_first(&chaos),
        Err(EncodeError::UnsafeRelocation(RecordType::A))
    );

    // RFC 3597 prohibits name compression for newly defined types.
    let opaque = with_tail(RecordType::Unknown(65400), 1, b"\xc0\x0c");
    let output = CompleteMessage::parse_bytes(&remove_first(&opaque).unwrap()).unwrap();
    assert_eq!(output.answers()[0].value(), opaque.answers()[1].value());
}

#[test]
fn signature_coverage_precedes_publication() {
    let mut sig = [0; 20];
    sig[1] = 1;
    let covered = with_tail(RecordType::RRSIG, 1, &sig);
    assert_eq!(remove_first(&covered), Err(EncodeError::Protected));
    sig[1] = 28;
    let other = with_tail(RecordType::RRSIG, 1, &sig);
    let output = CompleteMessage::parse_bytes(&remove_first(&other).unwrap()).unwrap();
    assert_eq!(output.answers()[0].value(), other.answers()[1].value());

    for (ty, data) in [
        (RecordType::TSIG, &[0; 17][..]),
        (RecordType::SIG, &[0; 20][..]),
    ] {
        let rr = record_wire(b"\0", ty, 255, 0, data);
        let mut body = QUERY[12..].to_vec();
        body.extend(&rr);
        let request = CompleteMessage::parse(&dns_message(1, 0, [1, 0, 0, 1], &body)).unwrap();
        assert_eq!(
            request.error_response(ResponseCode::Refused).encode(),
            Err(EncodeError::Protected)
        );
        assert_matches!(request.reply(), Err(EncodeError::Protected));

        let mut body = record_wire(b"\0", RecordType::A, 1, 30, &[192, 0, 2, 1]);
        body.extend(&rr);
        let packet = CompleteMessage::parse(&dns_message(1, 0x8100, [0, 1, 0, 1], &body)).unwrap();
        assert_eq!(remove_first(&packet), Err(EncodeError::Protected));
        assert_eq!(
            packet.edit_response().unwrap().encode().unwrap().as_ptr(),
            packet.as_wire().as_ptr()
        );
    }
}

#[test]
fn compression_stops_indexing_after_fourteen_bits() {
    for offset in [0x3fff, 0x4000] {
        let mut body = record_wire(b"\0", RecordType::A, 1, 30, &[0; 4]);
        body.extend(record_wire(
            b"\0",
            RecordType::Unknown(65400),
            1,
            30,
            &vec![0; offset - 23],
        ));
        let repeated = record_wire(b"\x01x\0", RecordType::AAAA, 1, 30, &[0; 16]);
        body.extend(repeated.repeat(2));

        let packet = CompleteMessage::parse(&dns_message(1, 0x8100, [0, 4, 0, 0], &body)).unwrap();
        let wire = remove_first(&packet).unwrap();
        let msg = CompleteMessage::parse_bytes(&wire).unwrap();
        assert_eq!(msg.answers()[1].range().start, offset);
        let owner = &wire[msg.answers()[2].name_range()];
        if offset == 0x3fff {
            assert_eq!(owner, b"\xff\xff");
        } else {
            assert_eq!(owner, b"\x01x\0");
        }
    }
}

#[test]
fn exact_packet_limit_and_one_octet_over() {
    let query = QueryBuilder::new(1, &Name::root(), RecordType::TXT)
        .encode()
        .unwrap();
    let request = CompleteMessage::parse_bytes(&query).unwrap();
    for size in [65535, 65536] {
        // Root question (5), header (12) and root record fields (11).
        let txt = RecordData::Txt(Txt::parse_rdata(&vec![0; size - 28]).unwrap());
        let reply = request.reply().unwrap().answer(30, &txt);
        if size == 65535 {
            let bytes = reply.unwrap().encode().unwrap();
            assert_eq!(bytes.len(), size);
            CompleteMessage::parse_bytes(&bytes).unwrap();
        } else {
            assert_matches!(reply, Err(EncodeError::TooLong));
        }
    }
}

#[test]
fn truncation_blocks_edits_and_reconstruction_clears_reserved_bits() {
    for flags in [0x8200, 0x8040] {
        let record = record_wire(b"\0", RecordType::A, 1, 60, &[192, 0, 2, 1]);
        let msg = CompleteMessage::parse(&dns_message(1, flags, [0, 1, 0, 0], &record)).unwrap();
        if msg.header().is_truncated() {
            assert_eq!(remove_first(&msg), Err(EncodeError::InvalidResponse));
        } else {
            let rebuilt = remove_first(&msg).unwrap();
            assert_eq!(
                MessageHeader::parse(&rebuilt).unwrap().flags().bits(),
                0x8000
            );
        }
        assert_eq!(
            msg.edit_response().unwrap().encode().unwrap().as_ptr(),
            msg.as_wire().as_ptr()
        );
    }
}

#[test]
fn removing_a_pointer_target_rebuilds_every_section() {
    let mut body = record_wire(b"\x03www\0", RecordType::A, 1, 60, &[192, 0, 2, 1]);
    body.extend(record_wire(b"\xc0\x0c", RecordType::AAAA, 1, 60, &[1; 16]));
    body.extend(record_wire(
        b"\xc0\x0c",
        RecordType::A,
        1,
        60,
        &[192, 0, 2, 2],
    ));
    body.extend(record_wire(
        b"\xc0\x0c",
        RecordType::CNAME,
        1,
        60,
        b"\x03alt\xc0\x0c",
    ));
    let msg = CompleteMessage::parse(&dns_message(1, 0x8100, [0, 1, 1, 2], &body)).unwrap();

    let wire = msg
        .edit_response()
        .unwrap()
        .remove_address(&msg.answers()[0])
        .unwrap()
        .remove_address(&msg.authority()[0])
        .unwrap()
        .remove_address(&msg.additional()[0])
        .unwrap()
        .encode()
        .unwrap();
    let output = CompleteMessage::parse_bytes(&wire).unwrap();
    assert_eq!(output.header().answer_count(), 0);
    assert_eq!(output.header().authority_count(), 0);
    assert_eq!(output.header().additional_count(), 1);
    assert_eq!(output.additional()[0].value(), msg.additional()[1].value());
    assert_eq!(&wire[output.additional()[0].name_range()], b"\x03www\0");
}

#[test]
fn signed_service_binding_rejects_hint_and_ech_changes() {
    let https = binding(1, b"\0", &[(4, &[192, 0, 2, 1])]);
    let mut body = record_wire(b"\x03WWW\0", RecordType::HTTPS, 1, 60, &https);
    let mut sig = [0; 20];
    sig[1] = 65;
    body.extend(record_wire(b"\x03www\0", RecordType::RRSIG, 1, 60, &sig));
    let msg = CompleteMessage::parse(&dns_message(7, 0x8100, [0, 2, 0, 0], &body)).unwrap();
    let record = &msg.answers()[0];

    let filtered = msg
        .edit_response()
        .unwrap()
        .retain_hints(record, |_| false)
        .unwrap();
    assert_eq!(filtered.encode(), Err(EncodeError::Protected));
    let changed = msg
        .edit_response()
        .unwrap()
        .try_with_ech(record, Some(service::NEW_ECH))
        .unwrap();
    assert_eq!(changed.encode(), Err(EncodeError::Protected));
}

#[test]
fn soa_names_survive_deletion_of_their_pointer_target() {
    let mut body = record_wire(b"\x07Example\0", RecordType::A, 1, 1, &[192, 0, 2, 1]);
    let mut soa = b"\x02Ns\xc0\x0c\x04Mail\xc0\x0c".to_vec();
    soa.extend([0; 20]);
    body.extend(record_wire(b"\0", RecordType::SOA, 1, 60, &soa));
    let msg = CompleteMessage::parse(&dns_message(1, 0x8100, [0, 1, 1, 0], &body)).unwrap();
    let output = remove_first(&msg).unwrap();
    let parsed = CompleteMessage::parse_bytes(&output).unwrap();
    let record = &parsed.authority()[0];
    assert_eq!(record.value(), msg.authority()[0].value());
    // The suffix now starts at 12 + 11 + 3 in the primary server name.
    assert!(output[record.rdata_range()].starts_with(b"\x02Ns\x07Example\0\x04Mail\xc0\x1a"));
}

#[test]
fn failed_mutable_setter_cannot_publish_earlier_edits() {
    let msg = CompleteMessage::parse_bytes(&mixed_response()).unwrap();
    let record = &msg.answers()[1];
    let mut editor = msg
        .edit_response()
        .unwrap()
        .remove_address(&msg.additional()[0])
        .unwrap();
    editor.try_set_ech(record, Some(service::NEW_ECH)).unwrap();
    assert_eq!(
        editor.try_set_ech(record, Some(&[])).unwrap_err(),
        EncodeError::InvalidEch
    );
    assert_eq!(
        editor.try_set_ech(record, None).unwrap_err(),
        EncodeError::InvalidEch
    );
    assert_eq!(editor.encode(), Err(EncodeError::InvalidEch));
    assert_eq!(msg.into_wire(), mixed_response());
}

#[test]
fn membership_uses_the_original_entry_even_for_identical_values() {
    let mut body = record_wire(b"\0", RecordType::A, 1, 1, &[192, 0, 2, 1]);
    body.extend(record_wire(b"\0", RecordType::A, 1, 1, &[192, 0, 2, 2]));
    body.extend(record_wire(b"\0", RecordType::A, 1, 1, &[192, 0, 2, 1]));
    let msg = CompleteMessage::parse(&dns_message(1, 0x8100, [0, 3, 0, 0], &body)).unwrap();
    let cloned = msg.answers()[2].clone();
    assert_matches!(
        msg.edit_response().unwrap().remove_address(&cloned),
        Err(EncodeError::ForeignRecord)
    );
    let wire = msg
        .edit_response()
        .unwrap()
        .remove_address(&msg.answers()[2])
        .unwrap()
        .encode()
        .unwrap();
    let edited = CompleteMessage::parse_bytes(&wire).unwrap();
    assert_eq!(edited.answers(), &msg.answers()[..2]);
}
