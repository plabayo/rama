use super::*;

#[test]
fn query_dispatch_distinguishes_opcodes_counts_and_unknown_types() {
    let empty = dns_message(1, 0, [0; 4], &[]);
    let msg = CompleteMessage::parse(&empty).unwrap();
    assert!(msg.questions().is_empty());
    assert!(msg.section_bytes(Section::Additional).is_empty());
    assert!(msg.edns().is_none());
    let q = question_wire(b"\0", RecordType::Unknown(65400), 1);
    let packet = dns_message(1, 0, [1, 0, 0, 0], &q);
    assert_eq!(
        CompleteMessage::parse(&packet).unwrap().questions()[0]
            .value()
            .record_type(),
        RecordType::Unknown(65400)
    );
    for second in [&q[..], &q[..2], &[]] {
        let packet = dns_message(1, 0, [2, 0, 0, 0], &[&q[..], second].concat());
        let err = CompleteMessage::parse(&packet).unwrap_err();
        assert_eq!(*err.kind(), Kind::MultipleQuestions);
        assert_eq!(err.response_code(), ResponseCode::FormErr);
        assert_eq!(err.offset(), 4);
    }
    for opcode in [4, 5, 15] {
        let err =
            CompleteMessage::parse(&dns_message(1, opcode << 11, [2, 0, 0, 0], &[])).unwrap_err();
        assert_eq!(
            *err.kind(),
            Kind::UnsupportedOpcode(OpCode::maybe_from_bits(opcode as u8).unwrap())
        );
        assert_eq!(err.response_code(), ResponseCode::NotImp);
    }
}

#[test]
fn opt_placement_lengths_and_all_twelve_rcode_bits() {
    let opt = record_wire(b"\0", RecordType::OPT, 4096, 0xff02_8001, &[]);
    let packet = dns_message(1, 0x800e, [0, 0, 0, 1], &opt);
    let msg = CompleteMessage::parse(&packet).unwrap();
    assert_eq!(msg.response_code().bits(), 0xffe);
    let edns = msg.edns().unwrap();
    assert_eq!((edns.version(), edns.flags().bits()), (2, 0x8001));
    assert_eq!(edns.options().count(), 0);
    let double = dns_message(1, 0, [0, 0, 0, 2], &opt.repeat(2));
    assert_eq!(
        CompleteMessage::parse(&double).unwrap_err().kind(),
        &Kind::DuplicateOpt
    );
    for counts in [[0, 1, 0, 0], [0, 0, 1, 0]] {
        assert_eq!(
            CompleteMessage::parse(&dns_message(1, 0, counts, &opt))
                .unwrap_err()
                .kind(),
            &Kind::InvalidOpt
        );
    }
    let named = record_wire(b"\x01a\0", RecordType::OPT, 512, 0, &[]);
    assert_eq!(
        CompleteMessage::parse(&dns_message(1, 0, [0, 0, 0, 1], &named))
            .unwrap_err()
            .kind(),
        &Kind::InvalidOpt
    );

    let err = CompleteMessage::parse(&short_option()).unwrap_err();
    assert_eq!(
        (err.section(), err.offset(), err.kind()),
        (Section::Additional, 23, &Kind::InvalidOption)
    );
}

#[test]
fn flag_fields_round_trip_without_confusing_header_and_edns_bits() {
    for bits in 0..=u16::MAX {
        let flags = HeaderFlags::from_bits(bits);
        assert_eq!(flags.bits(), bits);
        assert_eq!(flags.opcode().bits(), ((bits >> 11) & 15) as u8);
        assert_eq!(flags.rcode(), (bits & 15) as u8);
        assert_eq!(
            flags.maybe_outbound_bits(),
            (bits & 0x40 == 0).then_some(bits)
        );
    }
    for value in 0..=u8::MAX {
        let opcode = OpCode::maybe_from_bits(value);
        assert_eq!(opcode.map(OpCode::bits), (value < 16).then_some(value));
        assert_eq!(opcode.map(u8::from), (value < 16).then_some(value));
        if let Some(opcode) = opcode {
            assert_eq!(
                HeaderFlags::from_bits(u16::from(value) << 11).opcode(),
                opcode
            );
        }
    }
    assert_eq!(size_of::<OpCode>(), 1);
    let code = ExtendedResponseCode::from_parts(HeaderFlags::default(), 1);
    assert_eq!(code.maybe_response_code(), Some(ResponseCode::BADVERS));
    let large = ExtendedResponseCode::from_parts(HeaderFlags::from_bits(15), 255);
    assert_eq!(large.bits(), 4095);
    assert_eq!(large.maybe_response_code(), None);
}

#[test]
fn header_edits_change_only_the_requested_field() {
    // Independent wire masks catch an incorrect discriminant even if the
    // getter and setter make the same mistake.
    for (flag, mask) in [
        (HeaderFlag::Response, 0x8000),
        (HeaderFlag::AuthoritativeAnswer, 0x0400),
        (HeaderFlag::Truncated, 0x0200),
        (HeaderFlag::RecursionDesired, 0x0100),
        (HeaderFlag::RecursionAvailable, 0x0080),
        (HeaderFlag::AuthenticData, 0x0020),
        (HeaderFlag::CheckingDisabled, 0x0010),
    ] {
        let set = HeaderFlags::default().with_flag(flag, true);
        assert!(set.contains(flag));
        assert_eq!(set.bits(), mask);
        let mut updated = HeaderFlags::default();
        updated.set_opcode(OpCode::Query).set_flag(flag, true);
        assert_eq!(updated, set);
        assert_eq!(set.with_flag(flag, true), set);

        let cleared = HeaderFlags::from_bits(u16::MAX).with_flag(flag, false);
        assert!(!cleared.contains(flag));
        assert_eq!(cleared.bits(), !mask);
        assert_eq!(cleared.with_flag(flag, false), cleared);
        assert_eq!(cleared.maybe_outbound_bits(), None);
    }

    for value in 0..=u8::MAX {
        let flags = HeaderFlags::from_bits(0xffff);
        let edited = flags.maybe_with_response_code(ResponseCode::from(value));
        if value < 16 {
            assert_eq!(edited.unwrap().bits(), 0xfff0 | u16::from(value));
            let opcode = OpCode::try_from(value).unwrap();
            assert_eq!(
                flags.with_opcode(opcode).bits(),
                0x87ff | (u16::from(value) << 11)
            );
        } else {
            assert_eq!(edited, None);
        }
    }
}

#[test]
fn error_reply_preserves_the_request_opcode_without_echoing_its_flags() {
    let request = HeaderFlags::from_bits(0x7fff);
    let response = HeaderFlags::default()
        .with_flag(HeaderFlag::Response, true)
        .with_opcode(request.opcode())
        .maybe_with_response_code(ResponseCode::NotImp)
        .unwrap();

    assert_eq!(response.maybe_outbound_bits(), Some(0xf804));
    assert_eq!(response.response_code(), ResponseCode::NotImp);
    assert_eq!(
        response.maybe_with_response_code(ResponseCode::BADVERS),
        None
    );
}
