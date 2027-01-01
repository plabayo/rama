use super::*;
use CompleteMessageErrorKind as Kind;

mod compression;
mod encode;
mod header;
mod signatures;

const QUERY: &[u8] = b"\x12\x34\x01\x00\0\x01\0\0\0\0\0\0\x03WwW\x07Example\0\0\x41\0\x01";
const OPAQUE: &[u8] =
    b"\x12\x34\x81\x80\0\0\0\x01\0\0\0\0\0\xff\x78\0\x01\0\0\0\x3c\0\x03\xc0\x0c\0";

fn mixed_response() -> Bytes {
    let mut body = QUERY[12..].to_vec();
    // The Example suffix starts at 16. The CNAME (canonical name) target starts at 41.
    let edge = b"\xc0\x29";
    body.extend(record_wire(
        b"\xc0\x0c",
        RecordType::CNAME,
        1,
        60,
        b"\x04Edge\xc0\x10",
    ));

    let v4 = [192, 0, 2, 7];
    let v6 = "2001:db8::7".parse::<Ipv6Addr>().unwrap().octets();
    let https = binding(
        1,
        b"\0",
        &[
            (0, b"\0\x01\0\x03"),
            (1, b"\x02h2"),
            (3, &443u16.to_be_bytes()),
            (4, &v4),
            (5, b"\0\x05\xfa\xce\0\x01\x07"),
            (6, &v6),
            (65400, b"\xde\xad"),
        ],
    );
    body.extend(record_wire(edge, RecordType::HTTPS, 1, 60, &https));

    // The SOA (start of authority) record names the primary server and mailbox.
    let mut soa = b"\x02ns\xc0\x10\x04mail\xc0\x10".to_vec();
    for field in [3u32, 300, 120, 3600, 30] {
        soa.extend(field.to_be_bytes());
    }
    body.extend(record_wire(b"\xc0\x10", RecordType::SOA, 1, 60, &soa));

    body.extend(record_wire(edge, RecordType::A, 1, 60, &v4));
    body.extend(record_wire(edge, RecordType::AAAA, 1, 60, &v6));
    let options = b"\xfd\xe9\0\x03abc\xfd\xe9\0\0";
    body.extend(record_wire(b"\0", RecordType::OPT, 1232, 0x8000, options));
    dns_message(0x1234, 0x8180, [1, 2, 1, 3], &body).into()
}

fn impossible_counts() -> Vec<u8> {
    dns_message(0x1234, 0x8180, [0, u16::MAX, u16::MAX, u16::MAX], &[])
}

fn compression_cycle() -> Vec<u8> {
    // The question starts at offset 12 and points back to itself.
    dns_message(0x1234, 0x8180, [1, 0, 0, 0], b"\xc0\x0c\0\x01\0\x01")
}

fn short_option() -> Vec<u8> {
    // The option declares five bytes but ends immediately after its length.
    let opt = record_wire(b"\0", RecordType::OPT, 1232, 0, b"\0\x01\0\x05");
    dns_message(0x1234, 0x8180, [0, 0, 0, 1], &opt)
}

#[test]
fn dns_message_corpus() {
    // The fuzz target uses these same inputs. Only an explicit export writes files.
    let dir = std::env::var_os("RAMA_DNS_CORPUS_DIR").map(std::path::PathBuf::from);
    if let Some(dir) = &dir {
        std::fs::create_dir_all(dir).unwrap();
    }

    let inputs = [
        ("query", Bytes::from_static(QUERY)),
        ("mixed", mixed_response()),
        ("opaque", Bytes::from_static(OPAQUE)),
        ("counts", impossible_counts().into()),
        ("cycle", compression_cycle().into()),
        ("bad-opt", short_option().into()),
    ];
    for (name, packet) in inputs.into_iter().chain(encode::corpus()) {
        // Shared and copied inputs must produce identical values and errors.
        assert_eq!(
            CompleteMessage::parse_bytes(&packet),
            CompleteMessage::parse(&packet),
            "{name}"
        );
        if let Some(dir) = &dir {
            std::fs::write(dir.join(name), &packet).unwrap();
        }
    }
}

#[test]
fn mixed_response_preserves_wire_sections() {
    let bytes = mixed_response();
    let mixed = bytes.as_ref();
    assert_eq!(mixed.len(), 239);
    let msg = CompleteMessage::parse_bytes(&bytes).unwrap();
    assert_eq!(msg.header().id(), 0x1234);
    assert_eq!(msg.header().flags().bits(), 0x8180);
    assert_eq!(msg.header().opcode(), OpCode::Query);
    assert!(msg.header().is_response());
    assert_eq!(msg.as_wire(), mixed);

    // Run with --nocapture to inspect the compressed bytes of each section.
    for (section, range) in [
        (Section::Header, 0..12),
        (Section::Question, 12..29),
        (Section::Answer, 29..129),
        (Section::Authority, 129..173),
        (Section::Additional, 173..239),
    ] {
        let raw = msg.section_bytes(section);
        eprintln!("{section:?} {range:?} {raw:02x?}");
        assert_eq!(raw, &mixed[range]);
        assert!(points_into(raw, &bytes));
    }

    let question = &msg.questions()[0];
    assert_eq!(question.range(), 12..29);
    assert_eq!(question.value().name().to_string(), "WwW.Example.");
    assert_eq!(&msg.as_wire()[question.range()], &QUERY[12..]);
    assert!(points_into(question.value().name().as_wire(), &bytes));

    let partial = Message::parse_bytes_strict(&bytes).unwrap();
    assert!(points_into(partial.questions()[0].name().as_wire(), &bytes));
    assert!(points_into(partial.answers()[0].name().as_wire(), &bytes));

    let alias = &msg.answers()[0];
    assert!(alias.owner_is_compressed());
    assert_eq!(alias.name_range(), 29..31);
    assert_eq!(
        alias.value().name().as_wire().as_ptr(),
        question.value().name().as_wire().as_ptr()
    );
    assert_eq!(alias.range(), 29..48);
    assert_eq!(&msg.as_wire()[alias.rdata_range()], b"\x04Edge\xc0\x10");

    let RecordData::Cname(target) = alias.value().data() else {
        panic!()
    };
    assert_eq!(target.to_string(), "Edge.Example.");
    assert_eq!(
        target.as_wire().as_ptr(),
        msg.answers()[1].value().name().as_wire().as_ptr()
    );
    assert_eq!(
        target.as_wire().as_ptr(),
        msg.additional()[0].value().name().as_wire().as_ptr()
    );
}

#[test]
fn mixed_service_parameters_and_soa_are_typed() {
    let bytes = mixed_response();
    let msg = CompleteMessage::parse_bytes(&bytes).unwrap();
    let RecordData::ServiceBinding(binding) = msg.answers()[1].value().data() else {
        panic!()
    };
    assert!(points_into(binding.ech_config_list().unwrap(), &bytes));
    assert!(binding.is_mandatory(SvcParamKey::Alpn));
    assert!(binding.alpn_protocols().is_some());
    assert_eq!(binding.port(), Some(443));
    assert_eq!(
        binding.ipv4_hints().unwrap(),
        &[Ipv4Addr::new(192, 0, 2, 7)]
    );
    assert_eq!(
        binding.ipv6_hints().unwrap(),
        &["2001:db8::7".parse::<Ipv6Addr>().unwrap()]
    );
    assert_eq!(
        binding.ech_config_list().unwrap().as_ref(),
        b"\0\x05\xfa\xce\0\x01\x07"
    );
    assert_matches!(
        binding.params().last(),
        Some(SvcParam::Unknown { value, .. }) if value.as_ref() == b"\xde\xad"
    );

    let RecordData::Soa(soa) = msg.authority()[0].value().data() else {
        panic!()
    };
    assert_eq!(soa.mname().to_string(), "ns.Example.");
    assert_eq!(soa.rname().to_string(), "mail.Example.");
    assert_eq!(
        (
            soa.serial(),
            soa.refresh(),
            soa.retry(),
            soa.expire(),
            soa.minimum()
        ),
        (3, 300, 120, 3600, 30)
    );
    assert_eq!(msg.authority()[0].value().ttl(), 60);
    assert_matches!(msg.additional()[0].value().data(), RecordData::A(_));
    assert_matches!(msg.additional()[1].value().data(), RecordData::Aaaa(_));
    assert_eq!(
        msg.additional()[1].value().name().to_string(),
        "Edge.Example."
    );
}

#[test]
fn every_short_prefix_fails_but_the_tc_flag_is_not_a_parse_error() {
    let bytes = mixed_response();
    let mixed = bytes.as_ref();
    for packet in [QUERY, mixed, OPAQUE] {
        for len in 0..packet.len() {
            let err = CompleteMessage::parse(&packet[..len]).unwrap_err();
            assert!(err.offset() <= len);
            assert_eq!(*err.kind(), Kind::Truncated);
            assert_eq!(err.response_code(), ResponseCode::FormErr);
        }
        let mut extra = packet.to_vec();
        extra.push(0);
        let err = CompleteMessage::parse(&extra).unwrap_err();
        assert_eq!(*err.kind(), Kind::TrailingData);
        assert_eq!(err.offset(), packet.len());
    }
    let mut packet = mixed.to_vec();
    packet[2] |= 2;
    assert!(
        CompleteMessage::parse(&packet)
            .unwrap()
            .header()
            .is_truncated()
    );
    for (cut, section) in [(129, Section::Authority), (173, Section::Additional)] {
        let partial = Message::parse_strict(&packet[..cut]).unwrap();
        assert_eq!(partial.answers().len(), 2);
        let err = CompleteMessage::parse(&packet[..cut]).unwrap_err();
        assert_eq!((err.section(), err.offset()), (section, cut));
    }
}

#[test]
fn complete_only_record_forms_and_malformed_tails() {
    let dname = one_answer(RecordType::DNAME, 1, b"\x01X\0");
    assert_matches!(
        Message::parse_strict(&dname).unwrap().answers()[0].data(),
        RecordData::Opaque(_)
    );
    let msg = CompleteMessage::parse(&dname).unwrap();
    assert_matches!(msg.answers()[0].value().data(), RecordData::Dname(n) if n.to_string() == "X.");

    let alias = binding(0, b"\x01x\0", &[]);
    let svc = record_wire(b"\0", RecordType::SVCB, 1, 3, &alias);
    let msg = CompleteMessage::parse(&dns_message(1, 0, [0, 0, 0, 1], &svc)).unwrap();
    assert_matches!(
        msg.additional()[0].value().data(),
        RecordData::ServiceBinding(b) if b.is_alias_mode()
    );

    for (ty, data) in [
        (RecordType::DNAME, b"\xc0\x0c".as_slice()),
        (RecordType::CNAME, b"\xc0"),
        (RecordType::NS, b"\xc0"),
        (RecordType::PTR, b"\xc0"),
        (RecordType::SOA, &[0; 21]),
        (RecordType::SOA, &[0; 23]),
        (RecordType::SOA, &[0; 26]),
        (RecordType::A, &[0; 3]),
        (RecordType::AAAA, &[0; 15]),
        (RecordType::HTTPS, b"\0\x01\xc0\x0c"),
    ] {
        let bad = record_wire(b"\0", ty, 1, 0, data);
        for (counts, section) in [
            ([0, 1, 1, 0], Section::Authority),
            ([0, 1, 0, 1], Section::Additional),
        ] {
            let packet = dns_message(1, 0, counts, &[&OPAQUE[12..], &bad].concat());
            Message::parse_strict(&packet).unwrap();
            let err = CompleteMessage::parse(&packet).unwrap_err();
            assert_eq!(err.section(), section);
            let start = OPAQUE.len() + 11;
            match ty {
                RecordType::SOA => {
                    assert_eq!(err.offset(), start + 2);
                    assert_eq!(*err.kind(), Kind::SoaLength);
                }
                RecordType::DNAME | RecordType::CNAME | RecordType::NS | RecordType::PTR => {
                    assert_eq!(err.offset(), start);
                    assert_matches!(
                        err.kind(),
                        Kind::Rdata { record_type, source: RdataError::Name(_) } if *record_type == ty
                    );
                }
                _ => {
                    assert_eq!(err.offset(), start);
                    assert_matches!(
                        err.kind(),
                        Kind::Rdata { record_type, .. } if *record_type == ty
                    );
                }
            }
        }
    }
}
