use super::*;

#[test]
fn signature_markers_are_visible_without_verification() {
    let mut signature = [0u8; 20];
    signature[1] = 1;
    let rr = record_wire(b"\0", RecordType::RRSIG, 1, 60, &signature);
    let msg = CompleteMessage::parse(&dns_message(1, 0, [0, 0, 1, 0], &rr)).unwrap();
    assert_eq!(msg.authority()[0].type_covered(), Some(RecordType::A));
    assert!(!msg.has_transaction_signature());
    for ty in [RecordType::TSIG, RecordType::SIG] {
        let payload = if ty == RecordType::TSIG {
            &[0; 17][..]
        } else {
            &[0; 20][..]
        };
        let sig = record_wire(b"\0", ty, 255, 0, payload);
        let msg = CompleteMessage::parse(&dns_message(1, 0, [0, 0, 0, 1], &sig)).unwrap();
        assert!(msg.has_transaction_signature());
        assert_eq!(msg.covered_rrsets(Section::Additional).count(), 0);
        let err = CompleteMessage::parse(&dns_message(1, 0, [0, 1, 0, 0], &sig)).unwrap_err();
        assert_eq!(*err.kind(), Kind::SignaturePlacement);
        let duplicate = dns_message(1, 0, [0, 0, 0, 2], &sig.repeat(2));
        assert_eq!(
            CompleteMessage::parse(&duplicate).unwrap_err().kind(),
            &Kind::SignaturePlacement
        );
        let short = record_wire(b"\0", ty, 255, 0, &payload[..payload.len() - 1]);
        assert_eq!(
            CompleteMessage::parse(&dns_message(1, 0, [0, 0, 0, 1], &short))
                .unwrap_err()
                .kind(),
            &Kind::InvalidSignature
        );
    }
}

#[test]
fn signature_coverage_matches_the_section_owner_type_and_class() {
    let owner = b"\x03WWW\0";
    let mut body = record_wire(owner, RecordType::A, 1, 60, &[192, 0, 2, 1]);
    body.extend(record_wire(owner, RecordType::AAAA, 1, 60, &[0; 16]));

    let mut sig = [0; 20];
    sig[1] = 1;
    body.extend(record_wire(b"\x03www\0", RecordType::RRSIG, 1, 60, &sig));
    let packet = dns_message(1, 0x8180, [0, 3, 0, 0], &body);
    let msg = CompleteMessage::parse(&packet).unwrap();
    let name = msg.answers()[0].value().name();
    assert!(msg.is_covered(Section::Answer, name, RecordClass::IN, RecordType::A));
    assert!(!msg.is_covered(Section::Authority, name, RecordClass::IN, RecordType::A));
    assert!(!msg.is_covered(Section::Answer, name, RecordClass::IN, RecordType::AAAA));
    assert!(!msg.is_covered(Section::Answer, name, RecordClass::CH, RecordType::A));
    assert!(!msg.is_covered(
        Section::Answer,
        &Name::root(),
        RecordClass::IN,
        RecordType::A
    ));
}

#[test]
fn only_legacy_sig_accepts_a_compressed_signer() {
    let mut signature = vec![0; 18];
    signature[1] = 1;
    signature.extend([0xc0, 12, 42]);
    let legacy = one_answer(RecordType::SIG, 1, &signature);
    let msg = CompleteMessage::parse(&legacy).unwrap();
    assert!(msg.is_covered(
        Section::Answer,
        &Name::root(),
        RecordClass::IN,
        RecordType::A
    ));
    assert!(!msg.has_transaction_signature());

    let modern = one_answer(RecordType::RRSIG, 1, &signature);
    assert_eq!(
        CompleteMessage::parse(&modern).unwrap_err().kind(),
        &Kind::InvalidSignature
    );
}

#[test]
fn bulk_coverage_can_be_indexed_in_one_pass() {
    use ahash::HashSet;

    let mut body = record_wire(b"\x03WWW\0", RecordType::A, 1, 60, &[192, 0, 2, 1]);
    body.extend(record_wire(b"\xc0\x0c", RecordType::AAAA, 1, 60, &[0; 16]));

    // Two signatures on the same set give one key in the policy index.
    let mut sig = [0; 20];
    sig[1] = 1;
    body.extend(record_wire(b"\x03www\0", RecordType::RRSIG, 1, 60, &sig).repeat(2));
    sig[1] = 28;
    body.extend(record_wire(b"\xc0\x0c", RecordType::SIG, 1, 60, &sig));
    let packet = dns_message(1, 0x8180, [0, 4, 1, 0], &body);
    let msg = CompleteMessage::parse(&packet).unwrap();

    let mut covered = msg.covered_rrsets(Section::Answer);
    let key = covered.next().unwrap();
    assert_eq!(key.owner().to_string(), "www.");
    assert_eq!(key.class(), RecordClass::IN);
    assert_eq!(key.record_type(), RecordType::A);
    assert_eq!(covered.next(), Some(key));
    assert_eq!(covered.next(), None);

    let index: HashSet<_> = msg.covered_rrsets(Section::Answer).collect();
    assert_eq!(index.len(), 1);
    let answers = msg.answers();
    assert!(index.contains(&answers[0].value().rrset_key()));
    assert!(!index.contains(&answers[1].value().rrset_key()));
    assert!(!index.contains(&answers[2].value().rrset_key()));

    let mut authority = msg.covered_rrsets(Section::Authority);
    assert_eq!(authority.next(), Some(answers[1].value().rrset_key()));
    assert_eq!(authority.next(), None);
}
