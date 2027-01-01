use super::*;

pub(super) const NEW_ECH: &[u8] = b"\0\x06\xfa\xce\0\x02ab";

fn response(priority: u16, params: &[(u16, &[u8])]) -> CompleteMessage {
    let rdata = binding(priority, b"\x03svc\0", params);
    let rr = record_wire(b"\x03svc\0", RecordType::HTTPS, 1, 60, &rdata);
    CompleteMessage::parse(&dns_message(7, 0x8180, [0, 1, 0, 0], &rr)).unwrap()
}

pub(super) fn published() -> Bytes {
    let packet = response(
        1,
        &[
            (4, &[192, 0, 2, 7, 192, 0, 2, 8]),
            (6, &[1; 16]),
            (65400, b"\xc0\x0c"),
        ],
    );
    let record = &packet.answers()[0];
    packet
        .edit_response()
        .unwrap()
        .retain_hints(record, |ip| ip == IpAddr::V4(Ipv4Addr::new(192, 0, 2, 8)))
        .unwrap()
        .try_with_ech(record, Some(NEW_ECH))
        .unwrap()
        .encode()
        .unwrap()
}

#[test]
fn filter_then_insert_and_remove_optional_ech() {
    // Drop IPv6 altogether. Keep one IPv4 hint, then insert ECH before
    // an unknown parameter whose value happens to resemble a pointer.
    let wire = published();
    assert_eq!(
        wire.as_ref(),
        b"\0\x07\x81\x80\0\0\0\x01\0\0\0\0\
        \x03svc\0\0\x41\0\x01\0\0\0\x3c\0\x21\
        \0\x01\x03svc\0\0\x04\0\x04\xc0\0\x02\x08\
        \0\x05\0\x08\0\x06\xfa\xce\0\x02ab\xff\x78\0\x02\xc0\x0c"
    );
    let parsed = CompleteMessage::parse_bytes(&wire).unwrap();
    let record = &parsed.answers()[0];
    let removed = parsed
        .edit_response()
        .unwrap()
        .try_with_ech(record, None)
        .unwrap()
        .retain_hints(record, |_| false)
        .unwrap()
        .encode()
        .unwrap();
    assert_eq!(removed, response(1, &[(65400, b"\xc0\x0c")]).into_wire());
}

#[test]
fn required_hints_and_ech_cannot_disappear() {
    let packet = response(
        1,
        &[
            (0, b"\0\x04\0\x05\0\x06"),
            (4, &[192, 0, 2, 7]),
            (5, NEW_ECH),
            (6, &[2; 32]),
        ],
    );
    let record = &packet.answers()[0];
    for (v4, key) in [
        (true, SvcParamKey::Ipv4Hint),
        (false, SvcParamKey::Ipv6Hint),
    ] {
        assert_matches!(packet.edit_response().unwrap().retain_hints(record, |ip| ip.is_ipv4() != v4),
            Err(EncodeError::Mandatory(k)) if k == key);
    }
    assert_matches!(
        packet.edit_response().unwrap().try_with_ech(record, None),
        Err(EncodeError::Mandatory(SvcParamKey::Ech))
    );
    assert_matches!(
        packet
            .edit_response()
            .unwrap()
            .try_with_ech(record, Some(b"\0\x04\xfa\xce\0\x01")),
        Err(EncodeError::InvalidEch)
    );
    let alias = response(0, &[]);
    assert_matches!(
        alias
            .edit_response()
            .unwrap()
            .try_with_ech(&alias.answers()[0], Some(NEW_ECH)),
        Err(EncodeError::AliasMode)
    );
}

#[test]
fn edits_compose_in_order_and_reject_overflow() {
    let packet = response(1, &[(6, &[1; 32])]);
    let record = &packet.answers()[0];
    let mut visited = 0;
    let emitted = packet
        .edit_response()
        .unwrap()
        .retain_hints(record, |_| {
            visited += 1;
            visited == 1
        })
        .unwrap()
        .retain_hints(record, |_| {
            visited += 1;
            true
        })
        .unwrap()
        .try_with_ech(record, Some(NEW_ECH))
        .unwrap()
        .try_with_ech(record, None)
        .unwrap()
        .encode()
        .unwrap();
    assert_eq!(visited, 3);
    assert_eq!(emitted, response(1, &[(6, &[1; 16])]).into_wire());

    let mut large = vec![0; 65535];
    large[..6].copy_from_slice(b"\xff\xfd\xfa\xce\xff\xf9");
    assert_eq!(
        packet
            .edit_response()
            .unwrap()
            .try_with_ech(record, Some(&large))
            .unwrap()
            .encode(),
        Err(EncodeError::TooLong)
    );
}

#[test]
fn alias_mode_skips_hint_filtering_and_ech_removal() {
    let msg = response(0, &[(4, &[192, 0, 2, 1]), (5, NEW_ECH)]);
    let record = &msg.answers()[0];
    let wire = msg
        .edit_response()
        .unwrap()
        .retain_hints(record, |_| panic!("AliasMode has no usable hints"))
        .unwrap()
        .try_with_ech(record, None)
        .unwrap()
        .encode()
        .unwrap();
    assert_eq!(wire.as_ptr(), msg.as_wire().as_ptr());
}
