use super::*;

mod builder;
mod safety;
mod service;

fn addresses() -> Bytes {
    // Deleting the first record moves Edge.Example from offset 27 to 12.
    // The following owner and both name-valued records refer to it.
    let mut body = record_wire(b"\0", RecordType::A, 1, 1, &[192, 0, 2, 1]);
    body.extend(record_wire(
        b"\x04Edge\x07Example\0",
        RecordType::A,
        1,
        2,
        &[192, 0, 2, 2],
    ));
    body.extend(record_wire(b"\xc0\x1b", RecordType::AAAA, 1, 3, &[1; 16]));
    body.extend(record_wire(b"\xc0\x1b", RecordType::AAAA, 1, 4, &[2; 16]));
    body.extend(record_wire(
        b"\x07example\0",
        RecordType::NS,
        1,
        5,
        b"\x02ns\xc0\x20",
    ));
    body.extend(record_wire(b"\xc0\x20", RecordType::PTR, 1, 6, b"\xc0\x1b"));
    dns_message(9, 0x85b0, [0, 4, 1, 1], &body).into()
}

fn filtered() -> Bytes {
    let msg = CompleteMessage::parse_bytes(&addresses()).unwrap();
    msg.edit_response()
        .unwrap()
        .remove_address(&msg.answers()[0])
        .unwrap()
        .remove_address(&msg.answers()[2])
        .unwrap()
        .encode()
        .unwrap()
}

#[test]
fn deletion_rebases_compressed_names_and_keeps_case() {
    let output = filtered();
    let expected = b"\0\x09\x81\x90\0\0\0\x02\0\x01\0\x01\
        \x04Edge\x07Example\0\0\x01\0\x01\0\0\0\x02\0\x04\xc0\0\x02\x02\
        \xc0\x0c\0\x1c\0\x01\0\0\0\x04\0\x10\
        \x02\x02\x02\x02\x02\x02\x02\x02\x02\x02\x02\x02\x02\x02\x02\x02\
        \x07example\0\0\x02\0\x01\0\0\0\x05\0\x05\x02ns\xc0\x11\
        \xc0\x11\0\x0c\0\x01\0\0\0\x06\0\x02\xc0\x0c";
    assert_eq!(output.as_ref(), expected);
    let parsed = CompleteMessage::parse_bytes(&output).unwrap();
    let original = CompleteMessage::parse_bytes(&addresses()).unwrap();
    assert_eq!(parsed.answers()[0].value(), original.answers()[1].value());
    assert_eq!(parsed.answers()[1].value(), original.answers()[3].value());
    assert_eq!(
        parsed.authority()[0].value(),
        original.authority()[0].value()
    );
    assert_eq!(
        parsed.additional()[0].value(),
        original.additional()[0].value()
    );
}

fn changed_ech() -> Bytes {
    let packet = CompleteMessage::parse_bytes(&mixed_response()).unwrap();
    packet
        .edit_response()
        .unwrap()
        .try_with_ech(&packet.answers()[1], Some(service::NEW_ECH))
        .unwrap()
        .encode()
        .unwrap()
}

#[test]
fn forward_then_edit_one_https_parameter() {
    let captured = mixed_response();
    let original = CompleteMessage::parse_bytes(&captured).unwrap();
    let binding = &original.answers()[1];

    // Keep every hint and reapply the current ECH configuration. Even
    // noncanonical compression and unknown option bytes must survive.
    let forwarded = original
        .edit_response()
        .unwrap()
        .retain_hints(binding, |_| true)
        .unwrap()
        .try_with_ech(binding, Some(b"\0\x05\xfa\xce\0\x01\x07"))
        .unwrap()
        .encode()
        .unwrap();
    assert_eq!(forwarded.as_ptr(), captured.as_ptr());
    assert_eq!(forwarded, captured);

    let emitted = changed_ech();
    let edited = CompleteMessage::parse_bytes(&emitted).unwrap();
    assert_eq!(edited.header(), original.header());
    assert_eq!(edited.questions(), original.questions());
    assert_eq!(edited.answers()[0], original.answers()[0]);

    let after = &edited.answers()[1];
    let (RecordData::ServiceBinding(before), RecordData::ServiceBinding(now)) =
        (binding.value().data(), after.value().data())
    else {
        panic!()
    };
    assert_eq!(after.rdata_range().len(), binding.rdata_range().len() + 1);
    assert_eq!(now.ech_config_list().unwrap().as_ref(), service::NEW_ECH);
    assert_eq!(before.params().len(), now.params().len());
    for (old, new) in before.params().iter().zip(now.params()) {
        if old.key() != SvcParamKey::Ech {
            assert_eq!(old, new);
        }
    }

    // The remainder moves by one byte. Its decoded meaning, including
    // Start of Authority names and repeated EDNS options, must not change.
    for (old, new) in [
        (original.authority(), edited.authority()),
        (original.additional(), edited.additional()),
    ] {
        assert_eq!(old.len(), new.len());
        for (a, b) in old.iter().zip(new) {
            assert_eq!(a.value(), b.value());
            assert_eq!(a.range().start + 1, b.range().start);
        }
    }
    assert_eq!(original.into_wire(), captured);
}

pub(super) fn corpus() -> impl Iterator<Item = (&'static str, Bytes)> {
    [
        ("edited", changed_ech()),
        ("filtered", filtered()),
        ("edns-query", builder::edns_query()),
        ("local", builder::local()),
        ("published", service::published()),
    ]
    .into_iter()
    .chain(builder::error_corpus())
}
