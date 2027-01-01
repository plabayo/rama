//! Check reconstruction against the original decoded packet, including
//! byte-exact spelling that ordinary DNS name equality intentionally ignores.
#![expect(
    clippy::expect_used,
    reason = "an invariant violation is a fuzz failure"
)]

use rama::{
    bytes::Bytes,
    dns::wire::{
        CompleteMessage, EncodeError, HeaderFlag, MessageHeader, Name, RecordData, RecordType,
        ResourceRecord, ResponseCode, Section, ServiceBinding, SvcParam, WireEntry,
    },
};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

fn check_reply_header(request: &MessageHeader, reply: &MessageHeader) {
    assert!(reply.is_response());
    assert_eq!(reply.id(), request.id());
    assert_eq!(reply.opcode(), request.opcode());
    assert_eq!(reply.is_recursion_desired(), request.is_recursion_desired());
    assert_eq!(reply.is_checking_disabled(), request.is_checking_disabled());
    assert!(!reply.is_recursion_available() && !reply.is_truncated());
    assert!(!reply.is_authoritative() && !reply.is_authentic_data());
    assert!(!reply.flags().has_reserved_bit());
}

pub(super) fn check_header(header: &MessageHeader) {
    let result = header.error_response(ResponseCode::FormErr).encode();
    if header.is_response() {
        assert_eq!(result, Err(EncodeError::InvalidRequest));
        return;
    }
    let wire = result.expect("header-only error");
    assert_eq!(wire.len(), MessageHeader::WIRE_LEN);
    let response = MessageHeader::parse(&wire).expect("encoded header");
    check_reply_header(header, &response);
    assert_eq!(response.response_code(), ResponseCode::FormErr);
    assert_eq!(&wire[4..], &[0; 8]);
}

pub(super) fn check_replies(request: &CompleteMessage) {
    let code = if request.edns().is_some_and(|opt| opt.version() != 0) {
        ResponseCode::BADVERS
    } else {
        ResponseCode::Refused
    };
    let error = request.error_response(code).encode();
    if request.has_transaction_signature() {
        assert_eq!(error, Err(EncodeError::Protected));
        assert_eq!(
            request.reply().expect_err("signed request"),
            EncodeError::Protected
        );
        return;
    }

    let check = |wire: Bytes, expected, answers: &[RecordData]| {
        let reply = CompleteMessage::parse_bytes(&wire).expect("valid local reply");
        check_reply_header(request.header(), reply.header());
        assert_eq!(reply.response_code().maybe_response_code(), Some(expected));
        // A successful local reply must include its question. An error may
        // omit an unsafe question, but may never change its spelling.
        if expected == ResponseCode::NoError {
            assert_eq!(reply.questions().len(), 1);
        }
        if !reply.questions().is_empty() {
            assert_eq!(
                reply.section_bytes(Section::Question),
                request.section_bytes(Section::Question)
            );
        }
        assert_eq!(reply.answers().len(), answers.len());
        for (entry, data) in reply.answers().iter().zip(answers) {
            let question = request.questions()[0].value();
            let record = entry.value();
            assert_eq!(record.name().as_wire(), question.name().as_wire());
            assert_eq!(record.record_type(), question.record_type());
            assert_eq!(record.class(), question.class());
            assert_eq!(record.ttl(), 60);
            assert_eq!(record.data(), data);
            check_names(record.data(), data);
        }
        assert!(reply.authority().is_empty());
        assert_eq!(
            reply.additional().len(),
            usize::from(request.edns().is_some())
        );
        if let Some(opt) = reply.edns() {
            assert_eq!(opt.options().count(), 0);
        }
    };
    check(error.expect("unsigned error"), code, &[]);
    let Ok(builder) = request.reply() else {
        return;
    };
    check(
        builder.encode().expect("empty reply"),
        ResponseCode::NoError,
        &[],
    );

    // Repeated owners exercise compression against arbitrary question names.
    // A name-valued answer may also reference the question or use a literal root.
    let question = request.questions()[0].value();
    let answers = match question.record_type() {
        RecordType::A => [Ipv4Addr::LOCALHOST, Ipv4Addr::UNSPECIFIED].map(RecordData::A),
        RecordType::AAAA => [Ipv6Addr::LOCALHOST, Ipv6Addr::UNSPECIFIED].map(RecordData::Aaaa),
        RecordType::CNAME => [question.name().clone(), Name::root()].map(RecordData::Cname),
        RecordType::NS => [question.name().clone(), Name::root()].map(RecordData::Ns),
        _ => return,
    };
    let mut reply = request.reply().expect("accepted request");
    for data in &answers {
        reply = match data {
            RecordData::A(ip) => reply.address(60, IpAddr::V4(*ip)),
            RecordData::Aaaa(ip) => reply.address(60, IpAddr::V6(*ip)),
            _ => reply.answer(60, data),
        }
        .expect("matching local answer");
    }
    check(
        reply.encode().expect("populated reply"),
        ResponseCode::NoError,
        &answers,
    );
}

type Entry = WireEntry<ResourceRecord>;

fn sections(packet: &CompleteMessage) -> [&[Entry]; 3] {
    [packet.answers(), packet.authority(), packet.additional()]
}

fn address(data: &RecordData) -> bool {
    matches!(data, RecordData::A(_) | RecordData::Aaaa(_))
}

const ECH: &[u8] = &[0, 5, 0xfa, 0xce, 0, 1, 7];

pub(super) fn check_edits(packet: &CompleteMessage) {
    let mut pristine = packet.edit_response().expect("response");
    let mut addresses = packet.edit_response().expect("response");
    let mut bindings = packet.edit_response();
    let mut has_binding = false;
    let id = packet.header().id();
    let keep = |ip: IpAddr| keep_hint(ip, id);
    let ech = (id & 1 != 0).then_some(ECH);

    for entry in sections(packet).into_iter().flatten() {
        let data = entry.value().data();
        if address(data) {
            addresses = addresses.remove_address(entry).expect("original address");
        } else if let RecordData::ServiceBinding(binding) = data
            && binding.is_service_mode()
        {
            has_binding = true;
            pristine = pristine
                .retain_hints(entry, |_| true)
                .expect("keep hints")
                .try_with_ech(entry, binding.ech_config_list().map(AsRef::as_ref))
                .expect("same list");
            bindings = bindings
                .and_then(|editor| editor.retain_hints(entry, keep)?.try_with_ech(entry, ech));
        }
    }
    let bytes = pristine.encode().expect("no-op");
    assert_eq!(bytes.as_ptr(), packet.as_wire().as_ptr());
    assert_eq!(bytes.as_ref(), packet.as_wire());

    // Exercise removal independently so a mandatory hint cannot mask bugs
    // in the handling of references to deleted address records.
    verify(packet, addresses.encode(), Edit::Addresses);
    if has_binding {
        verify(
            packet,
            bindings.and_then(|editor| editor.encode()),
            Edit::Bindings { ech },
        );
    }
}

fn keep_hint(ip: IpAddr, id: u16) -> bool {
    let last = match ip {
        IpAddr::V4(ip) => ip.octets()[3],
        IpAddr::V6(ip) => ip.octets()[15],
    };
    (u16::from(last) ^ id) & 2 == 0
}

#[derive(Clone, Copy)]
enum Edit {
    Addresses,
    Bindings { ech: Option<&'static [u8]> },
}

fn verify(packet: &CompleteMessage, result: Result<Bytes, EncodeError>, edit: Edit) {
    let bytes = match result {
        Ok(bytes) => bytes,
        Err(error) => {
            assert!(matches!(
                error,
                EncodeError::Protected
                    | EncodeError::InvalidResponse
                    | EncodeError::Mandatory(_)
                    | EncodeError::UnsafeRelocation(_)
                    | EncodeError::TooLong
            ));
            return;
        }
    };
    let output = CompleteMessage::parse_bytes(&bytes).expect("valid reconstructed packet");
    assert_eq!(output.header().id(), packet.header().id());
    assert_eq!(output.response_code(), packet.response_code());
    assert_eq!(
        output.section_bytes(Section::Question),
        packet.section_bytes(Section::Question)
    );

    if bytes.as_ptr() != packet.as_wire().as_ptr() {
        let flags = output.header().flags();
        assert!(!flags.has_reserved_bit());
        assert!(!output.header().is_authoritative() && !output.header().is_authentic_data());
        for flag in [
            HeaderFlag::Response,
            HeaderFlag::RecursionDesired,
            HeaderFlag::RecursionAvailable,
            HeaderFlag::CheckingDisabled,
            HeaderFlag::Truncated,
        ] {
            assert_eq!(flags.contains(flag), packet.header().flags().contains(flag));
        }
    }

    for (before, after) in sections(packet).into_iter().zip(sections(&output)) {
        let mut actual = after.iter().map(|e| e.value());
        for old in before.iter().map(|e| e.value()) {
            if matches!(edit, Edit::Addresses) && address(old.data()) {
                continue;
            }
            let new = actual.next().expect("missing retained record");
            assert_eq!(old.name().as_wire(), new.name().as_wire());
            assert_eq!(old.record_type(), new.record_type());
            assert_eq!(old.class(), new.class());
            assert_eq!(old.ttl(), new.ttl());
            if let (
                Edit::Bindings { ech },
                RecordData::ServiceBinding(a),
                RecordData::ServiceBinding(b),
            ) = (edit, old.data(), new.data())
                && a.is_service_mode()
            {
                verify_binding(a, b, packet.header().id(), ech);
            } else {
                assert_eq!(old.data(), new.data());
                check_names(old.data(), new.data());
            }
        }
        assert!(actual.next().is_none());
    }
}

fn verify_binding(a: &ServiceBinding, b: &ServiceBinding, id: u16, ech: Option<&[u8]>) {
    assert_eq!(a.priority(), b.priority());
    assert_eq!(a.target().as_wire(), b.target().as_wire());
    assert_eq!(b.ech_config_list().map(AsRef::as_ref), ech);
    assert!(
        a.ip_hints()
            .filter(|ip| keep_hint(*ip, id))
            .eq(b.ip_hints())
    );
    let untouched = |p: &&SvcParam| {
        !matches!(
            p,
            SvcParam::Ipv4Hint(_) | SvcParam::Ipv6Hint(_) | SvcParam::Ech(_)
        )
    };
    assert!(
        a.params()
            .iter()
            .filter(untouched)
            .eq(b.params().iter().filter(untouched))
    );
}

fn check_names(old: &RecordData, new: &RecordData) {
    match (old, new) {
        (RecordData::Cname(a), RecordData::Cname(b))
        | (RecordData::Dname(a), RecordData::Dname(b))
        | (RecordData::Ns(a), RecordData::Ns(b))
        | (RecordData::Ptr(a), RecordData::Ptr(b)) => assert_eq!(a.as_wire(), b.as_wire()),
        (RecordData::Soa(a), RecordData::Soa(b)) => {
            assert_eq!(a.mname().as_wire(), b.mname().as_wire());
            assert_eq!(a.rname().as_wire(), b.rname().as_wire());
        }
        (RecordData::ServiceBinding(a), RecordData::ServiceBinding(b)) => {
            assert_eq!(a.target().as_wire(), b.target().as_wire())
        }
        _ => {}
    }
}
