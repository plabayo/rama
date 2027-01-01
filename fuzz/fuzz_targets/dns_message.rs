//! Fuzz the DNS message readers and checked response reconstruction.
//!
//! Arbitrary octets must either parse or return a typed error — never panic,
//! read out of bounds, or hang on a compression loop. The hook also asserts
//! the parser's contract: only a message shorter than its fixed header is
//! rejected outright, a lenient parse never invents records beyond the
//! declared counts, the borrowing and copying constructors agree, and a
//! strict parse succeeds exactly when the lenient one is complete — handing
//! back that same message either way.
//!
//! Run with:
//!     RAMA_DNS_CORPUS_DIR="$PWD/fuzz/corpus/dns_message" cargo test -p rama-dns --lib dns_message_corpus
//!     cargo +nightly fuzz run dns_message -- -max_len=65535
#![no_main]

#[path = "dns_message/encode.rs"]
mod encode;

use libfuzzer_sys::fuzz_target;
use rama::{
    bytes::Bytes,
    dns::wire::{CompleteMessage, Message, MessageHeader, RecordData, Section},
};

fuzz_target!(|data: &[u8]| {
    if let Ok(header) = MessageHeader::parse(data) {
        encode::check_header(&header);
    }
    let bytes = Bytes::copy_from_slice(data);
    let complete = CompleteMessage::parse_bytes(&bytes);
    assert_eq!(complete, CompleteMessage::parse(data));
    match complete {
        Ok(packet) => {
            assert_eq!(packet.as_wire(), data);
            let header = packet.header();
            if header.is_response() {
                encode::check_edits(&packet);
            } else {
                encode::check_replies(&packet);
            }
            assert_eq!(
                packet.questions().len(),
                usize::from(header.question_count())
            );
            assert_eq!(packet.answers().len(), usize::from(header.answer_count()));
            assert_eq!(
                packet.authority().len(),
                usize::from(header.authority_count())
            );
            assert_eq!(
                packet.additional().len(),
                usize::from(header.additional_count())
            );
            let mut rest = data;
            for section in [
                Section::Header,
                Section::Question,
                Section::Answer,
                Section::Authority,
                Section::Additional,
            ] {
                let part = packet.section_bytes(section);
                assert!(rest.starts_with(part));
                rest = &rest[part.len()..];
            }
            assert!(rest.is_empty());
            for record in packet
                .answers()
                .iter()
                .chain(packet.authority())
                .chain(packet.additional())
            {
                let raw = &data[record.range()];
                assert!(raw.starts_with(&data[record.name_range()]));
                assert!(raw.ends_with(&data[record.rdata_range()]));
            }

            #[expect(
                clippy::expect_used,
                reason = "a disagreement between readers is a fuzz failure"
            )]
            let prefix = Message::parse_bytes_strict(&bytes)
                .expect("a complete DNS message must have a valid legacy prefix");
            assert_eq!(prefix.header(), header);
            assert_eq!(prefix.answers().len(), packet.answers().len());
            for (record, legacy) in packet.answers().iter().zip(prefix.answers()) {
                match record.value().data() {
                    RecordData::Dname(_) | RecordData::Soa(_) => {
                        assert_eq!(record.value().name(), legacy.name());
                        assert_eq!(record.value().record_type(), legacy.record_type());
                        assert_eq!(record.value().class(), legacy.class());
                        assert_eq!(record.value().ttl(), legacy.ttl());
                        assert!(
                            matches!(legacy.data(),RecordData::Opaque(v) if v.as_ref()==&data[record.rdata_range()])
                        );
                    }
                    _ => assert_eq!(record.value(), legacy),
                }
            }
            if let Some(opt) = packet.edns() {
                let _ = opt.options().count();
            }
        }
        Err(error) => assert!(error.offset() <= data.len()),
    }
    let shared = Message::parse_bytes(&bytes);
    let Ok(message) = Message::parse(data) else {
        assert!(data.len() < MessageHeader::WIRE_LEN);
        assert!(
            shared.is_err(),
            "shared parsing accepted a rejected message"
        );
        assert!(
            Message::parse_strict(data).is_err(),
            "strict parsing accepted a headerless message"
        );
        return;
    };
    assert_eq!(shared.ok().as_ref(), Some(&message));

    let header = message.header();
    assert_eq!(MessageHeader::parse(data), Ok(*header));
    let questions = message.questions().len();
    let answers = message.answers().len();
    assert!(questions <= usize::from(header.question_count()));
    assert!(answers <= usize::from(header.answer_count()));

    match Message::parse_strict(data) {
        Ok(strict) => {
            assert!(message.is_complete());
            assert_eq!(strict, message);
            assert_eq!(questions, usize::from(header.question_count()));
            assert_eq!(answers, usize::from(header.answer_count()));
        }
        Err(error) => {
            assert!(!message.is_complete());
            assert_eq!(error.partial(), Some(&message));
        }
    }
});
