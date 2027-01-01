//! In-memory packet builders shared by wire and service tests.

use super::{MessageHeader, RecordType};

pub(crate) fn dns_message(id: u16, flags: u16, counts: [u16; 4], sections: &[u8]) -> Vec<u8> {
    let mut wire = Vec::with_capacity(MessageHeader::WIRE_LEN + sections.len());
    wire.extend_from_slice(&id.to_be_bytes());
    wire.extend_from_slice(&flags.to_be_bytes());
    for count in counts {
        wire.extend_from_slice(&count.to_be_bytes());
    }
    wire.extend_from_slice(sections);
    wire
}

pub(crate) fn question_wire(name: &[u8], record_type: RecordType, class: u16) -> Vec<u8> {
    let mut wire = name.to_vec();
    wire.extend_from_slice(&u16::from(record_type).to_be_bytes());
    wire.extend_from_slice(&class.to_be_bytes());
    wire
}

pub(crate) fn record_wire(
    name: &[u8],
    record_type: RecordType,
    class: u16,
    ttl: u32,
    rdata: &[u8],
) -> Vec<u8> {
    let mut wire = question_wire(name, record_type, class);
    wire.extend_from_slice(&ttl.to_be_bytes());
    wire.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
    wire.extend_from_slice(rdata);
    wire
}

pub(crate) fn binding(priority: u16, target: &[u8], params: &[(u16, &[u8])]) -> Vec<u8> {
    let mut wire = priority.to_be_bytes().to_vec();
    wire.extend_from_slice(target);
    for (key, value) in params {
        wire.extend_from_slice(&key.to_be_bytes());
        wire.extend_from_slice(&(value.len() as u16).to_be_bytes());
        wire.extend_from_slice(value);
    }
    wire
}
