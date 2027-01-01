//! Shared wire vocabulary with separate partial and complete section walks.

pub(super) mod complete;
pub(super) mod encode;
mod flags;
mod header;
mod opcode;
mod partial;
mod record;

pub use flags::{HeaderFlag, HeaderFlags};
pub use header::MessageHeader;
pub use opcode::OpCode;
pub use partial::{Message, MessageParseError};
pub use record::{Question, RdataError, RecordData, ResourceRecord, RrsetKey};

/// Shortest encodable question: root name, QTYPE, and QCLASS.
const MIN_QUESTION_WIRE_LEN: usize = 5;
/// Shortest encodable resource record: root name, fixed fields, empty RDATA.
const MIN_RECORD_WIRE_LEN: usize = 11;
/// TYPE, CLASS, TTL, and RDLENGTH octets that follow a record's owner name.
const RECORD_FIELDS_WIRE_LEN: usize = 10;

/// Reserve only what the octets from `offset` onwards could hold, so a header
/// overstating its counts cannot make a short message allocate for thousands
/// of records.
pub(super) fn bounded_capacity(
    count: u16,
    message: &[u8],
    offset: usize,
    min_wire_len: usize,
) -> usize {
    usize::from(count).min(message.len().saturating_sub(offset) / min_wire_len)
}

/// Return `len` octets at `offset`, or `None` when the message ends first.
fn field(message: &[u8], offset: usize, len: usize) -> Option<&[u8]> {
    message.get(offset..)?.get(..len)
}
