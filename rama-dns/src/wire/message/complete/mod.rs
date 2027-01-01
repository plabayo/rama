//! All-or-nothing reader for a single unframed DNS QUERY message.

mod edns;
mod entry;
mod error;
mod reader;
mod signature;
mod soa;

pub use edns::{Edns, EdnsFlags};
pub use entry::{Section, WireEntry};
pub use error::{CompleteMessageError, CompleteMessageErrorKind};
pub use soa::Soa;

use super::{MessageHeader, Question, ResourceRecord};
use crate::wire::ExtendedResponseCode;
use rama_core::bytes::Bytes;

/// One complete standard DNS query or response. A sender can set TC
/// (truncation) to signal that records were omitted. The records that are
/// present must still be complete. Parsing never returns a partial result.
///
/// Parsing is synchronous and performs no I/O. Timeouts and cancellation
/// belong to the caller. Other opcodes need their own section semantics and
/// return [`CompleteMessageErrorKind::UnsupportedOpcode`].
///
/// # Storage and limits
///
/// The input is at most 65,535 bytes. There is one inline optional question
/// and at most 5,956 records (11 bytes minimum). Each name expands to at most
/// 255 bytes in 128 hops. Contiguous names, raw spans and opaque values share
/// the packet. Split names require assembly. Typed lists and [`Soa`] values own storage.
///
/// For a conservative budget on 64-bit targets, each record holds up to three
/// names, one [`Soa`] and one entry. Allow 1,024 bytes per record plus up to
/// 32 bytes per input byte for service parameters and lists during parsing.
/// This is under 8 MiB per maximum packet (128 times the input, plus fixed
/// storage), excluding allocator overhead and any larger backing buffer.
/// The limits apply to modeled fields. Opaque record data (RDATA) is not validated.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CompleteMessage {
    wire: Bytes,
    header: MessageHeader,
    question: Option<WireEntry<Question>>,
    records: Box<[WireEntry<ResourceRecord>]>,
    opt: Option<usize>,
}

impl CompleteMessage {
    pub(super) fn shared_wire(&self) -> Bytes {
        self.wire.clone()
    }

    pub(crate) fn records(&self) -> &[WireEntry<ResourceRecord>] {
        &self.records
    }

    /// Copy a single DNS packet after checking its header and size.
    pub fn parse(packet: &[u8]) -> Result<Self, CompleteMessageError> {
        let header = reader::header(packet)?;
        reader::parse(Bytes::copy_from_slice(packet), header)
    }

    /// Share a single DNS packet. Slices can retain a larger backing allocation.
    pub fn parse_bytes(wire: &Bytes) -> Result<Self, CompleteMessageError> {
        let header = reader::header(wire)?;
        reader::parse(wire.clone(), header)
    }

    /// Original packet without transport framing. Use the ranges on
    /// [`WireEntry`] to borrow encoded names, records or RDATA.
    #[must_use]
    pub fn as_wire(&self) -> &[u8] {
        &self.wire
    }

    /// Take the original bytes for unchanged forwarding.
    #[must_use]
    pub fn into_wire(self) -> Bytes {
        self.wire
    }

    /// Original header including every flag and section count.
    #[must_use]
    pub const fn header(&self) -> &MessageHeader {
        &self.header
    }

    /// The single decoded question, if present. Use [`Self::questions`]
    /// when the original wire offsets are also needed.
    #[must_use]
    pub fn question(&self) -> Option<&Question> {
        self.question.as_ref().map(WireEntry::value)
    }

    /// Zero or one questions.
    #[must_use]
    pub const fn questions(&self) -> &[WireEntry<Question>] {
        self.question.as_slice()
    }

    /// Answer records in wire order.
    #[must_use]
    pub fn answers(&self) -> &[WireEntry<ResourceRecord>] {
        &self.records[..usize::from(self.header.answer_count())]
    }

    /// Authority records in wire order.
    #[must_use]
    pub fn authority(&self) -> &[WireEntry<ResourceRecord>] {
        let start = usize::from(self.header.answer_count());
        &self.records[start..start + usize::from(self.header.authority_count())]
    }

    /// Additional records in wire order, including pseudo-records.
    #[must_use]
    pub fn additional(&self) -> &[WireEntry<ResourceRecord>] {
        &self.records[self.records.len() - usize::from(self.header.additional_count())..]
    }

    /// Original bytes for a whole section. Empty sections yield empty slices.
    #[must_use]
    pub fn section_bytes(&self, section: Section) -> &[u8] {
        let records = match section {
            Section::Header => return &self.wire[..MessageHeader::WIRE_LEN],
            Section::Question => {
                return self
                    .question
                    .as_ref()
                    .map_or(&[], |q| &self.wire[q.range()]);
            }
            Section::Answer => self.answers(),
            Section::Authority => self.authority(),
            Section::Additional => self.additional(),
        };

        match (records.first(), records.last()) {
            (Some(first), Some(last)) => &self.wire[first.range().start..last.range().end],
            _ => &[],
        }
    }

    /// Extension mechanisms for DNS (EDNS) advertised in the OPT (options) record.
    #[must_use]
    pub fn edns(&self) -> Option<Edns<'_>> {
        let entry = &self.records[self.opt?];
        Some(Edns::from_opt(
            entry.value(),
            &self.wire[entry.rdata_range()],
        ))
    }

    /// Full twelve-bit response code (RCODE), including values too large for
    /// [`crate::wire::ResponseCode`].
    #[must_use]
    pub fn response_code(&self) -> ExtendedResponseCode {
        let high = self.edns().map_or(0, |opt| opt.extended_rcode());
        ExtendedResponseCode::from_parts(self.header.flags(), high)
    }
}
