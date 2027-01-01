//! DNS wire-format vocabulary, parsing and encoding.
//!
//! [`Name`] preserves case and resolves RFC 1035 compression. [`RecordData`]
//! represents the data portion of a resource record (RDATA). For example,
//! [`ServiceBinding`] decodes both [`RecordType::SVCB`] (service binding) and
//! [`RecordType::HTTPS`] (the HTTP-specific binding).
//!
//! [`Message`] parses the header, questions and answers. By default it keeps
//! records decoded before a failure. [`Message::parse_strict`] returns an
//! error with the partial result. Neither path walks the authority or
//! additional sections.
//!
//! Use [`CompleteMessage`] for policy and forwarding. It checks all four
//! sections and the end of the packet, retaining the original wire spans.
//!
//! # Emitting messages
//!
//! * Build one Internet query with [`QueryBuilder`]. For a parsed request,
//!   [`CompleteMessage::reply`] builds a fresh unsigned answer and
//!   [`CompleteMessage::error_response`] builds an error. When only a header
//!   can be trusted, use [`MessageHeader::error_response`]. Call
//!   [`ErrorReply::encode`] to finish an error. Only enable recursion
//!   availability when the answering service offers recursive resolution.
//! * Forward unchanged messages with [`CompleteMessage::into_wire`]. To
//!   filter addresses or update a service binding, start with
//!   [`CompleteMessage::edit_response`]. Pass original entries to the
//!   [`ResponseEditor`] and propagate errors through its final `encode`.
//!   An unsafe edit fails the whole operation. A caller requiring filtering
//!   must never fall back to forwarding the original on failure.
//!
//! Encoding is synchronous, without I/O, cancellation or internal timeouts.
//! The caller handles transport framing, payload limits and retry policy.
//! Each packet is at most 65,535 octets. Reconstruction indexes only label
//! starts in the first 16 KiB (at most 8,192 borrowed suffixes), plus at most
//! one change and one signature key per record. These APIs share the native
//! reader's types and leave the partial reader and resolver APIs unchanged.

mod address;
mod message;
mod name;
mod record_class;
mod record_type;
mod response_code;
mod service_binding;
mod txt;

pub use address::{AddressRdataParseError, parse_a_rdata, parse_aaaa_rdata};
pub use message::complete::{
    CompleteMessage, CompleteMessageError, CompleteMessageErrorKind, Edns, EdnsFlags, Section, Soa,
    WireEntry,
};
pub use message::encode::{EncodeError, ErrorReply, QueryBuilder, ReplyBuilder, ResponseEditor};
pub use message::{
    HeaderFlag, HeaderFlags, Message, MessageHeader, MessageParseError, OpCode, Question,
    RdataError, RecordData, ResourceRecord, RrsetKey,
};
pub use name::{Name, NameParseError};
pub use record_class::RecordClass;
pub use record_type::RecordType;
pub use response_code::{ExtendedResponseCode, ResponseCode};
pub use service_binding::{
    AlpnList, ServiceBinding, ServiceBindingParseError, SvcParam, SvcParamKey,
};
pub use txt::{Txt, TxtParseError};

#[cfg(test)]
pub(crate) mod fixtures;
#[cfg(test)]
mod tests;
