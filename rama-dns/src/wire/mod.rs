//! DNS wire-format vocabulary and parsing.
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
mod tests;
