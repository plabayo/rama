use super::Section;
use crate::wire::{NameParseError, OpCode, RdataError, RecordType, ResponseCode};
use CompleteMessageErrorKind as Kind;
use core::fmt;

/// A complete parse failure. The offset identifies the beginning of the
/// failing field or the first unexpected octet, relative to the DNS header.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompleteMessageError {
    /// Section being read.
    section: Section,
    /// Byte offset in the supplied packet.
    offset: usize,
    /// Reason for rejection.
    kind: CompleteMessageErrorKind,
}

/// Reasons a packet cannot be used as a complete standard DNS message.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum CompleteMessageErrorKind {
    /// The packet exceeds the DNS length limit.
    TooLong,
    /// The opcode requires a different parser.
    UnsupportedOpcode(OpCode),
    /// QUERY has more than one question (RFC 9619).
    MultipleQuestions,
    /// A fixed field or length-delimited value was incomplete.
    Truncated,
    /// A question name or record owner failed to decode.
    Name(NameParseError),
    /// A modeled record value failed to decode.
    Rdata {
        /// Type of the enclosing record.
        record_type: RecordType,
        /// Invalid field.
        source: RdataError,
    },
    /// A Start of Authority (SOA) record needs exactly five integers after its two names.
    SoaLength,
    /// An OPT (options) record's owner was not a literal root or the section was incorrect.
    InvalidOpt,
    /// More than one OPT record was present.
    DuplicateOpt,
    /// A DNS extension (EDNS) option header or value was incomplete.
    InvalidOption,
    /// A signature record has an incomplete or malformed envelope.
    InvalidSignature,
    /// A transaction signature was not the final additional record.
    SignaturePlacement,
    /// Bytes remain after the final section.
    TrailingData,
}

pub(super) fn error(section: Section, offset: usize, kind: Kind) -> CompleteMessageError {
    CompleteMessageError {
        section,
        offset,
        kind,
    }
}

impl CompleteMessageError {
    pub(super) fn rdata(
        section: Section,
        offset: usize,
        record_type: RecordType,
        source: RdataError,
    ) -> Self {
        error(
            section,
            offset,
            Kind::Rdata {
                record_type,
                source,
            },
        )
    }

    /// Section containing the malformed field.
    #[must_use]
    pub const fn section(&self) -> Section {
        self.section
    }

    /// Byte offset from the beginning of the DNS header.
    #[must_use]
    pub const fn offset(&self) -> usize {
        self.offset
    }

    /// Structural reason the packet was rejected.
    #[must_use]
    pub const fn kind(&self) -> &CompleteMessageErrorKind {
        &self.kind
    }

    /// Suggested DNS error for an otherwise answerable request. Callers must
    /// check the query/response (QR) bit, authentication and local policy
    /// before replying.
    #[must_use]
    pub const fn response_code(&self) -> ResponseCode {
        match self.kind {
            Kind::UnsupportedOpcode(_) => ResponseCode::NotImp,
            _ => ResponseCode::FormErr,
        }
    }
}

impl fmt::Display for CompleteMessageError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "DNS {:?} at byte {}: ", self.section, self.offset)?;
        match &self.kind {
            Kind::TooLong => f.write_str("message exceeds 65535 octets"),
            Kind::UnsupportedOpcode(op) => write!(f, "unsupported opcode {}", op.bits()),
            Kind::MultipleQuestions => f.write_str("multiple questions in QUERY"),
            Kind::Truncated => f.write_str("truncated field"),
            Kind::Name(e) => e.fmt(f),
            Kind::Rdata {
                record_type,
                source,
            } => write!(f, "invalid {} RDATA: {source}", record_type.variant_name()),
            Kind::SoaLength => f.write_str("incorrect SOA field length"),
            Kind::InvalidOpt => f.write_str("invalid OPT owner or placement"),
            Kind::DuplicateOpt => f.write_str("duplicate OPT"),
            Kind::InvalidOption => f.write_str("truncated EDNS option"),
            Kind::InvalidSignature => f.write_str("malformed signature envelope"),
            Kind::SignaturePlacement => f.write_str("misplaced transaction signature"),
            Kind::TrailingData => f.write_str("trailing data"),
        }
    }
}

impl core::error::Error for CompleteMessageError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match &self.kind {
            Kind::Name(e) => Some(e),
            Kind::Rdata { source, .. } => Some(source),
            _ => None,
        }
    }
}
