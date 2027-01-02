//! Fresh packets and checked reconstruction share a bounded wire writer.

mod binding;
mod edit;
mod query;
mod reply;
mod writer;

pub use edit::ResponseEditor;
pub use query::QueryBuilder;
pub use reply::{ErrorReply, ReplyBuilder};

use crate::wire::{EdnsFlags, RecordType, SvcParamKey};
use core::{error::Error, fmt};

/// A failed construction or edit. No partial message is returned.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum EncodeError {
    /// The unframed DNS message would exceed 65,535 octets.
    TooLong,
    /// Expected an ordinary request suitable for a local reply.
    InvalidRequest,
    /// Expected an untruncated response with a valid outbound flag word.
    InvalidResponse,
    /// Unsupported question type or error code for this operation.
    UnsupportedOperation,
    /// A local time to live exceeded 31 bits or differed within one record set.
    InvalidTtl,
    /// The record belongs to a different message.
    ForeignRecord,
    /// The typed value does not match the question or requested edit.
    WrongRecordType,
    /// A transaction signature or resource record signature protects the change.
    Protected,
    /// Opaque record data may contain message-relative pointers.
    UnsafeRelocation(RecordType),
    /// An edit would remove a required service parameter.
    Mandatory(SvcParamKey),
    /// Invalid Encrypted ClientHello configuration list framing.
    InvalidEch,
    /// AliasMode parameters cannot be used to configure an endpoint.
    AliasMode,
}

impl fmt::Display for EncodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooLong => f.write_str("DNS message exceeds 65535 octets"),
            Self::InvalidRequest => f.write_str("invalid request for a local DNS response"),
            Self::InvalidResponse => f.write_str("invalid DNS response for editing"),
            Self::UnsupportedOperation => f.write_str("unsupported DNS operation"),
            Self::InvalidTtl => f.write_str("invalid or inconsistent local DNS time to live"),
            Self::ForeignRecord => f.write_str("record belongs to another DNS message"),
            Self::WrongRecordType => f.write_str("incompatible DNS record type"),
            Self::Protected => f.write_str("DNS signature protects the requested change"),
            Self::UnsafeRelocation(ty) => write!(f, "cannot safely relocate {ty:?} data"),
            Self::Mandatory(key) => write!(f, "cannot remove mandatory service parameter {key:?}"),
            Self::InvalidEch => f.write_str("invalid ECH configuration list"),
            Self::AliasMode => f.write_str("cannot edit AliasMode service parameters"),
        }
    }
}

impl Error for EncodeError {}

const MIN_EDNS_PAYLOAD: u16 = 512;

// Reject pseudo-records and a constructed Unknown that aliases a known type.
fn valid_question_type(ty: RecordType) -> bool {
    RecordType::from(u16::from(ty)) == ty
        && !matches!(
            ty,
            RecordType::Reserved | RecordType::ReservedMax | RecordType::OPT | RecordType::TSIG
        )
}

impl EdnsFlags {
    fn outbound(self) -> Self {
        if self.dnssec_ok() {
            Self::DNSSEC_OK
        } else {
            Self::default()
        }
    }
}
