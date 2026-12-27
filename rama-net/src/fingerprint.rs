//! Errors shared by passive transport fingerprints.

use core::fmt;

/// Why a transport observation cannot supply the requested fingerprint.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum FingerprintError {
    /// The required capture or option processing was disabled.
    Disabled,
    /// No observation exists in the selected connection or path.
    Missing,
    /// Only a prefix of the required evidence was retained.
    Truncated,
    /// The packet uses a mode this algorithm cannot represent.
    Unsupported,
    /// Packet validation or metadata consistency checks failed.
    Invalid,
    /// The packet belongs to the other sender role.
    NotApplicable,
    /// Ancillary metadata lacks the required packet headers.
    MissingHeaders,
    /// Normalizing the server window requires the initiating SYN.
    MissingClientSyn,
    /// The UDP receiver rejected the surplus options.
    DiscardedOptions,
    /// Reassembly changed the observed wire image.
    Reassembled,
}

impl fmt::Display for FingerprintError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Disabled => "capture disabled",
            Self::Missing => "no transport observation",
            Self::Truncated => "truncated transport observation",
            Self::Unsupported => "unsupported fingerprint input",
            Self::Invalid => "invalid transport observation",
            Self::NotApplicable => "wrong sender role for fingerprint",
            Self::MissingHeaders => "missing packet headers",
            Self::MissingClientSyn => "missing client SYN",
            Self::DiscardedOptions => "discarded UDP options",
            Self::Reassembled => "packet was reassembled",
        })
    }
}

impl core::error::Error for FingerprintError {}
