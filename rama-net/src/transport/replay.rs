//! Transport replay policy and diagnostics shared by TCP and UDP.

use serde::Serialize;
use std::{error::Error, fmt};

/// How to handle a requested setting that cannot be preserved on this path.
/// Invalid input fails in either mode.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize)]
#[non_exhaustive]
pub enum Mode {
    /// Refuse the first required adjustment. A peer can decline an option
    /// only after the handshake has started, so refusal may follow a SYN.
    #[default]
    Strict,
    /// Apply safe adjustments and report them to the caller.
    BestEffort,
}

/// Cause of a replay difference. Match this value when handling failures.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[non_exhaustive]
pub enum Reason {
    /// The requested settings are inconsistent or malformed.
    Invalid,
    /// The stack cannot reproduce this setting.
    Unsupported,
    /// The packet or advertised size exceeds the path limit.
    PathMtu,
    /// The local endpoint constrains or rewrites this field.
    Endpoint,
    /// The peer declined a requested TCP option.
    PeerDeclined,
    /// No observation was available. This is diagnostic even in strict mode.
    Missing,
}

impl fmt::Display for Reason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Invalid => "invalid setting",
            Self::Unsupported => "unsupported setting",
            Self::PathMtu => "path MTU exceeded",
            Self::Endpoint => "limited by local endpoint",
            Self::PeerDeclined => "declined by peer",
            Self::Missing => "missing observation",
        })
    }
}

/// A setting that could not be preserved during preparation, negotiation or send.
///
/// Preparation can return a difference as an error before binding or dialing.
/// TCP verification can also report differences after the handshake. In
/// best-effort mode, inspect the adjustments on the prepared profile and
/// the result of verification or datagram feedback for later changes.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
pub struct Difference {
    packet: &'static str,
    field: &'static str,
    reason: Reason,
}

impl Difference {
    /// Describe a discrepancy using diagnostic labels supplied by the transport.
    pub const fn new(packet: &'static str, field: &'static str, reason: Reason) -> Self {
        Self {
            packet,
            field,
            reason,
        }
    }

    /// Packet or phase label for diagnostics, such as `syn` or `negotiation`.
    pub const fn packet(&self) -> &'static str {
        self.packet
    }

    /// Field label for diagnostics, such as `mss`. Labels are not stable identifiers.
    pub const fn field(&self) -> &'static str {
        self.field
    }

    /// Machine-readable cause of the discrepancy.
    pub const fn reason(&self) -> Reason {
        self.reason
    }
}

impl fmt::Display for Difference {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}: {}", self.packet, self.field, self.reason)
    }
}

impl Error for Difference {}

impl Mode {
    /// Fail at the first mismatch in strict mode. Otherwise retain all changes.
    pub fn adjust(
        self,
        changes: &mut Vec<Difference>,
        packet: &'static str,
        field: &'static str,
        reason: Reason,
    ) -> Result<(), Difference> {
        let issue = Difference::new(packet, field, reason);
        if self == Self::Strict {
            return Err(issue);
        }
        changes.push(issue);
        Ok(())
    }
}
