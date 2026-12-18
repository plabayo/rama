//! Application overrides for RFC 9868 §15.

use super::wire::Report;
use std::io;

/// A required receive observation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Required {
    /// A valid payload CRC32C. Only valid on the original datagram.
    Apc,
    /// Maximum datagram size.
    Mds,
    /// Maximum reassembled datagram size and segment count.
    Mrds,
    /// Echo request.
    Request,
    /// Echo response.
    Response,
}

/// All selected options must be present and successfully processed.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Requirements(u8);

impl Requirements {
    #[must_use]
    pub const fn with(self, kind: Required) -> Self {
        Self(self.0 | (1 << kind as u8))
    }

    fn has(self, kind: Required) -> bool {
        self.0 & (1 << kind as u8) != 0
    }

    fn accepts(self, report: Report) -> bool {
        (!self.has(Required::Apc) || report.apc_valid == Some(true))
            && (!self.has(Required::Mds) || report.mds.is_some())
            && (!self.has(Required::Mrds) || report.mrds.is_some())
            && (!self.has(Required::Request) || report.request.is_some())
            && (!self.has(Required::Response) || report.response.is_some())
    }
}

/// Receive policy on an option-aware UDP binding.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ReceivePolicy {
    /// Preserve normal UDP delivery and report advisory failures.
    #[default]
    Optional,
    /// Drop every packet with a surplus area.
    RejectSurplus,
    /// Check individual fragments before retention and the complete
    /// datagram after reassembly. Plain packets only face datagram checks.
    Require {
        datagram: Requirements,
        fragment: Requirements,
    },
}

impl ReceivePolicy {
    pub(super) fn validate(self, enabled: bool) -> io::Result<()> {
        if (!enabled && self != Self::Optional)
            || matches!(self, Self::Require { fragment, .. } if fragment.has(Required::Apc))
        {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        Ok(())
    }

    pub(super) fn accepts_fragment(self, report: Report) -> bool {
        !matches!(self, Self::Require { fragment, .. } if !fragment.accepts(report))
    }

    pub(super) fn accepts(self, report: Report) -> bool {
        !matches!(self, Self::Require { datagram, .. } if !datagram.accepts(report))
    }
}
