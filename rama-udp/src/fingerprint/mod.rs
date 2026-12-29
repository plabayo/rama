//! Passive UDP fingerprints for a selected datagram path.
//!
//! [UdpFingerprint] accepts a borrowed [Observation], a [Capture] or
//! connection extensions. Ancillary data alone lacks the UDP header.
//! Select a new observation after migration. Keep detached captures scoped
//! to their flow, since a later flow may reuse the same endpoints.

use crate::userspace::{
    Observation, ObservedPath, Surplus,
    capture::Capture,
    profile::UdpProfile,
    wire::{self, IpFields},
};
use rama_core::extensions::Extensions;
pub use rama_net::fingerprint::FingerprintError;
use rama_net::ip::{IpProtocol, Ipv4Header, profile::Header};
use rama_utils::collections::smallvec::SmallVec;
use std::fmt;

#[cfg(test)]
mod tests;

/// Rama's udp1 key. Endpoint, payload length, TTL and ECN are excluded.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct UdpFingerprint {
    ipv4_df: Option<bool>,
    ip_options_len: usize,
    next_header: Option<IpProtocol>,
    checksum_present: bool,
    options: Option<SmallVec<(u8, u16), 8>>,
}

impl UdpFingerprint {
    /// Expected UDP layout before resolving endpoint capabilities. Option
    /// order comes from the same typed settings as [crate::userspace::Sender].
    pub fn from_profile(profile: &UdpProfile) -> Result<Self, FingerprintError> {
        let ipv4_df = match profile.ip.header {
            Header::V4 { dont_fragment, .. } => Some(dont_fragment),
            Header::V6 { .. } => None,
        };
        let mut storage = [0; 28];
        let raw = profile.options().write(&[], &mut storage);
        Ok(Self {
            ipv4_df,
            ip_options_len: 0,
            next_header: ipv4_df.is_none().then_some(IpProtocol::UDP),
            checksum_present: !profile.omit_ipv4_checksum,
            options: if raw.is_empty() {
                None
            } else {
                Some(option_layout(raw)?)
            },
        })
    }

    /// Select only the latest capture on the requested path.
    pub fn compute(
        ext: &Extensions,
        path: impl Into<ObservedPath>,
    ) -> Result<Self, FingerprintError> {
        Self::compute_from_capture(Capture::extract(ext, path).ok_or(FingerprintError::Missing)?)
    }

    /// Ancillary data alone cannot establish checksum mode or option order.
    pub fn compute_from_capture(capture: &Capture) -> Result<Self, FingerprintError> {
        match capture {
            Capture::Packet(o) => Self::compute_from_observation(o),
            Capture::Ancillary { .. } => Err(FingerprintError::MissingHeaders),
        }
    }

    /// Compute from the original, checked wire observation.
    pub fn compute_from_observation(o: &Observation) -> Result<Self, FingerprintError> {
        if o.udp_len < wire::HEADER_LEN {
            return Err(FingerprintError::Invalid);
        }
        if o.is_reassembled() {
            return Err(FingerprintError::Reassembled);
        }
        let ip_options_len = o
            .ip_options
            .as_ref()
            .ok_or(FingerprintError::Truncated)?
            .len();
        let ipv4_df = match o.header.ip {
            IpFields::V4 { .. }
                if o.next_header.is_some()
                    || ip_options_len > Ipv4Header::MAX_OPTIONS_LEN
                    || !ip_options_len.is_multiple_of(4) =>
            {
                return Err(FingerprintError::Invalid);
            }
            IpFields::V4 { dont_fragment, .. } => Some(dont_fragment),
            IpFields::V6 { .. } if o.next_header.is_none() => {
                return Err(FingerprintError::MissingHeaders);
            }
            IpFields::V6 { .. } if o.checksum == 0 => return Err(FingerprintError::Invalid),
            IpFields::V6 { .. } => None,
        };
        let options = match &o.options {
            Surplus::Absent => None,
            Surplus::Disabled => return Err(FingerprintError::Disabled),
            Surplus::Discarded(_) => return Err(FingerprintError::DiscardedOptions),
            Surplus::Present(bytes) => Some(option_layout(bytes)?),
            Surplus::Processed(report) => {
                if report.discarded.is_some() {
                    return Err(FingerprintError::DiscardedOptions);
                }
                if report.raw.is_empty() {
                    None
                } else {
                    Some(option_layout(&report.raw)?)
                }
            }
        };
        Ok(Self {
            ipv4_df,
            ip_options_len,
            next_header: o.next_header,
            checksum_present: o.checksum != 0,
            options,
        })
    }

    /// Ordered kind and wire length pairs, absent when there was no surplus.
    pub fn options(&self) -> Option<&[(u8, u16)]> {
        self.options.as_deref()
    }
}

fn option_layout(bytes: &[u8]) -> Result<SmallVec<(u8, u16), 8>, FingerprintError> {
    let mut layout = SmallVec::new();
    wire::visit_options(bytes, |option| {
        // If the inline storage fills, allocate at most once for the rest.
        if layout.len() == layout.capacity() {
            layout.reserve_exact(bytes.len().min(wire::MAX_OPTIONS) - layout.len());
        }
        layout.push((option.kind(), option.bytes().len() as u16));
    })
    .map_err(|_reason| FingerprintError::DiscardedOptions)?;
    Ok(layout)
}

rama_utils::macros::serde_str::impl_serde_str!(serialize display UdpFingerprint);

impl fmt::Display for UdpFingerprint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let ip = match self.ipv4_df {
            Some(true) => "4df",
            Some(false) => "4",
            None => "6",
        };
        write!(f, "udp1:{ip}:{}", self.ip_options_len)?;
        if let Some(next) = self.next_header {
            write!(f, ".{}", next.value())?;
        }
        write!(f, ":{}:", u8::from(self.checksum_present))?;
        if let Some(layout) = self.options() {
            f.write_str("+")?;
            for (i, (kind, len)) in layout.iter().enumerate() {
                if i != 0 {
                    f.write_str(",")?;
                }
                write!(f, "{kind}.{len}")?;
            }
        } else {
            f.write_str("-")?;
        }
        Ok(())
    }
}
