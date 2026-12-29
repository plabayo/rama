//! Shared IP settings and constraints for userspace transport replay.
//!
//! A path is an input to each preparation, never part of a captured identity.
//! Packet buffer capacity and the current path MTU are independent bounds.

use super::TrafficClass;
use super::io::PacketCapabilities;
use crate::transport::replay::{Difference, Mode, Reason};
use serde::Serialize;
use std::net::IpAddr;

#[derive(Serialize, Clone, Copy, Debug, Eq, PartialEq, Hash, Ord, PartialOrd)]
pub enum Family {
    V4,
    V6,
}

impl Family {
    pub fn of(addr: IpAddr) -> Self {
        if addr.is_ipv4() { Self::V4 } else { Self::V6 }
    }

    /// Fixed base header, without IPv4 options or IPv6 extensions.
    pub const fn header_len(self) -> u16 {
        match self {
            Self::V4 => 20,
            Self::V6 => 40,
        }
    }
}

/// A flow label is generated at flow creation. There is deliberately no
/// setting for a literal captured label or identification value.
#[derive(Serialize, Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub enum Header {
    /// Atomic packets may use a per-flow counter (TCP) or fresh random
    /// IDs (UDP). Non-atomic UDP always uses the socket allocator.
    V4 {
        dont_fragment: bool,
        generate_id: bool,
    },
    V6 {
        generate_label: bool,
    },
}

impl Header {
    pub const fn generated(self) -> bool {
        matches!(
            self,
            Self::V4 {
                generate_id: true,
                ..
            } | Self::V6 {
                generate_label: true
            }
        )
    }

    pub const fn family(self) -> Family {
        match self {
            Self::V4 { .. } => Family::V4,
            Self::V6 { .. } => Family::V6,
        }
    }
}

#[derive(Serialize, Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub struct IpProfile {
    pub header: Header,
    pub hop_limit: u8,
    pub traffic_class: TrafficClass,
}

impl IpProfile {
    pub const fn new(family: Family) -> Self {
        Self {
            header: match family {
                Family::V4 => Header::V4 {
                    dont_fragment: true,
                    generate_id: false,
                },
                Family::V6 => Header::V6 {
                    generate_label: false,
                },
            },
            hop_limit: 64,
            traffic_class: TrafficClass::from_bits(0),
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub struct Path {
    pub family: Family,
    pub mtu: u16,
    pub endpoint: PacketCapabilities,
}

impl Path {
    /// Invalid input, a different family, or a link too small for this
    /// transport cannot be repaired by switching to another profile.
    pub fn resolve(
        self,
        family: Family,
        requested: u16,
        minimum: u16,
        mode: Mode,
        changes: &mut Vec<Difference>,
    ) -> Result<u16, Difference> {
        if self.family != family {
            return Err(Difference::new("ip", "family", Reason::Invalid));
        }
        let capacity = self.endpoint.max_packet_size.min(u16::MAX as usize) as u16;
        let limit = self.mtu.min(capacity);
        if requested < minimum
            || limit < minimum
            || self.endpoint.max_send_batch == 0
            || self.endpoint.max_receive_batch == 0
        {
            return Err(Difference::new("ip", "mtu", Reason::Invalid));
        }
        if requested > limit {
            mode.adjust(
                changes,
                "ip",
                "mtu",
                if self.mtu <= capacity {
                    Reason::PathMtu
                } else {
                    Reason::Endpoint
                },
            )?;
        }
        Ok(requested.min(limit))
    }
}
