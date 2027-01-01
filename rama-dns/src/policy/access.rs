use super::{DnsDestination, DnsPolicy, DnsRuleAction};
use crate::wire::{EncodeError, RecordType};
use core::net::IpAddr;
use rama_net::ip::IpFamily;

/// Independent IPv4 and IPv6 decisions for a DNS name. A denial of both
/// families also refuses other question types for that name.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DnsNameAccess {
    pub(super) v4: Outcome,
    pub(super) v6: Outcome,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Outcome {
    Allow,
    Deny,
    Local { address: IpAddr, ttl: u32 },
}

impl DnsNameAccess {
    /// Allow both families, subject to the network check.
    pub const ALLOW: Self = Self {
        v4: Outcome::Allow,
        v6: Outcome::Allow,
    };

    /// Deny this name for every question type.
    pub const DENY: Self = Self {
        v4: Outcome::Deny,
        v6: Outcome::Deny,
    };

    /// Block one address family and its service hints.
    #[must_use]
    pub const fn deny_family(family: IpFamily) -> Self {
        Self::for_family(family, Outcome::Deny)
    }

    /// Answer locally and pin this family to one address. The time to live
    /// in seconds must fit in 31 bits. The other family stays independent.
    pub fn local_address(address: IpAddr, ttl: u32) -> Result<Self, EncodeError> {
        Ok(Self::for_family(
            IpFamily::of(address),
            Outcome::local(address, ttl)?,
        ))
    }

    const fn for_family(family: IpFamily, outcome: Outcome) -> Self {
        match family {
            IpFamily::V4 => Self {
                v4: outcome,
                ..Self::ALLOW
            },
            IpFamily::V6 => Self {
                v6: outcome,
                ..Self::ALLOW
            },
        }
    }

    pub(super) fn question(self, ty: RecordType) -> Outcome {
        match ty {
            RecordType::A => self.v4,
            RecordType::AAAA => self.v6,
            _ if self == Self::DENY => Outcome::Deny,
            _ => Outcome::Allow,
        }
    }

    /// Combine restrictions. Conflicting local addresses deny that family.
    /// For identical addresses the first local answer supplies the lifetime.
    #[must_use]
    pub fn intersect(self, other: Self) -> Self {
        Self {
            v4: self.v4.intersect(other.v4),
            v6: self.v6.intersect(other.v6),
        }
    }

    pub(super) fn permits(
        self,
        policy: &(impl DnsPolicy + ?Sized),
        destination: &DnsDestination<'_>,
    ) -> bool {
        // A mapped address is AAAA data but dials an IPv4 host. Apply
        // both name checks and pass the canonical destination to the policy.
        let ip = destination.original_ip();
        let canonical = destination.ip();
        if ip.is_ipv6() && !self.v6.allows(ip) {
            return false;
        }
        if canonical.is_ipv4() && !self.v4.allows(canonical) {
            return false;
        }
        policy.destination_action(destination) == DnsRuleAction::Allow
    }
}

impl Outcome {
    pub(super) fn local(address: IpAddr, ttl: u32) -> Result<Self, EncodeError> {
        if ttl > i32::MAX as u32 {
            return Err(EncodeError::InvalidTtl);
        }
        Ok(Self::Local { address, ttl })
    }

    fn intersect(self, other: Self) -> Self {
        match (self, other) {
            (Self::Allow, rule) | (rule, Self::Allow) => rule,
            (Self::Local { address: a, .. }, Self::Local { address: b, .. }) if a == b => self,
            _ => Self::Deny,
        }
    }

    fn allows(self, ip: IpAddr) -> bool {
        match self {
            Self::Allow => true,
            Self::Deny => false,
            Self::Local { address, .. } => address == ip,
        }
    }
}
