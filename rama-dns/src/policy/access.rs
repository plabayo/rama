use super::{DnsDestination, DnsPolicy, DnsRuleAction, answer::Outcome};
use crate::wire::{EncodeError, RecordType};
use core::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use rama_net::ip::IpFamily;
use rama_utils::collections::NonEmptyVec;

/// Independent IPv4 and IPv6 decisions for a DNS name. A denial of both
/// families also refuses other question types for that name. Cloning
/// shares any configured address sets.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DnsNameAccess {
    pub(super) v4: Outcome<Ipv4Addr>,
    pub(super) v6: Outcome<Ipv6Addr>,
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
        match family {
            IpFamily::V4 => Self {
                v4: Outcome::Deny,
                v6: Outcome::Allow,
            },
            IpFamily::V6 => Self {
                v4: Outcome::Allow,
                v6: Outcome::Deny,
            },
        }
    }

    /// Return a successful empty answer (NODATA) for this family.
    /// The other family stays independent. The empty family has no
    /// eligible destinations, including address hints.
    #[must_use]
    pub const fn local_no_data(family: IpFamily) -> Self {
        match family {
            IpFamily::V4 => Self {
                v4: Outcome::NoData,
                v6: Outcome::Allow,
            },
            IpFamily::V6 => Self {
                v4: Outcome::Allow,
                v6: Outcome::NoData,
            },
        }
    }

    /// Answer with one address. For multiple records see
    /// [local_ipv4](Self::local_ipv4) and [local_ipv6](Self::local_ipv6).
    pub fn local_address(address: IpAddr, ttl: u32) -> Result<Self, EncodeError> {
        match address {
            IpAddr::V4(ip) => Self::local_ipv4(NonEmptyVec::new(ip), ttl),
            IpAddr::V6(ip) => Self::local_ipv6(NonEmptyVec::new(ip), ttl),
        }
    }

    /// Answer A questions locally with this ordered IPv4 set. All records
    /// share a 31-bit time to live in seconds. Other IPv4 destinations for
    /// this name are excluded, including hints. IPv6 stays independent.
    pub fn local_ipv4(addresses: NonEmptyVec<Ipv4Addr>, ttl: u32) -> Result<Self, EncodeError> {
        Ok(Self {
            v4: Outcome::answer(None, addresses, ttl)?,
            ..Self::ALLOW
        })
    }

    /// Answer AAAA questions locally with this ordered IPv6 set. All records
    /// share a 31-bit time to live in seconds. Use [intersect](Self::intersect)
    /// to also configure an independent IPv4 set.
    pub fn local_ipv6(addresses: NonEmptyVec<Ipv6Addr>, ttl: u32) -> Result<Self, EncodeError> {
        Ok(Self {
            v6: Outcome::answer(None, addresses, ttl)?,
            ..Self::ALLOW
        })
    }

    pub(super) fn denies(&self, ty: RecordType) -> bool {
        match ty {
            RecordType::A => matches!(self.v4, Outcome::Deny),
            RecordType::AAAA => matches!(self.v6, Outcome::Deny),
            _ => self == &Self::DENY,
        }
    }

    /// Keep only addresses allowed by both policies. The first local set
    /// supplies order and lifetime. Disjoint sets deny that family,
    /// including a local answer combined with an explicit empty one.
    #[must_use]
    pub fn intersect(&self, other: Self) -> Self {
        Self {
            v4: self.v4.intersect(other.v4),
            v6: self.v6.intersect(other.v6),
        }
    }

    pub(super) fn permits(
        &self,
        policy: &(impl DnsPolicy + ?Sized),
        destination: &DnsDestination<'_>,
    ) -> bool {
        self.allows_ip(destination.original_ip())
            && policy.destination_action(destination) == DnsRuleAction::Allow
    }

    pub(super) fn allows_ip(&self, ip: IpAddr) -> bool {
        // A mapped address is AAAA data but dials an IPv4 host.
        match ip {
            IpAddr::V4(ip) => self.v4.allows(ip),
            IpAddr::V6(ip) => {
                self.v6.allows(ip) && ip.to_ipv4_mapped().is_none_or(|v4| self.v4.allows(v4))
            }
        }
    }
}
