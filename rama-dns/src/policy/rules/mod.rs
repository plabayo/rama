mod names;

use super::{DnsDestination, DnsNameAccess, DnsPolicy, DnsPolicyProvider, answer::Outcome};
use crate::wire::{EncodeError, Name};
use core::{
    fmt,
    hash::Hash,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
};
use names::Names;
use rama_core::extensions::ExtensionsRef;
use rama_net::{address::ip::IpNetSet, ip::IpFamily};
use rama_utils::collections::NonEmptyVec;
use std::sync::Arc;

/// The effect of a [`DnsRule`] or a custom destination check.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DnsRuleAction {
    /// Allow this check. Other names and the address still require approval.
    Allow,
    /// Refuse the lookup or exclude the address from the reply.
    Deny,
}

impl<T: Eq + Hash> From<DnsRuleAction> for Outcome<T> {
    fn from(action: DnsRuleAction) -> Self {
        match action {
            DnsRuleAction::Allow => Self::Allow,
            DnsRuleAction::Deny => Self::Deny,
        }
    }
}

/// One ordered rule in [`DnsRules`]. Put exceptions before general rules.
#[derive(Clone)]
pub struct DnsRule(Kind);

#[derive(Clone)]
enum Kind {
    Name(NameRule),
    Network(NetworkRule),
}

#[derive(Clone)]
struct NameRule {
    pattern: Pattern,
    action: NameAction,
}

// A rule for both families can only allow or deny. A local answer
// selects its own family, including while stored in the compiled index.
#[derive(Clone)]
enum NameAction {
    Both(DnsRuleAction),
    V4(Outcome<Ipv4Addr>),
    V6(Outcome<Ipv6Addr>),
}

impl NameAction {
    fn for_family(family: IpFamily, action: DnsRuleAction) -> Self {
        match family {
            IpFamily::V4 => Self::V4(action.into()),
            IpFamily::V6 => Self::V6(action.into()),
        }
    }

    fn access(&self) -> DnsNameAccess {
        match self {
            Self::Both(DnsRuleAction::Allow) => DnsNameAccess::ALLOW,
            Self::Both(DnsRuleAction::Deny) => DnsNameAccess::DENY,
            Self::V4(v4) => DnsNameAccess {
                v4: v4.clone(),
                ..DnsNameAccess::ALLOW
            },
            Self::V6(v6) => DnsNameAccess {
                v6: v6.clone(),
                ..DnsNameAccess::ALLOW
            },
        }
    }

    fn family(&self) -> Option<IpFamily> {
        match self {
            Self::Both(_) => None,
            Self::V4(_) => Some(IpFamily::V4),
            Self::V6(_) => Some(IpFamily::V6),
        }
    }
}

#[derive(Clone)]
enum Pattern {
    Exact(Name),
    Suffix(Name),
}

impl DnsRule {
    fn name(pattern: Pattern, action: NameAction) -> Self {
        Self(Kind::Name(NameRule { pattern, action }))
    }

    /// Match a name in both families, ignoring ASCII case. Denying both
    /// families refuses all question types. Use a suffix rule to include
    /// prefixed service questions such as `_8443._https.www.example`.
    #[must_use]
    pub fn exact(name: Name, action: DnsRuleAction) -> Self {
        Self::name(Pattern::Exact(name), NameAction::Both(action))
    }

    /// Match a single name for one address family and its service hints.
    #[must_use]
    pub fn exact_for(name: Name, family: IpFamily, action: DnsRuleAction) -> Self {
        Self::name(Pattern::Exact(name), NameAction::for_family(family, action))
    }

    /// Match the suffix and its descendants at whole label boundaries
    /// in both families.
    #[must_use]
    pub fn suffix(name: Name, action: DnsRuleAction) -> Self {
        Self::name(Pattern::Suffix(name), NameAction::Both(action))
    }

    /// Match a suffix for one address family and its service hints.
    #[must_use]
    pub fn suffix_for(name: Name, family: IpFamily, action: DnsRuleAction) -> Self {
        Self::name(
            Pattern::Suffix(name),
            NameAction::for_family(family, action),
        )
    }

    /// Match an address set. Group adjacent rules with the same action
    /// in one [`IpNetSet`] for logarithmic lookup. The set accepts
    /// individual IPs and CIDR (Classless Inter-Domain Routing) prefixes.
    #[must_use]
    pub fn network(set: IpNetSet, action: DnsRuleAction) -> Self {
        Self(Kind::Network(NetworkRule { set, action }))
    }

    /// Return success with no records (NODATA) for this name and family.
    /// Pair this with a local set for the other family when a name exists
    /// only locally. No upstream lookup or negative cache lifetime is needed.
    #[must_use]
    pub fn local_no_data(name: Name, family: IpFamily) -> Self {
        let action = match family {
            IpFamily::V4 => NameAction::V4(Outcome::NoData),
            IpFamily::V6 => NameAction::V6(Outcome::NoData),
        };
        Self::name(Pattern::Exact(name), action)
    }

    /// Answer an exact A or AAAA question with one address. See
    /// [local_ipv4](Self::local_ipv4) and [local_ipv6](Self::local_ipv6)
    /// for complete address sets.
    pub fn local_address(name: Name, address: IpAddr, ttl: u32) -> Result<Self, EncodeError> {
        match address {
            IpAddr::V4(ip) => Self::local_ipv4(name, NonEmptyVec::new(ip), ttl),
            IpAddr::V6(ip) => Self::local_ipv6(name, NonEmptyVec::new(ip), ttl),
        }
    }

    /// Answer an exact A question locally with the permitted IPv4 addresses,
    /// in order, ignoring duplicates. The set also restricts other answers,
    /// hints and egress for this name. The shared time to live in seconds
    /// must fit in 31 bits. The set must fit a DNS message including the
    /// question and an empty extension options record. Use a separate
    /// rule for AAAA or [local_no_data](Self::local_no_data).
    pub fn local_ipv4(
        name: Name,
        addresses: NonEmptyVec<Ipv4Addr>,
        ttl: u32,
    ) -> Result<Self, EncodeError> {
        let outcome = Outcome::answer(Some(&name), addresses, ttl)?;
        Ok(Self::name(Pattern::Exact(name), NameAction::V4(outcome)))
    }

    /// Answer an exact AAAA question locally with the permitted IPv6
    /// addresses. The same ordering, filtering and lifetime rules as
    /// [local_ipv4](Self::local_ipv4) apply. Mapped addresses also pass
    /// the IPv4 checks before delivery.
    pub fn local_ipv6(
        name: Name,
        addresses: NonEmptyVec<Ipv6Addr>,
        ttl: u32,
    ) -> Result<Self, EncodeError> {
        let outcome = Outcome::answer(Some(&name), addresses, ttl)?;
        Ok(Self::name(Pattern::Exact(name), NameAction::V6(outcome)))
    }
}

impl fmt::Debug for DnsRule {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DnsRule").finish_non_exhaustive()
    }
}

/// An immutable DNS policy, cheap to clone and replace as a unit.
/// Name and network checks are independent, ordered and default to allow.
#[derive(Clone, Default)]
pub struct DnsRules(Arc<Rules>);

#[derive(Default)]
struct Rules {
    names: Names,
    networks: Vec<NetworkRule>,
}

#[derive(Clone)]
struct NetworkRule {
    set: IpNetSet,
    action: DnsRuleAction,
}

impl fmt::Debug for DnsRules {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DnsRules")
            .field("names", &self.0.names.len())
            .field("networks", &self.0.networks.len())
            .finish()
    }
}

impl DnsRules {
    /// Compile the rules once, keeping declaration order within each check.
    #[must_use]
    pub fn new(rules: impl IntoIterator<Item = DnsRule>) -> Self {
        let mut names = Vec::new();
        let mut networks = Vec::new();
        for DnsRule(kind) in rules {
            match kind {
                Kind::Name(rule) => names.push(rule),
                Kind::Network(rule) => networks.push(rule),
            }
        }
        Self(Arc::new(Rules {
            names: Names::new(names),
            networks,
        }))
    }
}

impl DnsPolicy for DnsRules {
    fn name_access(&self, name: &Name) -> DnsNameAccess {
        self.0.names.lookup(name)
    }

    fn destination_action(&self, destination: &DnsDestination<'_>) -> DnsRuleAction {
        let ip = destination.ip();
        self.0
            .networks
            .iter()
            .find(|rule| rule.set.contains(ip))
            .map_or(DnsRuleAction::Allow, |rule| rule.action)
    }
}

impl<Input: ExtensionsRef + ?Sized> DnsPolicyProvider<Input> for DnsRules {
    type Policy = Self;

    fn policy_for(&self, _: &Input) -> Self {
        self.clone()
    }
}
