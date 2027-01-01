mod names;

use super::{DnsDestination, DnsNameAccess, DnsPolicy, DnsPolicyProvider, access::Outcome};
use crate::wire::{EncodeError, Name};
use core::{fmt, net::IpAddr};
use names::Names;
use rama_core::extensions::ExtensionsRef;
use rama_net::{address::ip::IpNetSet, ip::IpFamily};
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

impl From<DnsRuleAction> for Outcome {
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
    family: Option<IpFamily>,
    result: Outcome,
}

#[derive(Clone)]
enum Pattern {
    Exact(Name),
    Suffix(Name),
}

impl DnsRule {
    fn name(pattern: Pattern, family: Option<IpFamily>, result: Outcome) -> Self {
        Self(Kind::Name(NameRule {
            pattern,
            family,
            result,
        }))
    }

    /// Match a name in both families, ignoring ASCII case. Denying both
    /// families refuses all question types. Use a suffix rule to include
    /// prefixed service questions such as `_8443._https.www.example`.
    #[must_use]
    pub fn exact(name: Name, action: DnsRuleAction) -> Self {
        Self::name(Pattern::Exact(name), None, Outcome::from(action))
    }

    /// Match a single name for one address family and its service hints.
    #[must_use]
    pub fn exact_for(name: Name, family: IpFamily, action: DnsRuleAction) -> Self {
        Self::name(Pattern::Exact(name), Some(family), Outcome::from(action))
    }

    /// Match the suffix and its descendants at whole label boundaries
    /// in both families.
    #[must_use]
    pub fn suffix(name: Name, action: DnsRuleAction) -> Self {
        Self::name(Pattern::Suffix(name), None, Outcome::from(action))
    }

    /// Match a suffix for one address family and its service hints.
    #[must_use]
    pub fn suffix_for(name: Name, family: IpFamily, action: DnsRuleAction) -> Self {
        Self::name(Pattern::Suffix(name), Some(family), Outcome::from(action))
    }

    /// Match an address set. Group adjacent rules with the same action
    /// in one [`IpNetSet`] for logarithmic lookup. The set accepts
    /// individual IPs and CIDR (Classless Inter-Domain Routing) prefixes.
    #[must_use]
    pub fn network(set: IpNetSet, action: DnsRuleAction) -> Self {
        Self(Kind::Network(NetworkRule { set, action }))
    }

    /// Answer an exact A or AAAA question locally, subject to network rules.
    /// Only that address is allowed for this family in other answers,
    /// alias targets, address hints and destination checks. The other
    /// family is independent. The time to live in seconds must fit in
    /// 31 bits (RFC 2181 §8).
    pub fn local_address(name: Name, address: IpAddr, ttl: u32) -> Result<Self, EncodeError> {
        Ok(Self::name(
            Pattern::Exact(name),
            Some(IpFamily::of(address)),
            Outcome::local(address, ttl)?,
        ))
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
