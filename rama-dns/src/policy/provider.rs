use super::{DnsDestination, DnsNameAccess, DnsRuleAction};
use crate::wire::Name;
use rama_core::extensions::ExtensionsRef;
use std::sync::Arc;

/// Address policy for one lookup. Implement both checks on a consistent
/// snapshot. They run synchronously, including for aliases and address
/// hints. A name can be checked repeatedly, including once per unrelated
/// record with the same owner. Each eligible address or hint also gets
/// one destination check with its canonical aliases.
/// Keep I/O and compilation outside these methods.
///
/// Use [`super::DnsRules`] for ordered rules. A custom policy can combine
/// its decisions with another policy using [`DnsNameAccess::intersect`].
pub trait DnsPolicy: Send + Sync + 'static {
    /// Decide both families together, before an address is known.
    fn name_access(&self, name: &Name) -> DnsNameAccess;

    /// Decide whether to use this address in its DNS context. Only runs
    /// after all applicable name checks have passed. Use [`DnsDestination::ip`]
    /// to match canonical network addresses, including mapped IPv4.
    /// If permission depends on the target, require every name from
    /// [the canonical chain](DnsDestination::canonical_targets) to pass.
    fn destination_action(&self, destination: &DnsDestination<'_>) -> DnsRuleAction;
}

impl<P: DnsPolicy + ?Sized> DnsPolicy for Arc<P> {
    fn name_access(&self, name: &Name) -> DnsNameAccess {
        (**self).name_access(name)
    }

    fn destination_action(&self, destination: &DnsDestination<'_>) -> DnsRuleAction {
        (**self).destination_action(destination)
    }
}

/// Select one policy per admitted lookup from trusted request metadata.
/// The result lives through every alias and upstream await. Return an
/// owned snapshot or shared handle so updates can proceed concurrently.
///
/// A fixed [`super::DnsRules`] or a closure taking the original input by reference
/// and returning a policy can be used directly. The caller decides which
/// policy applies when client metadata is absent.
pub trait DnsPolicyProvider<Input: ExtensionsRef + ?Sized>: Send + Sync + 'static {
    /// The policy retained for this lookup.
    type Policy: DnsPolicy;

    /// Select a snapshot without blocking the service.
    fn policy_for(&self, input: &Input) -> Self::Policy;
}

impl<Input: ExtensionsRef + ?Sized, F, P> DnsPolicyProvider<Input> for F
where
    F: Fn(&Input) -> P + Send + Sync + 'static,
    P: DnsPolicy,
{
    type Policy = P;

    fn policy_for(&self, input: &Input) -> P {
        self(input)
    }
}

impl<Input: ExtensionsRef + ?Sized, P: DnsPolicy + ?Sized> DnsPolicyProvider<Input> for Arc<P> {
    type Policy = Self;

    fn policy_for(&self, _: &Input) -> Self {
        self.clone()
    }
}
