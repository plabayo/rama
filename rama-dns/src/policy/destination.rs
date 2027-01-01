use super::{
    DnsPolicy,
    aliases::{AliasChain, Path},
};
use crate::wire::Name;
use core::{fmt, net::IpAddr};

/// Where an address is about to be used.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DnsAddressSource {
    /// An A or AAAA record in any response section.
    Address,
    /// An IPv4 or IPv6 hint in a service binding.
    Hint,
    /// A locally configured answer, before encoding.
    Local,
    /// A candidate for an outbound connection.
    Egress,
}

/// One candidate address and the DNS names that led to it. Names borrow
/// the current lookup. They do not establish an authenticated identity.
#[derive(Clone, Copy)]
pub struct DnsDestination<'a> {
    origin: &'a Name,
    owner: &'a Name,
    target: &'a Name,
    ip: IpAddr,
    source: DnsAddressSource,
    primary: Option<&'a AliasChain>,
    endpoints: &'a [AliasChain],
}

impl fmt::Debug for DnsDestination<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DnsDestination")
            .field("source", &self.source)
            .finish_non_exhaustive()
    }
}

impl<'a> DnsDestination<'a> {
    /// Describe a candidate for a standalone policy check. Use the record
    /// owner as the target for an address or a hint with a root target.
    /// Pass the address in its original family, including mapped IPv4.
    #[must_use]
    pub const fn new(
        origin: &'a Name,
        owner: &'a Name,
        target: &'a Name,
        ip: IpAddr,
        source: DnsAddressSource,
    ) -> Self {
        Self {
            origin,
            owner,
            target,
            ip,
            source,
            primary: None,
            endpoints: &[],
        }
    }

    pub(super) fn on_paths(mut self, primary: &'a AliasChain, endpoints: &'a [AliasChain]) -> Self {
        self.primary = Some(primary);
        self.endpoints = endpoints;
        self
    }

    fn egress(origin: &'a Name, target: &'a Name, ip: IpAddr) -> Self {
        Self::new(origin, target, target, ip, DnsAddressSource::Egress)
    }

    /// The original question across redirects, or the record's own
    /// name for data unrelated to this lookup. At egress the caller
    /// supplies the origin independently of any DNS result.
    #[must_use]
    pub const fn origin(&self) -> &'a Name {
        self.origin
    }

    /// The record owner, or the destination name for a connection.
    #[must_use]
    pub const fn owner(&self) -> &'a Name {
        self.owner
    }

    /// The direct target followed by its associated canonical names.
    /// A root hint target means the record owner. The question origin is
    /// available separately via [origin](Self::origin). A service redirect
    /// starts a new group, so independent addresses remain separate.
    ///
    /// Require every target to pass a target-specific restriction. Names
    /// shared by several paths may repeat. Standalone and egress checks
    /// yield only the supplied target.
    pub fn canonical_targets(&self) -> impl Iterator<Item = &'a Name> {
        let target = self.target;
        let primary = self
            .primary
            .into_iter()
            .flat_map(move |chain| chain.canonical_targets(target, Path::Question));
        let endpoints = self
            .endpoints
            .iter()
            .flat_map(move |chain| chain.canonical_targets(target, Path::Endpoint));

        core::iter::once(target).chain(primary.chain(endpoints).filter(move |name| *name != target))
    }

    /// The canonical network destination. IPv4-mapped IPv6 becomes IPv4.
    #[must_use]
    pub const fn ip(&self) -> IpAddr {
        self.ip.to_canonical()
    }

    /// The original address, including its family before canonicalization.
    #[must_use]
    pub const fn original_ip(&self) -> IpAddr {
        self.ip
    }

    /// Whether this check concerns a record, hint, local answer or dial.
    #[must_use]
    pub const fn source(&self) -> DnsAddressSource {
        self.source
    }
}

/// Check an origin and its address before dialing. For a distinct
/// service target use [`allows_service_target`].
#[must_use]
pub fn allows_destination(policy: &(impl DnsPolicy + ?Sized), name: &Name, ip: IpAddr) -> bool {
    policy
        .name_access(name)
        .permits(policy, &DnsDestination::egress(name, name, ip))
}

/// Apply both names' restrictions and the destination check before
/// dialing. Check any intermediate aliases separately. Always use the
/// current policy on retries and cache hits.
#[must_use]
pub fn allows_service_target(
    policy: &(impl DnsPolicy + ?Sized),
    origin: &Name,
    target: &Name,
    ip: IpAddr,
) -> bool {
    let mut access = policy.name_access(origin);
    if origin != target {
        access = access.intersect(policy.name_access(target));
    }
    access.permits(policy, &DnsDestination::egress(origin, target, ip))
}
