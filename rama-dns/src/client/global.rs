use crate::client::resolver::ServiceBindingRecord;
use std::{net::Ipv4Addr, sync::OnceLock};

use rama_core::{error::extra::OpaqueError, futures::Stream, telemetry::tracing};
use rama_net::address::{Domain, Ipv6AddrWithOptZone};

use crate::client::resolver::{
    BoxDnsResolver, DnsAddressResolver, DnsCnameResolver, DnsResolver, DnsServiceBindingResolver,
    DnsTxtResolver,
};
use crate::wire::{Name, Txt};

#[cfg(all(
    not(target_vendor = "apple"),
    not(target_os = "windows"),
    not(target_os = "linux")
))]
use crate::client::TokioDnsResolver;

static GLOBAL_DNS_RESOLVER: OnceLock<BoxDnsResolver> = OnceLock::new();

#[derive(Debug, Clone, Default)]
#[non_exhaustive]
pub struct GlobalDnsResolver;

impl GlobalDnsResolver {
    #[inline(always)]
    /// Create a new [`GlobalDnsResolver`].
    ///
    /// This has no cost.
    #[must_use]
    pub fn new() -> Self {
        Self
    }
}

impl DnsAddressResolver for GlobalDnsResolver {
    type Error = OpaqueError;

    #[inline(always)]
    fn lookup_ipv4(
        &self,
        domain: Domain,
    ) -> impl Stream<Item = Result<Ipv4Addr, Self::Error>> + Send + '_ {
        let resolver = global_dns_resolver();
        resolver.lookup_ipv4(domain)
    }

    fn lookup_ipv4_first(
        &self,
        domain: Domain,
    ) -> impl Future<Output = Option<Result<Ipv4Addr, Self::Error>>> + Send + '_ {
        let resolver = global_dns_resolver();
        resolver.lookup_ipv4_first(domain)
    }

    fn lookup_ipv4_rand(
        &self,
        domain: Domain,
    ) -> impl Future<Output = Option<Result<Ipv4Addr, Self::Error>>> + Send + '_ {
        let resolver = global_dns_resolver();
        resolver.lookup_ipv4_rand(domain)
    }

    #[inline(always)]
    fn lookup_ipv6(
        &self,
        domain: Domain,
    ) -> impl Stream<Item = Result<Ipv6AddrWithOptZone, Self::Error>> + Send + '_ {
        let resolver = global_dns_resolver();
        resolver.lookup_ipv6(domain)
    }

    fn lookup_ipv6_first(
        &self,
        domain: Domain,
    ) -> impl Future<Output = Option<Result<Ipv6AddrWithOptZone, Self::Error>>> + Send + '_ {
        let resolver = global_dns_resolver();
        resolver.lookup_ipv6_first(domain)
    }

    fn lookup_ipv6_rand(
        &self,
        domain: Domain,
    ) -> impl Future<Output = Option<Result<Ipv6AddrWithOptZone, Self::Error>>> + Send + '_ {
        let resolver = global_dns_resolver();
        resolver.lookup_ipv6_rand(domain)
    }
}

impl DnsTxtResolver for GlobalDnsResolver {
    type Error = OpaqueError;

    #[inline(always)]
    fn lookup_txt(
        &self,
        domain: Domain,
    ) -> impl Stream<Item = Result<Txt, Self::Error>> + Send + '_ {
        let resolver = global_dns_resolver();
        resolver.lookup_txt(domain)
    }
}

impl DnsCnameResolver for GlobalDnsResolver {
    type Error = OpaqueError;

    #[inline(always)]
    fn lookup_cname(
        &self,
        domain: Domain,
    ) -> impl Stream<Item = Result<Name, Self::Error>> + Send + '_ {
        global_dns_resolver().lookup_cname(domain)
    }
}

impl DnsServiceBindingResolver for GlobalDnsResolver {
    type Error = OpaqueError;

    #[inline(always)]
    fn lookup_svcb(
        &self,
        domain: Domain,
    ) -> impl Stream<Item = Result<ServiceBindingRecord, Self::Error>> + Send + '_ {
        global_dns_resolver().lookup_svcb(domain)
    }

    #[inline(always)]
    fn lookup_https(
        &self,
        domain: Domain,
    ) -> impl Stream<Item = Result<ServiceBindingRecord, Self::Error>> + Send + '_ {
        global_dns_resolver().lookup_https(domain)
    }
}

impl DnsResolver for GlobalDnsResolver {
    fn into_box_dns_resolver(self) -> BoxDnsResolver
    where
        Self: Sized,
    {
        global_dns_resolver().clone()
    }
}

/// Get the global [`DnsResolver`].
///
/// This is a shared once-time init dns resolver used by default in rama.
/// By default it is created in a lazy fashion using the best available native
/// or host-backed resolver for the current platform.
///
/// Use [`init_global_dns_resolver`] or [`try_init_global_dns_resolver`] to overwrite
/// the global [`DnsResolver`]. This has to be done as early as possible,
/// as it fails if the global resolver was already initialised (e.g. using the default).
fn global_dns_resolver() -> &'static BoxDnsResolver {
    GLOBAL_DNS_RESOLVER.get_or_init(init_default_global_dns_resolver)
}

#[cfg(target_vendor = "apple")]
fn init_default_global_dns_resolver() -> BoxDnsResolver {
    tracing::debug!(
        "no global dns resolver configured by user: init (default) global (Apple Native) DNS resolver"
    );
    super::AppleDnsResolver::new().into_box_dns_resolver()
}

#[cfg(target_os = "windows")]
fn init_default_global_dns_resolver() -> BoxDnsResolver {
    tracing::debug!(
        "no global dns resolver configured by user: init (default) global (Windows Native) DNS resolver"
    );
    super::WindowsDnsResolver::new().into_box_dns_resolver()
}

#[cfg(target_os = "linux")]
fn init_default_global_dns_resolver() -> BoxDnsResolver {
    tracing::debug!(
        "no global dns resolver configured by user: init (default) global (Linux Native) DNS resolver"
    );
    super::LinuxDnsResolver::new().into_box_dns_resolver()
}

#[cfg(not(any(target_vendor = "apple", target_os = "windows", target_os = "linux")))]
fn init_default_global_dns_resolver() -> BoxDnsResolver {
    tracing::debug!(
        "no global dns resolver configured by user: init (default) global (Tokio host-backed) DNS resolver"
    );
    TokioDnsResolver::new().into_box_dns_resolver()
}

#[inline(always)]
/// Initialises the global [`DnsResolver`].
///
/// # Panics
///
/// Panics in case the global [`DnsResolver`] was already set.
/// Use [`try_init_global_dns_resolver`] in case you wish to handle this more gracefully.
#[expect(
    clippy::panic,
    reason = "documented as panicking; matches the `unwrap`-style API of `init_*`/`set_*` global initializers"
)]
pub fn init_global_dns_resolver(resolver: impl DnsResolver) {
    if try_init_global_dns_resolver(resolver).is_err() {
        panic!("global DNS resolver already set");
    }
}

/// Tries to initialise the global [`DnsResolver`].
///
/// This returns the input [`DnsResolver`] boxed but useless back,
/// in case the global [`DnsResolver`] was already set.
///
/// You can use [`init_global_dns_resolver`] should you want to panic on failure instead.
pub fn try_init_global_dns_resolver(resolver: impl DnsResolver) -> Result<(), BoxDnsResolver> {
    GLOBAL_DNS_RESOLVER.set(resolver.into_box_dns_resolver())
}
