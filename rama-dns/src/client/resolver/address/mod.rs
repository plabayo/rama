use std::{
    convert::Infallible,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    pin::Pin,
    sync::Arc,
    time::Duration,
};

use rama_core::{
    error::{BoxError, ErrorExt, extra::OpaqueError},
    futures::{FutureExt as _, Stream, StreamExt as _, TryStreamExt, stream},
};
use rama_net::address::{Domain, DomainTrie, Ipv6AddrWithOptZone, SocketAddress};

use rand::{RngExt, rngs::SmallRng};
use tokio::time::Instant;

use crate::client::EmptyDnsResolver;

mod happy_eyeball;
#[doc(inline)]
pub use self::happy_eyeball::{HappyEyeballAddressResolver, HappyEyeballAddressResolverExt};

mod overwrite;
#[doc(inline)]
pub use self::overwrite::DnsAddresssResolverOverwrite;

/// A resolved IPv4 or IPv6 address, including any IPv6 zone.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResolvedIpAddr {
    V4(Ipv4Addr),
    V6(Ipv6AddrWithOptZone),
}

impl ResolvedIpAddr {
    /// Returns the IP without its zone.
    #[must_use]
    #[inline]
    pub const fn ip_addr(&self) -> IpAddr {
        match *self {
            Self::V4(ip) => IpAddr::V4(ip),
            Self::V6(ip) => IpAddr::V6(ip.ip),
        }
    }

    /// Attaches a port to the address.
    #[must_use]
    #[inline]
    pub const fn with_port(self, port: u16) -> SocketAddress {
        match self {
            Self::V4(ip) => SocketAddress::new(IpAddr::V4(ip), port),
            Self::V6(ip) => ip.into_socket_address(port),
        }
    }
}

impl From<IpAddr> for ResolvedIpAddr {
    #[inline]
    fn from(ip: IpAddr) -> Self {
        match ip {
            IpAddr::V4(ip) => Self::V4(ip),
            IpAddr::V6(ip) => Self::V6(ip.into()),
        }
    }
}

/// A resolver of Domains into A or AAAA records.
pub trait DnsAddressResolver: Sized + Send + Sync + 'static {
    /// Error returned by the [`DnsAddressResolver`]
    type Error: Into<BoxError> + Send + 'static;

    /// Resolve the 'A' records accessible by this resolver for the given [`Domain`] into [`Ipv4Addr`]esses.
    fn lookup_ipv4(
        &self,
        domain: Domain,
    ) -> impl Stream<Item = Result<Ipv4Addr, Self::Error>> + Send + '_;

    /// Resolve the first 'A' record found for the resolver.
    fn lookup_ipv4_first(
        &self,
        domain: Domain,
    ) -> impl Future<Output = Option<Result<Ipv4Addr, Self::Error>>> + Send + '_ {
        #[cfg(feature = "dial9")]
        let stream = crate::dial9::lookup(domain, 4, |domain| self.lookup_ipv4(domain));
        #[cfg(not(feature = "dial9"))]
        let stream = self.lookup_ipv4(domain);
        async move {
            let mut stream = std::pin::pin!(stream);

            let mut last_err = None;
            let mut found_ok = None;
            while let Some(result) = stream.next().await {
                match result {
                    Ok(addr) => {
                        found_ok = Some(addr);
                        break;
                    }
                    Err(err) => last_err = Some(Err(err)),
                }
            }
            match found_ok {
                Some(addr) => Some(Ok(addr)),
                None => last_err,
            }
        }
    }

    /// Resolve to a pseudo-random 'A' record found for the resolver.
    fn lookup_ipv4_rand(
        &self,
        domain: Domain,
    ) -> impl Future<Output = Option<Result<Ipv4Addr, Self::Error>>> + Send + '_ {
        #[cfg(feature = "dial9")]
        let stream = crate::dial9::lookup(domain, 4, |domain| self.lookup_ipv4(domain));
        #[cfg(not(feature = "dial9"))]
        let stream = self.lookup_ipv4(domain);
        reservoir_sample_lookup(stream)
    }

    /// Resolve IPv6 addresses with their optional zones.
    fn lookup_ipv6(
        &self,
        domain: Domain,
    ) -> impl Stream<Item = Result<Ipv6AddrWithOptZone, Self::Error>> + Send + '_;

    /// Resolve the first 'AAAA' record found for the resolver.
    fn lookup_ipv6_first(
        &self,
        domain: Domain,
    ) -> impl Future<Output = Option<Result<Ipv6AddrWithOptZone, Self::Error>>> + Send + '_ {
        #[cfg(feature = "dial9")]
        let stream = crate::dial9::lookup(domain, 6, |domain| self.lookup_ipv6(domain));
        #[cfg(not(feature = "dial9"))]
        let stream = self.lookup_ipv6(domain);
        async move {
            let mut stream = std::pin::pin!(stream);

            let mut last_err = None;
            while let Some(result) = stream.next().await {
                match result {
                    Ok(addr) => return Some(Ok(addr)),
                    Err(err) => last_err = Some(Err(err)),
                }
            }
            last_err
        }
    }

    /// Resolve to a pseudo-random 'AAAA' record with its optional zone.
    fn lookup_ipv6_rand(
        &self,
        domain: Domain,
    ) -> impl Future<Output = Option<Result<Ipv6AddrWithOptZone, Self::Error>>> + Send + '_ {
        #[cfg(feature = "dial9")]
        let stream = crate::dial9::lookup(domain, 6, |domain| self.lookup_ipv6(domain));
        #[cfg(not(feature = "dial9"))]
        let stream = self.lookup_ipv6(domain);
        reservoir_sample_lookup(stream)
    }

    /// Box this resolver to allow for dynamic dispatch.
    fn into_box_dns_address_resolver(self) -> BoxDnsAddressResolver {
        BoxDnsAddressResolver::new(self)
    }
}

/// Shared reservoir-sampling loop used by `lookup_ipv4_rand`/`lookup_ipv6_rand`.
///
/// Drives the given lookup `stream`, picking a pseudo-random `Ok` address via
/// reservoir sampling, while returning early after 50ms once at least one
/// address has been observed.
fn reservoir_sample_lookup<S, A, E>(stream: S) -> impl Future<Output = Option<Result<A, E>>> + Send
where
    S: Stream<Item = Result<A, E>> + Send,
    A: Send,
    E: Send,
{
    reservoir_sample_lookup_with_rng(stream, rand::make_rng::<SmallRng>())
}

async fn reservoir_sample_lookup_with_rng<S, A, E, R>(stream: S, mut rng: R) -> Option<Result<A, E>>
where
    S: Stream<Item = Result<A, E>> + Send,
    A: Send,
    E: Send,
    R: rand::Rng + Send,
{
    let mut stream = std::pin::pin!(stream);

    enum Slot<A, E> {
        Ok(A),
        Err(E),
        None,
    }
    let mut slot = Slot::None;

    let mut seen = 0;

    let start = Instant::now();

    while let Some(item) = stream.next().await {
        slot = match slot {
            Slot::Ok(old_ip) => {
                if start.elapsed() > Duration::from_millis(50) {
                    return Some(Ok(old_ip));
                }

                if let Ok(new_ip) = item {
                    seen += 1;
                    Slot::Ok(if rng.random_range(0..seen) == 0 {
                        new_ip
                    } else {
                        old_ip
                    })
                } else {
                    Slot::Ok(old_ip)
                }
            }
            Slot::Err(_) | Slot::None => match item {
                Ok(addr) => {
                    seen = 1;
                    Slot::Ok(addr)
                }
                Err(err) => Slot::Err(err),
            },
        }
    }

    match slot {
        Slot::Ok(ip_addr) => Some(Ok(ip_addr)),
        Slot::Err(err) => Some(Err(err)),
        Slot::None => None,
    }
}

impl<R: DnsAddressResolver> DnsAddressResolver for Arc<R> {
    type Error = R::Error;

    #[inline(always)]
    fn lookup_ipv4(
        &self,
        domain: Domain,
    ) -> impl Stream<Item = Result<Ipv4Addr, Self::Error>> + Send + '_ {
        self.as_ref().lookup_ipv4(domain)
    }

    #[inline(always)]
    fn lookup_ipv4_first(
        &self,
        domain: Domain,
    ) -> impl Future<Output = Option<Result<Ipv4Addr, Self::Error>>> + Send + '_ {
        self.as_ref().lookup_ipv4_first(domain)
    }

    #[inline(always)]
    fn lookup_ipv4_rand(
        &self,
        domain: Domain,
    ) -> impl Future<Output = Option<Result<Ipv4Addr, Self::Error>>> + Send + '_ {
        self.as_ref().lookup_ipv4_rand(domain)
    }

    #[inline(always)]
    fn lookup_ipv6(
        &self,
        domain: Domain,
    ) -> impl Stream<Item = Result<Ipv6AddrWithOptZone, Self::Error>> + Send + '_ {
        self.as_ref().lookup_ipv6(domain)
    }

    #[inline(always)]
    fn lookup_ipv6_first(
        &self,
        domain: Domain,
    ) -> impl Future<Output = Option<Result<Ipv6AddrWithOptZone, Self::Error>>> + Send + '_ {
        self.as_ref().lookup_ipv6_first(domain)
    }

    #[inline(always)]
    fn lookup_ipv6_rand(
        &self,
        domain: Domain,
    ) -> impl Future<Output = Option<Result<Ipv6AddrWithOptZone, Self::Error>>> + Send + '_ {
        self.as_ref().lookup_ipv6_rand(domain)
    }

    #[inline(always)]
    fn into_box_dns_address_resolver(self) -> BoxDnsAddressResolver {
        BoxDnsAddressResolver { inner: self }
    }
}

impl<R: DnsAddressResolver> DnsAddressResolver for Option<R> {
    type Error = R::Error;

    #[inline(always)]
    fn lookup_ipv4(
        &self,
        domain: Domain,
    ) -> impl Stream<Item = Result<Ipv4Addr, Self::Error>> + Send + '_ {
        stream::iter(self.as_ref().map(|resolver| resolver.lookup_ipv4(domain))).flatten()
    }

    #[inline(always)]
    async fn lookup_ipv4_first(&self, domain: Domain) -> Option<Result<Ipv4Addr, Self::Error>> {
        if let Some(resolver) = self.as_ref() {
            resolver.lookup_ipv4_first(domain).await
        } else {
            None
        }
    }

    #[inline(always)]
    async fn lookup_ipv4_rand(&self, domain: Domain) -> Option<Result<Ipv4Addr, Self::Error>> {
        if let Some(resolver) = self.as_ref() {
            resolver.lookup_ipv4_rand(domain).await
        } else {
            None
        }
    }

    #[inline(always)]
    fn lookup_ipv6(
        &self,
        domain: Domain,
    ) -> impl Stream<Item = Result<Ipv6AddrWithOptZone, Self::Error>> + Send + '_ {
        stream::iter(self.as_ref().map(|resolver| resolver.lookup_ipv6(domain))).flatten()
    }

    #[inline(always)]
    async fn lookup_ipv6_first(
        &self,
        domain: Domain,
    ) -> Option<Result<Ipv6AddrWithOptZone, Self::Error>> {
        if let Some(resolver) = self.as_ref() {
            resolver.lookup_ipv6_first(domain).await
        } else {
            None
        }
    }

    #[inline(always)]
    async fn lookup_ipv6_rand(
        &self,
        domain: Domain,
    ) -> Option<Result<Ipv6AddrWithOptZone, Self::Error>> {
        if let Some(resolver) = self.as_ref() {
            resolver.lookup_ipv6_rand(domain).await
        } else {
            None
        }
    }

    #[inline(always)]
    fn into_box_dns_address_resolver(self) -> BoxDnsAddressResolver {
        match self {
            Some(resolver) => resolver.into_box_dns_address_resolver(),
            None => BoxDnsAddressResolver::new(EmptyDnsResolver::new()),
        }
    }
}

impl DnsAddressResolver for IpAddr {
    type Error = Infallible;

    #[inline(always)]
    fn lookup_ipv4(
        &self,
        _: Domain,
    ) -> impl Stream<Item = Result<Ipv4Addr, Self::Error>> + Send + '_ {
        stream::iter(match self {
            Self::V4(ipv4_addr) => Some(Ok(*ipv4_addr)),
            Self::V6(_) => None,
        })
    }

    #[inline(always)]
    fn lookup_ipv4_first(
        &self,
        _: Domain,
    ) -> impl Future<Output = Option<Result<Ipv4Addr, Self::Error>>> + Send + '_ {
        std::future::ready(match self {
            Self::V4(ipv4_addr) => Some(Ok(*ipv4_addr)),
            Self::V6(_) => None,
        })
    }

    #[inline(always)]
    fn lookup_ipv4_rand(
        &self,
        _: Domain,
    ) -> impl Future<Output = Option<Result<Ipv4Addr, Self::Error>>> + Send + '_ {
        std::future::ready(match self {
            Self::V4(ipv4_addr) => Some(Ok(*ipv4_addr)),
            Self::V6(_) => None,
        })
    }

    #[inline(always)]
    fn lookup_ipv6(
        &self,
        _: Domain,
    ) -> impl Stream<Item = Result<Ipv6AddrWithOptZone, Self::Error>> + Send + '_ {
        stream::iter(match self {
            Self::V4(_) => None,
            Self::V6(ipv6_addr) => Some(Ok((*ipv6_addr).into())),
        })
    }

    #[inline(always)]
    fn lookup_ipv6_first(
        &self,
        _: Domain,
    ) -> impl Future<Output = Option<Result<Ipv6AddrWithOptZone, Self::Error>>> + Send + '_ {
        std::future::ready(match self {
            Self::V4(_) => None,
            Self::V6(ipv6_addr) => Some(Ok((*ipv6_addr).into())),
        })
    }

    #[inline(always)]
    fn lookup_ipv6_rand(
        &self,
        _: Domain,
    ) -> impl Future<Output = Option<Result<Ipv6AddrWithOptZone, Self::Error>>> + Send + '_ {
        std::future::ready(match self {
            Self::V4(_) => None,
            Self::V6(ipv6_addr) => Some(Ok((*ipv6_addr).into())),
        })
    }
}

impl DnsAddressResolver for Ipv4Addr {
    type Error = Infallible;

    #[inline(always)]
    fn lookup_ipv4(&self, _: Domain) -> impl Stream<Item = Result<Self, Self::Error>> + Send + '_ {
        stream::once(std::future::ready(Ok(*self)))
    }

    #[inline(always)]
    fn lookup_ipv4_first(
        &self,
        _: Domain,
    ) -> impl Future<Output = Option<Result<Self, Self::Error>>> + Send + '_ {
        std::future::ready(Some(Ok(*self)))
    }

    #[inline(always)]
    fn lookup_ipv4_rand(
        &self,
        _: Domain,
    ) -> impl Future<Output = Option<Result<Self, Self::Error>>> + Send + '_ {
        std::future::ready(Some(Ok(*self)))
    }

    #[inline(always)]
    fn lookup_ipv6(
        &self,
        _: Domain,
    ) -> impl Stream<Item = Result<Ipv6AddrWithOptZone, Self::Error>> + Send + '_ {
        stream::empty()
    }

    #[inline(always)]
    fn lookup_ipv6_first(
        &self,
        _: Domain,
    ) -> impl Future<Output = Option<Result<Ipv6AddrWithOptZone, Self::Error>>> + Send + '_ {
        std::future::ready(None)
    }

    #[inline(always)]
    fn lookup_ipv6_rand(
        &self,
        _: Domain,
    ) -> impl Future<Output = Option<Result<Ipv6AddrWithOptZone, Self::Error>>> + Send + '_ {
        std::future::ready(None)
    }
}

impl DnsAddressResolver for Ipv6Addr {
    type Error = Infallible;

    #[inline(always)]
    fn lookup_ipv4(
        &self,
        _: Domain,
    ) -> impl Stream<Item = Result<Ipv4Addr, Self::Error>> + Send + '_ {
        stream::empty()
    }

    #[inline(always)]
    fn lookup_ipv4_first(
        &self,
        _: Domain,
    ) -> impl Future<Output = Option<Result<Ipv4Addr, Self::Error>>> + Send + '_ {
        std::future::ready(None)
    }

    #[inline(always)]
    fn lookup_ipv4_rand(
        &self,
        _: Domain,
    ) -> impl Future<Output = Option<Result<Ipv4Addr, Self::Error>>> + Send + '_ {
        std::future::ready(None)
    }

    #[inline(always)]
    fn lookup_ipv6(
        &self,
        _: Domain,
    ) -> impl Stream<Item = Result<Ipv6AddrWithOptZone, Self::Error>> + Send + '_ {
        stream::once(std::future::ready(Ok((*self).into())))
    }

    #[inline(always)]
    fn lookup_ipv6_first(
        &self,
        _: Domain,
    ) -> impl Future<Output = Option<Result<Ipv6AddrWithOptZone, Self::Error>>> + Send + '_ {
        std::future::ready(Some(Ok((*self).into())))
    }

    #[inline(always)]
    fn lookup_ipv6_rand(
        &self,
        _: Domain,
    ) -> impl Future<Output = Option<Result<Ipv6AddrWithOptZone, Self::Error>>> + Send + '_ {
        std::future::ready(Some(Ok((*self).into())))
    }
}

impl DnsAddressResolver for Ipv6AddrWithOptZone {
    type Error = Infallible;

    #[inline(always)]
    fn lookup_ipv4(
        &self,
        _: Domain,
    ) -> impl Stream<Item = Result<Ipv4Addr, Self::Error>> + Send + '_ {
        stream::empty()
    }

    #[inline(always)]
    fn lookup_ipv4_first(
        &self,
        _: Domain,
    ) -> impl Future<Output = Option<Result<Ipv4Addr, Self::Error>>> + Send + '_ {
        std::future::ready(None)
    }

    #[inline(always)]
    fn lookup_ipv4_rand(
        &self,
        _: Domain,
    ) -> impl Future<Output = Option<Result<Ipv4Addr, Self::Error>>> + Send + '_ {
        std::future::ready(None)
    }

    #[inline(always)]
    fn lookup_ipv6(&self, _: Domain) -> impl Stream<Item = Result<Self, Self::Error>> + Send + '_ {
        stream::once(std::future::ready(Ok(*self)))
    }

    #[inline(always)]
    fn lookup_ipv6_first(
        &self,
        _: Domain,
    ) -> impl Future<Output = Option<Result<Self, Self::Error>>> + Send + '_ {
        std::future::ready(Some(Ok(*self)))
    }

    #[inline(always)]
    fn lookup_ipv6_rand(
        &self,
        _: Domain,
    ) -> impl Future<Output = Option<Result<Self, Self::Error>>> + Send + '_ {
        std::future::ready(Some(Ok(*self)))
    }
}

impl<R: DnsAddressResolver> DnsAddressResolver for DomainTrie<R> {
    type Error = R::Error;

    #[inline(always)]
    fn lookup_ipv4(
        &self,
        domain: Domain,
    ) -> impl Stream<Item = Result<Ipv4Addr, Self::Error>> + Send + '_ {
        stream::iter(
            self.match_exact(domain.clone())
                .map(|resolver| resolver.lookup_ipv4(domain)),
        )
        .flatten()
    }

    #[inline(always)]
    async fn lookup_ipv4_first(&self, domain: Domain) -> Option<Result<Ipv4Addr, Self::Error>> {
        if let Some(resolver) = self.match_exact(domain.clone()) {
            resolver.lookup_ipv4_first(domain).await
        } else {
            None
        }
    }

    #[inline(always)]
    async fn lookup_ipv4_rand(&self, domain: Domain) -> Option<Result<Ipv4Addr, Self::Error>> {
        if let Some(resolver) = self.match_exact(domain.clone()) {
            resolver.lookup_ipv4_rand(domain).await
        } else {
            None
        }
    }

    #[inline(always)]
    fn lookup_ipv6(
        &self,
        domain: Domain,
    ) -> impl Stream<Item = Result<Ipv6AddrWithOptZone, Self::Error>> + Send + '_ {
        stream::iter(
            self.match_exact(domain.clone())
                .map(|resolver| resolver.lookup_ipv6(domain)),
        )
        .flatten()
    }

    #[inline(always)]
    async fn lookup_ipv6_first(
        &self,
        domain: Domain,
    ) -> Option<Result<Ipv6AddrWithOptZone, Self::Error>> {
        if let Some(resolver) = self.match_exact(domain.clone()) {
            resolver.lookup_ipv6_first(domain).await
        } else {
            None
        }
    }

    #[inline(always)]
    async fn lookup_ipv6_rand(
        &self,
        domain: Domain,
    ) -> Option<Result<Ipv6AddrWithOptZone, Self::Error>> {
        if let Some(resolver) = self.match_exact(domain.clone()) {
            resolver.lookup_ipv6_rand(domain).await
        } else {
            None
        }
    }
}

/// Internal trait for dynamic dispatch of Async Traits,
/// implemented according to the pioneers of this Design Pattern
/// found at <https://rust-lang.github.io/async-fundamentals-initiative/evaluation/case-studies/builder-provider-api.html#dynamic-dispatch-behind-the-api>
/// and widely published at <https://blog.rust-lang.org/inside-rust/2023/05/03/stabilizing-async-fn-in-trait.html>.
trait DynDnsAddressResolver {
    fn dyn_lookup_ipv4(
        &self,
        domain: Domain,
    ) -> Pin<Box<dyn Stream<Item = Result<Ipv4Addr, OpaqueError>> + Send + '_>>;

    fn dyn_lookup_ipv4_first(
        &self,
        domain: Domain,
    ) -> Pin<Box<dyn Future<Output = Option<Result<Ipv4Addr, OpaqueError>>> + Send + '_>>;

    fn dyn_lookup_ipv4_rand(
        &self,
        domain: Domain,
    ) -> Pin<Box<dyn Future<Output = Option<Result<Ipv4Addr, OpaqueError>>> + Send + '_>>;

    fn dyn_lookup_ipv6(
        &self,
        domain: Domain,
    ) -> Pin<Box<dyn Stream<Item = Result<Ipv6AddrWithOptZone, OpaqueError>> + Send + '_>>;

    fn dyn_lookup_ipv6_first(
        &self,
        domain: Domain,
    ) -> Pin<Box<dyn Future<Output = Option<Result<Ipv6AddrWithOptZone, OpaqueError>>> + Send + '_>>;

    fn dyn_lookup_ipv6_rand(
        &self,
        domain: Domain,
    ) -> Pin<Box<dyn Future<Output = Option<Result<Ipv6AddrWithOptZone, OpaqueError>>> + Send + '_>>;
}

impl<T: DnsAddressResolver> DynDnsAddressResolver for T {
    fn dyn_lookup_ipv4(
        &self,
        domain: Domain,
    ) -> Pin<Box<dyn Stream<Item = Result<Ipv4Addr, OpaqueError>> + Send + '_>> {
        Box::pin(
            self.lookup_ipv4(domain)
                .map_err(ErrorExt::into_opaque_error),
        )
    }

    fn dyn_lookup_ipv4_first(
        &self,
        domain: Domain,
    ) -> Pin<Box<dyn Future<Output = Option<Result<Ipv4Addr, OpaqueError>>> + Send + '_>> {
        Box::pin(
            self.lookup_ipv4_first(domain)
                .map(|output| output.map(|result| result.map_err(ErrorExt::into_opaque_error))),
        )
    }

    fn dyn_lookup_ipv4_rand(
        &self,
        domain: Domain,
    ) -> Pin<Box<dyn Future<Output = Option<Result<Ipv4Addr, OpaqueError>>> + Send + '_>> {
        Box::pin(
            self.lookup_ipv4_rand(domain)
                .map(|output| output.map(|result| result.map_err(ErrorExt::into_opaque_error))),
        )
    }

    fn dyn_lookup_ipv6(
        &self,
        domain: Domain,
    ) -> Pin<Box<dyn Stream<Item = Result<Ipv6AddrWithOptZone, OpaqueError>> + Send + '_>> {
        Box::pin(
            self.lookup_ipv6(domain)
                .map_err(ErrorExt::into_opaque_error),
        )
    }

    fn dyn_lookup_ipv6_first(
        &self,
        domain: Domain,
    ) -> Pin<Box<dyn Future<Output = Option<Result<Ipv6AddrWithOptZone, OpaqueError>>> + Send + '_>>
    {
        Box::pin(
            self.lookup_ipv6_first(domain)
                .map(|output| output.map(|result| result.map_err(ErrorExt::into_opaque_error))),
        )
    }

    fn dyn_lookup_ipv6_rand(
        &self,
        domain: Domain,
    ) -> Pin<Box<dyn Future<Output = Option<Result<Ipv6AddrWithOptZone, OpaqueError>>> + Send + '_>>
    {
        Box::pin(
            self.lookup_ipv6_rand(domain)
                .map(|output| output.map(|result| result.map_err(ErrorExt::into_opaque_error))),
        )
    }
}

/// A boxed [`DnsAddressResolver`], to resolve dns,
/// for where you require dynamic dispatch.
pub struct BoxDnsAddressResolver {
    inner: Arc<dyn DynDnsAddressResolver + Send + Sync + 'static>,
}

impl Clone for BoxDnsAddressResolver {
    fn clone(&self) -> Self {
        Self {
            inner: self.inner.clone(),
        }
    }
}

impl BoxDnsAddressResolver {
    /// Create a new [`BoxDnsAddressResolver`] from the given dns resolver.
    #[inline]
    pub fn new<T>(address_resolver: T) -> Self
    where
        T: DnsAddressResolver,
    {
        Self {
            inner: Arc::new(InnerDnsAddressResolver(address_resolver)),
        }
    }
}

struct InnerDnsAddressResolver<T>(T);

impl<T: DnsAddressResolver> DnsAddressResolver for InnerDnsAddressResolver<T> {
    type Error = BoxError;

    fn lookup_ipv4(
        &self,
        domain: Domain,
    ) -> impl Stream<Item = Result<Ipv4Addr, Self::Error>> + Send + '_ {
        self.0.lookup_ipv4(domain).map_err(Into::into)
    }

    fn lookup_ipv6(
        &self,
        domain: Domain,
    ) -> impl Stream<Item = Result<Ipv6AddrWithOptZone, Self::Error>> + Send + '_ {
        self.0.lookup_ipv6(domain).map_err(Into::into)
    }

    async fn lookup_ipv6_first(
        &self,
        domain: Domain,
    ) -> Option<Result<Ipv6AddrWithOptZone, Self::Error>> {
        self.0
            .lookup_ipv6_first(domain)
            .await
            .map(|result| result.map_err(Into::into))
    }

    async fn lookup_ipv6_rand(
        &self,
        domain: Domain,
    ) -> Option<Result<Ipv6AddrWithOptZone, Self::Error>> {
        self.0
            .lookup_ipv6_rand(domain)
            .await
            .map(|result| result.map_err(Into::into))
    }
}

impl std::fmt::Debug for BoxDnsAddressResolver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BoxDnsAddressResolver").finish()
    }
}

impl DnsAddressResolver for BoxDnsAddressResolver {
    type Error = OpaqueError;

    #[inline(always)]
    fn lookup_ipv4(
        &self,
        domain: Domain,
    ) -> impl Stream<Item = Result<Ipv4Addr, Self::Error>> + Send + '_ {
        self.inner.dyn_lookup_ipv4(domain)
    }

    #[inline(always)]
    fn lookup_ipv4_first(
        &self,
        domain: Domain,
    ) -> impl Future<Output = Option<Result<Ipv4Addr, Self::Error>>> + Send + '_ {
        self.inner.dyn_lookup_ipv4_first(domain)
    }

    #[inline(always)]
    fn lookup_ipv4_rand(
        &self,
        domain: Domain,
    ) -> impl Future<Output = Option<Result<Ipv4Addr, Self::Error>>> + Send + '_ {
        self.inner.dyn_lookup_ipv4_rand(domain)
    }

    #[inline(always)]
    fn lookup_ipv6(
        &self,
        domain: Domain,
    ) -> impl Stream<Item = Result<Ipv6AddrWithOptZone, Self::Error>> + Send + '_ {
        self.inner.dyn_lookup_ipv6(domain)
    }

    #[inline(always)]
    fn lookup_ipv6_first(
        &self,
        domain: Domain,
    ) -> impl Future<Output = Option<Result<Ipv6AddrWithOptZone, Self::Error>>> + Send + '_ {
        self.inner.dyn_lookup_ipv6_first(domain)
    }

    #[inline(always)]
    fn lookup_ipv6_rand(
        &self,
        domain: Domain,
    ) -> impl Future<Output = Option<Result<Ipv6AddrWithOptZone, Self::Error>>> + Send + '_ {
        self.inner.dyn_lookup_ipv6_rand(domain)
    }

    fn into_box_dns_address_resolver(self) -> BoxDnsAddressResolver {
        self
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::{SeedableRng as _, rngs::StdRng};

    #[tokio::test]
    async fn reservoir_sample_lookup_samples_second_ok_with_probability_one_over_two() {
        let first = Ipv4Addr::new(192, 0, 2, 1);
        let second = Ipv4Addr::new(192, 0, 2, 2);
        let mut first_hits = 0;
        let mut second_hits = 0;

        for seed in 0..64 {
            let stream = stream::iter([Ok::<_, Infallible>(first), Ok(second)]);
            let selected = reservoir_sample_lookup_with_rng(stream, StdRng::seed_from_u64(seed))
                .await
                .expect("two successful addresses should produce a result")
                .expect("two successful addresses should not produce an error");

            match selected {
                addr if addr == first => first_hits += 1,
                addr if addr == second => second_hits += 1,
                addr => panic!("unexpected sampled address: {addr}"),
            }
        }

        assert!(
            first_hits > 0,
            "the second successful address must not always replace the first"
        );
        assert!(
            second_hits > 0,
            "the second successful address should remain selectable"
        );
    }
}
