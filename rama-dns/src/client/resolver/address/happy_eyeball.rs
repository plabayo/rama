use std::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    pin::Pin,
    task::{self, Poll},
    time::Duration,
};

use pin_project_lite::pin_project;
use rama_core::{
    error::{BoxError, BoxErrorExt as _, ErrorExt, extra::OpaqueError},
    extensions::Extensions,
    futures::{DelayStream, Stream, future::Either, stream},
    stream::{StreamExt as _, adapters::Merge},
    telemetry::tracing,
};
use rama_net::{
    address::{Host, SocketAddress},
    mode::{ConnectIpMode, DnsResolveIpMode},
};
use rama_utils::collections::smallvec::{self, SmallVec};

use super::{DnsAddresssResolverOverwrite, ResolvedIpAddr};
use crate::client::resolver::DnsAddressResolver;

/// Extension trait to easily stream IP lookups using the Happy Eyeball algorithm
pub trait HappyEyeballAddressResolverExt: private::HappyEyeballAddressResolverExtSeal {
    /// Build a happy eyeballs address resolver using
    /// a reference to the current address resolver.
    fn happy_eyeballs_resolver(
        &self,
        host: impl Into<Host>,
    ) -> HappyEyeballAddressResolver<'_, Self>;
}

impl<R: crate::client::resolver::DnsAddressResolver> HappyEyeballAddressResolverExt for R {
    fn happy_eyeballs_resolver(
        &self,
        host: impl Into<Host>,
    ) -> HappyEyeballAddressResolver<'_, Self> {
        HappyEyeballAddressResolver {
            host: host.into(),
            resolver: self,
            extensions: None,
            hints: &[],
        }
    }
}

mod private {
    pub trait HappyEyeballAddressResolverExtSeal:
        crate::client::resolver::DnsAddressResolver
    {
    }
    impl<R: crate::client::resolver::DnsAddressResolver> HappyEyeballAddressResolverExtSeal for R {}
}

/// Happy eyeball address resolver, respecting the IP preferences and DNS modes.
pub struct HappyEyeballAddressResolver<'a, R> {
    host: Host,
    resolver: &'a R,
    extensions: Option<&'a Extensions>,
    hints: &'a [IpAddr],
}

impl<'a, R> HappyEyeballAddressResolver<'a, R> {
    rama_utils::macros::generate_set_and_with! {
        /// Use hints while the DNS stream has no immediately available address.
        /// Hints obey request IP-family policy, are deduplicated with DNS results,
        /// and are ignored for loopback names or an explicit resolver override.
        pub fn hints(mut self, hints: &'a [IpAddr]) -> Self {
            self.hints = hints;
            self
        }
    }

    rama_utils::macros::generate_set_and_with! {
        pub fn extensions(mut self, extensions: Option<&'a Extensions>) -> Self {
            self.extensions = extensions;
            self
        }
    }
}

impl<'a, R: crate::client::resolver::DnsAddressResolver> HappyEyeballAddressResolver<'a, R> {
    /// Stream the resolved IP addresses for the configured host,
    /// in happy-eyeballs order, respecting the IP connect/resolve modes.
    ///
    /// IPv4-mapped IPv6 literals and DNS answers yield their embedded IPv4 address.
    ///
    /// `localhost` and `*.localhost` names resolve locally to the loopback
    /// addresses per [RFC 6761, Section 6.3] — deliberately WITHOUT
    /// consulting the configured resolver, custom or global: such names
    /// always denote loopback, and mapping them elsewhere violates the RFC.
    /// A [`DnsAddresssResolverOverwrite`] extension on the request is the
    /// explicit per-request escape hatch and keeps full precedence: what it
    /// answers for such a name is used alone, and only when it answers no address
    /// is the name loopback. The configured resolver is never asked.
    ///
    /// [RFC 6761, Section 6.3]: https://datatracker.ietf.org/doc/html/rfc6761#section-6.3
    pub fn lookup_ip(self) -> impl Stream<Item = Result<IpAddr, OpaqueError>> + Send + 'a {
        self.lookup_candidates(false)
            .map(|result| result.map(|address| address.ip_addr()))
    }

    /// Stream connection candidates for the supplied port, preserving IPv6 zones.
    pub fn lookup_endpoints(
        self,
        port: u16,
    ) -> impl Stream<Item = Result<SocketAddress, OpaqueError>> + Send + 'a {
        self.lookup_candidates(true)
            .map(move |result| result.map(|address| address.with_port(port)))
    }

    fn lookup_candidates(
        mut self,
        preserve_zone: bool,
    ) -> impl Stream<Item = Result<ResolvedIpAddr, OpaqueError>> + Send + 'a {
        let resolve = self
            .extensions
            .and_then(|e| e.get_ref::<DnsResolveIpMode>().copied())
            .unwrap_or_default();
        let connect = self
            .extensions
            .and_then(|e| e.get_ref::<ConnectIpMode>().copied())
            .unwrap_or_default();
        let hints_source = if self
            .extensions
            .is_some_and(|e| e.contains::<DnsAddresssResolverOverwrite>())
            || self
                .host
                .try_as_domain()
                .map_or(true, |domain| domain.is_loopback())
        {
            &[][..]
        } else {
            self.hints
        };
        let preferred_v4 = resolve == DnsResolveIpMode::DualPreferIpV4;
        // Scan the borrowed hints by family instead of sorting a copied vector.
        let family = move |ipv4| {
            hints_source.iter().copied().filter_map(move |ip| {
                let ip = connect.validate_ip(ip).ok()?;
                (ip.is_ipv4() == ipv4
                    && if ipv4 {
                        resolve.ipv4_supported()
                    } else {
                        resolve.ipv6_supported()
                    })
                .then_some(ResolvedIpAddr::from(ip))
            })
        };
        let hints = family(preferred_v4).chain(family(!preferred_v4));
        self.hints = hints_source;
        let (source, fallback) = self.lookup_ip_source();
        HappyEyeballIpStream {
            source,
            seen: SmallVec::new(),
            source_done: false,
            hints,
            use_hints: !hints_source.is_empty(),
            connect,
            preserve_zone,
            fallback: fallback.into_iter(),
        }
    }

    /// The candidate source, and the loopback answer for a loopback name whose overwrite
    /// answers nothing.
    fn lookup_ip_source(
        self,
    ) -> (
        HappyEyeballIpSource<
            impl Stream<Item = Result<ResolvedIpAddr, OpaqueError>> + Send + 'a,
            impl Stream<Item = Result<ResolvedIpAddr, OpaqueError>> + Send + 'a,
        >,
        LoopbackCandidates,
    ) {
        let ip_mode = self
            .extensions
            .as_ref()
            .and_then(|ext| ext.get_ref::<ConnectIpMode>().copied())
            .unwrap_or_default();
        let dns_mode = self
            .extensions
            .as_ref()
            .and_then(|ext| ext.get_ref().copied())
            .unwrap_or_default();

        // Try as IP first (most common path — no DNS roundtrip); fall
        // through to Domain otherwise. `Uninterpreted` bridges through
        // both via pct-decode + IDN. Non-promotable hosts (sub-delim
        // reg-name, IPvFuture) error — DNS can't resolve them.
        if let Ok(ip) = self.host.try_as_ip() {
            return (
                HappyEyeballIpSource::Once {
                    stream: rama_core::stream::once(
                        ip_mode
                            .validate_ip(ip)
                            .map(ResolvedIpAddr::from)
                            .map_err(ErrorExt::into_opaque_error),
                    ),
                },
                LoopbackCandidates::new(),
            );
        }
        let Ok(domain) = self.host.try_into_domain() else {
            return (
                HappyEyeballIpSource::Once {
                    stream: rama_core::stream::once(Err(BoxError::from_static_str(
                        "host is not resolvable as a domain",
                    )
                    .into_opaque_error())),
                },
                LoopbackCandidates::new(),
            );
        };

        let maybe_dns_overwrite = self
            .extensions
            .as_ref()
            .and_then(|ext| ext.get_ref::<DnsAddresssResolverOverwrite>());

        // RFC 6761, Section 6.3: `localhost` (and any `*.localhost` name)
        // always denotes the loopback address — answer locally instead of
        // consulting any resolver. An explicit DNS overwrite extension
        // still takes precedence, falling back to loopback when it has no answer.
        let loopback = domain.is_loopback();
        let loopback_candidates: LoopbackCandidates = if loopback {
            match dns_mode {
                DnsResolveIpMode::Dual => smallvec::SmallVec::from([
                    Ok(ResolvedIpAddr::V6(Ipv6Addr::LOCALHOST.into())),
                    Ok(ResolvedIpAddr::V4(Ipv4Addr::LOCALHOST)),
                ]),
                DnsResolveIpMode::DualPreferIpV4 => smallvec::SmallVec::from([
                    Ok(ResolvedIpAddr::V4(Ipv4Addr::LOCALHOST)),
                    Ok(ResolvedIpAddr::V6(Ipv6Addr::LOCALHOST.into())),
                ]),
                DnsResolveIpMode::SingleIpV4 => {
                    smallvec::SmallVec::from([Ok(ResolvedIpAddr::V4(Ipv4Addr::LOCALHOST))])
                }
                DnsResolveIpMode::SingleIpV6 => {
                    smallvec::SmallVec::from([Ok(ResolvedIpAddr::V6(Ipv6Addr::LOCALHOST.into()))])
                }
            }
        } else {
            LoopbackCandidates::new()
        };
        if loopback && maybe_dns_overwrite.is_none() {
            tracing::trace!(%domain, ?dns_mode, "happy eyeballs: loopback name answered locally");
            return (
                HappyEyeballIpSource::Static {
                    stream: stream::iter(loopback_candidates),
                },
                LoopbackCandidates::new(),
            );
        }

        let make_ipv4_stream = || {
            let stream = stream::StreamExt::flatten(stream::iter(
                maybe_dns_overwrite
                    .as_ref()
                    .map(|resolver| resolver.lookup_ipv4(domain.clone())),
            ))
            .chain(if loopback {
                Either::Left(stream::empty())
            } else {
                Either::Right(
                    self.resolver
                        .lookup_ipv4(domain.clone())
                        .map(|result| result.map_err(ErrorExt::into_opaque_error)),
                )
            })
            .map(|result| result.map(ResolvedIpAddr::V4));
            #[cfg(feature = "dial9")]
            let stream = crate::dial9::wrap(&domain, 4, stream);
            stream
        };

        let make_ipv6_stream = || {
            let stream = stream::StreamExt::flatten(stream::iter(
                maybe_dns_overwrite
                    .as_ref()
                    .map(|resolver| resolver.lookup_ipv6(domain.clone())),
            ))
            .chain(if loopback {
                Either::Left(stream::empty())
            } else {
                Either::Right(
                    self.resolver
                        .lookup_ipv6(domain.clone())
                        .map(|result| result.map_err(ErrorExt::into_opaque_error)),
                )
            })
            .map(|result| {
                result.map(|ip| {
                    ip.ip
                        .to_ipv4_mapped()
                        .map_or(ResolvedIpAddr::V6(ip), ResolvedIpAddr::V4)
                })
            });
            #[cfg(feature = "dial9")]
            let stream = crate::dial9::wrap(&domain, 6, stream);
            stream
        };

        let source = match dns_mode {
            DnsResolveIpMode::Dual => {
                let ipv6_stream = make_ipv6_stream();
                let ipv4_stream = make_ipv4_stream();

                HappyEyeballIpSource::Dual {
                    stream: ipv6_stream.merge(if self.hints.is_empty() {
                        Either::Right(DelayStream::new(Duration::from_micros(42), ipv4_stream))
                    } else {
                        // Probe both families before using hints: a cached address
                        // must not be hidden by the family preference delay.
                        Either::Left(ipv4_stream)
                    }),
                }
            }
            DnsResolveIpMode::DualPreferIpV4 => {
                let ipv4_stream = make_ipv4_stream();
                let ipv6_stream = make_ipv6_stream();

                HappyEyeballIpSource::DualPreferIpV4 {
                    stream: ipv4_stream.merge(if self.hints.is_empty() {
                        Either::Right(DelayStream::new(Duration::from_micros(42), ipv6_stream))
                    } else {
                        Either::Left(ipv6_stream)
                    }),
                }
            }
            DnsResolveIpMode::SingleIpV4 => HappyEyeballIpSource::SingleIpV4 {
                stream: make_ipv4_stream(),
            },
            DnsResolveIpMode::SingleIpV6 => HappyEyeballIpSource::SingleIpV6 {
                stream: make_ipv6_stream(),
            },
        };
        (source, loopback_candidates)
    }
}

type LoopbackCandidates = SmallVec<Result<ResolvedIpAddr, OpaqueError>, 2>;

pin_project! {
    // Overwrites chain ahead of the resolver; never race the same address twice.
    struct HappyEyeballIpStream<V4, V6, H> {
        #[pin]
        source: HappyEyeballIpSource<V4, V6>,
        seen: SmallVec<ResolvedIpAddr, 4>,
        source_done: bool,
        hints: H,
        use_hints: bool,
        connect: ConnectIpMode,
        preserve_zone: bool,
        // Yielded when the source ends without an address.
        fallback: smallvec::IntoIter<Result<ResolvedIpAddr, OpaqueError>, 2>,
    }
}

impl<
    V4: Stream<Item = Result<ResolvedIpAddr, OpaqueError>>,
    V6: Stream<Item = Result<ResolvedIpAddr, OpaqueError>>,
    H: Iterator<Item = ResolvedIpAddr>,
> Stream for HappyEyeballIpStream<V4, V6, H>
{
    type Item = Result<ResolvedIpAddr, OpaqueError>;

    fn poll_next(self: Pin<&mut Self>, cx: &mut task::Context<'_>) -> Poll<Option<Self::Item>> {
        let mut this = self.project();
        loop {
            if !*this.source_done {
                match this.source.as_mut().poll_next(cx) {
                    Poll::Ready(Some(Ok(address))) => {
                        let address = match address {
                            ResolvedIpAddr::V6(ip) if !*this.preserve_zone => {
                                ResolvedIpAddr::V6(ip.ip.into())
                            }
                            _ => address,
                        };
                        // Only a dialable DNS answer supersedes the remaining hints.
                        if *this.use_hints && this.connect.validate_ip(address.ip_addr()).is_ok() {
                            *this.use_hints = false;
                        }
                        if !this.seen.contains(&address) {
                            this.seen.push(address);
                            return Poll::Ready(Some(Ok(address)));
                        }
                        continue;
                    }
                    Poll::Ready(Some(Err(err))) => return Poll::Ready(Some(Err(err))),
                    Poll::Ready(None) => *this.source_done = true,
                    Poll::Pending => {}
                }
            }
            if *this.use_hints {
                for ip in this.hints.by_ref() {
                    if !this.seen.contains(&ip) {
                        this.seen.push(ip);
                        return Poll::Ready(Some(Ok(ip)));
                    }
                }
                *this.use_hints = false;
            }
            if *this.source_done {
                break;
            }
            return Poll::Pending;
        }
        if this.seen.is_empty() {
            Poll::Ready(this.fallback.next())
        } else {
            Poll::Ready(None)
        }
    }
}

pin_project! {
    #[project = HappyEyeballIpSourceProj]
    enum HappyEyeballIpSource<V4, V6> {
        Dual {
            #[pin]
            stream: Merge<V6, Either<V4, DelayStream<V4>>>,
        },
        DualPreferIpV4 {
            #[pin]
            stream: Merge<V4, Either<V6, DelayStream<V6>>>,
        },
        Once {
            #[pin]
            stream: rama_core::stream::Once<Result<ResolvedIpAddr,OpaqueError>>,
        },
        Static {
            #[pin]
            stream: stream::Iter<smallvec::IntoIter<Result<ResolvedIpAddr, OpaqueError>, 2>>,
        },
        SingleIpV4 {
            #[pin]
            stream: V4,
        },
        SingleIpV6 {
            #[pin]
            stream: V6,
        }
    }
}

impl<
    V4: Stream<Item = Result<ResolvedIpAddr, OpaqueError>>,
    V6: Stream<Item = Result<ResolvedIpAddr, OpaqueError>>,
> Stream for HappyEyeballIpSource<V4, V6>
{
    type Item = Result<ResolvedIpAddr, OpaqueError>;

    fn poll_next(self: Pin<&mut Self>, cx: &mut task::Context<'_>) -> Poll<Option<Self::Item>> {
        match self.project() {
            HappyEyeballIpSourceProj::Dual { stream } => stream.poll_next(cx),
            HappyEyeballIpSourceProj::DualPreferIpV4 { stream } => stream.poll_next(cx),
            HappyEyeballIpSourceProj::Once { stream } => stream.poll_next(cx),
            HappyEyeballIpSourceProj::Static { stream } => stream.poll_next(cx),
            HappyEyeballIpSourceProj::SingleIpV4 { stream } => stream.poll_next(cx),
            HappyEyeballIpSourceProj::SingleIpV6 { stream } => stream.poll_next(cx),
        }
    }

    #[inline(always)]
    fn size_hint(&self) -> (usize, Option<usize>) {
        match self {
            Self::Dual { stream } => stream.size_hint(),
            Self::DualPreferIpV4 { stream } => stream.size_hint(),
            Self::Once { stream } => stream.size_hint(),
            Self::Static { stream } => stream.size_hint(),
            Self::SingleIpV4 { stream } => stream.size_hint(),
            Self::SingleIpV6 { stream } => stream.size_hint(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::client::{DenyAllDnsResolver, EmptyDnsResolver};
    use rama_net::address::Domain;

    #[tokio::test]
    async fn ip_host_returns_directly_without_dns_lookup() {
        // IP-first path: an IP-shaped host short-circuits and emits the
        // address directly without consulting the DNS resolver. Use the
        // empty resolver to prove it: if the code fell through to the
        // domain path, the stream would be empty.
        let host: Host = "127.0.0.1".parse::<IpAddr>().unwrap().into();
        let mut stream = std::pin::pin!(EmptyDnsResolver.happy_eyeballs_resolver(host).lookup_ip());
        let first = rama_core::futures::StreamExt::next(&mut stream)
            .await
            .expect("should emit the IP directly");
        assert_eq!(first.unwrap(), "127.0.0.1".parse::<IpAddr>().unwrap());
    }

    #[tokio::test]
    async fn pct_encoded_ip_host_bridges_via_try_as_ip() {
        // `%31%32%37.0.0.1` lives in `Host::Uninterpreted` but decodes
        // to `127.0.0.1`. The IP-first early-return must catch it
        // BEFORE attempting DNS resolution as a Domain.
        let host = rama_net::uri::Uri::parse("http://%31%32%37.0.0.1/")
            .unwrap()
            .host()
            .unwrap()
            .into_owned();
        let mut stream = std::pin::pin!(EmptyDnsResolver.happy_eyeballs_resolver(host).lookup_ip());
        let first = stream
            .next()
            .await
            .expect("pct-encoded IP must short-circuit to direct emit");
        assert_eq!(first.unwrap(), "127.0.0.1".parse::<IpAddr>().unwrap());
    }

    #[tokio::test]
    async fn v4_mapped_ip_literal_host_canonicalizes_to_ipv4() {
        // `::ffff:127.0.0.1` identifies IPv4 wire traffic (dual-stack
        // socket form, e.g. WFP redirect targets on Windows) — the
        // resolver must emit the embedded IPv4 address.
        let host: Host = "::ffff:127.0.0.1".parse::<IpAddr>().unwrap().into();
        let mut stream = std::pin::pin!(EmptyDnsResolver.happy_eyeballs_resolver(host).lookup_ip());
        let first = stream.next().await.expect("should emit the canonical IP");
        assert_eq!(first.unwrap(), "127.0.0.1".parse::<IpAddr>().unwrap());
    }

    #[tokio::test]
    async fn real_ipv6_literal_host_passes_through_unchanged() {
        let host: Host = "2001:db8::1".parse::<IpAddr>().unwrap().into();
        let mut stream = std::pin::pin!(EmptyDnsResolver.happy_eyeballs_resolver(host).lookup_ip());
        let first = stream.next().await.expect("should emit the IP directly");
        assert_eq!(first.unwrap(), "2001:db8::1".parse::<IpAddr>().unwrap());
    }

    #[tokio::test]
    async fn v4_mapped_ip_literal_host_counts_as_ipv4_for_connect_ip_mode() {
        // allowed under IPv4-only connect mode (it IS IPv4 traffic)...
        let ext = Extensions::new();
        ext.insert(ConnectIpMode::Ipv4);
        let host: Host = "::ffff:127.0.0.1".parse::<IpAddr>().unwrap().into();
        let mut stream = std::pin::pin!(
            EmptyDnsResolver
                .happy_eyeballs_resolver(host)
                .with_extensions(&ext)
                .lookup_ip()
        );
        let first = stream.next().await.expect("should emit the canonical IP");
        assert_eq!(first.unwrap(), "127.0.0.1".parse::<IpAddr>().unwrap());

        // ...and rejected under IPv6-only connect mode.
        let ext = Extensions::new();
        ext.insert(ConnectIpMode::Ipv6);
        let host: Host = "::ffff:127.0.0.1".parse::<IpAddr>().unwrap().into();
        let mut stream = std::pin::pin!(
            EmptyDnsResolver
                .happy_eyeballs_resolver(host)
                .with_extensions(&ext)
                .lookup_ip()
        );
        let first = stream.next().await.expect("should emit a result");
        first.expect_err("v4-mapped (= IPv4 wire traffic) must be rejected in IPv6-only mode");
    }

    #[tokio::test]
    async fn v4_mapped_aaaa_record_canonicalizes_to_ipv4() {
        // an `Ipv6Addr` acts as a stub resolver yielding itself as the
        // sole AAAA record for any domain.
        let mapped: Ipv6Addr = "::ffff:192.0.2.1".parse().unwrap();
        let host = Host::Name(Domain::from_static("example.com"));
        let mut stream = std::pin::pin!(mapped.happy_eyeballs_resolver(host).lookup_ip());
        let first = stream.next().await.expect("should emit the canonical IP");
        assert_eq!(first.unwrap(), "192.0.2.1".parse::<IpAddr>().unwrap());
    }

    #[tokio::test]
    async fn localhost_names_resolve_locally_without_dns_lookup() {
        // RFC 6761, Section 6.3: `localhost` names answer locally. The
        // empty resolver proves no resolver is consulted: falling through
        // to the domain path would produce an empty stream.
        for name in ["localhost", "api.localhost", "a.b.localhost"] {
            let host = Host::Name(Domain::from_static(name));
            let stream = EmptyDnsResolver.happy_eyeballs_resolver(host).lookup_ip();
            let ips: Vec<_> = rama_core::futures::StreamExt::collect::<Vec<_>>(stream)
                .await
                .into_iter()
                .map(Result::unwrap)
                .collect();
            assert_eq!(
                vec![
                    IpAddr::V6(Ipv6Addr::LOCALHOST),
                    IpAddr::V4(Ipv4Addr::LOCALHOST),
                ],
                ips,
                "name: {name}"
            );
        }
    }

    #[tokio::test]
    async fn localhost_respects_dns_resolve_ip_mode() {
        for (mode, expected) in [
            (
                DnsResolveIpMode::SingleIpV4,
                vec![IpAddr::V4(Ipv4Addr::LOCALHOST)],
            ),
            (
                DnsResolveIpMode::SingleIpV6,
                vec![IpAddr::V6(Ipv6Addr::LOCALHOST)],
            ),
            (
                DnsResolveIpMode::DualPreferIpV4,
                vec![
                    IpAddr::V4(Ipv4Addr::LOCALHOST),
                    IpAddr::V6(Ipv6Addr::LOCALHOST),
                ],
            ),
        ] {
            let ext = Extensions::new();
            ext.insert(mode);
            let host = Host::Name(Domain::from_static("localhost"));
            let stream = EmptyDnsResolver
                .happy_eyeballs_resolver(host)
                .with_extensions(&ext)
                .lookup_ip();
            let ips: Vec<_> = rama_core::futures::StreamExt::collect::<Vec<_>>(stream)
                .await
                .into_iter()
                .map(Result::unwrap)
                .collect();
            assert_eq!(expected, ips, "mode: {mode:?}");
        }
    }

    #[tokio::test]
    async fn localhost_names_bypass_custom_resolvers() {
        // RFC 6761, Section 6.3 takes precedence over any configured
        // resolver: a custom resolver mapping `svc.localhost` elsewhere
        // is (deliberately) never consulted for localhost names.
        let custom: Ipv4Addr = "192.0.2.1".parse().unwrap();
        let host = Host::Name(Domain::from_static("svc.localhost"));
        let stream = custom.happy_eyeballs_resolver(host).lookup_ip();
        let ips: Vec<_> = rama_core::futures::StreamExt::collect::<Vec<_>>(stream)
            .await
            .into_iter()
            .map(Result::unwrap)
            .collect();
        assert_eq!(
            vec![
                IpAddr::V6(Ipv6Addr::LOCALHOST),
                IpAddr::V4(Ipv4Addr::LOCALHOST),
            ],
            ips,
        );
    }

    #[tokio::test]
    async fn dns_overwrite_extension_wins_over_localhost_fast_path() {
        // the per-request overwrite is the explicit escape hatch: it keeps
        // full precedence, and the localhost fast path steps aside
        let overwrite: Ipv4Addr = "192.0.2.7".parse().unwrap();
        let ext = Extensions::new();
        ext.insert(DnsAddresssResolverOverwrite::new(overwrite));
        let host = Host::Name(Domain::from_static("svc.localhost"));
        let stream = EmptyDnsResolver
            .happy_eyeballs_resolver(host)
            .with_extensions(&ext)
            .lookup_ip();
        let ips: Vec<_> = rama_core::futures::StreamExt::collect::<Vec<_>>(stream)
            .await
            .into_iter()
            .map(Result::unwrap)
            .collect();
        assert_eq!(vec!["192.0.2.7".parse::<IpAddr>().unwrap()], ips);
    }

    #[tokio::test]
    async fn localhost_with_an_overwrite_stays_loopback_without_any_resolver() {
        // The configured resolver would map it elsewhere: it must not be asked.
        let resolver: Ipv4Addr = "192.0.2.1".parse().unwrap();
        for (mode, expected) in [
            (
                DnsResolveIpMode::Dual,
                vec![
                    IpAddr::V6(Ipv6Addr::LOCALHOST),
                    IpAddr::V4(Ipv4Addr::LOCALHOST),
                ],
            ),
            (
                DnsResolveIpMode::DualPreferIpV4,
                vec![
                    IpAddr::V4(Ipv4Addr::LOCALHOST),
                    IpAddr::V6(Ipv6Addr::LOCALHOST),
                ],
            ),
            (
                DnsResolveIpMode::SingleIpV4,
                vec![IpAddr::V4(Ipv4Addr::LOCALHOST)],
            ),
            (
                DnsResolveIpMode::SingleIpV6,
                vec![IpAddr::V6(Ipv6Addr::LOCALHOST)],
            ),
        ] {
            for (name, deny) in [
                ("localhost", false),
                ("svc.localhost", false),
                ("localhost", true),
            ] {
                let ext = Extensions::new();
                if deny {
                    ext.insert(DnsAddresssResolverOverwrite::new(DenyAllDnsResolver));
                } else {
                    ext.insert(DnsAddresssResolverOverwrite::new(EmptyDnsResolver));
                }
                ext.insert(mode);
                let host = Host::Name(Domain::from_static(name));
                let stream = resolver
                    .happy_eyeballs_resolver(host)
                    .with_extensions(&ext)
                    .lookup_ip();
                let results = rama_core::futures::StreamExt::collect::<Vec<_>>(stream).await;
                // Its errors pass through, as they do ahead of a resolver.
                assert_eq!(deny, results.iter().any(Result::is_err), "{results:?}");
                let ips: Vec<_> = results.into_iter().filter_map(Result::ok).collect();
                assert_eq!(expected, ips, "{name} {mode:?} deny: {deny}");
            }
        }
    }

    #[tokio::test]
    async fn overwrite_and_resolver_answers_are_deduplicated() {
        // the overwrite chains ahead of the resolver; a shared (canonical)
        // answer must be dialed once, even across address families
        let overwrite: Ipv4Addr = "192.0.2.7".parse().unwrap();
        let ext = Extensions::new();
        ext.insert(DnsAddresssResolverOverwrite::new(overwrite));
        let mapped: Ipv6Addr = "::ffff:192.0.2.7".parse().unwrap();
        let host = Host::Name(Domain::from_static("example.com"));
        let stream = mapped
            .happy_eyeballs_resolver(host)
            .with_extensions(&ext)
            .lookup_ip();
        let ips: Vec<_> = rama_core::futures::StreamExt::collect::<Vec<_>>(stream)
            .await
            .into_iter()
            .map(Result::unwrap)
            .collect();
        assert_eq!(vec!["192.0.2.7".parse::<IpAddr>().unwrap()], ips);
    }

    #[tokio::test]
    async fn localhost_like_registrable_domains_still_resolve_via_dns() {
        // `localhost.example.com` is NOT an RFC 6761 localhost name:
        // it must go through the regular resolver path (empty here).
        let host = Host::Name(Domain::from_static("localhost.example.com"));
        let stream = EmptyDnsResolver.happy_eyeballs_resolver(host).lookup_ip();
        let ips: Vec<_> = rama_core::futures::StreamExt::collect::<Vec<_>>(stream).await;
        assert!(ips.is_empty());
    }

    #[tokio::test]
    async fn non_promotable_host_errors() {
        // Sub-delim reg-name promotes to neither IP nor Domain — the
        // resolver emits a single Err.
        let host = rama_net::uri::Uri::parse("http://tag,with,commas/")
            .unwrap()
            .host()
            .unwrap()
            .into_owned();
        let mut stream = std::pin::pin!(EmptyDnsResolver.happy_eyeballs_resolver(host).lookup_ip());
        let first = rama_core::futures::StreamExt::next(&mut stream)
            .await
            .expect("should emit an error");
        first.expect_err("non-promotable host must surface an Err");
    }
}
