use crate::client::resolver::ServiceBindingRecord;
use std::net::Ipv4Addr;

use rama_core::{
    error::{ErrorExt, extra::OpaqueError},
    futures::{Stream, StreamExt as _, async_stream::stream_fn},
};
use rama_net::address::{Domain, Ipv6AddrWithOptZone};

use super::resolver::{
    DnsAddressResolver, DnsCnameResolver, DnsResolver, DnsServiceBindingResolver, DnsTxtResolver,
};
use crate::wire::{Name, Txt};

macro_rules! impl_dns_resolver_either {
    ($id:ident, $($param:ident),+ $(,)?) => {
        impl<$($param),+> DnsAddressResolver for ::rama_core::combinators::$id<$($param),+>
        where
            $($param: DnsAddressResolver),+,
        {
            type Error = OpaqueError;

            fn lookup_ipv4(
                &self,
                domain: Domain,
            ) -> impl Stream<Item = Result<Ipv4Addr, Self::Error>> + Send + '_ {
                stream_fn(async move |mut yielder| {
                    match self {
                        $(
                            ::rama_core::combinators::$id::$param(d) => {
                                let mut stream = std::pin::pin!(d.lookup_ipv4(domain));
                                while let Some(result) = stream.next().await {
                                    yielder.yield_item(result.map_err(ErrorExt::into_opaque_error)).await;
                                }
                            },
                        )+
                    }
                })
            }

            async fn lookup_ipv4_first(
                &self,
                domain: Domain,
            ) -> Option<Result<Ipv4Addr, Self::Error>> {
                match self {
                    $(
                        ::rama_core::combinators::$id::$param(d) =>
                            d.lookup_ipv4_first(domain).await.map(|result|
                                result.map_err(ErrorExt::into_opaque_error)),
                    )+
                }
            }

            async fn lookup_ipv4_rand(
                &self,
                domain: Domain,
            ) -> Option<Result<Ipv4Addr, Self::Error>> {
                match self {
                    $(
                        ::rama_core::combinators::$id::$param(d) =>
                            d.lookup_ipv4_rand(domain).await.map(|result|
                                result.map_err(ErrorExt::into_opaque_error)),
                    )+
                }
            }

            fn lookup_ipv6(
                &self,
                domain: Domain,
            ) -> impl Stream<Item = Result<Ipv6AddrWithOptZone, Self::Error>> + Send + '_ {
                stream_fn(async move |mut yielder| {
                    match self {
                        $(
                            ::rama_core::combinators::$id::$param(d) => {
                                let mut stream = std::pin::pin!(d.lookup_ipv6(domain));
                                while let Some(result) = stream.next().await {
                                    yielder.yield_item(result.map_err(ErrorExt::into_opaque_error)).await;
                                }
                            },
                        )+
                    }
                })
            }

            async fn lookup_ipv6_first(
                &self,
                domain: Domain,
            ) -> Option<Result<Ipv6AddrWithOptZone, Self::Error>> {
                match self {
                    $(
                        ::rama_core::combinators::$id::$param(d) =>
                            d.lookup_ipv6_first(domain).await.map(|result|
                                result.map_err(ErrorExt::into_opaque_error)),
                    )+
                }
            }

            async fn lookup_ipv6_rand(
                &self,
                domain: Domain,
            ) -> Option<Result<Ipv6AddrWithOptZone, Self::Error>> {
                match self {
                    $(
                        ::rama_core::combinators::$id::$param(d) =>
                            d.lookup_ipv6_rand(domain).await.map(|result|
                                result.map_err(ErrorExt::into_opaque_error)),
                    )+
                }
            }
        }

        impl<$($param),+> DnsTxtResolver for ::rama_core::combinators::$id<$($param),+>
        where
            $($param: DnsTxtResolver),+,
        {
            type Error = OpaqueError;

            fn lookup_txt(
                &self,
                domain: Domain,
            ) -> impl Stream<Item = Result<Txt, Self::Error>> + Send + '_ {
                stream_fn(async move |mut yielder| {
                    match self {
                        $(
                            ::rama_core::combinators::$id::$param(d) => {
                                let mut stream = std::pin::pin!(d.lookup_txt(domain));
                                while let Some(result) = stream.next().await {
                                    yielder.yield_item(result.map_err(ErrorExt::into_opaque_error)).await;
                                }
                            },
                        )+
                    }
                })
            }
        }

        impl<$($param),+> DnsCnameResolver for ::rama_core::combinators::$id<$($param),+>
        where
            $($param: DnsCnameResolver),+,
        {
            type Error = OpaqueError;

            fn lookup_cname(
                &self,
                domain: Domain,
            ) -> impl Stream<Item = Result<Name, Self::Error>> + Send + '_ {
                stream_fn(async move |mut yielder| {
                    match self {
                        $(
                            ::rama_core::combinators::$id::$param(d) => {
                                let mut stream = std::pin::pin!(d.lookup_cname(domain));
                                while let Some(result) = stream.next().await {
                                    yielder.yield_item(result.map_err(ErrorExt::into_opaque_error)).await;
                                }
                            },
                        )+
                    }
                })
            }
        }

        impl<$($param),+> DnsServiceBindingResolver for ::rama_core::combinators::$id<$($param),+>
        where
            $($param: DnsServiceBindingResolver),+,
        {
            type Error = OpaqueError;

            fn lookup_svcb(
                &self,
                domain: Domain,
            ) -> impl Stream<Item = Result<ServiceBindingRecord, Self::Error>> + Send + '_ {
                stream_fn(async move |mut yielder| {
                    match self {
                        $(
                            ::rama_core::combinators::$id::$param(d) => {
                                let mut stream = std::pin::pin!(d.lookup_svcb(domain));
                                while let Some(result) = stream.next().await {
                                    yielder.yield_item(result.map_err(ErrorExt::into_opaque_error)).await;
                                }
                            },
                        )+
                    }
                })
            }

            fn lookup_https(
                &self,
                domain: Domain,
            ) -> impl Stream<Item = Result<ServiceBindingRecord, Self::Error>> + Send + '_ {
                stream_fn(async move |mut yielder| {
                    match self {
                        $(
                            ::rama_core::combinators::$id::$param(d) => {
                                let mut stream = std::pin::pin!(d.lookup_https(domain));
                                while let Some(result) = stream.next().await {
                                    yielder.yield_item(result.map_err(ErrorExt::into_opaque_error)).await;
                                }
                            },
                        )+
                    }
                })
            }
        }

        impl<$($param),+> DnsResolver for ::rama_core::combinators::$id<$($param),+>
        where
            $($param: DnsResolver),+,
        {}
    };
}

rama_core::combinators::impl_either!(impl_dns_resolver_either);

#[cfg(test)]
mod tests {
    use rama_core::{
        bytes::Bytes,
        combinators::Either,
        futures::{Stream, stream},
        stream::StreamExt as _,
    };
    use rama_net::address::Domain;
    use rama_net::address::Ipv6AddrWithOptZone;

    use std::convert::Infallible;
    use std::net::{Ipv4Addr, Ipv6Addr};

    use crate::client::resolver::ServiceBindingRecord;
    use crate::client::resolver::{
        DnsAddressResolver, DnsCnameResolver, DnsResolver, DnsServiceBindingResolver,
        DnsTxtResolver,
    };
    use crate::wire::{Name, ServiceBinding, Txt};

    // Mock DNS resolvers for testing
    struct MockResolver1;
    struct MockResolver2;

    macro_rules! impl_mock_dns_resolver {
        (
            $resolver:ident,
            $ipv4:expr,
            $ipv6:expr,
            $txt_map:expr,
            $svcb_port:expr,
            $https_port:expr
        ) => {
            impl DnsAddressResolver for $resolver {
                type Error = Infallible;

                fn lookup_ipv4(
                    &self,
                    _domain: Domain,
                ) -> impl Stream<Item = Result<Ipv4Addr, Self::Error>> + Send + '_ {
                    stream::once(std::future::ready(Ok::<_, Infallible>($ipv4)))
                }

                fn lookup_ipv6(
                    &self,
                    _domain: Domain,
                ) -> impl Stream<Item = Result<Ipv6AddrWithOptZone, Self::Error>> + Send + '_ {
                    stream::once(std::future::ready(Ok::<_, Infallible>(
                        Ipv6AddrWithOptZone::from($ipv6),
                    )))
                }
            }

            impl DnsTxtResolver for $resolver {
                type Error = Infallible;

                fn lookup_txt(
                    &self,
                    domain: Domain,
                ) -> impl Stream<Item = Result<Txt, Self::Error>> + Send + '_ {
                    stream::once(std::future::ready(Ok::<_, Infallible>(
                        Txt::try_from_strings([$txt_map(domain)]).expect("valid TXT record"),
                    )))
                }
            }

            impl DnsCnameResolver for $resolver {
                type Error = Infallible;

                fn lookup_cname(
                    &self,
                    _domain: Domain,
                ) -> impl Stream<Item = Result<Name, Self::Error>> + Send + '_ {
                    stream::once(std::future::ready(Ok::<_, Infallible>(
                        Name::from_wire(b"\x05alias\x07example\x03com\0").unwrap(),
                    )))
                }
            }

            impl DnsServiceBindingResolver for $resolver {
                type Error = Infallible;

                fn lookup_svcb(
                    &self,
                    _domain: Domain,
                ) -> impl Stream<Item = Result<ServiceBindingRecord, Self::Error>> + Send + '_ {
                    stream::once(std::future::ready(Ok::<_, Infallible>(binding($svcb_port))))
                }

                fn lookup_https(
                    &self,
                    _domain: Domain,
                ) -> impl Stream<Item = Result<ServiceBindingRecord, Self::Error>> + Send + '_ {
                    stream::once(std::future::ready(Ok::<_, Infallible>(binding(
                        $https_port,
                    ))))
                }
            }

            impl DnsResolver for $resolver {}
        };
    }

    impl_mock_dns_resolver!(
        MockResolver1,
        Ipv4Addr::LOCALHOST,
        Ipv6Addr::LOCALHOST,
        |domain: Domain| Bytes::from(domain.as_str().to_lowercase()),
        8443,
        443
    );

    impl_mock_dns_resolver!(
        MockResolver2,
        Ipv4Addr::new(192, 168, 1, 1),
        Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 2),
        |domain: Domain| Bytes::from(domain.as_str().to_uppercase()),
        9443,
        444
    );

    fn binding(port: u16) -> ServiceBindingRecord {
        let mut rdata = vec![0, 1, 0, 0, 3, 0, 2];
        rdata.extend_from_slice(&port.to_be_bytes());
        ServiceBindingRecord {
            owner: crate::wire::Name::from(&Domain::example()),
            binding: ServiceBinding::parse_rdata_bytes(&Bytes::from(rdata))
                .expect("valid service binding"),
        }
    }

    #[tokio::test]
    async fn test_either_lookup_txt() {
        let resolver1 = Either::<MockResolver1, MockResolver2>::A(MockResolver1);
        let resolver2 = Either::<MockResolver1, MockResolver2>::B(MockResolver2);

        let result1 = std::pin::pin!(resolver1.lookup_txt(Domain::from_static("abc")))
            .next()
            .await
            .unwrap()
            .unwrap();
        assert_eq!(result1.iter().collect::<Vec<_>>(), [b"abc".as_slice()]);

        let result2 = std::pin::pin!(resolver2.lookup_txt(Domain::from_static("abc")))
            .next()
            .await
            .unwrap()
            .unwrap();
        assert_eq!(result2.iter().collect::<Vec<_>>(), [b"ABC".as_slice()]);
    }

    #[tokio::test]
    async fn test_either_lookup_cname() {
        let resolver = Either::<MockResolver1, MockResolver2>::A(MockResolver1);
        let target = std::pin::pin!(resolver.lookup_cname(Domain::example()))
            .next()
            .await
            .unwrap()
            .unwrap();
        assert_eq!(target.to_string(), "alias.example.com.");
    }

    #[tokio::test]
    async fn test_either_lookup_ipv4() {
        let resolver1 = Either::<MockResolver1, MockResolver2>::A(MockResolver1);
        let resolver2 = Either::<MockResolver1, MockResolver2>::B(MockResolver2);

        let ip_1 = std::pin::pin!(resolver1.lookup_ipv4(Domain::example()))
            .next()
            .await
            .unwrap()
            .unwrap();
        assert_eq!(ip_1, Ipv4Addr::LOCALHOST);

        let ip_2 = std::pin::pin!(resolver2.lookup_ipv4(Domain::example()))
            .next()
            .await
            .unwrap()
            .unwrap();
        assert_eq!(ip_2, Ipv4Addr::new(192, 168, 1, 1));
    }

    #[tokio::test]
    async fn test_either_lookup_ipv6() {
        let resolver1 = Either::<MockResolver1, MockResolver2>::A(MockResolver1);
        let resolver2 = Either::<MockResolver1, MockResolver2>::B(MockResolver2);

        let ip_1 = std::pin::pin!(resolver1.lookup_ipv6(Domain::example()))
            .next()
            .await
            .unwrap()
            .unwrap();
        assert_eq!(ip_1.ip, Ipv6Addr::LOCALHOST);

        let ip_2 = std::pin::pin!(resolver2.lookup_ipv6(Domain::example()))
            .next()
            .await
            .unwrap()
            .unwrap();
        assert_eq!(ip_2.ip, Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 2));
    }

    #[tokio::test]
    async fn test_either_lookup_service_bindings() {
        let resolver1 = Either::<MockResolver1, MockResolver2>::A(MockResolver1);
        let resolver2 = Either::<MockResolver1, MockResolver2>::B(MockResolver2);

        let svcb = std::pin::pin!(resolver1.lookup_svcb(Domain::example()))
            .next()
            .await
            .expect("one record")
            .expect("success");
        assert_eq!(svcb.binding.port(), Some(8443));

        let https = std::pin::pin!(resolver2.lookup_https(Domain::example()))
            .next()
            .await
            .expect("one record")
            .expect("success");
        assert_eq!(https.binding.port(), Some(444));
    }
}
