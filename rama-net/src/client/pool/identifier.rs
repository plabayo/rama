use std::sync::Arc;

use rama_core::{
    error::{BoxError, BoxErrorExt as _},
    extensions::{Extension, ExtensionsRef},
};

use super::{ConnID, ReqToConnID, ReuseKey};
use crate::{
    AuthorityInputExt, ConnectorTransportProtocolInputExt, Protocol, ProtocolInputExt,
    address::{HostWithOptPort, ProxyAddress},
    client::{ConnectorTarget, ProxyRoute},
    transport::TransportProtocol,
};

/// An optional application partition of a connection pool's normal route identity.
///
/// Install this on connection input before pool lookup when connections created
/// without an application capability must remain separate from those carrying it.
/// The default network and HTTP identifiers include it. Custom identifiers must
/// include it as well when they serve partitioned requests.
///
/// Connection reuse policies still choose compatible connections within a
/// partition. No partition is allocated for ordinary, unpartitioned input.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Extension)]
#[extension(tags(net))]
pub struct PoolPartition(ReuseKey);

impl PoolPartition {
    /// Partition by an exact key in the application's chosen namespace.
    #[must_use]
    pub fn new(key: ReuseKey) -> Self {
        Self(key)
    }

    /// Partition by a type, without allocating a key.
    #[must_use]
    pub fn of<T: ?Sized + 'static>() -> Self {
        Self(ReuseKey::of::<T>())
    }

    pub(crate) fn key(&self) -> &ReuseKey {
        &self.0
    }

    /// Preserve this partition and add another application requirement.
    /// Adding a requirement already present is idempotent.
    #[must_use]
    pub fn and(&self, other: &Self) -> Self {
        if self.0.contains_part(&other.0) {
            self.clone()
        } else {
            Self(self.0.clone().and(other.0.clone()))
        }
    }
}

/// Basic connection-pool identifier derived from connection input.
///
/// Inputs share a pool identity only when their application protocol, logical
/// authority, selected proxy, physical connector target and physical transport
/// all match. The identity also records whether a route was requested: an
/// explicitly direct route differs from an input without a route decision,
/// preserving the presence or absence of established route metadata on reuse.
#[derive(Clone, Debug, Default)]
#[non_exhaustive]
pub struct BasicConnIdentifier;

impl BasicConnIdentifier {
    /// Create a basic connection-pool identifier.
    #[must_use]
    pub const fn new() -> Self {
        Self
    }
}

/// Connection identity produced by [`BasicConnIdentifier`].
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct BasicConnId {
    /// Optional application partition; distinct partitions never share connections.
    pub partition: Option<Arc<PoolPartition>>,
    pub protocol: Option<Protocol>,
    pub authority: HostWithOptPort,
    /// Whether the input selected a route, including an explicitly direct route.
    /// An explicit direct route and no route both have no [`Self::proxy_address`],
    /// but differ in whether established route metadata must be present.
    pub proxy_route_requested: bool,
    pub proxy_address: Option<ProxyAddress>,
    pub connector_target: Option<ConnectorTarget>,
    pub connector_transport_protocol: Option<TransportProtocol>,
}

impl ConnID for BasicConnId {
    #[cfg(feature = "opentelemetry")]
    fn attributes(&self) -> impl Iterator<Item = rama_core::telemetry::opentelemetry::KeyValue> {
        self.protocol
            .as_ref()
            .map(|protocol| {
                rama_core::telemetry::opentelemetry::KeyValue::new("protocol", protocol.to_string())
            })
            .into_iter()
            .chain([rama_core::telemetry::opentelemetry::KeyValue::new(
                "authority",
                self.authority.to_string(),
            )])
    }
}

impl<Input> ReqToConnID<Input> for BasicConnIdentifier
where
    Input:
        AuthorityInputExt + ConnectorTransportProtocolInputExt + ExtensionsRef + ProtocolInputExt,
{
    type ID = BasicConnId;

    fn id(&self, input: &Input) -> Result<Self::ID, BoxError> {
        let authority = input
            .target_authority()
            .ok_or_else(|| BoxError::from_static_str("no authority found in connection input"))?;
        let proxy_route = input.extensions().get_ref::<ProxyRoute>();

        Ok(BasicConnId {
            partition: input.extensions().get_arc::<PoolPartition>(),
            protocol: input.target_protocol().cloned(),
            authority: authority.canonicalize(),
            proxy_route_requested: proxy_route.is_some(),
            proxy_address: proxy_route
                .and_then(ProxyRoute::proxy_address)
                .cloned()
                .map(|mut proxy| {
                    proxy.address = proxy.address.canonicalize();
                    proxy
                }),
            connector_target: input
                .extensions()
                .get_ref::<ConnectorTarget>()
                .map(|target| target.clone().canonicalize()),
            connector_transport_protocol: input.connector_transport_protocol(),
        })
    }
}

#[cfg(test)]
mod tests {
    use core::convert::Infallible;
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };

    use rama_core::{Service as _, ServiceInput, extensions::Extensions, service::service_fn};

    use super::*;
    use crate::{
        TransportProtocolInputExt,
        address::{Domain, Host, HostWithPort, SocketAddress, SocketAddressV6},
        client::{
            ConnectRequest, EstablishedClientConnection, EstablishedProxyRoute,
            ProxyConnectionExtensions, ProxyRoute,
            pool::{LruDropPool, PooledConnector},
        },
    };

    #[test]
    fn portless_scoped_authorities_partition_reuse() {
        struct HttpsInput(ServiceInput<HostWithOptPort>);

        impl ExtensionsRef for HttpsInput {
            fn extensions(&self) -> &Extensions {
                self.0.extensions()
            }
        }

        impl AuthorityInputExt for HttpsInput {
            fn authority(&self) -> Option<HostWithOptPort> {
                Some(self.0.input.clone())
            }
        }

        impl ProtocolInputExt for HttpsInput {
            fn protocol(&self) -> Option<&Protocol> {
                Some(&Protocol::HTTPS)
            }
        }

        impl TransportProtocolInputExt for HttpsInput {
            fn transport_protocol(&self) -> Option<TransportProtocol> {
                Some(TransportProtocol::Tcp)
            }
        }

        let id = |address: &str| {
            let target: SocketAddress = address.parse().unwrap();
            let input = HttpsInput(ServiceInput::new(HostWithOptPort::new(Host::Address(
                target.ip_addr(),
            ))));
            input.extensions().insert(ConnectorTarget::Socket(target));
            BasicConnIdentifier::new().id(&input).unwrap()
        };
        assert_ne!(id("[fe80::1%3]:443"), id("[fe80::1%4]:443"));
    }

    #[test]
    fn canonical_identity_unifies_numeric_authorities_and_physical_targets() {
        let id = |host: Host| {
            let request = ConnectRequest::new(HostWithPort::new(host.clone(), 443));
            request
                .extensions
                .insert(ConnectorTarget::Authority(HostWithPort::new(host, 443)));
            BasicConnIdentifier::new().id(&request).unwrap()
        };
        let address = id("192.0.2.1".parse().unwrap());
        assert_eq!(address, id(Host::Name(Domain::from_static("192.0.2.1"))));
        assert_ne!(address, id(Host::Name(Domain::from_static("192.0.2.1."))));
        assert_eq!(
            id(Host::EXAMPLE_NAME),
            id(Host::from_static("EXAMPLE.com."))
        );
    }

    #[test]
    fn scoped_connector_targets_partition_reuse() {
        let ip = "fe80::1".parse().unwrap();
        let id = |flow_info, scope_id| {
            let native = SocketAddress::from(SocketAddressV6::new(ip, 443, flow_info, scope_id));
            let request = ConnectRequest::new(native.into());
            request.extensions.insert(ConnectorTarget::Socket(native));
            BasicConnIdentifier::new().id(&request).unwrap()
        };
        assert_eq!(id(7, 3), id(8, 3));
        assert_eq!(id(7, 0), id(0, 0));
        assert_ne!(id(7, 3), id(7, 4));
    }

    #[test]
    fn separates_application_protocols() {
        let authority = "icap.test:11344".parse::<HostWithPort>().unwrap();
        let plain =
            ConnectRequest::new(authority.clone()).with_application_protocol(Protocol::ICAP);
        let secure = ConnectRequest::new(authority).with_application_protocol(Protocol::ICAPS);

        assert_ne!(
            BasicConnIdentifier::new().id(&plain).unwrap(),
            BasicConnIdentifier::new().id(&secure).unwrap(),
        );
    }

    #[test]
    fn separates_logical_and_physical_targets() {
        let authority = "icap.test:11344".parse::<HostWithPort>().unwrap();
        let first = ConnectRequest::new(authority.clone());
        first.extensions.insert(ConnectorTarget::Authority(
            "127.0.0.1:11344".parse::<HostWithPort>().unwrap(),
        ));
        let second = ConnectRequest::new(authority);
        second.extensions.insert(ConnectorTarget::Authority(
            "127.0.0.1:11345".parse::<HostWithPort>().unwrap(),
        ));

        assert_ne!(
            BasicConnIdentifier::new().id(&first).unwrap(),
            BasicConnIdentifier::new().id(&second).unwrap(),
        );
    }

    #[test]
    fn separates_physical_transport_protocols() {
        use crate::client::ConnectorTransportProtocol;

        let authority = "example.com:443".parse::<HostWithPort>().unwrap();
        let tcp = ConnectRequest::new(authority.clone());
        tcp.extensions
            .insert(ConnectorTransportProtocol(TransportProtocol::Tcp));
        let udp = ConnectRequest::new(authority);
        udp.extensions
            .insert(ConnectorTransportProtocol(TransportProtocol::Udp));

        assert_ne!(
            BasicConnIdentifier::new().id(&tcp).unwrap(),
            BasicConnIdentifier::new().id(&udp).unwrap(),
        );
    }

    #[test]
    fn equivalent_physical_transports_share_an_identity() {
        use crate::client::ConnectorTransportProtocol;

        let authority = "example.com:443".parse::<HostWithPort>().unwrap();
        let logical_tcp =
            ConnectRequest::new(authority.clone()).with_transport_protocol(TransportProtocol::Tcp);
        let routed_tcp =
            ConnectRequest::new(authority).with_transport_protocol(TransportProtocol::Udp);
        routed_tcp
            .extensions
            .insert(ConnectorTransportProtocol(TransportProtocol::Tcp));

        assert_eq!(
            BasicConnIdentifier::new().id(&logical_tcp).unwrap(),
            BasicConnIdentifier::new().id(&routed_tcp).unwrap(),
        );
    }

    #[test]
    fn uses_only_selected_proxy_route() {
        let request = ConnectRequest::new(HostWithPort::example_domain_https());
        request.extensions.insert(ProxyRoute::Direct);
        assert_eq!(
            BasicConnIdentifier::new()
                .id(&request)
                .unwrap()
                .proxy_address,
            None,
        );

        let proxy_address = "http://proxy.example:8080".parse::<ProxyAddress>().unwrap();
        request
            .extensions
            .insert(ProxyRoute::Proxy(proxy_address.clone()));
        assert_eq!(
            BasicConnIdentifier::new()
                .id(&request)
                .unwrap()
                .proxy_address,
            Some(proxy_address),
        );
    }

    #[tokio::test]
    async fn pool_preserves_absent_and_explicit_direct_route_metadata() {
        for requested_first in [false, true] {
            let dials = Arc::new(AtomicUsize::new(0));
            let inner = service_fn({
                let dials = Arc::clone(&dials);
                move |input: ConnectRequest| {
                    dials.fetch_add(1, Ordering::Relaxed);
                    async move {
                        let conn = ServiceInput::new(());
                        if input.extensions.contains::<ProxyRoute>() {
                            conn.extensions.insert(EstablishedProxyRoute::Direct);
                        }
                        Ok::<_, Infallible>(EstablishedClientConnection { input, conn })
                    }
                }
            });
            let pool = LruDropPool::try_new(1, 2)
                .unwrap()
                .with_drop_connection_if_no_response(false);
            let connector = PooledConnector::new(inner, pool, BasicConnIdentifier::new());

            for route_requested in [
                requested_first,
                !requested_first,
                requested_first,
                !requested_first,
            ] {
                let request = ConnectRequest::new(HostWithPort::example_domain_https());
                if route_requested {
                    request.extensions.insert(ProxyRoute::Direct);
                }
                let established = connector.serve(request).await.unwrap();
                assert_eq!(
                    established
                        .conn
                        .extensions()
                        .get_ref::<EstablishedProxyRoute>(),
                    route_requested.then_some(&EstablishedProxyRoute::Direct),
                );
                drop(established.conn);
            }

            assert_eq!(dials.load(Ordering::Relaxed), 2);
        }
    }

    #[tokio::test]
    async fn pool_reuses_each_protocol_without_crossing_protocols() {
        let dials = Arc::new(AtomicUsize::new(0));
        let inner = service_fn({
            let dials = Arc::clone(&dials);
            move |input| {
                dials.fetch_add(1, Ordering::Relaxed);
                async move {
                    Ok::<_, Infallible>(EstablishedClientConnection {
                        input,
                        conn: ServiceInput::new(()),
                    })
                }
            }
        });
        let pool = LruDropPool::try_new(1, 2)
            .unwrap()
            .with_drop_connection_if_no_response(false);
        let connector = PooledConnector::new(inner, pool, BasicConnIdentifier::new());
        let authority = "icap.test:11344".parse::<HostWithPort>().unwrap();

        for protocol in [
            Protocol::ICAP,
            Protocol::ICAP,
            Protocol::ICAPS,
            Protocol::ICAPS,
        ] {
            let established = connector
                .serve(ConnectRequest::new(authority.clone()).with_application_protocol(protocol))
                .await
                .unwrap();
            drop(established.conn);
        }

        assert_eq!(dials.load(Ordering::Relaxed), 2);
    }

    #[test]
    fn a_hop_partition_says_nothing_about_a_direct_connection() {
        let id = |bag: Option<PoolPartition>, route: Option<ProxyRoute>| {
            let input = ConnectRequest::new(HostWithPort::example_domain_https());
            if let Some(partition) = bag {
                let settings = Extensions::new();
                settings.insert(partition);
                input.extensions.insert(ProxyConnectionExtensions(settings));
            }
            if let Some(route) = route {
                input.extensions.insert(route);
            }
            BasicConnIdentifier::new().id(&input).unwrap()
        };

        assert_eq!(
            id(Some(PoolPartition::of::<u8>()), None),
            id(None, None),
            "a hop partition is about the hop, and a direct route has none"
        );
        assert_eq!(
            id(Some(PoolPartition::of::<u8>()), Some(ProxyRoute::Direct)),
            id(None, Some(ProxyRoute::Direct)),
        );
    }
}
