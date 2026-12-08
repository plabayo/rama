use rama_core::extensions::Extensions;
use std::sync::Arc;

use super::{DialedProxyConnection, ProxyLeg};
use crate::{
    address::{ConnectorTarget, ProxyAddress, ProxyProtocol},
    client::{
        ProxyRoute,
        pool::{ConnectionReuse, ConnectionReusePolicy, PoolPartition, ReuseKey},
    },
};

/// The reuse rules of a connection to a proxy, for the connection that carries
/// origin requests over it: a tunnel through it, or that connection itself for a
/// forwarding proxy. `None` if `connection` is not a connection to a proxy.
///
/// Its rules describe that connection, so a pool checks them against each
/// origin request as [`proxy_request`](super::proxy_request) turns it into a request to the proxy.
/// The pool partition of the connection to the proxy is one of them.
#[must_use]
pub fn proxy_connection_reuse(connection: &Extensions) -> Option<ConnectionReuse> {
    let marker = connection.get_ref::<DialedProxyConnection>()?;
    Some(ConnectionReuse::restriction(ProxyConnectionReuse {
        rules: connection.get_ref::<ConnectionReuse>().cloned(),
        proxy: ProxyEndpoint::of(&marker.proxy),
        hops: marker.hops.clone(),
        partition: marker.partition.clone(),
    }))
}

/// The rules a connection to a proxy was published with, the proxy it reaches, the
/// proxies it went through and the pool partition it was dialed under, checked against
/// each origin request as [`proxy_request`](super::proxy_request) turns it into a request
/// to that proxy.
#[derive(Debug)]
struct ProxyConnectionReuse {
    rules: Option<ConnectionReuse>,
    proxy: ProxyEndpoint,
    hops: Arc<[ProxyAddress]>,
    partition: Option<PoolPartition>,
}

/// The proxy a connection reaches, without its credential: a pool partition keeps
/// credentials apart where that is asked for.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct ProxyEndpoint {
    protocol: ProxyProtocol,
    address: ConnectorTarget,
}

impl ProxyEndpoint {
    fn of(proxy: &ProxyAddress) -> Self {
        Self {
            protocol: proxy.protocol.clone(),
            address: proxy.address.clone().canonicalize(),
        }
    }
}

impl ProxyConnectionReuse {
    fn leg_key(
        proxy: ProxyEndpoint,
        hops: &Arc<[ProxyAddress]>,
        partition: Option<&PoolPartition>,
    ) -> ReuseKey {
        let key = ReuseKey::of::<Self>().and(ReuseKey::new(proxy));
        let key = match partition {
            Some(partition) => key.and(partition.key().clone()),
            None => key,
        };
        if hops.is_empty() {
            key
        } else {
            key.and(ReuseKey::new(hops.clone()))
        }
    }
}

impl ConnectionReusePolicy for ProxyConnectionReuse {
    fn classifier(&self) -> ReuseKey {
        match &self.rules {
            Some(rules) => rules.classifier().clone().and(ReuseKey::of::<Self>()),
            None => ReuseKey::of::<Self>(),
        }
    }

    fn connection_key(&self) -> Option<ReuseKey> {
        let leg = Self::leg_key(self.proxy.clone(), &self.hops, self.partition.as_ref());
        match &self.rules {
            Some(rules) => Some(leg.and(rules.key()?.clone())),
            None => Some(leg),
        }
    }

    fn request_key(&self, input: &Extensions) -> Option<ReuseKey> {
        let proxy = input.get_ref::<ProxyRoute>()?.proxy_address()?;
        let leg = ProxyLeg::new(proxy, input);
        let view = leg.extensions();
        let key = Self::leg_key(
            ProxyEndpoint::of(proxy),
            &leg.hops(),
            view.get_ref::<PoolPartition>(),
        );
        match &self.rules {
            Some(rules) => Some(key.and(rules.request_key(view)?)),
            None => Some(key),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use crate::{
        address::{HostWithPort, ProxyAddress, SocketAddressV6},
        client::{
            ConnectRequest, ConnectorService as _, EstablishedClientConnection,
            ProxyConnectionExtensions, ProxyDialRequest, ProxyDialer,
            pool::{BasicConnIdentifier, LruDropPool, PooledConnector},
        },
        stream::DefaultExtensionsTransfer,
    };
    use rama_core::{Service as _, ServiceInput, extensions::ExtensionsRef, service::service_fn};
    use std::{
        convert::Infallible,
        sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
        },
    };

    fn socks_proxy() -> ProxyAddress {
        "socks5://user:secret@proxy.example:1080".parse().unwrap()
    }

    fn tunnel_over(proxy: &ProxyAddress, origin: &Extensions) -> ConnectionReuse {
        let leg = ProxyLeg::new(proxy, origin);
        let connection = Extensions::new();
        connection.insert(DialedProxyConnection {
            proxy: proxy.clone(),
            hops: leg.hops(),
            partition: leg.extensions().get_ref::<PoolPartition>().cloned(),
        });
        proxy_connection_reuse(&connection).expect("a connection to a proxy")
    }

    fn routed_with_hop_partition(
        proxy: &ProxyAddress,
        partition: Option<PoolPartition>,
    ) -> Extensions {
        let origin = Extensions::new();
        let bag = Extensions::new();
        if let Some(partition) = partition {
            bag.insert(partition);
        }
        origin.insert(ProxyConnectionExtensions(bag));
        origin.insert(ProxyRoute::Proxy(proxy.clone()));
        origin
    }

    fn routed_through(proxy: &ProxyAddress, hops: &[ProxyAddress]) -> Extensions {
        let origin = Extensions::new();
        origin.insert(ProxyRoute::Proxy(proxy.clone()));
        let mut bag: Option<Extensions> = None;
        for hop in hops.iter().rev() {
            let level = Extensions::new();
            level.insert(ProxyRoute::Proxy(hop.clone()));
            if let Some(inner) = bag.take() {
                level.insert(ProxyConnectionExtensions(inner));
            }
            bag = Some(level);
        }
        if let Some(bag) = bag {
            origin.insert(ProxyConnectionExtensions(bag));
        }
        origin
    }

    #[test]
    fn proxy_and_hop_reuse_include_the_zone() {
        let proxy = |flow_info, scope_id| {
            let mut proxy = socks_proxy();
            proxy.address = ConnectorTarget::Socket(
                SocketAddressV6::new("fe80::1".parse().unwrap(), 1080, flow_info, scope_id).into(),
            );
            proxy
        };
        let a = proxy(7, 3);
        let same = proxy(8, 3);
        let other = proxy(7, 4);
        let no_hops = routed_through(&a, &[]);
        let reuse = tunnel_over(&a, &no_hops);
        assert!(reuse.matches(&routed_through(&same, &[])));
        assert!(!reuse.matches(&routed_through(&other, &[])));

        let end = socks_proxy();
        let via = |hop| routed_through(&end, std::slice::from_ref(hop));
        let reuse = tunnel_over(&end, &via(&a));
        assert!(reuse.matches(&via(&same)));
        assert!(!reuse.matches(&via(&other)));
    }

    #[test]
    fn the_hops_before_a_proxy_scope_the_connection_identity() {
        let proxy = socks_proxy();
        let a: ProxyAddress = "socks5://hop-a.example:1080".parse().unwrap();
        let z: ProxyAddress = "socks5://hop-z.example:1080".parse().unwrap();
        let direct = routed_through(&proxy, &[]);
        let via_a = routed_through(&proxy, std::slice::from_ref(&a));
        let via_a_and_z = routed_through(&proxy, &[a, z]);

        assert!(tunnel_over(&proxy, &direct).matches(&direct));
        assert!(tunnel_over(&proxy, &via_a).matches(&via_a));
        assert!(tunnel_over(&proxy, &via_a_and_z).matches(&via_a_and_z));
        assert!(!tunnel_over(&proxy, &direct).matches(&via_a));
        assert!(!tunnel_over(&proxy, &via_a).matches(&direct));
        assert!(!tunnel_over(&proxy, &via_a).matches(&via_a_and_z));
    }

    #[test]
    fn a_hop_partition_scopes_the_connection_identity() {
        let proxy = socks_proxy();
        let origin = |partition| routed_with_hop_partition(&proxy, partition);
        let u8 = || Some(PoolPartition::of::<u8>());

        assert!(tunnel_over(&proxy, &origin(u8())).matches(&origin(u8())));
        assert!(
            !tunnel_over(&proxy, &origin(u8())).matches(&origin(Some(PoolPartition::of::<u16>())))
        );
        assert!(!tunnel_over(&proxy, &origin(u8())).matches(&origin(None)));
        assert!(tunnel_over(&proxy, &origin(None)).matches(&origin(None)));
    }

    #[tokio::test]
    async fn a_pool_dials_once_per_hop_partition() {
        #[derive(Debug, ExtensionsRef)]
        struct Tunnel {
            extensions: Extensions,
        }

        let dialer = ProxyDialer::new(service_fn(|input: ConnectRequest| async move {
            Ok::<_, Infallible>(EstablishedClientConnection {
                input,
                conn: ServiceInput::new(()),
            })
        }));
        let dials = Arc::new(AtomicUsize::new(0));
        let inner = service_fn({
            let dials = dials.clone();
            move |input: ConnectRequest| {
                dials.fetch_add(1, Ordering::Relaxed);
                let dialer = dialer.clone();
                async move {
                    let proxy = input
                        .extensions
                        .get_ref::<ProxyRoute>()
                        .and_then(ProxyRoute::proxy_address)
                        .cloned()
                        .unwrap();
                    let connection = dialer
                        .connect(ProxyDialRequest {
                            proxy,
                            origin: input.extensions.clone(),
                        })
                        .await
                        .unwrap()
                        .conn;
                    let conn = Tunnel {
                        extensions: connection
                            .extensions()
                            .fork_connection(&DefaultExtensionsTransfer::new()),
                    };
                    Ok::<_, Infallible>(EstablishedClientConnection { input, conn })
                }
            }
        });
        let pool = LruDropPool::try_new(1, 4)
            .unwrap()
            .with_drop_connection_if_no_response(false);
        let connector = PooledConnector::new(inner, pool, BasicConnIdentifier::new());

        let proxy = "http://proxy.example:8080".parse::<ProxyAddress>().unwrap();
        let request = |partition: Option<PoolPartition>| {
            let input = ConnectRequest::new(HostWithPort::example_domain_https());
            let bag = Extensions::new();
            if let Some(partition) = partition {
                bag.insert(partition);
            }
            input.extensions.insert(ProxyConnectionExtensions(bag));
            input.extensions.insert(ProxyRoute::Proxy(proxy.clone()));
            input
        };

        for (hop, expected) in [
            (Some(PoolPartition::of::<u8>()), 1),
            (Some(PoolPartition::of::<u8>()), 1),
            (Some(PoolPartition::of::<u16>()), 2),
            (Some(PoolPartition::of::<u16>()), 2),
            (None, 3),
            (None, 3),
        ] {
            drop(connector.serve(request(hop)).await.unwrap().conn);
            assert_eq!(dials.load(Ordering::Relaxed), expected);
        }
    }

    #[test]
    fn a_tunnel_serves_only_requests_to_the_proxy_it_reaches() {
        let a: ProxyAddress = "http://proxy-a.example:8080".parse().unwrap();
        let b: ProxyAddress = "http://proxy-b.example:8080".parse().unwrap();
        let routed = |proxy: &ProxyAddress| routed_with_hop_partition(proxy, None);
        let tunnel = tunnel_over(&a, &routed(&a));

        assert!(tunnel.matches(&routed(&a)));
        assert!(!tunnel.matches(&routed(&b)));
        // The same proxy spoken to with another protocol is another connection.
        assert!(!tunnel.matches(&routed(&"socks5://proxy-a.example:8080".parse().unwrap())));
        // Credentials are for a pool partition to separate, not for the proxy's identity.
        assert!(tunnel.matches(&routed(
            &"http://user:secret@proxy-a.example:8080".parse().unwrap()
        )));
    }

    #[test]
    fn a_tunnel_over_a_proxy_never_serves_a_direct_request() {
        let proxy = socks_proxy();
        let tunnel = tunnel_over(&proxy, &routed_with_hop_partition(&proxy, None));

        let direct = Extensions::new();
        direct.insert(ProxyRoute::Direct);
        assert!(!tunnel.matches(&direct));
        assert!(!tunnel.matches(&Extensions::new()));
    }
}
