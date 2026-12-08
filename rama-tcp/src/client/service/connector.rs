use rama_core::{
    Service,
    error::{BoxError, BoxErrorExt as _},
    extensions::ExtensionsRef,
    futures::StreamExt as _,
    telemetry::tracing,
};
use std::net::SocketAddr;

use rama_net::{
    ConnectorTargetInputExt, ConnectorTransportProtocolInputExt,
    client::{
        ConnectionError, ConnectionErrorDomain, ConnectionErrorKind, ConnectorTarget,
        ConnectorTargetStream, EstablishedClientConnection, EstablishedProxyRoute, ProxyRoute,
        race_connect,
    },
    mode::ConnectIpMode,
    stream::{Socket as _, SocketInfo},
    transport::TransportProtocol,
};

use rama_utils::macros::generate_set_and_with;

use crate::{
    TcpStream,
    client::connect::{TcpStreamConnector, tcp_connect},
};

/// Default number of resolved-candidate connection attempts raced concurrently.
const DEFAULT_MAX_IN_FLIGHT_CONNECT_ATTEMPTS: usize = 3;

/// A connector which can be used to establish a TCP connection to a server.
#[derive(Debug, Clone)]
pub struct TcpConnector<StreamConnector = ()> {
    connector: StreamConnector,
    max_in_flight: usize,
}

impl TcpConnector {
    /// Create a new [`TcpConnector`], which is used to establish a connection to a server.
    ///
    /// You can use middleware around the [`TcpConnector`]
    /// or add connection pools, retry logic and more.
    #[must_use]
    pub fn new() -> Self {
        Self {
            connector: (),
            max_in_flight: DEFAULT_MAX_IN_FLIGHT_CONNECT_ATTEMPTS,
        }
    }
}

impl<StreamConnector> TcpConnector<StreamConnector> {
    generate_set_and_with! {
        /// Set the maximum number of resolved candidate connection attempts
        /// raced concurrently (default `3`, clamped to a minimum of `1`).
        ///
        /// Only takes effect when a [`ConnectorTargetStream`] is present on the
        /// input (i.e. a domain target was resolved by an upstream DNS
        /// connector), a single IP target is dialed directly.
        pub fn max_in_flight_connect_attempts(mut self, n: usize) -> Self {
            self.max_in_flight = n.max(1);
            self
        }
    }
}

impl TcpConnector<()> {
    /// Consume `self` to attach the given `Connector` (a [`TcpStreamConnector`]),
    /// used to establish the actual [`TcpStream`].
    pub fn with_connector<StreamConnector>(
        self,
        connector: StreamConnector,
    ) -> TcpConnector<StreamConnector>
where {
        TcpConnector {
            connector,
            max_in_flight: self.max_in_flight,
        }
    }
}

impl Default for TcpConnector {
    fn default() -> Self {
        Self::new()
    }
}

impl<Input, StreamConnector> Service<Input> for TcpConnector<StreamConnector>
where
    Input: ConnectorTargetInputExt + ConnectorTransportProtocolInputExt + Send + 'static,
    StreamConnector: TcpStreamConnector<Error: Into<BoxError>> + Send + 'static,
{
    type Output = EstablishedClientConnection<TcpStream, Input>;
    type Error = ConnectionError;

    async fn serve(&self, input: Input) -> Result<Self::Output, Self::Error> {
        match input.connector_transport_protocol() {
            Some(TransportProtocol::Tcp) | None => (), // a-ok :)
            Some(TransportProtocol::Udp) => {
                return Err(ConnectionError::local(
                    BoxError::from_static_str(
                        "Tcp Connector Service cannot establish a UDP transport",
                    ),
                    ConnectionErrorKind::InvalidInput,
                ));
            }
        }

        let authority = input.connector_target().ok_or_else(|| {
            ConnectionError::local(
                BoxError::from_static_str("tcp connector: connector target missing from input"),
                ConnectionErrorKind::InvalidInput,
            )
        })?;

        let (conn, addr) = if let Some(candidates) = input
            .extensions()
            .get_ref::<ConnectorTargetStream>()
            .filter(|candidates| {
                matches!(&authority, ConnectorTarget::Authority(authority) if candidates.matches_target(authority))
            })
        {
            let port = authority.port();
            // A resolver chooses addresses, never permission to dial their
            // family. Apply the same policy as the IP-literal connection path.
            let mode = input
                .extensions()
                .get_ref::<ConnectIpMode>()
                .copied()
                .unwrap_or_default();
            let stream = candidates.endpoints(input.extensions()).map(move |result| {
                result.and_then(|candidate| {
                    mode.validate_ip(candidate.ip_addr())
                        .map(|ip| {
                            if ip.is_ipv4() == candidate.is_ipv4() {
                                candidate.with_port(port).into_std()
                            } else {
                                SocketAddr::new(ip, port)
                            }
                        })
                        .map_err(|error| {
                            ConnectionError::local(error, ConnectionErrorKind::InvalidInput).into()
                        })
                })
            });
            let (addr, conn) = race_connect(stream, self.max_in_flight, |addr| async move {
                self.connector.connect(addr).await.map_err(Into::into)
            })
            .await
            .map_err(|error| {
                classify_dial_error(error).context("tcp connector: connect to resolved candidate")
            })?;
            (conn, addr)
        } else {
            tcp_connect(input.extensions(), authority, &self.connector)
                .await
                .map_err(|error| {
                    classify_dial_error(error).context("tcp connector: connect to server")
                })?
        };

        let local_address = conn
            .local_addr()
            .inspect_err(|err| {
                tracing::debug!("failed to receive local addr of established connection: {err:?}");
            })
            .ok();
        let socket_info = SocketInfo::new(local_address, addr.into());
        conn.extensions().insert(socket_info);
        if input.extensions().contains::<ProxyRoute>() {
            // TCP itself establishes no proxy protocol. A wrapping HTTP or
            // SOCKS connector replaces this only after its exchange succeeds.
            conn.extensions().insert(EstablishedProxyRoute::Direct);
        }

        Ok(EstablishedClientConnection { input, conn })
    }
}

// Preserve policy/capability failures emitted before a dial. Unclassified
// socket/resolver failures retain the connector's availability classification.
fn classify_dial_error(error: BoxError) -> ConnectionError {
    let error = ConnectionError::from(error);
    if error.domain() == ConnectionErrorDomain::Unknown {
        ConnectionError::transport(error, ConnectionErrorKind::Unavailable)
    } else {
        error
    }
}

#[cfg(test)]
mod tests {
    use std::{
        net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
        sync::Arc,
    };

    use rama_core::{
        error::BoxError,
        extensions::Extensions,
        futures::{Stream, stream},
    };
    use rama_net::{
        address::{Domain, HostWithPort, SocketAddress},
        client::{
            AddressCandidates, ConnectRequest, ConnectionErrorDomain, ConnectorTarget,
            ConnectorTargetStream, ConnectorTransportProtocol, EndpointCandidates,
        },
        transport::TransportProtocol,
    };

    use crate::client::connect::DenyTcpStreamConnector;

    use super::*;

    #[tokio::test]
    async fn connection_route_metadata_describes_the_tcp_dial() {
        for route in [
            None,
            Some(ProxyRoute::Direct),
            Some(ProxyRoute::Proxy(
                "http://unused.proxy:8080".parse().unwrap(),
            )),
        ] {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let input = ConnectRequest::new(listener.local_addr().unwrap().into());
            let route_requested = route.is_some();
            if let Some(route) = route {
                input.extensions.insert(route);
            }
            // A caller's claimed connection outcome must not be inherited by
            // the freshly dialed stream, even when no route was requested.
            input.extensions.insert(EstablishedProxyRoute::Forward(
                "http://wrong:secret@request.proxy:8080".parse().unwrap(),
            ));
            let connector = TcpConnector::new();
            let (established, _peer) =
                tokio::time::timeout(std::time::Duration::from_secs(5), async {
                    tokio::try_join!(connector.serve(input), async {
                        listener.accept().await.map_err(|error| {
                            ConnectionError::transport(error, ConnectionErrorKind::Unavailable)
                        })
                    })
                })
                .await
                .expect("TCP fixture timed out")
                .unwrap();
            assert_eq!(
                established
                    .conn
                    .extensions()
                    .get_ref::<EstablishedProxyRoute>(),
                route_requested.then_some(&EstablishedProxyRoute::Direct),
            );
            assert!(!established.conn.extensions().contains::<ProxyRoute>());
        }
    }

    #[tokio::test]
    async fn rejects_udp_transport_inputs() {
        let connector = TcpConnector::new().with_connector(DenyTcpStreamConnector::new());
        let req = ConnectRequest::new(HostWithPort::local_ipv4(80))
            .with_transport_protocol(TransportProtocol::Udp);

        let error = connector.serve(req).await.unwrap_err();
        assert_eq!(error.domain(), ConnectionErrorDomain::Local);
        assert_eq!(error.kind(), ConnectionErrorKind::InvalidInput);
    }

    #[tokio::test]
    async fn physical_tcp_override_accepts_logical_udp_input() {
        let connector = TcpConnector::new().with_connector(DenyTcpStreamConnector::new());
        let req = ConnectRequest::new(HostWithPort::local_ipv4(80))
            .with_transport_protocol(TransportProtocol::Udp);
        req.extensions
            .insert(ConnectorTransportProtocol(TransportProtocol::Tcp));

        let error = connector.serve(req).await.unwrap_err();
        assert_eq!(error.domain(), ConnectionErrorDomain::Transport);
        assert_eq!(error.kind(), ConnectionErrorKind::Unavailable);
    }

    struct OneCandidate {
        domain: Domain,
        ip_addr: IpAddr,
    }

    impl AddressCandidates for OneCandidate {
        fn domain(&self) -> &Domain {
            &self.domain
        }

        fn stream<'a>(
            &'a self,
            _: &'a Extensions,
        ) -> core::pin::Pin<Box<dyn Stream<Item = Result<IpAddr, BoxError>> + Send + 'a>> {
            Box::pin(stream::iter([Ok(self.ip_addr)]))
        }
    }

    #[tokio::test]
    async fn resolved_candidates_dial_both_links_with_native_fields() {
        struct ScopedCandidates(Domain, [SocketAddress; 2]);

        impl EndpointCandidates for ScopedCandidates {
            fn domain(&self) -> &Domain {
                &self.0
            }

            fn endpoints<'a>(
                &'a self,
                _: &'a Extensions,
                port: u16,
            ) -> core::pin::Pin<Box<dyn Stream<Item = Result<SocketAddress, BoxError>> + Send + 'a>>
            {
                Box::pin(stream::iter(self.1.map(|addr| Ok(addr.with_port(port)))))
            }
        }

        let addresses = [3, 4].map(|scope| {
            SocketAddress::from(std::net::SocketAddrV6::new(
                "fe80::1".parse().unwrap(),
                0,
                7,
                scope,
            ))
        });
        let recorded = Arc::new(rama_utils::collections::AppendOnlyVec::<SocketAddr>::new());
        let connector = TcpConnector::new().with_connector({
            let recorded = recorded.clone();
            move |addr| {
                recorded.push(addr);
                async { Err::<TcpStream, _>(std::io::Error::other("recorded")) }
            }
        });
        let target = HostWithPort::example_domain_https();
        let input = ConnectRequest::new(target.clone());
        input
            .extensions
            .insert(ConnectorTargetStream::new_endpoints(
                target,
                ScopedCandidates(Domain::example(), addresses),
            ));
        let error = Box::pin(connector.serve(input)).await.unwrap_err();
        assert_eq!(error.kind(), ConnectionErrorKind::Unavailable);
        assert_eq!(
            recorded.iter().copied().collect::<Vec<_>>(),
            addresses.map(|address| address.with_port(443).into_std())
        );
    }

    #[tokio::test]
    async fn connection_ip_mode_applies_to_custom_candidates_and_literals() {
        let v4 = IpAddr::V4(Ipv4Addr::LOCALHOST);
        let v6 = IpAddr::V6(Ipv6Addr::LOCALHOST);
        let mapped = IpAddr::V6(Ipv4Addr::LOCALHOST.to_ipv6_mapped());
        for ip in [v4, v6, mapped] {
            for mode in [
                ConnectIpMode::Dual,
                ConnectIpMode::Ipv4,
                ConnectIpMode::Ipv6,
            ] {
                for domain in [false, true] {
                    let recorded =
                        Arc::new(rama_utils::collections::AppendOnlyVec::<SocketAddr>::new());
                    let connector = TcpConnector::new().with_connector({
                        let recorded = recorded.clone();
                        move |addr| {
                            recorded.push(addr);
                            async { Err::<TcpStream, _>(std::io::Error::other("recorded")) }
                        }
                    });
                    let target = if domain {
                        HostWithPort::example_domain_https()
                    } else {
                        HostWithPort::new(ip.into(), 443)
                    };
                    let input = ConnectRequest::new(target);
                    input.extensions.insert(mode);
                    if domain {
                        input.extensions.insert(ConnectorTargetStream::new(
                            HostWithPort::example_domain_https(),
                            OneCandidate {
                                domain: Domain::example(),
                                ip_addr: ip,
                            },
                        ));
                    }
                    let error = connector.serve(input).await.unwrap_err();
                    if mode.validate_ip(ip).is_err() {
                        assert_eq!(error.domain(), ConnectionErrorDomain::Local);
                        assert_eq!(error.kind(), ConnectionErrorKind::InvalidInput);
                    }
                    let expected: Vec<_> = mode
                        .validate_ip(ip)
                        .ok()
                        .map(|ip| SocketAddr::new(ip, 443))
                        .into_iter()
                        .collect();
                    assert_eq!(
                        recorded.iter().copied().collect::<Vec<_>>(),
                        expected,
                        "mode={mode:?}, ip={ip}, domain={domain}"
                    );
                }
            }
        }
    }

    #[test]
    fn candidate_correlation_requires_the_complete_target() {
        let candidates = ConnectorTargetStream::new(
            HostWithPort::example_domain_https(),
            OneCandidate {
                domain: Domain::example(),
                ip_addr: [127, 0, 0, 1].into(),
            },
        );

        assert!(candidates.matches_target(&HostWithPort::example_domain_https()));
        assert!(!candidates.matches_target(&HostWithPort::example_domain_with_port(8443)));
        assert!(!candidates.matches_target(&HostWithPort::new(
            rama_net::address::Host::Name(Domain::from_static("other.test")),
            443,
        )));
        assert!(!candidates.matches_target(&HostWithPort::local_ipv4(443)));
    }

    #[tokio::test]
    async fn ignores_candidate_stream_for_a_different_target() {
        let proxy_addr = SocketAddr::from(([127, 0, 0, 1], 8080));
        let recorded = Arc::new(rama_utils::collections::AppendOnlyVec::<SocketAddr>::new());
        let connector = TcpConnector::new().with_connector({
            let recorded = Arc::clone(&recorded);
            move |addr| {
                recorded.push(addr);
                async { Err::<TcpStream, _>(std::io::Error::other("denied")) }
            }
        });
        let req = ConnectRequest::new(HostWithPort::example_domain_https());
        req.extensions
            .insert(ConnectorTarget::Authority(proxy_addr.into()));
        req.extensions.insert(ConnectorTargetStream::new(
            HostWithPort::example_domain_https(),
            OneCandidate {
                domain: Domain::example(),
                ip_addr: [127, 0, 0, 1].into(),
            },
        ));

        let error = connector.serve(req).await.unwrap_err();
        assert_eq!(error.domain(), ConnectionErrorDomain::Transport);
        assert_eq!(error.kind(), ConnectionErrorKind::Unavailable);
        assert_eq!(recorded.iter().copied().collect::<Vec<_>>(), [proxy_addr]);
    }

    #[tokio::test]
    async fn uses_current_target_port_for_matching_domain_candidates() {
        let origin = HostWithPort::example_domain_https();
        let candidate_ip = IpAddr::from([127, 0, 0, 1]);
        for target_port in [443, 8443] {
            let recorded = Arc::new(rama_utils::collections::AppendOnlyVec::<SocketAddr>::new());
            let connector = TcpConnector::new().with_connector({
                let recorded = Arc::clone(&recorded);
                move |addr| {
                    recorded.push(addr);
                    async { Err::<TcpStream, _>(std::io::Error::other("denied")) }
                }
            });
            let req = ConnectRequest::new(origin.clone());
            if target_port != origin.port {
                req.extensions.insert(ConnectorTarget::Authority(
                    HostWithPort::example_domain_with_port(target_port),
                ));
            }
            req.extensions.insert(ConnectorTargetStream::new(
                HostWithPort::example_domain_with_port(target_port),
                OneCandidate {
                    domain: Domain::example(),
                    ip_addr: candidate_ip,
                },
            ));

            let error = connector.serve(req).await.unwrap_err();
            assert_eq!(error.domain(), ConnectionErrorDomain::Transport);
            assert_eq!(error.kind(), ConnectionErrorKind::Unavailable);
            assert_eq!(
                recorded.iter().copied().collect::<Vec<_>>(),
                [SocketAddr::new(candidate_ip, target_port)]
            );
        }
    }

    #[tokio::test]
    async fn classifies_dial_failure_as_transport_unavailable() {
        let connector = TcpConnector::new().with_connector(DenyTcpStreamConnector::new());
        let req = ConnectRequest::new(HostWithPort::local_ipv4(80));

        let error = connector.serve(req).await.unwrap_err();
        assert_eq!(error.domain(), ConnectionErrorDomain::Transport);
        assert_eq!(error.kind(), ConnectionErrorKind::Unavailable);
    }
}
