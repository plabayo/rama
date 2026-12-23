use std::net::SocketAddr;

use crate::packet::resolve_destination_zone;
use rama_core::{
    error::{BoxError, ErrorContext as _, ErrorExt as _, ErrorList},
    extensions::Extensions,
    futures::StreamExt as _,
    telemetry::tracing,
};

use rama_net::{
    address::{HostWithPort, SocketAddress},
    client::{ConnectorTarget, ConnectorTargetStream, NoConnectionCandidates, UnresolvedTarget},
    mode::ConnectIpMode,
};

#[cfg(any(target_os = "android", target_os = "fuchsia", target_os = "linux"))]
use rama_net::socket::DeviceName;
use rama_net::socket::{SocketOptions, opts::Domain};

#[cfg(windows)]
use crate::sys::stop_time_exceeded_reports;

#[cfg(any(target_os = "android", target_os = "fuchsia", target_os = "linux"))]
// `SO_BINDTODEVICE` applies to IP sockets. This helper creates an IPv4 UDP
// socket because its API takes only a device name and provides no IP-family
// input from which to select IPv6.
const DEVICE_UDP_DOMAIN: Domain = Domain::IPv4;

pub use tokio::net::UdpSocket;

/// Bind a [`UdpSocket`] to the local interface and connect
/// to the given IP host and port.
///
/// The host must be an IP address. Domain-name resolution belongs in
/// `rama-dns` connector middleware.
///
/// This helper respects IP connect preferences (e.g. Ipv6 addresses won't
/// be allowed if running in Ipv4 only modes).
/// IPv4-mapped IPv6 addresses (`::ffff:a.b.c.d`) are canonicalized to the embedded
/// IPv4 address, as they identify IPv4 wire traffic.
///
/// Connecting a UDP socket configures its default remote peer and
/// restricts incoming datagrams to that peer. It does not perform a
/// handshake or guarantee reachability.
///
/// A port-unreachable reply to an earlier send fails a later send or receive,
/// as `ConnectionRefused` on Unix and `ConnectionReset` on Windows. A time-exceeded
/// reply does not: Windows reports it unless its provider can turn that off.
pub async fn bind_udp_socket_with_connect(
    address: impl Into<ConnectorTarget>,
    extensions: Option<&Extensions>,
) -> Result<UdpSocket, BoxError> {
    let address = udp_connect_target(address.into(), extensions).await?;
    let address = resolve_destination_zone(address.into(), 0)?.into_std();
    let bind_address = if address.is_ipv4() {
        SocketAddress::default_ipv4(0)
    } else {
        SocketAddress::default_ipv6(0)
    };
    let socket = bind_udp_with_address(bind_address).await?;
    socket
        .connect(address)
        .await
        .context("udp socket connect to IP address")
        .context_field("address", address)?;
    tracing::trace!("udp socket connected to IP address: {address}");
    Ok(socket)
}

/// The IP peer a UDP socket connects to: the target itself, or the first candidate a
/// [`ConnectorTargetStream`] resolved its name to that the IP connect mode allows.
///
/// A named target without candidates is refused: nothing here resolves names.
pub(crate) async fn udp_connect_target(
    target: ConnectorTarget,
    extensions: Option<&Extensions>,
) -> Result<SocketAddr, BoxError> {
    let mode = extensions
        .and_then(|extensions| extensions.get_ref().copied())
        .unwrap_or(ConnectIpMode::Dual);

    if let ConnectorTarget::Authority(authority) = &target
        && !authority.is_ip()
    {
        let (extensions, candidates) = extensions
            .and_then(|extensions| {
                let candidates = extensions.get_ref::<ConnectorTargetStream>()?;
                candidates
                    .matches_target(authority)
                    .then_some((extensions, candidates))
            })
            .ok_or_else(|| UnresolvedTarget::new(authority.clone()).into_box_error())
            .context("udp connector target host is not an IP address and was not resolved")
            .context_field("host", authority.host.clone())?;

        let mut candidates = std::pin::pin!(candidates.endpoints(extensions));
        let mut refused = ErrorList::new();
        while let Some(candidate) = candidates.next().await {
            let candidate = match candidate {
                Ok(candidate) => candidate,
                Err(error) => {
                    refused.push(error);
                    continue;
                }
            };
            match mode.validate_ip(candidate.ip_addr()) {
                Ok(ip) if ip.is_ipv4() == candidate.is_ipv4() => return Ok(candidate.into_std()),
                Ok(ip) => return Ok((ip, candidate.port()).into()),
                Err(error) => refused.push(error),
            }
        }
        return Err(refused
            .into_error()
            .unwrap_or_else(|| NoConnectionCandidates::new(authority.clone()).into_box_error())
            .context_field("host", authority.host.clone()));
    }

    let native = match &target {
        ConnectorTarget::Socket(address) => Some(*address),
        ConnectorTarget::Authority(_) => None,
    };
    let HostWithPort { host, port } = target.into_authority();
    let ip = host
        .try_as_ip()
        .context("udp connector target host is not an IP address")?;
    let ip = mode
        .validate_ip(ip)
        .context_field("host", host)
        .context_field("port", port)?;
    Ok(native.map_or_else(
        || (ip, port).into(),
        |address| address.with_ip(ip).into_std(),
    ))
}

/// Creates a new [`UdpSocket`], which will be bound to the specified address.
///
/// The returned socket is ready for accepting connections and connecting to others.
///
/// Binding with a port number of 0 will request that the OS assigns a port
/// to this listener. The port allocated can be queried via the `local_addr`
/// method.
///
/// On Windows a port-unreachable reply to an earlier send fails the next receive
/// (`ConnectionReset`), connected or not, so a socket connected later keeps that
/// signal; a time-exceeded reply does not, where the provider can turn it off.
pub async fn bind_udp_with_address<A: TryInto<SocketAddress, Error: Into<BoxError>>>(
    addr: A,
) -> Result<UdpSocket, BoxError> {
    let address = addr.try_into().into_box_error()?;
    let socket = SocketOptions {
        address: Some(address),
        ..SocketOptions::default_udp()
    }
    .try_build_socket(Domain::from(address))
    .context("bind to udp socket")
    .context_field("address", address)?;
    bind_socket_internal(socket)
}

#[cfg(any(target_os = "windows", target_family = "unix"))]
#[cfg_attr(docsrs, doc(cfg(any(target_os = "windows", target_family = "unix"))))]
/// Creates a new [`UdpSocket`], which will be bound to the specified socket.
///
/// The returned socket is ready for accepting connections and connecting to others.
/// ICMP replies are reported as for [`bind_udp_with_address`].
pub async fn bind_udp_with_socket(
    socket: rama_net::socket::core::Socket,
) -> Result<UdpSocket, BoxError> {
    bind_socket_internal(socket)
}

#[cfg(any(target_os = "android", target_os = "fuchsia", target_os = "linux"))]
#[cfg_attr(
    docsrs,
    doc(cfg(any(target_os = "android", target_os = "fuchsia", target_os = "linux")))
)]
/// Creates a new [`UdpSocket`], which will be bound to the specified (interface) device name).
///
/// This convenience helper currently creates an IPv4 UDP socket.
///
/// The returned socket is ready for accepting connections and connecting to others.
/// ICMP replies are reported as for [`bind_udp_with_address`].
pub async fn bind_udp_with_device<
    N: TryInto<DeviceName, Error: Into<BoxError>> + Send + 'static,
>(
    name: N,
) -> Result<UdpSocket, BoxError> {
    let name = name.try_into().map_err(Into::<BoxError>::into)?;
    let socket = SocketOptions {
        device: Some(name),
        ..SocketOptions::default_udp()
    }
    .try_build_socket(DEVICE_UDP_DOMAIN)
    .context("create udp ipv4 socket attached to device")?;
    bind_socket_internal(socket)
}

fn bind_socket_internal(socket: rama_net::socket::core::Socket) -> Result<UdpSocket, BoxError> {
    let socket = std::net::UdpSocket::from(socket);
    socket
        .set_nonblocking(true)
        .context("set socket as non-blocking")?;
    #[cfg(windows)]
    stop_time_exceeded_reports(&socket);
    Ok(UdpSocket::from_std(socket)?)
}

#[cfg(test)]
mod tests {
    use std::{error::Error, fmt, future::ready, net::IpAddr};

    use rama_core::{error::CauseExt as _, futures::stream};
    use rama_net::{address::Domain, client::EndpointCandidates};

    use super::*;

    #[tokio::test]
    async fn bind_udp_socket_with_connect_canonicalizes_v4_mapped_ipv6_target() {
        let anchor = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let port = anchor.local_addr().unwrap().port();

        // `::ffff:127.0.0.1` identifies IPv4 wire traffic (dual-stack
        // socket form, e.g. WFP redirect targets on Windows): an IPv4
        // socket must be bound and connected to the embedded IPv4
        // address, instead of attempting it as IPv6.
        let target: IpAddr = "::ffff:127.0.0.1".parse().unwrap();
        let socket = bind_udp_socket_with_connect((target, port), None)
            .await
            .unwrap();

        assert_eq!(
            socket.peer_addr().unwrap(),
            SocketAddr::from(([127, 0, 0, 1], port))
        );
        assert!(socket.local_addr().unwrap().is_ipv4());
    }

    #[tokio::test]
    async fn bind_udp_socket_with_connect_plain_ipv4_target() {
        let anchor = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let port = anchor.local_addr().unwrap().port();

        let target: IpAddr = "127.0.0.1".parse().unwrap();
        let socket = bind_udp_socket_with_connect((target, port), None)
            .await
            .unwrap();

        assert_eq!(
            socket.peer_addr().unwrap(),
            SocketAddr::from(([127, 0, 0, 1], port))
        );
    }

    struct FixedEndpoint {
        domain: Domain,
        address: SocketAddress,
    }

    impl EndpointCandidates for FixedEndpoint {
        fn domain(&self) -> &Domain {
            &self.domain
        }

        fn endpoints<'a>(
            &'a self,
            _: &'a Extensions,
            _: u16,
        ) -> stream::BoxStream<'a, Result<SocketAddress, BoxError>> {
            stream::once(ready(Ok(self.address))).boxed()
        }
    }

    #[tokio::test]
    async fn the_zone_of_the_chosen_candidate_reaches_the_connect() {
        let zoned: SocketAddress = "[fe80::1%3]:443".parse().unwrap();
        let domain = Domain::from_static("example.com");
        let target = HostWithPort::new(domain.clone().into(), zoned.port());
        let extensions = Extensions::new();
        extensions.insert(ConnectorTargetStream::new_endpoints(
            target.clone(),
            FixedEndpoint {
                domain,
                address: zoned,
            },
        ));

        let address = udp_connect_target(ConnectorTarget::Authority(target), Some(&extensions))
            .await
            .unwrap();

        assert!(
            SocketAddress::from_std(address).eq_exact(&zoned),
            "{address:?}"
        );
    }

    #[tokio::test]
    async fn a_link_local_target_without_zone_is_left_to_the_connector() {
        let unzoned: SocketAddress = "[fe80::1]:443".parse().unwrap();

        let address = udp_connect_target(ConnectorTarget::Socket(unzoned), None)
            .await
            .unwrap();

        assert!(
            SocketAddress::from_std(address).eq_exact(&unzoned),
            "the connector fills the zone from its interface: {address:?}"
        );
    }

    #[tokio::test]
    async fn a_link_local_candidate_without_zone_is_left_to_the_connector() {
        let unzoned: SocketAddress = "[fe80::1]:443".parse().unwrap();
        let domain = Domain::from_static("example.com");
        let target = HostWithPort::new(domain.clone().into(), unzoned.port());
        let extensions = Extensions::new();
        extensions.insert(ConnectorTargetStream::new_endpoints(
            target.clone(),
            FixedEndpoint {
                domain,
                address: unzoned,
            },
        ));

        let address = udp_connect_target(ConnectorTarget::Authority(target), Some(&extensions))
            .await
            .unwrap();

        assert!(
            SocketAddress::from_std(address).eq_exact(&unzoned),
            "the connector fills the zone from its interface: {address:?}"
        );
    }

    struct FixedEndpoints {
        domain: Domain,
        addresses: Vec<SocketAddress>,
    }

    impl EndpointCandidates for FixedEndpoints {
        fn domain(&self) -> &Domain {
            &self.domain
        }

        fn endpoints<'a>(
            &'a self,
            _: &'a Extensions,
            _: u16,
        ) -> stream::BoxStream<'a, Result<SocketAddress, BoxError>> {
            stream::iter(self.addresses.clone().into_iter().map(Ok)).boxed()
        }
    }

    fn resolved(addresses: &[&str]) -> (HostWithPort, Extensions) {
        let domain = Domain::from_static("example.com");
        let target = HostWithPort::new(domain.clone().into(), 443);
        let extensions = Extensions::new();
        extensions.insert(ConnectorTargetStream::new_endpoints(
            target.clone(),
            FixedEndpoints {
                domain,
                addresses: addresses
                    .iter()
                    .map(|address| address.parse().unwrap())
                    .collect(),
            },
        ));
        (target, extensions)
    }

    #[tokio::test]
    async fn the_connect_ip_mode_skips_a_candidate_of_another_family() {
        let (target, extensions) = resolved(&["[2001:db8::1]:443", "192.0.2.7:443"]);
        extensions.insert(ConnectIpMode::Ipv4);

        let address = udp_connect_target(ConnectorTarget::Authority(target), Some(&extensions))
            .await
            .unwrap();

        assert_eq!(address, SocketAddr::from(([192, 0, 2, 7], 443)));
    }

    #[tokio::test]
    async fn a_target_that_resolved_to_nothing_has_no_candidates() {
        let (target, extensions) = resolved(&[]);

        let error = udp_connect_target(ConnectorTarget::Authority(target), Some(&extensions))
            .await
            .unwrap_err();

        assert!(error.has_cause::<NoConnectionCandidates>(), "{error:#}");
    }

    #[tokio::test]
    async fn candidates_of_another_target_leave_a_name_unresolved() {
        let (_, extensions) = resolved(&["192.0.2.7:443"]);
        let other = HostWithPort::new(Domain::from_static("other.example").into(), 443);

        let error =
            udp_connect_target(ConnectorTarget::Authority(other.clone()), Some(&extensions))
                .await
                .unwrap_err();

        assert!(!error.has_cause::<NoConnectionCandidates>(), "{error:#}");
        assert_eq!(
            error
                .find_cause::<UnresolvedTarget>()
                .map(UnresolvedTarget::target),
            Some(&other),
            "{error:#}",
        );
    }

    #[tokio::test]
    async fn a_name_without_candidates_is_unresolved() {
        let target = HostWithPort::new(Domain::from_static("example.com").into(), 443);

        let error = udp_connect_target(ConnectorTarget::Authority(target.clone()), None)
            .await
            .unwrap_err();

        assert_eq!(
            error
                .find_cause::<UnresolvedTarget>()
                .map(UnresolvedTarget::target),
            Some(&target),
            "{error:#}",
        );
    }

    #[derive(Debug)]
    struct FirstFailure;

    impl fmt::Display for FirstFailure {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("first failure")
        }
    }

    impl Error for FirstFailure {}

    #[derive(Debug)]
    struct SecondFailure;

    impl fmt::Display for SecondFailure {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("second failure")
        }
    }

    impl Error for SecondFailure {}

    struct FailingEndpoints {
        domain: Domain,
    }

    impl EndpointCandidates for FailingEndpoints {
        fn domain(&self) -> &Domain {
            &self.domain
        }

        fn endpoints<'a>(
            &'a self,
            _: &'a Extensions,
            _: u16,
        ) -> stream::BoxStream<'a, Result<SocketAddress, BoxError>> {
            stream::iter([
                Err(FirstFailure.into_box_error()),
                Err(SecondFailure.into_box_error()),
            ])
            .boxed()
        }
    }

    #[tokio::test]
    async fn every_failed_candidate_stays_in_the_error() {
        let domain = Domain::from_static("example.com");
        let target = HostWithPort::new(domain.clone().into(), 443);
        let extensions = Extensions::new();
        extensions.insert(ConnectorTargetStream::new_endpoints(
            target.clone(),
            FailingEndpoints { domain },
        ));

        let error = udp_connect_target(ConnectorTarget::Authority(target), Some(&extensions))
            .await
            .unwrap_err();

        assert!(error.has_cause::<FirstFailure>(), "{error:#}");
        assert!(error.has_cause::<SecondFailure>(), "{error:#}");
    }
}
