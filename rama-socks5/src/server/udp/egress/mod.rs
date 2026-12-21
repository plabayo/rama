use std::{fmt, io, io::ErrorKind};

use rama_core::{
    error::{BoxError, ErrorContext as _},
    extensions::Extensions,
    telemetry::tracing,
};
use rama_net::{
    address::{Host, HostWithPort, SocketAddress, ip::IntoCanonicalIpAddr as _},
    client::{ConnectRequest, ConnectorService},
    socket::SocketService,
    stream::Socket as _,
};
use rama_udp::{
    DatagramError, DatagramMetadata, DatagramSenderExt as _, DatagramSocket,
    DatagramSocketExt as _, SendDatagram, UdpPacketSocket, UdpSocket,
};
use rama_utils::macros::generate_set_and_with;

#[cfg(feature = "dns")]
use ::{
    rama_dns::client::{
        GlobalDnsResolver,
        resolver::{BoxDnsAddressResolver, DnsAddressResolver},
    },
    rama_net::mode::DnsResolveIpMode,
};

#[cfg(feature = "dns")]
use super::MaybeDnsResolver;
#[cfg(feature = "dns")]
use crate::dns::race_resolve_dual;

mod connector;
#[doc(inline)]
pub use connector::{ConnectorDatagramEgress, DatagramEgressConfig};

/// Sends the datagrams of one association to any destination and receives the replies of all
/// of them.
///
/// Pick one through a [`UdpEgressFactory`]: [`DirectUdpEgress`] or [`ConnectorUdpEgress`].
/// The underlying trait is sealed, so no other egress can be implemented.
///
/// One consumer only: the replies of every destination arrive through the same
/// [`recv`](DatagramEgressSeal::recv).
///
/// [`SendFailure::Datagram`](rama_udp::SendFailure::Datagram) and
/// [`SendFailure::TooLarge`](rama_udp::SendFailure::TooLarge) lose one datagram and keep the
/// egress usable; any other failure ends it.
pub trait DatagramEgress: DatagramEgressSeal {}

impl<E: DatagramEgressSeal> DatagramEgress for E {}

pub trait DatagramEgressSeal: Send {
    /// Send `payload` to `destination`.
    fn send(
        &mut self,
        destination: &HostWithPort,
        payload: &[u8],
    ) -> impl Future<Output = Result<(), DatagramError>> + Send;

    /// The next datagram from any destination, with the destination it came from.
    ///
    /// A coalesced receive reports several datagrams at once, so `buffer` bounds a whole
    /// group, not one datagram.
    fn recv(
        &mut self,
        buffer: &mut [u8],
    ) -> impl Future<Output = Result<ReceivedDatagram, DatagramError>> + Send;
}

/// A datagram a [`DatagramEgress`] received, with the destination it reports it under.
#[derive(Debug, Clone)]
pub struct ReceivedDatagram {
    pub destination: HostWithPort,
    pub metadata: DatagramMetadata,
}

/// Creates the [`DatagramEgress`] of one UDP association.
pub trait UdpEgressFactory: Send + Sync + 'static {
    type Egress: DatagramEgress;

    /// `extensions` are the connection-scoped facts of the association.
    ///
    /// A refusal here is answered with the reply its error maps to, as for CONNECT:
    /// [`PermissionDenied`](std::io::ErrorKind::PermissionDenied) becomes
    /// [`ConnectionNotAllowed`](crate::proto::ReplyKind::ConnectionNotAllowed). A destination
    /// refused later, when its first datagram opens it, can only lose that datagram: SOCKS5
    /// has no error per datagram.
    fn create_egress<'a>(
        &'a self,
        extensions: &'a Extensions,
    ) -> impl Future<Output = Result<Self::Egress, BoxError>> + Send + 'a;
}

/// Reaches every destination of an association from one socket, bound per association.
///
/// A destination named by a domain is resolved here, and its replies carry the resolved
/// address.
pub struct DirectUdpEgress<B> {
    binder: B,
    bind_address: SocketAddress,
    #[cfg(feature = "dns")]
    dns_resolver: MaybeDnsResolver,
}

impl<B: fmt::Debug> fmt::Debug for DirectUdpEgress<B> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DirectUdpEgress")
            .field("binder", &self.binder)
            .field("bind_address", &self.bind_address)
            .finish_non_exhaustive()
    }
}

impl<B: Clone> Clone for DirectUdpEgress<B> {
    fn clone(&self) -> Self {
        Self {
            binder: self.binder.clone(),
            bind_address: self.bind_address,
            #[cfg(feature = "dns")]
            dns_resolver: self.dns_resolver.clone(),
        }
    }
}

impl<B> DirectUdpEgress<B> {
    pub fn new(binder: B) -> Self {
        Self {
            binder,
            bind_address: SocketAddress::default_ipv4(0),
            #[cfg(feature = "dns")]
            dns_resolver: None,
        }
    }

    generate_set_and_with! {
        /// Defaults to `0.0.0.0:0`.
        pub fn bind_address(mut self, address: impl Into<SocketAddress>) -> Self {
            self.bind_address = address.into();
            self
        }
    }
}

#[cfg(feature = "dns")]
impl<B> DirectUdpEgress<B> {
    generate_set_and_with! {
        /// Resolves a destination named by a domain.
        pub fn dns_resolver(mut self, resolver: Option<BoxDnsAddressResolver>) -> Self {
            self.dns_resolver = resolver;
            self
        }
    }

    generate_set_and_with! {
        pub fn default_dns_resolver(mut self) -> Self {
            self.dns_resolver = Some(GlobalDnsResolver::new().into_box_dns_address_resolver());
            self
        }
    }

    /// Resolves a destination named by a domain.
    #[must_use]
    pub fn with_dns_address_resolver(mut self, resolver: impl DnsAddressResolver) -> Self {
        self.dns_resolver = Some(resolver.into_box_dns_address_resolver());
        self
    }

    /// Resolves a destination named by a domain.
    pub fn set_dns_address_resolver(&mut self, resolver: impl DnsAddressResolver) -> &mut Self {
        self.dns_resolver = Some(resolver.into_box_dns_address_resolver());
        self
    }
}

impl<B> UdpEgressFactory for DirectUdpEgress<B>
where
    B: SocketService<Socket = UdpSocket>,
{
    type Egress = DirectDatagramEgress;

    async fn create_egress(&self, extensions: &Extensions) -> Result<Self::Egress, BoxError> {
        let socket = self
            .binder
            .bind_socket_with_address(self.bind_address)
            .await
            .map_err(Into::into)
            .context("bind the socket of a udp association")?;
        let socket = UdpPacketSocket::from_socket(socket)
            .map_err(BoxError::from)
            .context("prepare the socket of a udp association")?;
        #[cfg(not(feature = "dns"))]
        let _ = extensions;
        Ok(DirectDatagramEgress {
            sender: socket.create_sender(),
            socket,
            #[cfg(feature = "dns")]
            dns_resolver: self.dns_resolver.clone(),
            #[cfg(feature = "dns")]
            dns_resolve_mode: extensions.get_ref().copied().unwrap_or_default(),
        })
    }
}

/// The [`DatagramEgress`] of a [`DirectUdpEgress`] association.
#[derive(Debug)]
pub struct DirectDatagramEgress {
    socket: UdpPacketSocket,
    sender: <UdpPacketSocket as DatagramSocket>::Sender,
    #[cfg(feature = "dns")]
    dns_resolver: MaybeDnsResolver,
    #[cfg(feature = "dns")]
    dns_resolve_mode: DnsResolveIpMode,
}

impl DirectDatagramEgress {
    /// The address every destination of this association sees it as.
    pub fn local_addr(&self) -> io::Result<SocketAddress> {
        self.socket.local_addr()
    }

    /// A resolved address keeps the zone its record names.
    async fn resolve(&self, destination: &HostWithPort) -> Result<SocketAddress, DatagramError> {
        if let Ok(ip) = destination.host.try_as_ip() {
            return Ok(SocketAddress::new(ip, destination.port));
        }
        self.resolve_domain_host(destination.host.clone(), destination.port)
            .await
            // A name that does not resolve is as unreachable as an address: this datagram
            // is lost, the association is not.
            .map_err(|error| DatagramError::Io(io::Error::new(ErrorKind::HostUnreachable, error)))
    }

    #[cfg(feature = "dns")]
    async fn resolve_domain_host(&self, host: Host, port: u16) -> Result<SocketAddress, BoxError> {
        let domain = host
            .try_into_domain()
            .context("host is not resolvable as a domain via SOCKS5 udp relay")?;
        let dns_resolver = self
            .dns_resolver
            .as_ref()
            .context("domain cannot be resolved: no dns resolver defined")?;

        race_resolve_dual(dns_resolver, domain, self.dns_resolve_mode)
            .await
            .context("receive resolved ip address")
            .map(|addr| addr.with_port(port))
    }

    #[cfg(not(feature = "dns"))]
    async fn resolve_domain_host(&self, host: Host, _: u16) -> Result<SocketAddress, BoxError> {
        let _ = host;
        Err(BoxError::from_static_str(
            "domain cannot be resolved: rama-socks5 dns feature is disabled",
        ))
    }
}

impl DatagramEgressSeal for DirectDatagramEgress {
    async fn send(
        &mut self,
        destination: &HostWithPort,
        payload: &[u8],
    ) -> Result<(), DatagramError> {
        let address = self.resolve(destination).await?;
        self.sender.send(SendDatagram::new(address, payload)).await
    }

    async fn recv(&mut self, buffer: &mut [u8]) -> Result<ReceivedDatagram, DatagramError> {
        let metadata = self.socket.recv(buffer).await?;
        Ok(ReceivedDatagram {
            destination: HostWithPort::from(metadata.peer.into_canonical_ip_addr()),
            metadata,
        })
    }
}

#[cfg(test)]
impl DirectDatagramEgress {
    pub(crate) fn from_socket(socket: UdpSocket) -> Result<Self, BoxError> {
        let socket = UdpPacketSocket::from_socket(socket).map_err(BoxError::from)?;
        Ok(Self {
            sender: socket.create_sender(),
            socket,
            #[cfg(feature = "dns")]
            dns_resolver: None,
            #[cfg(feature = "dns")]
            dns_resolve_mode: DnsResolveIpMode::default(),
        })
    }
}

/// Reaches each destination of an association over a connection `connector` opens for it.
///
/// A destination keeps the name the client asked for, and its replies carry that name.
#[derive(Debug, Clone)]
pub struct ConnectorUdpEgress<C> {
    connector: C,
    config: DatagramEgressConfig,
}

impl<C> ConnectorUdpEgress<C> {
    pub fn new(connector: C) -> Self {
        Self {
            connector,
            config: DatagramEgressConfig::default(),
        }
    }

    generate_set_and_with! {
        pub fn config(mut self, config: DatagramEgressConfig) -> Self {
            self.config = config;
            self
        }
    }
}

impl<C> UdpEgressFactory for ConnectorUdpEgress<C>
where
    C: ConnectorService<ConnectRequest, Connection: DatagramSocket> + Clone + Send + Sync + 'static,
{
    type Egress = ConnectorDatagramEgress<C>;

    async fn create_egress(&self, extensions: &Extensions) -> Result<Self::Egress, BoxError> {
        tracing::trace!("socks5 udp associate: egress opens a connection per destination");
        Ok(ConnectorDatagramEgress::new(
            self.connector.clone(),
            extensions.fork(),
            self.config,
        ))
    }
}

#[cfg(test)]
mod tests;
