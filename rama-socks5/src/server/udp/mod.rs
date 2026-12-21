use std::time::Duration;

use rama_core::{
    Service,
    error::BoxError,
    extensions::{ExtensionsRef, ExtensionsTransfer, SharedExtensionsTransfer},
    io::Io,
    layer::timeout::DefaultTimeout,
    telemetry::tracing,
};
use rama_net::{
    address::{HostWithPort, SocketAddress},
    socket::SocketService,
    stream::{DefaultExtensionsTransfer, SocketInfo},
};
use rama_udp::{MAX_UDP_PAYLOAD_IPV6, UdpSocket, bind_udp_with_address};
use rama_utils::macros::generate_set_and_with;

#[cfg(feature = "dns")]
use ::rama_dns::client::resolver::{BoxDnsAddressResolver, DnsAddressResolver};

use super::Error;
use crate::proto::{ReplyKind, server::Reply};

mod inspect;
use inspect::UdpPacketProxy;
pub use inspect::{
    AsyncUdpInspector, DirectUdpRelay, RelayDirection, RelayRequest, RelayResponse,
    SyncUdpInspector, UdpInspectAction, UdpInspector,
};

mod relay;
pub use relay::{DeclaredClientUdpAddressPolicy, UnspecifiedClientUdpAddressPolicy};

pub mod egress;
pub use egress::{
    ConnectorDatagramEgress, ConnectorUdpEgress, DatagramEgress, DatagramEgressConfig,
    DirectDatagramEgress, DirectUdpEgress, ReceivedDatagram, UdpEgressFactory,
};

#[cfg(test)]
pub(crate) mod test_egress;

#[cfg(feature = "dns")]
type MaybeDnsResolver = Option<BoxDnsAddressResolver>;

/// Types which can be used as socks5 [`Command::UdpAssociate`] drivers on the server side.
///
/// Typically used as a component part of a [`Socks5Acceptor`].
///
/// The actual underlying trait is sealed and not exposed for usage.
/// No custom associators can be implemented. You can however customise
/// the individual steps as provided and used by [`UdpRelay`].
///
/// [`Socks5Acceptor`]: crate::server::Socks5Acceptor
/// [`Command::UdpAssociate`]: crate::proto::Command::UdpAssociate
pub trait Socks5UdpAssociator<S>: Socks5UdpAssociatorSeal<S> {}

impl<S, C> Socks5UdpAssociator<S> for C where C: Socks5UdpAssociatorSeal<S> {}

pub trait Socks5UdpAssociatorSeal<S>: Send + Sync + 'static {
    fn accept_udp_associate(
        &self,
        stream: S,
        destination: HostWithPort,
    ) -> impl Future<Output = Result<(), Error>> + Send + '_
    where
        S: Io + Unpin;
}

impl<S> Socks5UdpAssociatorSeal<S> for ()
where
    S: Io + Unpin,
{
    async fn accept_udp_associate(
        &self,

        mut stream: S,
        destination: HostWithPort,
    ) -> Result<(), Error> {
        tracing::debug!(
            "socks5 server w/ destination {destination}: abort: command not supported: UDP Associate",
        );

        Reply::error_reply(ReplyKind::CommandNotSupported)
            .write_to(&mut stream)
            .await
            .map_err(|err| {
                Error::io(err)
                    .with_context("write server reply: command not supported (udp associate)")
            })?;
        Err(Error::aborted("command not supported: UDP Associate"))
    }
}

#[derive(Debug, Clone, Default)]
#[non_exhaustive]
/// [`Default`] binder [`Service`] implementation.
pub struct DefaultUdpBinder;

impl Service<SocketAddress> for DefaultUdpBinder {
    type Output = UdpSocket;
    type Error = BoxError;

    async fn serve(&self, addr: SocketAddress) -> Result<Self::Output, Self::Error> {
        let socket = bind_udp_with_address(addr).await?;
        Ok(socket)
    }
}

/// The binder a [`DefaultUdpRelay`] binds its sockets with.
pub type DefaultUdpRelayBinder = DefaultTimeout<DefaultUdpBinder>;

/// Default binder [`Service`] type.
pub type DefaultUdpRelay =
    UdpRelay<DefaultUdpRelayBinder, DirectUdpEgress<DefaultUdpRelayBinder>, DirectUdpRelay>;

/// Only "useful" public [`Socks5UdpAssociator`] implementation,
/// which actually is able to accept udp-relay requests and process them.
///
/// The [`Default`] implementation opens a new (udp) socket for accepting 1
/// incoming connection. Once received it will relay incoming packets
/// to the target udp socket and relay received packets from the latter
/// back to the socks5 server cient. Prefixing these upd packets
/// using [`UdpHeader`][crate::proto::udp::UdpHeader].
///
/// You can customise the [`UdpRelay`] fully by creating it using [`UdpRelay::new`]
/// or overwrite any of the default components using [`UdpRelay::with_binder`],
/// [`UdpRelay::with_egress`], [`UdpRelay::with_sync_inspector`] and
/// [`UdpRelay::with_async_inspector`].
///
/// An association lives as long as the TCP connection that asked for it ([RFC 1928] §7), so
/// it has no lifetime of its own. A client that disappears without closing that connection
/// is noticed by TCP keepalive on the listener.
///
/// [RFC 1928]: https://datatracker.ietf.org/doc/html/rfc1928
#[derive(Debug, Clone)]
pub struct UdpRelay<B, E, I> {
    binder: B,
    egress: E,
    inspector: I,

    bind_ingress_address: SocketAddress,
    reply_address: Option<SocketAddress>,

    ingress_buffer_size: usize,
    egress_buffer_size: usize,

    unspecified_client_udp_address_policy: UnspecifiedClientUdpAddressPolicy,
    declared_client_udp_address_policy: DeclaredClientUdpAddressPolicy,

    extensions_transfer: SharedExtensionsTransfer,
}

impl<B: Clone> UdpRelay<B, DirectUdpEgress<B>, DirectUdpRelay> {
    /// `binder` binds the client-side socket and the socket an association's destinations
    /// are reached from.
    pub fn new(binder: B) -> Self {
        Self {
            egress: DirectUdpEgress::new(binder.clone()),
            binder,
            inspector: DirectUdpRelay::default(),
            bind_ingress_address: SocketAddress::default_ipv4(0),
            reply_address: None,
            ingress_buffer_size: MAX_UDP_PAYLOAD_IPV6,
            egress_buffer_size: MAX_UDP_PAYLOAD_IPV6,
            unspecified_client_udp_address_policy: UnspecifiedClientUdpAddressPolicy::default(),
            declared_client_udp_address_policy: DeclaredClientUdpAddressPolicy::default(),
            extensions_transfer: DefaultExtensionsTransfer::new().into_shared(),
        }
    }
}

impl<B, E> UdpRelay<B, E, DirectUdpRelay> {
    /// Overwrite the [`UdpRelay`]'s [`SyncUdpInspector`] [`UdpInspector`]
    /// that can be used to inspect / modify a udp packet to be relayed synchronously.
    pub fn with_sync_inspector<T>(self, inspector: T) -> UdpRelay<B, E, SyncUdpInspector<T>> {
        UdpRelay {
            binder: self.binder,
            egress: self.egress,
            inspector: SyncUdpInspector(inspector),
            bind_ingress_address: self.bind_ingress_address,
            reply_address: self.reply_address,
            ingress_buffer_size: self.ingress_buffer_size,
            egress_buffer_size: self.egress_buffer_size,
            unspecified_client_udp_address_policy: self.unspecified_client_udp_address_policy,
            declared_client_udp_address_policy: self.declared_client_udp_address_policy,
            extensions_transfer: self.extensions_transfer,
        }
    }

    /// Overwrite the [`UdpRelay`]'s [`AsyncUdpInspector`] [`Service`]
    /// that can be used to inspect / modify a udp packet to be relayed asynchronously.
    pub fn with_async_inspector<T>(self, inspector: T) -> UdpRelay<B, E, AsyncUdpInspector<T>> {
        UdpRelay {
            binder: self.binder,
            egress: self.egress,
            inspector: AsyncUdpInspector(inspector),
            bind_ingress_address: self.bind_ingress_address,
            reply_address: self.reply_address,
            ingress_buffer_size: self.ingress_buffer_size,
            egress_buffer_size: self.egress_buffer_size,
            unspecified_client_udp_address_policy: self.unspecified_client_udp_address_policy,
            declared_client_udp_address_policy: self.declared_client_udp_address_policy,
            extensions_transfer: self.extensions_transfer,
        }
    }
}

impl<B, E, I> UdpRelay<B, E, I> {
    /// Bind the client-side socket with `binder`. The egress keeps the one it was built
    /// with, see [`Self::with_egress`].
    pub fn with_binder<T>(self, binder: T) -> UdpRelay<T, E, I> {
        UdpRelay {
            binder,
            egress: self.egress,
            inspector: self.inspector,
            bind_ingress_address: self.bind_ingress_address,
            reply_address: self.reply_address,
            ingress_buffer_size: self.ingress_buffer_size,
            egress_buffer_size: self.egress_buffer_size,
            unspecified_client_udp_address_policy: self.unspecified_client_udp_address_policy,
            declared_client_udp_address_policy: self.declared_client_udp_address_policy,
            extensions_transfer: self.extensions_transfer,
        }
    }

    /// What carries the datagrams of an association to their destinations.
    pub fn with_egress<T>(self, egress: T) -> UdpRelay<B, T, I> {
        UdpRelay {
            binder: self.binder,
            egress,
            inspector: self.inspector,
            bind_ingress_address: self.bind_ingress_address,
            reply_address: self.reply_address,
            ingress_buffer_size: self.ingress_buffer_size,
            egress_buffer_size: self.egress_buffer_size,
            unspecified_client_udp_address_policy: self.unspecified_client_udp_address_policy,
            declared_client_udp_address_policy: self.declared_client_udp_address_policy,
            extensions_transfer: self.extensions_transfer,
        }
    }

    /// Reach every destination over a connection `connector` opens for it.
    pub fn with_connector_egress<C>(self, connector: C) -> UdpRelay<B, ConnectorUdpEgress<C>, I> {
        self.with_egress(ConnectorUdpEgress::new(connector))
    }

    generate_set_and_with! {
        /// Define the [`SocketAddress`] to bind to, for the ingress direction.
        ///
        /// By default it binds the udp sockets at `0.0.0.0:0`.
        pub fn bind_ingress_address(mut self, address: impl Into<SocketAddress>) -> Self {
            self.bind_ingress_address = address.into();
            self
        }
    }

    generate_set_and_with! {
        /// Define the [`SocketAddress`] the UDP ASSOCIATE reply advertises, for a relay whose
        /// clients reach its ingress socket at another address than the one it is bound to, such
        /// as one behind address-rewriting NAT.
        ///
        /// By default the bound address is advertised. The UDP counterpart of
        /// [`Connector::with_hide_local_address`].
        ///
        /// [`Connector::with_hide_local_address`]: crate::server::Connector::with_hide_local_address
        pub fn reply_address(mut self, address: Option<SocketAddress>) -> Self {
            self.reply_address = address;
            self
        }
    }

    generate_set_and_with! {
        /// Bytes per egress read, a coalesced group included. Defaults to
        /// [`MAX_UDP_PAYLOAD_IPV6`].
        ///
        /// Datagrams larger than this buffer are dropped, never forwarded truncated.
        pub fn buffer_size_egress(mut self, n: usize) -> Self {
            self.egress_buffer_size = n;
            self
        }
    }

    generate_set_and_with! {
        /// Set the size of the buffer used to read ingress traffic. Defaults to
        /// [`MAX_UDP_PAYLOAD_IPV6`].
        ///
        /// Datagrams larger than this buffer are dropped, never forwarded truncated.
        pub fn buffer_size_ingress(mut self, n: usize) -> Self {
            self.ingress_buffer_size = n;
            self
        }
    }

    generate_set_and_with! {
        /// Set the size of the buffer used to read both ingress and egress traffic. Defaults to
        /// [`MAX_UDP_PAYLOAD_IPV6`].
        ///
        /// Datagrams larger than this buffer are dropped, never forwarded truncated.
        pub fn buffer_size(mut self, n: usize) -> Self {
            self.ingress_buffer_size = n;
            self.egress_buffer_size = n;
            self
        }
    }

    generate_set_and_with! {
        /// Set how a UDP ASSOCIATE relay handles an all-zero client UDP address.
        ///
        /// Defaults to [`UnspecifiedClientUdpAddressPolicy::PinToTcpPeerIp`].
        pub fn unspecified_client_udp_address_policy(
            mut self,
            policy: UnspecifiedClientUdpAddressPolicy,
        ) -> Self {
            self.unspecified_client_udp_address_policy = policy;
            self
        }
    }

    generate_set_and_with! {
        /// Set how a UDP ASSOCIATE relay treats a client UDP address the request declares.
        ///
        /// Defaults to [`DeclaredClientUdpAddressPolicy::RequireTcpPeerIp`].
        pub fn declared_client_udp_address_policy(
            mut self,
            policy: DeclaredClientUdpAddressPolicy,
        ) -> Self {
            self.declared_client_udp_address_policy = policy;
            self
        }
    }

    generate_set_and_with! {
        /// Set what the relayed datagrams keep from the SOCKS5 connection that
        /// asked for the association.
        ///
        /// Defaults to [`DefaultExtensionsTransfer`]. Chain transfers with
        /// [`ExtensionsTransfer::and`] to also carry your own connection-scoped
        /// extension types to the inspector.
        pub fn extensions_transfer(mut self, transfer: impl ExtensionsTransfer) -> Self {
            self.extensions_transfer = transfer.into_shared();
            self
        }
    }
}

impl<B, Bind, I> UdpRelay<B, DirectUdpEgress<Bind>, I> {
    generate_set_and_with! {
        /// Bind address of both directions. Defaults to `0.0.0.0:0`.
        pub fn bind_address(mut self, address: impl Into<SocketAddress>) -> Self {
            let address = address.into();
            self.bind_ingress_address = address;
            self.egress.set_bind_address(address);
            self
        }
    }

    generate_set_and_with! {
        /// Bind address of the egress direction. Defaults to `0.0.0.0:0`.
        pub fn bind_egress_address(mut self, address: impl Into<SocketAddress>) -> Self {
            self.egress.set_bind_address(address);
            self
        }
    }
}

#[cfg(feature = "dns")]
impl<B, Bind, I> UdpRelay<B, DirectUdpEgress<Bind>, I> {
    generate_set_and_with! {
        /// Attach the default [`DnsAddressResolver`] to this [`UdpRelay`].
        ///
        /// It will be used to best-effort resolve the domain name,
        /// in case a domain name is passed to forward to the target server.
        pub fn default_dns_resolver(mut self) -> Self {
            self.egress.set_default_dns_resolver();
            self
        }
    }

    generate_set_and_with! {
        /// Attach a [`DnsAddressResolver`] to this [`UdpRelay`].
        ///
        /// It will be used to best-effort resolve the domain name,
        /// in case a domain name is passed to forward to the target server.
        pub fn dns_resolver(mut self, resolver: Option<BoxDnsAddressResolver>) -> Self {
            self.egress.maybe_set_dns_resolver(resolver);
            self
        }
    }

    /// Attach a [`DnsAddressResolver`] to this [`UdpRelay`].
    ///
    /// It will be used to best-effort resolve the domain name,
    /// in case a domain name is passed to forward to the target server.
    #[must_use]
    pub fn with_dns_address_resolver(mut self, resolver: impl DnsAddressResolver) -> Self {
        self.egress.set_dns_address_resolver(resolver);
        self
    }

    /// Attach a [`DnsAddressResolver`] to this [`UdpRelay`].
    ///
    /// It will be used to best-effort resolve the domain name,
    /// in case a domain name is passed to forward to the target server.
    pub fn set_dns_address_resolver(&mut self, resolver: impl DnsAddressResolver) -> &mut Self {
        self.egress.set_dns_address_resolver(resolver);
        self
    }
}

impl Default for DefaultUdpRelay {
    fn default() -> Self {
        let relay = Self::new(DefaultTimeout::new(
            DefaultUdpBinder::default(),
            Duration::from_secs(30),
        ));
        #[cfg(feature = "dns")]
        let relay = relay.with_default_dns_resolver();
        relay
    }
}

impl<B, E, I, S> Socks5UdpAssociatorSeal<S> for UdpRelay<B, E, I>
where
    B: SocketService<Socket = UdpSocket>,
    E: UdpEgressFactory,
    I: UdpPacketProxy<E::Egress>,
    S: Io + Unpin + ExtensionsRef,
{
    async fn accept_udp_associate(
        &self,
        mut stream: S,
        destination: HostWithPort,
    ) -> Result<(), Error> {
        tracing::trace!(
            "socks5 server w/ destination {destination}: udp associate: try to bind incoming socket to destination {destination}",
        );

        // Datagrams travel beside the SOCKS5 connection, not inside it.
        let extensions = stream
            .extensions()
            .fork_connection(&self.extensions_transfer);

        let HostWithPort {
            host: dest_host,
            port: dest_port,
        } = destination;

        // UDP-associate bind address MUST be an IP. `try_as_ip` bridges
        // pct-encoded IPv4 inside `Uninterpreted`; anything else fails.
        let Ok(dest_addr) = dest_host.try_as_ip() else {
            tracing::debug!(
                "udp associate command does not accept non-IP host {dest_host} as bind address",
            );
            let reply_kind = ReplyKind::AddressTypeNotSupported;
            Reply::error_reply(reply_kind)
                .write_to(&mut stream)
                .await
                .map_err(|err| {
                    Error::io(err).with_context("write server reply: udp relay failed")
                })?;
            return Err(Error::aborted("udp relay failed").with_context(reply_kind));
        };
        let client_address = SocketAddress::new(dest_addr, dest_port);
        let tcp_peer = SocketInfo::ingress(stream.extensions()).map(SocketInfo::peer_addr);

        if !self.declared_client_udp_address_policy.accepts(
            client_address.ip_addr(),
            tcp_peer.map(|peer| peer.ip_addr()),
        ) {
            tracing::debug!(
                network.peer.address = %client_address.ip_addr(),
                network.peer.port = %client_address.port(),
                "udp associate: declared client address is not the tcp peer: refused by policy",
            );
            let reply_kind = ReplyKind::ConnectionNotAllowed;
            Reply::error_reply(reply_kind)
                .write_to(&mut stream)
                .await
                .map_err(|err| {
                    Error::io(err)
                        .with_context("write server reply: declared udp client address refused")
                })?;
            return Err(
                Error::aborted("declared udp client address refused").with_context(reply_kind)
            );
        }

        if client_address.ip_addr().is_unspecified()
            && self.unspecified_client_udp_address_policy
                == UnspecifiedClientUdpAddressPolicy::PinToTcpPeerIp
            && tcp_peer.is_none()
        {
            tracing::warn!(
                "socks5 udp associate: PinToTcpPeerIp cannot enforce IP filtering \
                 (no SocketInfo / TCP peer IP available); degrading to first-packet pinning",
            );
        }

        let socket_ingress = match self
            .binder
            .bind_socket_with_address(self.bind_ingress_address)
            .await
        {
            Ok(twin) => twin,
            Err(err) => {
                let err = err.into();

                tracing::debug!("udp ingress socket bind failed: {err:?}",);

                let reply_kind = ReplyKind::GeneralServerFailure;
                Reply::error_reply(reply_kind)
                    .write_to(&mut stream)
                    .await
                    .map_err(|err| {
                        Error::io(err)
                            .with_context("write server reply: udp ingress socket bind failed")
                    })?;
                return Err(Error::aborted("udp ingress socket bind failed")
                    .with_context(reply_kind)
                    .with_source(err));
            }
        };

        let socket_ingress_address = match socket_ingress.local_addr() {
            Ok(addr) => addr,
            Err(err) => {
                tracing::debug!("retrieve local addr of ingress (udp) socket failed: {err:?}");
                let reply_kind = ReplyKind::GeneralServerFailure;
                Reply::error_reply(reply_kind)
                    .write_to(&mut stream)
                    .await
                    .map_err(|err| {
                        Error::io(err)
                            .with_context("write server reply: prepare udp receive socket failed")
                    })?;
                return Err(
                    Error::aborted("prepare udp receive socket failed").with_context(reply_kind)
                );
            }
        };

        let egress = match self.egress.create_egress(&extensions).await {
            Ok(egress) => egress,
            Err(err) => {
                tracing::debug!(?err, "udp egress creation failed");

                let reply_kind = (&err).into();
                Reply::error_reply(reply_kind)
                    .write_to(&mut stream)
                    .await
                    .map_err(|err| {
                        Error::io(err).with_context("write server reply: udp egress failed")
                    })?;
                return Err(Error::aborted("udp egress failed")
                    .with_context(reply_kind)
                    .with_source(err));
            }
        };

        let reply_address = match self.reply_address {
            Some(address) => HostWithPort::from(address),
            None => HostWithPort::from(socket_ingress_address),
        };
        Reply::new(reply_address)
            .write_to(&mut stream)
            .await
            .map_err(|err| {
                Error::io(err).with_context(
                    "write server reply: udp associate: client socket and egress ready",
                )
            })?;

        let mut empty = tokio::io::empty();
        let mut drop_stream_fut = std::pin::pin!(tokio::io::copy(&mut stream, &mut empty));

        let udp_relay = self.inspector.proxy_udp_packets(
            extensions,
            client_address,
            socket_ingress,
            self.ingress_buffer_size,
            egress,
            self.egress_buffer_size,
            self.unspecified_client_udp_address_policy,
            tcp_peer,
        );

        tokio::select! {
            _ = &mut drop_stream_fut => {
                tracing::trace!(
                    network.peer.address = %client_address.ip_addr(),
                    network.peer.port = %client_address.port(),
                    "socks5 server: udp associate: tcp stream dropped from client: drop relay",
                );
            }

            Err(err) = udp_relay => {
                tracing::debug!(
                    network.peer.address = %client_address.ip_addr(),
                    network.peer.port = %client_address.port(),
                    "socks5 server: udp associate: udp relay: exit with an error",
                );
                return Err(err);
            }
        }

        tracing::trace!(
            network.peer.address = %client_address.ip_addr(),
            network.peer.port = %client_address.port(),
            "socks5 server: udp associate: udp relay: done",);
        Ok(())
    }
}

#[cfg(test)]
pub(crate) use test::MockUdpAssociator;

#[cfg(test)]
mod test;
