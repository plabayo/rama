use std::{
    fmt,
    io::{self, IoSliceMut},
    net::IpAddr,
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    task::{Context, Poll, ready},
};

use rama_core::{
    Layer, Service,
    bytes::{Bytes, BytesMut},
    error::{BoxError, BoxErrorExt as _},
    extensions::{Extension, Extensions, ExtensionsRef},
    io::Io,
    telemetry::tracing,
};
use rama_net::{
    ConnectorTargetInputExt as _,
    address::{Host, HostWithPort, SocketAddress},
    client::{
        ConnectRequest, ConnectionError, ConnectionErrorKind, ConnectorService,
        EstablishedClientConnection, EstablishedProxyRoute, ProxyDialRequest, ProxyDialer,
        ProxyRoute,
    },
    stream::Socket,
    transport::TransportProtocol,
    user::ProxyCredential,
};
use rama_udp::{
    BoxedConnectedDatagrams, ConnectedDatagramSender, ConnectedDatagrams, DatagramCapabilities,
    DatagramError, DatagramMetadata, DatagramSender, DatagramSocket, DatagramTransport,
    MAX_UDP_PAYLOAD_IPV4, MAX_UDP_PAYLOAD_IPV6, SendDatagram, UdpSocket, copy_datagram_payload,
};
use rama_utils::macros::{define_inner_service_accessors, generate_set_and_with};
use tokio::io::{AsyncRead, ReadBuf};

#[cfg(feature = "dns")]
use rama_dns::client::{
    GlobalDnsResolver,
    resolver::{BoxDnsAddressResolver, DnsAddressResolver},
};

use crate::{
    Socks5Client,
    client::{Socks5ProxyError, udp::UdpSocketRelay},
    proto::udp::{datagram_header_len, decode_datagram, encode_datagram},
};

use super::resolve_handshake_target;

#[derive(Debug, Clone)]
/// Wraps a connector towards the proxy with a [`Socks5UdpAssociateProxyConnector`], dialed
/// through a [`ProxyDialer`].
pub struct Socks5UdpAssociateProxyConnectorLayer {
    bind_address: SocketAddress,
    #[cfg(feature = "dns")]
    dns_resolver: Option<BoxDnsAddressResolver>,
}

impl Default for Socks5UdpAssociateProxyConnectorLayer {
    fn default() -> Self {
        Self::new()
    }
}

impl Socks5UdpAssociateProxyConnectorLayer {
    #[must_use]
    pub fn new() -> Self {
        Self {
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
impl Socks5UdpAssociateProxyConnectorLayer {
    generate_set_and_with! {
        pub fn default_dns_resolver(mut self) -> Self {
            self.dns_resolver = Some(GlobalDnsResolver::new().into_box_dns_address_resolver());
            self
        }
    }

    #[must_use]
    pub fn with_dns_address_resolver(mut self, resolver: impl DnsAddressResolver) -> Self {
        self.dns_resolver = Some(resolver.into_box_dns_address_resolver());
        self
    }

    pub fn set_dns_address_resolver(&mut self, resolver: impl DnsAddressResolver) -> &mut Self {
        self.dns_resolver = Some(resolver.into_box_dns_address_resolver());
        self
    }
}

impl<S> Layer<S> for Socks5UdpAssociateProxyConnectorLayer {
    type Service = Socks5UdpAssociateProxyConnector<ProxyDialer<S>>;

    fn layer(&self, inner: S) -> Self::Service {
        Socks5UdpAssociateProxyConnector {
            inner: ProxyDialer::new(inner),
            bind_address: self.bind_address,
            #[cfg(feature = "dns")]
            dns_resolver: self.dns_resolver.clone(),
        }
    }

    fn into_layer(self, inner: S) -> Self::Service {
        Socks5UdpAssociateProxyConnector {
            inner: ProxyDialer::new(inner),
            bind_address: self.bind_address,
            #[cfg(feature = "dns")]
            dns_resolver: self.dns_resolver,
        }
    }
}

/// Opens a UDP association over a SOCKS5 proxy ([RFC 1928] §7).
///
/// A request without a proxied [`ProxyRoute`] fails, and so does one whose proxy does not
/// carry UDP. The inner service dials the proxy; the stream it returns carries the handshake
/// and keeps the association open for as long as the socket lives.
///
/// [RFC 1928]: https://datatracker.ietf.org/doc/html/rfc1928
#[derive(Debug, Clone, ExtensionsRef)]
pub struct Socks5UdpAssociateProxyConnector<S> {
    inner: S,
    bind_address: SocketAddress,
    #[cfg(feature = "dns")]
    dns_resolver: Option<BoxDnsAddressResolver>,
}

impl<S> Socks5UdpAssociateProxyConnector<ProxyDialer<S>> {
    pub fn new(inner: S) -> Self {
        Self::from_dialer(ProxyDialer::new(inner))
    }
}

impl<S> Socks5UdpAssociateProxyConnector<S> {
    /// See [`ProxyDialer`].
    pub fn from_dialer(dialer: S) -> Self {
        Self {
            inner: dialer,
            bind_address: SocketAddress::default_ipv4(0),
            #[cfg(feature = "dns")]
            dns_resolver: None,
        }
    }

    generate_set_and_with! {
        /// Where an association's socket binds, which is also the client address the
        /// request declares. Defaults to `0.0.0.0:0`.
        pub fn bind_address(mut self, address: impl Into<SocketAddress>) -> Self {
            self.bind_address = address.into();
            self
        }
    }

    define_inner_service_accessors!();
}

#[cfg(feature = "dns")]
impl<S> Socks5UdpAssociateProxyConnector<S> {
    generate_set_and_with! {
        /// Resolves a named destination for `socks5`, not for `socks5h`.
        pub fn default_dns_resolver(mut self) -> Self {
            self.dns_resolver = Some(GlobalDnsResolver::new().into_box_dns_address_resolver());
            self
        }
    }

    generate_set_and_with! {
        /// Resolves a named destination for `socks5`, not for `socks5h`.
        pub fn dns_resolver(mut self, resolver: Option<BoxDnsAddressResolver>) -> Self {
            self.dns_resolver = resolver;
            self
        }
    }

    /// Resolves a named destination for `socks5`, not for `socks5h`.
    #[must_use]
    pub fn with_dns_address_resolver(mut self, resolver: impl DnsAddressResolver) -> Self {
        self.dns_resolver = Some(resolver.into_box_dns_address_resolver());
        self
    }

    /// Resolves a named destination for `socks5`, not for `socks5h`.
    pub fn set_dns_address_resolver(&mut self, resolver: impl DnsAddressResolver) -> &mut Self {
        self.dns_resolver = Some(resolver.into_box_dns_address_resolver());
        self
    }
}

impl<S> Service<ConnectRequest> for Socks5UdpAssociateProxyConnector<S>
where
    S: ConnectorService<ProxyDialRequest, Connection: Io + Unpin + Sync + ExtensionsRef>,
{
    type Output =
        EstablishedClientConnection<Socks5UdpAssociateSocket<S::Connection>, ConnectRequest>;
    type Error = ConnectionError;

    async fn serve(&self, input: ConnectRequest) -> Result<Self::Output, Self::Error> {
        let proxy = match input.extensions.get_ref::<ProxyRoute>() {
            Some(ProxyRoute::Proxy(proxy)) => proxy.clone(),
            None | Some(ProxyRoute::Direct) => {
                return Err(ConnectionError::local(
                    BoxError::from_static_str(
                        "socks5 udp associate connector: no proxied route is requested",
                    ),
                    ConnectionErrorKind::InvalidInput,
                ));
            }
        };

        if !proxy.protocol.is_socks5() || !proxy.protocol.carries(TransportProtocol::Udp) {
            return Err(ConnectionError::local(
                BoxError::from_static_str(
                    "socks5 udp associate connector serves socks5 proxies carrying udp only",
                ),
                ConnectionErrorKind::InvalidInput,
            )
            .context_debug_field("protocol", proxy.protocol.clone()));
        }
        if let Some(ProxyCredential::Bearer(_)) = proxy.credential {
            return Err(ConnectionError::local(
                BoxError::from_static_str("socks5 proxy does not support bearer credentials"),
                ConnectionErrorKind::InvalidInput,
            ));
        }

        let target = input
            .connector_authority()
            .unwrap_or_else(|| input.authority.clone());

        #[cfg(feature = "dns")]
        let target = resolve_handshake_target(
            self.dns_resolver.as_ref(),
            &proxy,
            input.extensions.get_ref().copied().unwrap_or_default(),
            target,
        )
        .await;

        let header_len = datagram_header_len(target.clone());
        let max_payload = max_udp_payload(self.bind_address.ip_addr()).saturating_sub(header_len);

        let conn = self
            .inner
            .connect(ProxyDialRequest {
                proxy: proxy.clone(),
                origin: input.extensions.clone(),
            })
            .await?
            .conn;

        let mut client = Socks5Client::new();
        if let Some(ProxyCredential::Basic(basic)) = &proxy.credential {
            client.set_auth(basic.clone());
        }

        let relay = match client.handshake_udp(conn).await {
            Ok(binder) => match binder.bind_address(self.bind_address).await {
                Ok(relay) => relay,
                Err(error) => {
                    return Err(ConnectionError::from(Socks5ProxyError::Handshake(error)));
                }
            },
            Err(error) => return Err(ConnectionError::from(Socks5ProxyError::Handshake(error))),
        };

        let socket = Socks5UdpAssociateSocket::new(relay, target, max_payload)
            .map_err(|error| ConnectionError::local(error, ConnectionErrorKind::Internal))?;
        tracing::trace!(
            network.peer.address = %proxy.address.host(),
            network.peer.port = proxy.address.port(),
            target = %socket.target,
            "socks5 udp associate connector: association ready",
        );
        socket
            .extensions()
            .insert(EstablishedProxyRoute::Tunnel(proxy));
        Ok(EstablishedClientConnection {
            input,
            conn: socket,
        })
    }
}

fn capabilities(max_payload: usize) -> DatagramCapabilities {
    let mut capabilities = DatagramCapabilities::portable();
    capabilities.max_payload_ipv4 = max_payload;
    capabilities.max_payload_ipv6 = max_payload;
    capabilities.max_receive_payload = Some(max_payload);
    // Every datagram is received whole, so one too large for a caller's buffer is reported
    // rather than cut.
    capabilities.receive_truncation = true;
    capabilities
}

fn max_udp_payload(bind: IpAddr) -> usize {
    match bind {
        IpAddr::V4(_) => MAX_UDP_PAYLOAD_IPV4,
        IpAddr::V6(address) if address.to_ipv4_mapped().is_some() => MAX_UDP_PAYLOAD_IPV4,
        IpAddr::V6(_) => MAX_UDP_PAYLOAD_IPV6,
    }
}

/// The destination of a SOCKS5 UDP association, as the client asked for it: a name the
/// proxy resolves stays a name.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Extension)]
#[extension(scope(connection))]
pub struct Socks5UdpAssociateTarget(pub HostWithPort);

/// One UDP association over a SOCKS5 proxy, fixed to the destination it was opened for.
///
/// It is a connected transport and carries its [`Socks5UdpAssociateTarget`] in its
/// extensions. Only a destination the client resolved itself has a peer address to report.
/// The proxy closing the control stream ends the association with
/// [`DatagramError::Closed`].
#[derive(ExtensionsRef)]
pub struct Socks5UdpAssociateSocket<S> {
    control: S,
    socket: Arc<UdpSocket>,
    target: HostWithPort,
    peer: Option<SocketAddress>,
    local: SocketAddress,
    max_payload: usize,
    /// Whole datagrams, header included, so the kernel never cuts one.
    receive: Box<[u8]>,
    closed: Arc<AtomicBool>,
    extensions: Extensions,
}

impl<S> fmt::Debug for Socks5UdpAssociateSocket<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Socks5UdpAssociateSocket")
            .field("target", &self.target)
            .field("peer", &self.peer)
            .field("local", &self.local)
            .finish_non_exhaustive()
    }
}

impl<S> Socks5UdpAssociateSocket<S> {
    fn new(
        relay: UdpSocketRelay<S>,
        target: HostWithPort,
        max_payload: usize,
    ) -> Result<Self, BoxError> {
        let (control, socket) = relay.into_parts();
        let local = SocketAddress::from(socket.local_addr()?);
        let peer = match &target.host {
            Host::Address(ip) => Some(SocketAddress::new(*ip, target.port)),
            _ => None,
        };
        let receive = vec![0; max_payload.saturating_add(datagram_header_len(target.clone()))]
            .into_boxed_slice();
        let socket = Self {
            control,
            socket: Arc::new(socket),
            target: target.clone(),
            peer,
            local,
            max_payload,
            receive,
            closed: Arc::new(AtomicBool::new(false)),
            extensions: Extensions::new(),
        };
        socket.extensions().insert(Socks5UdpAssociateTarget(target));
        Ok(socket)
    }

    #[must_use]
    pub fn target(&self) -> &HostWithPort {
        &self.target
    }

    /// The largest payload this association carries: its socket's limit minus the header.
    #[must_use]
    pub fn max_payload(&self) -> usize {
        self.max_payload
    }
}

impl<S: Send + Sync + 'static> Socket for Socks5UdpAssociateSocket<S> {
    fn local_addr(&self) -> io::Result<SocketAddress> {
        Ok(self.local)
    }

    fn peer_addr(&self) -> io::Result<SocketAddress> {
        self.peer
            .ok_or_else(|| io::ErrorKind::AddrNotAvailable.into())
    }
}

impl<S: AsyncRead + Send + Sync + Unpin + 'static> DatagramSocket for Socks5UdpAssociateSocket<S> {
    type Sender = Socks5UdpAssociateSender;

    fn create_sender(&self) -> Self::Sender {
        Socks5UdpAssociateSender {
            socket: self.socket.clone(),
            target: self.target.clone(),
            peer: self.peer,
            max_payload: self.max_payload,
            closed: self.closed.clone(),
            buffer: BytesMut::new(),
        }
    }

    fn into_transport(self) -> DatagramTransport<Self> {
        DatagramTransport::Connected(BoxedConnectedDatagrams::new(self))
    }

    fn poll_recv(
        &mut self,
        cx: &mut Context<'_>,
        buffers: &mut [IoSliceMut<'_>],
        metadata: &mut [DatagramMetadata],
    ) -> Poll<Result<usize, DatagramError>> {
        let (Some(buffer), Some(meta)) = (buffers.first_mut(), metadata.first_mut()) else {
            return Poll::Ready(Err(DatagramError::EmptyReceiveBatch));
        };
        let peer = self.peer_addr()?;
        let local = self.local_addr()?;
        let payload = ready!(self.poll_payload(cx))?;
        let mut received = copy_datagram_payload(&payload, buffer);
        received.peer = peer;
        received.local = local;
        *meta = received;
        Poll::Ready(Ok(1))
    }

    fn capabilities(&self) -> DatagramCapabilities {
        capabilities(self.max_payload)
    }
}

impl<S: AsyncRead + Send + Sync + Unpin + 'static> ConnectedDatagrams
    for Socks5UdpAssociateSocket<S>
{
    type Sender = Socks5UdpAssociateSender;

    fn payload_sender(&self) -> Self::Sender {
        DatagramSocket::create_sender(self)
    }

    fn capabilities(&self) -> DatagramCapabilities {
        DatagramSocket::capabilities(self)
    }

    fn poll_recv(&mut self, cx: &mut Context<'_>) -> Poll<Result<Bytes, DatagramError>> {
        self.poll_payload(cx)
    }
}

impl<S: AsyncRead + Unpin> Socks5UdpAssociateSocket<S> {
    fn poll_payload(&mut self, cx: &mut Context<'_>) -> Poll<Result<Bytes, DatagramError>> {
        if let Poll::Ready(closed) = self.poll_control(cx)
            && closed
        {
            return Poll::Ready(Err(DatagramError::Closed));
        }
        let Self {
            socket,
            receive,
            target,
            ..
        } = self;
        loop {
            let mut read = ReadBuf::new(receive);
            ready!(socket.poll_recv(cx, &mut read)).map_err(DatagramError::Io)?;
            let len = read.filled().len();
            let (from, header_len) = match decode_datagram(&receive[..len]) {
                Ok(decoded) => decoded,
                Err(error) => {
                    tracing::debug!(%error, "socks5 udp associate: dropped invalid datagram");
                    continue;
                }
            };
            // A relay answers a named target with the remote's address, which this client
            // never learns.
            if matches!(target.host, Host::Address(_)) && &from != target {
                tracing::debug!(
                    %from,
                    %target,
                    "socks5 udp associate: dropped datagram, this association carries another \
                     destination",
                );
                continue;
            }
            return Poll::Ready(Ok(Bytes::copy_from_slice(&receive[header_len..len])));
        }
    }
}

impl<S: AsyncRead + Unpin> Socks5UdpAssociateSocket<S> {
    /// Reads until the stream blocks, so the proxy's waker stays registered.
    fn poll_control(&mut self, cx: &mut Context<'_>) -> Poll<bool> {
        if self.closed.load(Ordering::Acquire) {
            return Poll::Ready(true);
        }
        let mut discard = [0; 64];
        loop {
            let mut read = ReadBuf::new(&mut discard);
            match Pin::new(&mut self.control).poll_read(cx, &mut read) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Ok(())) if read.filled().is_empty() => {
                    tracing::debug!("socks5 udp associate: the proxy closed the association");
                    self.closed.store(true, Ordering::Release);
                    return Poll::Ready(true);
                }
                Poll::Ready(Ok(())) => {}
                Poll::Ready(Err(error)) => {
                    tracing::debug!(%error, "socks5 udp associate: the association's control stream failed");
                    self.closed.store(true, Ordering::Release);
                    return Poll::Ready(true);
                }
            }
        }
    }
}

/// Send handle of a [`Socks5UdpAssociateSocket`].
#[derive(Debug)]
pub struct Socks5UdpAssociateSender {
    socket: Arc<UdpSocket>,
    target: HostWithPort,
    peer: Option<SocketAddress>,
    max_payload: usize,
    closed: Arc<AtomicBool>,
    buffer: BytesMut,
}

impl DatagramSender for Socks5UdpAssociateSender {
    fn poll_send(
        &mut self,
        cx: &mut Context<'_>,
        datagram: &SendDatagram<'_>,
    ) -> Poll<Result<(), DatagramError>> {
        let Some(peer) = self.peer else {
            return Poll::Ready(Err(io::Error::from(io::ErrorKind::AddrNotAvailable).into()));
        };
        if datagram.destination() != peer {
            return Poll::Ready(Err(DatagramError::ForeignDestination(
                datagram.destination(),
            )));
        }
        if datagram.segment_size().is_some() {
            return Poll::Ready(Err(DatagramError::TooManySegments { count: 2, max: 1 }));
        }
        ConnectedDatagramSender::poll_send(self, cx, datagram.payload())
    }

    fn capabilities(&self) -> DatagramCapabilities {
        capabilities(self.max_payload)
    }
}

impl ConnectedDatagramSender for Socks5UdpAssociateSender {
    fn poll_send(
        &mut self,
        cx: &mut Context<'_>,
        payload: &[u8],
    ) -> Poll<Result<(), DatagramError>> {
        if self.closed.load(Ordering::Acquire) {
            return Poll::Ready(Err(DatagramError::Closed));
        }
        if payload.len() > self.max_payload {
            return Poll::Ready(Err(DatagramError::PayloadTooLarge {
                len: payload.len(),
                max: self.max_payload,
            }));
        }
        if let Err(error) = encode_datagram(&mut self.buffer, self.target.clone(), payload) {
            return Poll::Ready(Err(DatagramError::Io(io::Error::new(
                io::ErrorKind::InvalidInput,
                error,
            ))));
        }
        let result = ready!(self.socket.poll_send(cx, &self.buffer));
        self.buffer.clear();
        Poll::Ready(result.map(|_| ()).map_err(DatagramError::Io))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rama_core::{
        ServiceInput,
        bytes::BytesMut,
        futures::{Stream, stream},
        graceful::WeakScope,
        service::service_fn,
    };
    use rama_dns::client::resolver::DnsAddressResolver;
    use rama_net::{
        address::{Domain, Ipv6AddrWithOptZone, ProxyAddress},
        client::ConnectionErrorKind,
    };
    use rama_tcp::{client::service::TcpConnector, server::TcpListener};
    use rama_udp::{DatagramSenderExt as _, DatagramSocket, DatagramSocketExt as _};
    use std::{
        convert::Infallible,
        io,
        net::Ipv4Addr,
        sync::Arc,
        task::{Wake, Waker},
        time::Duration,
    };
    use tokio::{
        io::{AsyncReadExt as _, AsyncWriteExt as _, DuplexStream, duplex},
        task::JoinHandle,
    };

    use crate::server::{DefaultUdpRelay, Socks5Acceptor};

    #[derive(Debug, Clone)]
    struct OneNameResolver {
        name: Domain,
        address: Ipv4Addr,
    }

    impl DnsAddressResolver for OneNameResolver {
        type Error = Infallible;

        fn lookup_ipv4(
            &self,
            domain: Domain,
        ) -> impl Stream<Item = Result<Ipv4Addr, Self::Error>> + Send + '_ {
            let found = (domain == self.name).then_some(Ok(self.address));
            stream::iter(found)
        }

        fn lookup_ipv6(
            &self,
            _domain: Domain,
        ) -> impl Stream<Item = Result<Ipv6AddrWithOptZone, Self::Error>> + Send + '_ {
            stream::empty()
        }
    }

    async fn socks5_udp_server(resolver: impl DnsAddressResolver) -> SocketAddress {
        let listener = TcpListener::bind_address("127.0.0.1:0", WeakScope::detached())
            .await
            .unwrap();
        let address = SocketAddress::from(listener.local_addr().unwrap());
        let acceptor = Socks5Acceptor::new(WeakScope::detached()).with_udp_associator(
            DefaultUdpRelay::default()
                .with_bind_address(SocketAddress::local_ipv4(0))
                .with_dns_address_resolver(resolver),
        );
        tokio::spawn(async move {
            _ = listener.serve(acceptor).await;
        });
        address
    }

    fn proxy_control(mut peer: DuplexStream, relay: SocketAddress) -> JoinHandle<DuplexStream> {
        tokio::spawn(async move {
            assert_eq!(peer.read_u8().await.unwrap(), 5);
            let methods = peer.read_u8().await.unwrap();
            let mut buffer = vec![0; usize::from(methods)];
            peer.read_exact(&mut buffer).await.unwrap();
            peer.write_all(&[5, 0]).await.unwrap();

            let mut head = [0; 4];
            peer.read_exact(&mut head).await.unwrap();
            // Version 5, UDP ASSOCIATE, reserved, an IPv4 client address.
            assert_eq!(head, [5, 3, 0, 1]);
            let mut declared = [0; 6];
            peer.read_exact(&mut declared).await.unwrap();

            let mut reply = vec![5, 0, 0, 1];
            let IpAddr::V4(ip) = relay.ip_addr() else {
                panic!("the test relay binds IPv4");
            };
            reply.extend_from_slice(&ip.octets());
            reply.extend_from_slice(&relay.port().to_be_bytes());
            peer.write_all(&reply).await.unwrap();
            peer
        })
    }

    fn request(proxy: &str, target: HostWithPort) -> ConnectRequest {
        let proxy: ProxyAddress = proxy.parse().unwrap();
        let input = ConnectRequest::new(target);
        input.extensions.insert(ProxyRoute::Proxy(proxy));
        input
    }

    fn connector_over(
        io: DuplexStream,
    ) -> Socks5UdpAssociateProxyConnector<
        ProxyDialer<
            impl Service<
                ConnectRequest,
                Output = EstablishedClientConnection<ServiceInput<DuplexStream>, ConnectRequest>,
                Error = Infallible,
            >,
        >,
    > {
        let io = Arc::new(parking_lot::Mutex::new(Some(io)));
        Socks5UdpAssociateProxyConnector::new(service_fn(move |input: ConnectRequest| {
            let io = io.lock().take().unwrap();
            async move {
                Ok::<_, Infallible>(EstablishedClientConnection {
                    input,
                    conn: ServiceInput::new(io),
                })
            }
        }))
    }

    async fn associate(
        proxy: &str,
        target: HostWithPort,
    ) -> (
        Socks5UdpAssociateSocket<ServiceInput<DuplexStream>>,
        UdpSocket,
        JoinHandle<DuplexStream>,
    ) {
        let relay = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let relay_address = SocketAddress::from(relay.local_addr().unwrap());
        let (io, peer) = duplex(4096);
        let control = proxy_control(peer, relay_address);
        let established = tokio::time::timeout(
            Duration::from_secs(2),
            connector_over(io).connect(request(proxy, target)),
        )
        .await
        .expect("the association handshake timed out")
        .unwrap();
        (established.conn, relay, control)
    }

    fn ip_target(port: u16) -> HostWithPort {
        HostWithPort::from(SocketAddress::new(Ipv4Addr::LOCALHOST.into(), port))
    }

    fn named_target(port: u16) -> HostWithPort {
        HostWithPort {
            host: Host::Name(Domain::from_static("example.com")),
            port,
        }
    }

    #[tokio::test]
    async fn datagrams_carry_their_destination_in_a_socks5_header() {
        let target = ip_target(9999);
        let (mut socket, relay, _control) =
            associate("socks5://proxy.example:1080", target.clone()).await;
        assert_eq!(
            socket.peer_addr().unwrap(),
            SocketAddress::new(Ipv4Addr::LOCALHOST.into(), 9999),
        );
        assert_eq!(socket.target(), &ip_target(9999));

        socket
            .create_sender()
            .send(SendDatagram::new(socket.peer_addr().unwrap(), b"ping"))
            .await
            .unwrap();

        let mut buffer = [0; 64];
        let (len, from) = relay.recv_from(&mut buffer).await.unwrap();
        let (destination, header_len) = decode_datagram(&buffer[..len]).unwrap();
        assert_eq!(destination, target);
        assert_eq!(&buffer[header_len..len], b"ping");

        let mut reply = BytesMut::new();
        encode_datagram(&mut reply, target.clone(), b"pong").unwrap();
        relay.send_to(&reply, from).await.unwrap();

        let metadata = tokio::time::timeout(Duration::from_secs(2), socket.recv(&mut buffer))
            .await
            .expect("no reply")
            .unwrap();
        assert_eq!(&buffer[..metadata.len], b"pong");
        assert_eq!(
            metadata.peer,
            SocketAddress::new(Ipv4Addr::LOCALHOST.into(), 9999),
        );
    }

    #[tokio::test]
    async fn a_named_target_keeps_its_name_and_reports_no_peer() {
        let target = named_target(53);
        let (mut socket, relay, _control) =
            associate("socks5h://proxy.example:1080", target.clone()).await;
        assert_eq!(
            socket
                .extensions()
                .self_get_ref::<Socks5UdpAssociateTarget>(),
            Some(&Socks5UdpAssociateTarget(target.clone())),
        );
        assert_eq!(
            socket.peer_addr().unwrap_err().kind(),
            io::ErrorKind::AddrNotAvailable,
        );

        socket
            .payload_sender()
            .send_payload(b"query")
            .await
            .unwrap();
        let mut buffer = [0; 64];
        let (len, from) = relay.recv_from(&mut buffer).await.unwrap();
        let (destination, header_len) = decode_datagram(&buffer[..len]).unwrap();
        assert_eq!(destination, target, "the proxy resolves the name");
        assert_eq!(&buffer[header_len..len], b"query");

        let mut reply = BytesMut::new();
        encode_datagram(&mut reply, target, b"answer").unwrap();
        relay.send_to(&reply, from).await.unwrap();
        let payload = tokio::time::timeout(Duration::from_secs(2), socket.recv_payload())
            .await
            .expect("no reply")
            .unwrap();
        assert_eq!(&payload[..], b"answer");
    }

    #[tokio::test]
    async fn an_association_hands_its_own_transport_to_a_consumer() {
        for target in [ip_target(9999), named_target(53)] {
            let (socket, _relay, _control) =
                associate("socks5h://proxy.example:1080", target.clone()).await;
            assert!(
                matches!(socket.into_transport(), DatagramTransport::Connected(_)),
                "{target}",
            );
        }
    }

    #[tokio::test]
    async fn a_datagram_for_another_destination_is_refused() {
        let (socket, _relay, _control) =
            associate("socks5://proxy.example:1080", ip_target(9999)).await;
        let error = socket
            .create_sender()
            .send(SendDatagram::new(
                SocketAddress::new(Ipv4Addr::LOCALHOST.into(), 1),
                b"elsewhere",
            ))
            .await
            .unwrap_err();
        assert!(
            matches!(error, DatagramError::ForeignDestination(_)),
            "{error:?}"
        );
    }

    #[tokio::test]
    async fn a_reply_for_another_destination_is_dropped() {
        let target = ip_target(9999);
        let (mut socket, relay, _control) =
            associate("socks5://proxy.example:1080", target.clone()).await;
        socket
            .create_sender()
            .send(SendDatagram::new(socket.peer_addr().unwrap(), b"ping"))
            .await
            .unwrap();
        let mut buffer = [0; 64];
        let (_, from) = relay.recv_from(&mut buffer).await.unwrap();

        let mut stray = BytesMut::new();
        encode_datagram(&mut stray, ip_target(1), b"stray").unwrap();
        relay.send_to(&stray, from).await.unwrap();
        let mut wanted = BytesMut::new();
        encode_datagram(&mut wanted, target, b"pong").unwrap();
        relay.send_to(&wanted, from).await.unwrap();

        let metadata = tokio::time::timeout(Duration::from_secs(2), socket.recv(&mut buffer))
            .await
            .expect("no reply")
            .unwrap();
        assert_eq!(
            &buffer[..metadata.len],
            b"pong",
            "only the association's own destination is relayed",
        );
    }

    #[tokio::test]
    async fn the_proxy_closing_the_control_stream_closes_the_association() {
        let (mut socket, _relay, control) =
            associate("socks5://proxy.example:1080", ip_target(9999)).await;
        drop(control.await.unwrap());

        let mut buffer = [0; 64];
        let error = tokio::time::timeout(Duration::from_secs(2), socket.recv(&mut buffer))
            .await
            .expect("the closed association must be reported")
            .unwrap_err();
        assert!(matches!(error, DatagramError::Closed), "{error:?}");
        let error = socket
            .create_sender()
            .send(SendDatagram::new(socket.peer_addr().unwrap(), b"ping"))
            .await
            .unwrap_err();
        assert!(matches!(error, DatagramError::Closed), "{error:?}");
    }

    #[tokio::test]
    async fn a_named_target_accepts_the_reply_a_relay_answers_with() {
        let echo = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let echo_port = echo.local_addr().unwrap().port();
        tokio::spawn(async move {
            let mut buffer = vec![0; 2048];
            while let Ok((len, from)) = echo.recv_from(&mut buffer).await {
                _ = echo.send_to(&buffer[..len], from).await;
            }
        });

        let socks5 = socks5_udp_server(OneNameResolver {
            name: Domain::from_static("example.com"),
            address: Ipv4Addr::LOCALHOST,
        })
        .await;
        let target = named_target(echo_port);
        let established = Socks5UdpAssociateProxyConnector::new(TcpConnector::new())
            .connect(request(&format!("socks5h://{socks5}"), target.clone()))
            .await
            .unwrap();
        let mut socket = established.conn;
        assert_eq!(
            socket
                .extensions()
                .self_get_ref::<Socks5UdpAssociateTarget>(),
            Some(&Socks5UdpAssociateTarget(target)),
        );

        socket
            .payload_sender()
            .send_payload(b"by name")
            .await
            .unwrap();
        let payload = tokio::time::timeout(Duration::from_secs(2), socket.recv_payload())
            .await
            .expect("the relay's reply names the remote, not the target")
            .unwrap();
        assert_eq!(&payload[..], b"by name");
    }

    #[tokio::test]
    async fn a_control_stream_the_proxy_wrote_on_keeps_waking_its_reader() {
        struct Flag(AtomicBool);

        impl Wake for Flag {
            fn wake(self: Arc<Self>) {
                self.0.store(true, Ordering::Release);
            }
        }

        let (mut socket, _relay, control) =
            associate("socks5://proxy.example:1080", ip_target(9999)).await;
        let mut peer = control.await.unwrap();
        peer.write_all(b"not part of this protocol").await.unwrap();

        let flag = Arc::new(Flag(AtomicBool::new(false)));
        let waker = Waker::from(flag.clone());
        let mut buffer = [0; 64];
        let mut metadata = [DatagramMetadata::empty()];
        assert!(
            DatagramSocket::poll_recv(
                &mut socket,
                &mut Context::from_waker(&waker),
                &mut [IoSliceMut::new(&mut buffer)],
                &mut metadata,
            )
            .is_pending(),
            "the bytes on the control stream are not a datagram",
        );

        drop(peer);
        tokio::task::yield_now().await;
        assert!(
            flag.0.load(Ordering::Acquire),
            "the close must wake the reader on its own",
        );

        let received = DatagramSocket::poll_recv(
            &mut socket,
            &mut Context::from_waker(&waker),
            &mut [IoSliceMut::new(&mut buffer)],
            &mut metadata,
        );
        let Poll::Ready(Err(error)) = received else {
            panic!("the closed association must be reported: {received:?}");
        };
        assert!(matches!(error, DatagramError::Closed), "{error:?}");
    }

    #[tokio::test]
    async fn only_a_socks5_route_carrying_udp_is_served() {
        for proxy in [
            "socks5+tcp://proxy.example:1080",
            "http://proxy.example:8080",
        ] {
            let (io, _peer) = duplex(64);
            let error = connector_over(io)
                .connect(request(proxy, ip_target(9999)))
                .await
                .unwrap_err();
            assert_eq!(error.kind(), ConnectionErrorKind::InvalidInput, "{proxy}");
        }

        for route in [None, Some(ProxyRoute::Direct)] {
            let (io, _peer) = duplex(64);
            let input = ConnectRequest::new(ip_target(9999));
            if let Some(route) = route {
                input.extensions.insert(route);
            }
            let error = connector_over(io).connect(input).await.unwrap_err();
            assert_eq!(error.kind(), ConnectionErrorKind::InvalidInput);
        }
    }
}
