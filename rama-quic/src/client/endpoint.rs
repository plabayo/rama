use std::{collections::VecDeque, fmt, io, net::SocketAddr, sync::Arc};

use rama_core::{
    Service,
    error::{BoxError, BoxErrorExt as _},
    extensions::{Extensions, ExtensionsRef},
    graceful::WeakScope,
    telemetry::tracing,
};
use rama_net::{
    address::SocketAddress,
    client::{
        ConnectRequest, ConnectionError, ConnectionErrorKind, ConnectorService,
        EstablishedClientConnection,
    },
};
use rama_quic_proto::profile::QuicProfile;
use rama_udp::{DatagramError, DatagramSocket};
use tokio::sync::{Mutex, OwnedSemaphorePermit, Semaphore};

use crate::{
    Endpoint, EndpointBuilder, EndpointConfig, SocketCapacityError, client::HandshakePreparation,
    driver::Socket,
};

pub(super) const MAX_CACHED_PROFILE_ENDPOINTS: usize = 8;

/// A QUIC endpoint to open one client connection from, as an endpoint connector hands it out
/// to a [`QuicConnector`](super::QuicConnector).
///
/// [`ready`](Self::ready) turns it into the endpoint for the final transport profile of a
/// request: an endpoint on a datagram socket is built then, and a managed endpoint is
/// replaced when that profile needs other endpoint-wide settings. Before that it holds the
/// facts of the path below the endpoint: its [`peer`](Self::peer), its
/// [`local_addr`](Self::local_addr) and its extensions, such as the
/// [`EstablishedProxyRoute`](rama_net::client::EstablishedProxyRoute) of a proxy tunnel.
#[derive(ExtensionsRef)]
pub struct ClientEndpoint {
    source: EndpointSource,
    pub(super) peer: Option<crate::proto::Peer>,
    extensions: Extensions,
    // An endpoint that serves one connection at a time is held for one attempt.
    _exclusive: Option<OwnedSemaphorePermit>,
}

#[derive(Debug)]
enum EndpointSource {
    // Used as is, whatever the transport profile.
    Fixed(Endpoint),
    // Selected for the endpoint-wide settings of a transport profile.
    Managed {
        endpoint: Endpoint,
        owner: ManagedSource,
        key: Option<EndpointProfileKey>,
    },
    // The mutex only makes the socket shareable; it is taken out whole to build the endpoint.
    Socket {
        socket: parking_lot::Mutex<Socket>,
        scope: WeakScope,
    },
}

impl fmt::Debug for ClientEndpoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ClientEndpoint")
            .field("source", &self.source)
            .field("peer", &self.peer)
            .finish_non_exhaustive()
    }
}

impl ClientEndpoint {
    /// An endpoint that can reach any remote, used whatever the transport profile.
    #[must_use]
    pub fn new(endpoint: Endpoint) -> Self {
        Self::from_source(EndpointSource::Fixed(endpoint))
    }

    /// An endpoint from `source`, with no path facts yet.
    fn from_source(source: EndpointSource) -> Self {
        Self {
            source,
            peer: None,
            extensions: Extensions::new(),
            _exclusive: None,
        }
    }

    /// An endpoint whose socket reaches `peer` only, such as a connected socket or a
    /// network tunnel. An established addressless association retains its transport route.
    #[must_use]
    pub fn with_peer(mut self, peer: SocketAddr) -> Self {
        // An established association already selects its peer on the transport.
        if self.peer != Some(crate::proto::Peer::Connected) {
            self.peer = Some(peer.into());
        }
        self
    }

    /// The only remote this endpoint reaches, when its socket is fixed to one.
    #[must_use]
    pub fn peer(&self) -> Option<SocketAddr> {
        self.peer.and_then(crate::proto::Peer::address)
    }

    /// The local address of the endpoint's socket.
    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        match &self.source {
            EndpointSource::Fixed(endpoint) | EndpointSource::Managed { endpoint, .. } => {
                endpoint.local_addr()
            }
            EndpointSource::Socket { socket, .. } => socket.lock().local_addr().ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::AddrNotAvailable,
                    "datagram transport has no local address",
                )
            }),
        }
    }

    /// The endpoint the connection of `input` is opened from, fitting its final transport
    /// profile.
    pub async fn ready(
        self,
        input: &ConnectRequest,
    ) -> Result<ReadyClientEndpoint, ConnectionError> {
        let Self {
            source,
            peer,
            extensions,
            _exclusive: exclusive,
        } = self;
        let endpoint = match source {
            EndpointSource::Fixed(endpoint) => endpoint,
            EndpointSource::Managed {
                endpoint,
                owner,
                key,
            } => {
                let profile = input.extensions().get_arc::<QuicProfile>();
                if profile.as_deref().map(EndpointProfileKey::of) == key {
                    endpoint
                } else {
                    owner
                        .select(profile.as_deref())
                        .await
                        .map_err(binding_error)?
                }
            }
            EndpointSource::Socket { socket, scope } => {
                let profile = input.extensions().get_arc::<QuicProfile>();
                build_on_socket(socket.into_inner(), scope, profile.as_deref())?
            }
        };
        Ok(ReadyClientEndpoint {
            endpoint,
            peer,
            extensions,
            _exclusive: exclusive,
        })
    }
}

/// The endpoint a [`ClientEndpoint`] became for the final transport profile of one request,
/// to open that request's connection from.
#[derive(ExtensionsRef)]
pub struct ReadyClientEndpoint {
    pub(super) endpoint: Endpoint,
    pub(super) peer: Option<crate::proto::Peer>,
    extensions: Extensions,
    // An endpoint that serves one connection at a time is held for one attempt.
    _exclusive: Option<OwnedSemaphorePermit>,
}

impl fmt::Debug for ReadyClientEndpoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ReadyClientEndpoint")
            .field("endpoint", &self.endpoint)
            .field("peer", &self.peer)
            .finish_non_exhaustive()
    }
}

impl ReadyClientEndpoint {
    /// The underlying endpoint when the connector supplied an addressed network transport.
    /// A network endpoint remains available here after shutdown.
    #[must_use]
    pub fn network_endpoint(&self) -> Option<&Endpoint> {
        (self.peer != Some(crate::proto::Peer::Connected)).then_some(&self.endpoint)
    }

    /// The only remote this endpoint reaches, when its socket is fixed to one.
    #[must_use]
    pub fn peer(&self) -> Option<SocketAddr> {
        self.peer.and_then(crate::proto::Peer::address)
    }
}

/// Hands out one shared QUIC endpoint for every client connection, as a connection pool hands
/// out connections: all connections multiplex over one UDP socket.
///
/// A managed endpoint is bound on first use (dual-stack, falling back to IPv4) and rebound if
/// its driver was lost with its runtime. A [`QuicProfile`] on the request selects an endpoint
/// for its endpoint-wide properties (connection-ID length, QUIC-bit greasing, receive size);
/// at most eight such endpoints are cached. [`ClientEndpoint::ready`] selects again when the
/// final profile needs other endpoint-wide properties. Zero-length local connection IDs get a
/// fresh endpoint per connection. A supplied endpoint is used as is and never replaced; with
/// zero-length connection IDs it serves one connection attempt at a time.
#[derive(Debug, Clone)]
pub struct SharedQuicEndpoint {
    source: Arc<Source>,
    scope: WeakScope,
}

#[derive(Debug)]
enum Source {
    Supplied {
        endpoint: Endpoint,
        exclusive: Arc<Semaphore>,
    },
    Managed(Arc<Mutex<ManagedEndpoints>>),
}

#[derive(Debug, Default)]
struct ManagedEndpoints {
    default: Option<Endpoint>,
    profiles: VecDeque<(EndpointProfileKey, Endpoint)>,
}

// The managed endpoints of a shared endpoint, which a handed out endpoint selects from again.
#[derive(Debug, Clone)]
struct ManagedSource {
    endpoints: Arc<Mutex<ManagedEndpoints>>,
    scope: WeakScope,
}

// Only endpoint-wide wire properties determine socket compatibility. Packet
// layouts and parameter permutations remain per-connection client configuration.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct EndpointProfileKey {
    cid_len: u8,
    grease_quic_bit: bool,
    max_udp_payload_size: u64,
}

impl EndpointProfileKey {
    fn of(profile: &QuicProfile) -> Self {
        Self {
            cid_len: profile.connection_ids().local_len(),
            grease_quic_bit: profile.greases_quic_bit(),
            max_udp_payload_size: profile.limits().max_udp_payload_size,
        }
    }
}

impl SharedQuicEndpoint {
    /// Bind and manage the endpoints on first use; their drivers run in `scope`.
    #[must_use]
    pub fn managed(scope: impl Into<WeakScope>) -> Self {
        let scope = scope.into();
        Self {
            source: Arc::new(Source::Managed(Arc::default())),
            scope,
        }
    }

    /// Share an application-managed endpoint.
    #[must_use]
    pub fn supplied(endpoint: Endpoint, scope: impl Into<WeakScope>) -> Self {
        let scope = scope.into();
        Self {
            source: Arc::new(Source::Supplied {
                endpoint,
                exclusive: Arc::new(Semaphore::new(1)),
            }),
            scope,
        }
    }

    /// Bind the default managed endpoint now instead of on first use.
    pub async fn prepare(&self) -> Result<(), BoxError> {
        self.endpoint_for(None).await.map(drop)
    }

    async fn endpoint_for(
        &self,
        profile: Option<&QuicProfile>,
    ) -> Result<ClientEndpoint, BoxError> {
        match self.source.as_ref() {
            Source::Supplied {
                endpoint,
                exclusive,
            } => {
                let mut client = ClientEndpoint::new(endpoint.clone());
                if profile.is_some_and(|profile| profile.connection_ids().local_len() == 0) {
                    // Without connection IDs the endpoint tells connections apart by nothing.
                    client._exclusive = Some(exclusive.clone().acquire_owned().await?);
                }
                Ok(client)
            }
            Source::Managed(endpoints) => {
                let owner = ManagedSource {
                    endpoints: endpoints.clone(),
                    scope: self.scope.clone(),
                };
                let endpoint = owner.select(profile).await?;
                Ok(ClientEndpoint::from_source(EndpointSource::Managed {
                    endpoint,
                    owner,
                    key: profile.map(EndpointProfileKey::of),
                }))
            }
        }
    }
}

impl ManagedSource {
    /// The endpoint fitting the endpoint-wide properties of `profile`, bound when none is.
    async fn select(&self, profile: Option<&QuicProfile>) -> Result<Endpoint, BoxError> {
        if self.scope.is_cancelled() {
            return Err(BoxError::from_static_str("QUIC connector is shutting down"));
        }
        let Some(profile) = profile else {
            let mut managed = self.endpoints.lock().await;
            if let Some(endpoint) = managed.default.as_ref().filter(|e| !e.is_closed()) {
                return Ok(endpoint.clone());
            }
            // A driver lost with its runtime is recreated in the requesting runtime;
            // the configured graceful scope still controls its shutdown lifetime.
            let endpoint = self.bind(None).await?;
            managed.default = Some(endpoint.clone());
            return Ok(endpoint);
        };
        if profile.connection_ids().local_len() == 0 {
            return self.bind(Some(profile)).await;
        }
        let key = EndpointProfileKey::of(profile);
        let mut managed = self.endpoints.lock().await;
        if let Some(index) = managed
            .profiles
            .iter()
            .position(|(stored, _)| *stored == key)
            && let Some((key, endpoint)) = managed.profiles.remove(index)
            && !endpoint.is_closed()
        {
            managed.profiles.push_back((key, endpoint.clone()));
            return Ok(endpoint);
        }
        let endpoint = self.bind(Some(profile)).await?;
        if managed.profiles.len() == MAX_CACHED_PROFILE_ENDPOINTS {
            // Active connections keep their endpoint driver and socket alive;
            // dropping a cached handle does not close a connection using it.
            managed.profiles.pop_front();
        }
        managed.profiles.push_back((key, endpoint.clone()));
        Ok(endpoint)
    }

    /// Reuse QUIC's dual-stack client socket policy, including IPv4 fallback.
    async fn bind(&self, profile: Option<&QuicProfile>) -> Result<Endpoint, BoxError> {
        let mut config = EndpointConfig::try_with_rand_key()?;
        if let Some(profile) = profile {
            config.apply_quic_profile(profile)?;
        }
        match EndpointBuilder::new(self.scope.clone())
            .with_config(config.clone())
            .bind_client_address(SocketAddress::default_ipv6(0))
            .await
        {
            Ok(endpoint) => Ok(endpoint),
            Err(error) => {
                tracing::debug!(%error, "binding IPv4 QUIC endpoint after IPv6 bind failed");
                Ok(EndpointBuilder::new(self.scope.clone())
                    .with_config(config)
                    .bind_client_address(SocketAddress::default_ipv4(0))
                    .await?)
            }
        }
    }
}

#[cfg(all(
    test,
    any(
        feature = "boring",
        all(feature = "rustls", any(feature = "aws-lc", feature = "ring"))
    )
))]
impl SharedQuicEndpoint {
    /// Whether a managed default endpoint is bound, and how many profile endpoints are cached.
    pub(super) fn managed_state(&self) -> Option<(bool, usize)> {
        match self.source.as_ref() {
            Source::Supplied { .. } => None,
            Source::Managed(managed) => managed
                .try_lock()
                .ok()
                .map(|managed| (managed.default.is_some(), managed.profiles.len())),
        }
    }
}

impl Service<ConnectRequest> for SharedQuicEndpoint {
    type Output = EstablishedClientConnection<ClientEndpoint, ConnectRequest>;
    type Error = ConnectionError;

    async fn serve(&self, input: ConnectRequest) -> Result<Self::Output, Self::Error> {
        HandshakePreparation::before_endpoint(&input).await?;
        let profile = input.extensions.get_arc::<QuicProfile>();
        let conn = self
            .endpoint_for(profile.as_deref())
            .await
            .map_err(binding_error)?;
        Ok(EstablishedClientConnection { input, conn })
    }
}

fn binding_error(error: BoxError) -> ConnectionError {
    ConnectionError::local(error, ConnectionErrorKind::Unavailable).context("binding QUIC endpoint")
}

/// Gives each connection its own QUIC endpoint, on a datagram socket its inner connector
/// establishes, such as a connected UDP socket or a UDP tunnel through a proxy.
///
/// The [`ClientEndpoint`] it hands out holds the socket: [`ClientEndpoint::ready`] builds
/// the endpoint on it for the request's final [`QuicProfile`], keeping its packets within
/// what the socket carries. Connections from it are opened to the socket's peer, and the
/// socket's extensions, such as an established proxy route, become the endpoint's.
#[derive(Debug, Clone, ExtensionsRef)]
pub struct QuicEndpointConnector<C> {
    inner: C,
    scope: WeakScope,
}

impl<C> QuicEndpointConnector<C> {
    /// Build endpoints on the datagram transports established by `inner`.
    pub fn new(inner: C, scope: impl Into<WeakScope>) -> Self {
        Self {
            inner,
            scope: scope.into(),
        }
    }
}

impl<C> Service<ConnectRequest> for QuicEndpointConnector<C>
where
    C: ConnectorService<ConnectRequest, Connection: DatagramSocket>,
{
    type Output = EstablishedClientConnection<ClientEndpoint, ConnectRequest>;
    type Error = ConnectionError;

    async fn serve(&self, input: ConnectRequest) -> Result<Self::Output, Self::Error> {
        let EstablishedClientConnection { input, conn } = self.inner.connect(input).await?;
        let extensions = conn.extensions().clone();
        let socket =
            Socket::from_datagrams(conn).map_err(|error| socket_build_error(error.into()))?;
        Ok(established_endpoint(
            input,
            socket,
            extensions,
            self.scope.clone(),
        ))
    }
}

fn established_endpoint(
    input: ConnectRequest,
    socket: Socket,
    extensions: Extensions,
    scope: WeakScope,
) -> EstablishedClientConnection<ClientEndpoint, ConnectRequest> {
    let peer = socket.fixed_peer();
    let mut conn = ClientEndpoint::from_source(EndpointSource::Socket {
        socket: parking_lot::Mutex::new(socket),
        scope,
    });
    conn.peer = peer;
    conn.extensions = extensions;
    EstablishedClientConnection { input, conn }
}

fn build_on_socket(
    socket: Socket,
    scope: WeakScope,
    profile: Option<&QuicProfile>,
) -> Result<Endpoint, ConnectionError> {
    let mut config = EndpointConfig::try_with_rand_key()
        .map_err(|error| ConnectionError::local(error, ConnectionErrorKind::Internal))?;
    if let Some(profile) = profile {
        config
            .apply_quic_profile(profile)
            .map_err(|error| ConnectionError::local(error, ConnectionErrorKind::InvalidInput))?;
    }
    EndpointBuilder::new(scope)
        .with_config(config)
        .on_socket(socket)
        .map_err(socket_build_error)
}

fn socket_build_error(error: DatagramError) -> ConnectionError {
    // A socket too small for QUIC is the path's limit, not a local fault.
    let too_small = matches!(&error, DatagramError::Io(io)
        if io.get_ref().is_some_and(|inner| inner.is::<SocketCapacityError>()));
    if too_small {
        ConnectionError::transport(error, ConnectionErrorKind::Unavailable)
    } else {
        ConnectionError::local(error, ConnectionErrorKind::Internal)
    }
    .context("building the QUIC endpoint on the socket")
}
