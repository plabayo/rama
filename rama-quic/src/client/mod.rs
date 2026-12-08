//! Client QUIC connections as connector services.
//!
//! A [`QuicConnector`] establishes authenticated QUIC connections from the endpoints of an
//! endpoint connector below it, as a TLS connector does over a stream connector:
//!
//! - [`SharedQuicEndpoint`]: every connection multiplexes over one shared endpoint;
//! - [`QuicEndpointConnector`]: one endpoint per connection, on each datagram socket its own
//!   inner connector establishes, such as a connected UDP socket or a UDP tunnel through a
//!   proxy.

mod endpoint;
#[doc(inline)]
pub use endpoint::{
    ClientEndpoint, QuicEndpointConnector, ReadyClientEndpoint, SharedQuicEndpoint,
};

#[cfg(test)]
mod tests;

use std::{
    error::Error as StdError,
    fmt,
    io::{Error as IoError, ErrorKind as IoErrorKind},
    net::SocketAddr,
    num::NonZeroUsize,
    pin::Pin,
    ptr,
    sync::{Arc, Weak},
};

use parking_lot::Mutex;
use rama_core::{
    Fork as _, Service,
    error::{ArcError, BoxError, BoxErrorExt as _, CauseExt as _, ErrorList, error_chain},
    extensions::{Extension, ExtensionsRef},
    futures::{StreamExt as _, stream},
    telemetry::tracing,
};
use rama_net::{
    ConnectorTargetInputExt,
    address::{HostWithPort, ProxyAddress},
    client::{
        ConnectRequest, ConnectionAttempt, ConnectionError,
        ConnectionErrorDomain::{self, Application, Local, Transport},
        ConnectionErrorKind::{
            self, Authentication, Internal, InvalidInput, Protocol as ProtocolError, Rejected,
            Timeout, Unavailable,
        },
        ConnectionPolicyScope, ConnectorService, ConnectorTarget, ConnectorTargetStream,
        EstablishedClientConnection, EstablishedProxyRoute, ProxyRoute, race_connect,
    },
    mode::ConnectIpMode,
    tls::{AlpnPolicy, ApplicationProtocol, EarlyDataPermit, ForbidEarlyData, ServerName, TlsAlpn},
};
use rama_quic_proto::{
    TransportErrorCode,
    profile::{QuicProfile, TransportLimits},
};
use rama_tls::client::{
    EchDiscoveryComplete, EchRequirement, EchRetryConfig, TargetEchResolution, TlsClientConfig,
    TlsConnectionReuse, TlsEchAccepted, TlsPoolId, TlsProfilePreparation, TlsServerAuthentication,
    resolve_target_ech, target_ech_required,
};
use rama_utils::macros::generate_set_and_with;
use tokio::sync;

use crate::{
    ClientConfig, ConnectError as QuicConnectError, Connection,
    ConnectionError as QuicConnectionError, NegotiatedTlsParameters, TransportConfig,
    tls::{ClientConfigCache, QuicClientConfigProvider, TargetEchResolutionError, TlsOptions},
};

// Allow the alternate address family to progress while one QUIC handshake is waiting,
// without starting a handshake (and its retransmission state) for every DNS result.
const MAX_IN_FLIGHT_CONNECT_ATTEMPTS: usize = 2;

/// Establishes authenticated QUIC connections from the endpoints its endpoint connector `E`
/// hands out ([`ClientEndpoint`]).
///
/// The TLS defaults can be overridden per request. A non-empty default ALPN offer is what the
/// connections serve: a request offer sharing none of it is replaced by it, and the protocol
/// negotiated must be one of it. Otherwise an offered protocol must be negotiated unless the
/// [`AlpnPolicy`] agrees it out of band (RFC 9001 section 8.1). A
/// [`QuicProfile`] on the request applies to the client and transport. The origin hostname remains the TLS verification target even when routing
/// selects a different physical address.
///
/// Direct targets are raced over their addresses: an IP target directly, a name through the
/// candidates of an outer DNS connector, each attempt on its own endpoint from `E` with that
/// address as its [`ConnectorTarget`]. A request on a proxy route is not resolved here: `E`
/// must establish the route (publishing [`EstablishedProxyRoute`]) or the request is refused
/// before any attempt, so an explicit proxy is never bypassed.
pub struct QuicConnector<E> {
    endpoints: E,
    tls: TlsClientConfig,
    tls_configs: ClientConfigCache,
    early_data: bool,
    transport: Arc<TransportConfig>,
}

impl<E: Clone> Clone for QuicConnector<E> {
    fn clone(&self) -> Self {
        Self {
            endpoints: self.endpoints.clone(),
            tls: self.tls.clone(),
            tls_configs: self.tls_configs.clone(),
            early_data: self.early_data,
            transport: self.transport.clone(),
        }
    }
}

impl<E: fmt::Debug> fmt::Debug for QuicConnector<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("QuicConnector")
            .field("endpoints", &self.endpoints)
            .finish_non_exhaustive()
    }
}

impl<E> QuicConnector<E> {
    /// Connections from the endpoints of `endpoints`, with `tls` defaults configured by
    /// `provider`.
    pub fn new(
        endpoints: E,
        tls: TlsClientConfig,
        provider: Arc<dyn QuicClientConfigProvider>,
    ) -> Self {
        Self {
            endpoints,
            tls,
            tls_configs: ClientConfigCache::new(provider, TlsOptions::default()),
            early_data: false,
            transport: Arc::new(TransportConfig::default()),
        }
    }

    generate_set_and_with! {
        /// The transport connections start from; a request's [`QuicProfile`] replaces it.
        pub fn transport(mut self, transport: Arc<TransportConfig>) -> Self {
            self.transport = transport;
            self
        }
    }

    generate_set_and_with! {
        /// Limit the number of derived native server trust stores retained by this connector.
        /// The built-in providers default to eight and connector clones share the cache.
        pub fn server_trust_cache_capacity(mut self, capacity: NonZeroUsize) -> Self {
            self.tls_configs.set_server_trust_cache_capacity(capacity);
            self
        }
    }

    generate_set_and_with! {
        /// The TLS defaults; client configurations built from the previous ones are dropped.
        pub fn tls_config(mut self, tls: TlsClientConfig) -> Self {
            self.tls_configs = self.tls_configs.with_options(TlsOptions::default().with_early_data(self.early_data));
            self.tls = tls;
            self
        }
    }

    generate_set_and_with! {
        /// Allow an operation carrying [`EarlyDataPermit`] to use resumed early keys.
        ///
        /// Enabling this allows a resumed ClientHello to offer early data even
        /// for an operation that waits for confirmation. Actual application data
        /// still needs a permit and must not carry [`ForbidEarlyData`]. Captured
        /// TLS profiles keep their wire shape and disable early data. Disabled
        /// by default; leave off when an exact ClientHello is required.
        pub fn early_data(mut self, enabled: bool) -> Self {
            self.early_data = enabled;
            self.tls_configs = self.tls_configs.with_options(TlsOptions::default().with_early_data(enabled));
            self
        }
    }

    /// The endpoint connector.
    #[must_use]
    pub fn endpoints(&self) -> &E {
        &self.endpoints
    }

    /// The fixed TLS defaults. Rebuild the pool when these defaults or behavior captured by
    /// native TLS hooks change.
    #[must_use]
    pub fn tls_config(&self) -> &TlsClientConfig {
        &self.tls
    }

    /// Provider selection used for establishment and TLS pool identity.
    #[must_use]
    pub fn tls_provider(&self) -> &Arc<dyn QuicClientConfigProvider> {
        self.tls_configs.provider()
    }

    /// The transport connections start from without a [`QuicProfile`].
    #[must_use]
    pub fn transport(&self) -> &Arc<TransportConfig> {
        &self.transport
    }

    /// The TLS configuration a connection for `input` is established with: the defaults with
    /// the request's overrides, its ALPN offer kept within what the connections serve.
    ///
    /// A TLS input belongs to the connection it configures, so the request's chain answers
    /// none of them past a connection boundary, such as the request that dials a
    /// proxy. This connector's own configuration still answers for that connection.
    #[must_use]
    pub fn tls_config_for(&self, input: &ConnectRequest) -> TlsClientConfig {
        let mut tls = self.tls.clone().with_overrides(input.extensions());
        let Some(served) = self.served_alpn() else {
            return tls;
        };
        let extensions = tls.as_extensions();
        let out_of_band =
            extensions.get_ref::<AlpnPolicy>() == Some(&AlpnPolicy::OutOfBandAgreement);
        let keep = extensions.get_ref::<TlsAlpn>().is_none_or(|offer| {
            if offer.0.is_empty() {
                out_of_band
            } else {
                offer.0.iter().any(|protocol| serves(served, protocol))
            }
        });
        if !keep {
            tracing::debug!(
                ?served,
                "QUIC ALPN offer lacks what the connector serves; offering that"
            );
            tls.set_alpn(served.0.clone());
        }
        tls
    }

    /// The application protocols the connections serve: the non-empty default ALPN offer.
    fn served_alpn(&self) -> Option<&TlsAlpn> {
        self.tls
            .as_extensions()
            .get_ref::<TlsAlpn>()
            .filter(|offer| !offer.0.is_empty())
    }

    fn check_attempt_policy(&self, input: &ConnectRequest) -> Result<(), ConnectionError> {
        let tls = self.tls_config_for(input);
        let extensions = tls.as_extensions();
        let (requirement, _) = EchRequirement::effective(extensions)
            .map_err(|error| ConnectionError::local(error, InvalidInput))?;
        let target = input.connector_authority().ok_or_else(|| {
            ConnectionError::local(
                BoxError::from_static_str("QUIC connector target is missing"),
                InvalidInput,
            )
        })?;
        if requirement == EchRequirement::Required {
            if !self.tls_provider().supports_ech()
                || !self.tls_provider().authenticates_server(extensions)
            {
                return Err(ConnectionError::local(
                    BoxError::from_static_str(
                        "required ECH needs an authenticated capable backend",
                    ),
                    InvalidInput,
                ));
            }
            EchDiscoveryComplete::check_required(extensions, &target)
                .map_err(|error| ConnectionError::local(error, InvalidInput))?;
        }
        target_ech_required(extensions, &target, self.tls_provider().supports_ech())
            .map_err(|error| ConnectionError::local(error, Unavailable))?;
        if let Some(attempt) = input.extensions().get_ref::<ConnectionAttempt>() {
            let scope = TlsConnectionReuse::new(self.tls_provider().clone(), input.extensions())
                .policy_scope();
            // An origin that is not a server name cannot be authenticated.
            let fallback = (!extensions.contains::<ServerName>())
                .then(|| ServerName::try_from(&input.authority.host).ok())
                .flatten();
            let identity = self
                .tls_provider()
                .authenticates_origin(extensions, &input.authority.host)
                .then(|| extensions.get_ref::<ServerName>().or(fallback.as_ref()))
                .flatten();
            attempt.check_policy(scope, identity)?;
        }
        Ok(())
    }

    #[cfg(all(
        test,
        any(
            feature = "boring",
            all(feature = "rustls", any(feature = "aws-lc", feature = "ring"))
        )
    ))]
    async fn prepare(&self, input: &ConnectRequest) -> Result<Prepared, ConnectionError> {
        let target = input.connector_authority().ok_or_else(|| {
            ConnectionError::local(
                BoxError::from_static_str("QUIC connector target is missing"),
                InvalidInput,
            )
        })?;
        self.prepare_for_target(input, &target, false).await
    }

    async fn prepare_for_target(
        &self,
        input: &ConnectRequest,
        target: &HostWithPort,
        early: bool,
    ) -> Result<Prepared, ConnectionError> {
        let tls = self.tls_config_for(input);
        // Conditional DNS reliance makes this endpoint locally unavailable;
        // another candidate/backend may still be usable. Caller policy errors
        // retain the existing invalid-input classification.
        let ech_error_kind =
            if tls.as_extensions().get_ref::<EchRequirement>() == Some(&EchRequirement::Required) {
                InvalidInput
            } else {
                Unavailable
            };
        tls.as_extensions()
            .insert(ConnectorTarget::Authority(target.clone()));
        let peer = match tls.as_extensions().get_ref::<ServerName>() {
            Some(name) => name.clone(),
            None => ServerName::try_from(&input.authority.host).map_err(|_error| {
                ConnectionError::local(
                    BoxError::from_static_str("invalid TLS origin host"),
                    InvalidInput,
                )
            })?,
        };
        let initial_authenticated = self
            .tls_provider()
            .authenticates_server(tls.as_extensions());
        let profile_prepared = tls.as_extensions().contains::<TlsProfilePreparation>();
        let early_data = self.tls_configs.allows_early_data(&tls)
            && input.extensions().contains::<EarlyDataPermit>()
            && !input.extensions().contains::<ForbidEarlyData>();
        let (mut config, resolution, tls) = self
            .tls_configs
            .client_config_for_peer_with_ech_async(tls, input.extensions(), &peer, early)
            .await
            .map_err(|error| {
                let kind = if error.find_cause::<TargetEchResolutionError>().is_some() {
                    ech_error_kind
                } else {
                    InvalidInput
                };
                ConnectionError::local(error, kind)
            })?;
        if let Some(name) = tls.as_extensions().get_arc::<ServerName>() {
            input.extensions().insert_arc(name);
        }
        let alpn_policy = tls
            .as_extensions()
            .get_ref::<AlpnPolicy>()
            .copied()
            .unwrap_or_default();
        let alpn_offered = tls
            .as_extensions()
            .get_ref::<TlsAlpn>()
            .is_some_and(|offer| !offer.0.is_empty());
        let server_identity = tls
            .as_extensions()
            .get_ref::<ServerName>()
            .cloned()
            .unwrap_or(peer);
        // Authentication facts follow the final preparation the native config was built from.
        let authenticated = if profile_prepared {
            self.tls_provider()
                .authenticates_server(tls.as_extensions())
        } else {
            initial_authenticated
        };
        let authenticated_identity = authenticated.then(|| server_identity.clone());
        let reuse = TlsConnectionReuse::new(self.tls_provider().clone(), input.extensions());
        let policy_scope = reuse.policy_scope();
        let policy_scope = if let Some(attempt) = input.extensions().get_ref::<ConnectionAttempt>()
        {
            let identity = self
                .tls_provider()
                .authenticates_origin(tls.as_extensions(), &input.authority.host)
                .then_some(authenticated_identity.as_ref())
                .flatten();
            attempt.check_policy(policy_scope, identity)?;
            attempt.policy_scope()
        } else {
            policy_scope
        };
        let ech_required = resolution
            .as_ref()
            .is_some_and(|resolution| resolution.required);
        let early_data = early_data
            && !ech_required
            && resolution
                .as_ref()
                .is_none_or(|resolution| resolution.config.is_none());
        let profile = input
            .extensions()
            .get_arc::<QuicProfile>()
            .map(|profile| with_application_stream_credit(profile, self.served_alpn()))
            .transpose()
            .map_err(|error| ConnectionError::local(error, InvalidInput))?;
        if let Some(profile) = profile {
            config
                .apply_quic_profile(&profile)
                .map_err(|error| ConnectionError::local(error, InvalidInput))?;
        } else {
            config.set_transport_config(self.transport.clone());
        }
        let server_name = server_identity.to_string();
        Ok(Prepared {
            settings_id: self.tls_provider().pool_id(tls.as_extensions()),
            resolution,
            ech_required,
            early_data,
            alpn_policy,
            alpn_offered,
            config,
            server_name: server_name.into(),
            authenticated_identity,
            policy_scope,
            reuse,
        })
    }

    async fn dial(
        &self,
        endpoint: ReadyClientEndpoint,
        address: crate::proto::Peer,
        prepared: &Prepared,
    ) -> Result<(ReadyClientEndpoint, Connection), BoxError> {
        let remote = endpoint.peer.unwrap_or(address);
        let connecting = endpoint.endpoint.connect_peer(
            prepared.config.clone(),
            remote,
            &prepared.server_name,
        )?;
        let connecting = if prepared.early_data {
            match connecting.into_0rtt() {
                Ok((connection, _accepted)) => {
                    connection.begin_connector_verification();
                    let verifying = connection.clone();
                    let served = self.served_alpn().cloned();
                    let offered = prepared.alpn_offered;
                    let policy = prepared.alpn_policy;
                    let identity = prepared.authenticated_identity.clone();
                    endpoint.endpoint.spawn_connection_task(async move {
                        let result = match verifying.handshake_confirmed_inner().await {
                            Ok(()) => {
                                check_negotiated_alpn(&verifying, served.as_ref(), offered, policy)
                                    .map_err(|error| {
                                        tracing::debug!(%error, "early QUIC connector ALPN verification failed");
                                        QuicConnectionError::LocallyClosed
                                    })
                            }
                            Err(error) => Err(error.into_connection_error()),
                        };
                        if result.is_ok() {
                            verifying
                                .extensions()
                                .insert(TlsServerAuthentication(identity));
                        } else {
                            verifying.close(0u32, b"QUIC connector verification failed");
                        }
                        // Publish last: subsequent admissions and response delivery
                        // wait for this same verification point.
                        verifying.finish_connector_verification(result);
                    });
                    return Ok((endpoint, connection));
                }
                Err(connecting) => connecting,
            }
        } else {
            connecting
        };
        let connection = connecting.await?;
        connection.handshake_confirmed().await?;
        if prepared.ech_required
            && connection.extensions().get_ref::<TlsEchAccepted>() != Some(&TlsEchAccepted(true))
        {
            connection.close(0u32, b"ECH required");
            return Err(BoxError::from_static_str(
                "QUIC server did not accept required ECH",
            ));
        }
        check_negotiated_alpn(
            &connection,
            self.served_alpn(),
            prepared.alpn_offered,
            prepared.alpn_policy,
        )?;
        Ok((endpoint, connection))
    }
}

// Application stream requirements apply to the final profile after ECH preparation.
fn with_application_stream_credit(
    profile: Arc<QuicProfile>,
    served: Option<&TlsAlpn>,
) -> Result<Arc<QuicProfile>, BoxError> {
    if profile.limits().initial_max_streams_uni >= 3
        || !served.is_some_and(|served| serves(served, &ApplicationProtocol::HTTP_3))
    {
        return Ok(profile);
    }
    let limits = TransportLimits {
        initial_max_streams_uni: 3,
        ..profile.limits().clone()
    };
    Ok(Arc::new((*profile).clone().try_with_limits(limits)?))
}

/// Refuse a connection whose negotiated protocol the connector does not serve, or that
/// negotiated none of an offer without out-of-band agreement (RFC 9001 section 8.1), closing it.
fn check_negotiated_alpn(
    connection: &Connection,
    served: Option<&TlsAlpn>,
    alpn_offered: bool,
    alpn_policy: AlpnPolicy,
) -> Result<(), BoxError> {
    let negotiated = connection
        .extensions()
        .get_ref::<NegotiatedTlsParameters>()
        .and_then(|tls| tls.application_layer_protocol.as_ref());
    let accepted = match negotiated {
        Some(protocol) => served.is_none_or(|served| serves(served, protocol)),
        None => !alpn_offered || alpn_policy == AlpnPolicy::OutOfBandAgreement,
    };
    if accepted {
        return Ok(());
    }
    connection.close(0u32, b"ALPN required");
    Err(ConnectionError::application(
        BoxError::from_static_str("QUIC requires ALPN agreement or out-of-band agreement"),
        ProtocolError,
    )
    .into())
}
/// Whether `protocol` is one of `served`, by its wire identifier.
fn serves(served: &TlsAlpn, protocol: &ApplicationProtocol) -> bool {
    served
        .0
        .iter()
        .any(|served| served.as_bytes() == protocol.as_bytes())
}

/// Values derived from one effective TLS/ECH preparation.
struct Prepared {
    settings_id: Option<TlsPoolId>,
    resolution: Option<TargetEchResolution>,
    ech_required: bool,
    early_data: bool,
    alpn_policy: AlpnPolicy,
    alpn_offered: bool,
    config: ClientConfig,
    server_name: Box<str>,
    authenticated_identity: Option<ServerName>,
    policy_scope: ConnectionPolicyScope,
    reuse: TlsConnectionReuse<Arc<dyn QuicClientConfigProvider>>,
}

struct Connected {
    input: ConnectRequest,
    conn: Connection,
    prepared: Arc<Prepared>,
    target: Arc<ConnectorTarget>,
}

#[derive(Debug, Extension)]
#[extension(scope(connection))]
pub(super) struct HandshakePreparation(Weak<PreparationState>);

struct PreparationState {
    connector: QuicConnector<()>,
    target: HostWithPort,
    prepared: sync::Mutex<Arc<Prepared>>,
}

impl fmt::Debug for PreparationState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PreparationState").finish_non_exhaustive()
    }
}

impl HandshakePreparation {
    pub(super) async fn before_endpoint(input: &ConnectRequest) -> Result<(), ConnectionError> {
        if let Some(state) = input
            .extensions()
            .get_ref::<Self>()
            .and_then(|value| value.0.upgrade())
        {
            state.prepare(input).await?;
        }
        Ok(())
    }
}

impl PreparationState {
    fn install<E>(
        connector: &QuicConnector<E>,
        input: &ConnectRequest,
        target: HostWithPort,
        prepared: Arc<Prepared>,
    ) -> Arc<Self> {
        let state = Arc::new(Self {
            connector: QuicConnector {
                endpoints: (),
                tls: connector.tls.clone(),
                tls_configs: connector.tls_configs.clone(),
                early_data: connector.early_data,
                transport: connector.transport.clone(),
            },
            target,
            prepared: sync::Mutex::new(prepared),
        });
        input
            .extensions()
            .insert(HandshakePreparation(Arc::downgrade(&state)));
        state
    }

    async fn prepare(&self, input: &ConnectRequest) -> Result<(), ConnectionError> {
        let mut prepared = self.prepared.lock().await;
        let tls = self.connector.tls_config_for(input);
        let resolution = resolve_target_ech(
            tls.as_extensions(),
            &self.target,
            self.connector.tls_provider().supports_ech(),
        )
        .map_err(|error| {
            let kind = if tls.as_extensions().get_ref::<EchRequirement>()
                == Some(&EchRequirement::Required)
            {
                InvalidInput
            } else {
                Unavailable
            };
            ConnectionError::local(error, kind)
        })?;
        if prepared.resolution.as_ref() != Some(&resolution)
            || prepared.settings_id != self.connector.tls_provider().pool_id(tls.as_extensions())
        {
            *prepared = Arc::new(
                self.connector
                    .prepare_for_target(input, &self.target, false)
                    .await?,
            );
        }
        Ok(())
    }

    async fn finish(&self, input: &ConnectRequest) -> Result<Arc<Prepared>, ConnectionError> {
        self.prepare(input).await?;
        Ok(self.prepared.lock().await.clone())
    }
}

impl<E> QuicConnector<E>
where
    E: ConnectorService<ConnectRequest, Connection = ClientEndpoint>,
{
    /// The one attempt of a request on a proxy route the endpoint connector establishes.
    async fn connect_through(
        &self,
        input: &ConnectRequest,
        proxy: &ProxyAddress,
        prepared: Arc<Prepared>,
    ) -> Result<(Connected, EstablishedProxyRoute), ConnectionError> {
        let attempt = input.fork();
        let target = input.connector_target().ok_or_else(|| {
            ConnectionError::local(
                BoxError::from_static_str("QUIC connector target is missing"),
                InvalidInput,
            )
        })?;
        let preparation =
            PreparationState::install(self, &attempt, target.as_authority().into_owned(), prepared);
        let EstablishedClientConnection {
            conn: endpoint,
            input: connected,
        } = self.endpoints.connect(attempt).await?;
        let route = endpoint
            .extensions()
            .get_ref::<EstablishedProxyRoute>()
            .filter(|route| route.proxy_address() == Some(proxy))
            .cloned();
        let (Some(route), Some(peer)) = (route, endpoint.peer) else {
            return Err(ConnectionError::local(
                BoxError::from_static_str(
                    "no connector below this QUIC connector serves the proxy route",
                ),
                Unavailable,
            ));
        };
        let failures = ConnectFailures::default();
        let attempt = input
            .extensions()
            .get_arc::<ConnectionAttempt>()
            .unwrap_or_default();
        let target = Arc::new(target);
        connected.extensions().insert_arc(target.clone());
        let prepared = preparation.finish(&connected).await?;
        let (_endpoint, connection) = self
            .dial(endpoint.ready(&connected).await?, peer, &prepared)
            .await
            .map_err(|error| {
                failures
                    .finish(failures.record(error, &attempt))
                    .context("QUIC connection establishment through a proxy")
            })?;
        Ok((
            Connected {
                input: connected,
                conn: connection,
                prepared,
                target,
            },
            route,
        ))
    }

    /// Race the target's addresses, each attempt on its own endpoint.
    async fn connect_direct(
        &self,
        input: &ConnectRequest,
        prepared: &Arc<Prepared>,
    ) -> Result<Connected, ConnectionError> {
        let selected = input.connector_target().ok_or_else(|| {
            ConnectionError::local(
                BoxError::from_static_str("QUIC connector target is missing"),
                InvalidInput,
            )
        })?;
        let native_target = match selected {
            ConnectorTarget::Socket(address) => Some(address),
            ConnectorTarget::Authority(_) => None,
        };
        let selected = Arc::new(selected);
        let selected = &selected;
        let target = selected.as_authority().into_owned();
        let attempt = input
            .extensions()
            .get_arc::<ConnectionAttempt>()
            .unwrap_or_default();
        let attempt = &attempt;
        let failures = ConnectFailures::default();
        let failures = &failures;
        let target = &target;
        let dial = |address: SocketAddr| async move {
            let result: Result<_, BoxError> = async {
                let request = input.fork();
                request
                    .extensions()
                    .insert(ConnectorTarget::Socket(address.into()));
                let preparation =
                    PreparationState::install(self, &request, target.clone(), prepared.clone());
                // Erased: a deep endpoint connector stack would otherwise overflow the
                // compiler's auto-trait recursion for every stack built on top of this one.
                let connect: Pin<Box<dyn Future<Output = _> + Send + '_>> =
                    Box::pin(self.endpoints.connect(request));
                let EstablishedClientConnection {
                    conn: endpoint,
                    input: connected,
                } = connect.await?;
                // Preserve the physical TLS service target through endpoint routing.
                let target = connected.extensions().insert_arc(selected.clone());
                let prepared = preparation.finish(&connected).await?;
                let endpoint = endpoint.ready(&connected).await?;
                let (endpoint, connection) = self.dial(endpoint, address.into(), &prepared).await?;
                Ok((
                    endpoint,
                    Connected {
                        input: connected,
                        conn: connection,
                        prepared,
                        target,
                    },
                ))
            }
            .await;
            result.map_err(|error| failures.record(error, attempt))
        };
        let mode = input
            .extensions()
            .get_ref::<ConnectIpMode>()
            .copied()
            .unwrap_or_default();
        let raced = if let Ok(ip) = target.host.try_as_ip() {
            let ip = mode
                .validate_ip(ip)
                .map_err(|error| ConnectionError::local(error, InvalidInput))?;
            let address = native_target.map_or_else(
                || SocketAddr::new(ip, target.port),
                |address| address.with_ip(ip).into_std(),
            );
            race_connect(stream::once(async move { Ok(address) }), 1, dial).await
        } else {
            let _domain = target.host.try_as_domain().map_err(|_error| {
                ConnectionError::local(
                    BoxError::from_static_str("unsupported QUIC target host"),
                    InvalidInput,
                )
            })?;
            let candidates = input
                .extensions()
                .get_ref::<ConnectorTargetStream>()
                .filter(|c| c.matches_target(target))
                .ok_or_else(|| {
                    ConnectionError::local(
                        BoxError::from_static_str(
                            "QUIC domain targets require an outer DNS connector",
                        ),
                        InvalidInput,
                    )
                })?;
            // Resolution policy chooses which records to query; connection
            // policy independently constrains every result, including custom
            // candidate sources and IPv4-mapped IPv6 answers.
            let addresses = candidates.endpoints(input.extensions()).map(|result| {
                result.and_then(|address| {
                    mode.validate_ip(address.ip_addr())
                        .map(|ip| address.with_ip(ip).with_port(target.port).into_std())
                        .map_err(|error| ConnectionError::local(error, InvalidInput).into())
                })
            });
            race_connect(addresses, MAX_IN_FLIGHT_CONNECT_ATTEMPTS, dial).await
        };
        raced
            .map(|(_address, (_endpoint, connected))| connected)
            .map_err(|error| {
                failures
                    .finish(error)
                    .context("QUIC connection establishment")
            })
    }
}

impl<E> QuicConnector<E>
where
    E: ConnectorService<ConnectRequest, Connection = ClientEndpoint>,
{
    async fn establish(
        &self,
        input: &ConnectRequest,
    ) -> Result<
        EstablishedClientConnection<Connection<crate::ClientPath>, ConnectRequest>,
        ConnectionError,
    > {
        self.check_attempt_policy(input)?;
        let target = input.connector_authority().ok_or_else(|| {
            ConnectionError::local(
                BoxError::from_static_str("QUIC connector target is missing"),
                InvalidInput,
            )
        })?;
        let prepared = Arc::new(self.prepare_for_target(input, &target, true).await?);
        let route = input.extensions().get_ref::<ProxyRoute>().cloned();
        let proxy = route.as_ref().and_then(ProxyRoute::proxy_address).cloned();
        // Keep QUIC address-race and handshake state out of enclosing pool and
        // service-selection futures.
        let (
            Connected {
                input,
                conn: connection,
                prepared,
                target,
            },
            established,
        ) = match (&route, proxy) {
            (_, Some(proxy)) => {
                let (connected, route) =
                    Box::pin(self.connect_through(input, &proxy, prepared.clone())).await?;
                (connected, Some(route))
            }
            (Some(_), None) => (
                Box::pin(self.connect_direct(input, &prepared)).await?,
                Some(EstablishedProxyRoute::Direct),
            ),
            (None, None) => (Box::pin(self.connect_direct(input, &prepared)).await?, None),
        };
        // Populate only connection facts: inheriting the request store here would
        // retain request metadata and could create a cycle through Egress.
        let extensions = connection.extensions();
        extensions.insert_arc(target);
        extensions.insert(prepared.alpn_policy);
        if connection.is_handshake_confirmed() {
            extensions.insert(TlsServerAuthentication(
                prepared.authenticated_identity.clone(),
            ));
        }
        TlsProfilePreparation::publish(input.extensions(), extensions);
        prepared.reuse.clone().publish(extensions, Some(&self.tls));
        extensions.insert(prepared.policy_scope);
        if let Some(established) = established {
            extensions.insert(established);
        }
        Ok(EstablishedClientConnection {
            input,
            conn: connection.into_client_path(),
        })
    }
}

impl<E> Service<ConnectRequest> for QuicConnector<E>
where
    E: ConnectorService<ConnectRequest, Connection = ClientEndpoint>,
{
    type Output = EstablishedClientConnection<Connection<crate::ClientPath>, ConnectRequest>;
    type Error = ConnectionError;

    async fn serve(&self, input: ConnectRequest) -> Result<Self::Output, Self::Error> {
        match self.establish(&input).await {
            Ok(established) => Ok(established),
            Err(error) => {
                if let Some(retry) = error.find_cause::<EchRetryConfig>()
                    && let Some(target) = input.connector_authority()
                {
                    // Fresh QUIC connection, within this same caller deadline.
                    // ECH preparation disables early data, so nothing is replayed.
                    let retry_input = input.fork();
                    retry.apply(retry_input.extensions(), target);
                    return self.establish(&retry_input).await;
                }
                Err(error)
            }
        }
    }
}

// The first terminal failure classifies the race; an authentication failure replaces it.
#[derive(Default)]
struct ConnectFailures(Mutex<Option<TerminalFailure>>);

/// Each failure carries its QUIC classification into the race, which keeps it
/// when it adds its own diagnostics around the failures.
fn classified(
    error: BoxError,
    domain: ConnectionErrorDomain,
    kind: ConnectionErrorKind,
) -> BoxError {
    if error.is::<ConnectionError>() {
        error
    } else {
        ConnectionError::new(error, domain, kind).into()
    }
}

struct TerminalFailure {
    error: ArcError,
    domain: ConnectionErrorDomain,
    kind: ConnectionErrorKind,
}

impl ConnectFailures {
    fn record(&self, error: BoxError, attempt: &ConnectionAttempt) -> BoxError {
        let (domain, kind) = classify_connect_error(error.as_ref());
        if domain == Transport && matches!(kind, Unavailable | Timeout) {
            return classified(error, domain, kind);
        }
        attempt.reject_with_kind(kind);
        let mut terminal = self.0.lock();
        if terminal.is_none() || kind == Authentication {
            let error = ArcError::from_box_error(error);
            *terminal = Some(TerminalFailure {
                error: error.clone(),
                domain,
                kind,
            });
            return classified(error.into(), domain, kind);
        }
        classified(error, domain, kind)
    }

    /// The race's error, classified by the saved terminal failure if there is
    /// one. That failure is added as primary when the race's error lacks it.
    fn finish(&self, error: BoxError) -> ConnectionError {
        let Some(terminal) = self.0.lock().take() else {
            let (domain, kind) = classify_connect_error(error.as_ref());
            return ConnectionError::new(error, domain, kind);
        };
        // Not found within the walk bound means added again: a duplicate beats a lost failure.
        let target = terminal.error.as_error();
        let source = if error.any_cause(|cause| ptr::addr_eq(cause, target)) {
            error
        } else {
            let mut failures = ErrorList::with_capacity(2);
            failures.push(error);
            failures.push_primary(terminal.error);
            Box::new(failures)
        };
        ConnectionError::new(source, terminal.domain, terminal.kind)
    }
}

// RFC 7301 §3.2: negotiation failed because the peer supports no offered ALPN.
const TLS_NO_APPLICATION_PROTOCOL: u8 = 120;

// Classify QUIC address-race failures at the transport boundary. Generic service selection
// consumes ConnectionError classifications, never QUIC errors.
fn classify_connect_error(
    error: &(dyn StdError + 'static),
) -> (ConnectionErrorDomain, ConnectionErrorKind) {
    for error in error_chain(error) {
        if let Some(error) = error.downcast_ref::<ConnectionError>() {
            return (error.domain(), error.kind());
        }
        if let Some(error) = error.downcast_ref::<QuicConnectionError>() {
            return match error {
                QuicConnectionError::TimedOut => (Transport, Timeout),
                QuicConnectionError::VersionMismatch { .. } | QuicConnectionError::Reset => {
                    (Transport, Unavailable)
                }
                QuicConnectionError::ApplicationClosed(_) => (Application, Rejected),
                QuicConnectionError::CidsExhausted
                | QuicConnectionError::EndpointInUse
                | QuicConnectionError::LocallyClosed => (Local, Unavailable),
                QuicConnectionError::TransportError(error) => classify_transport_code(error.code),
                QuicConnectionError::ConnectionClosed(error) => {
                    classify_transport_code(error.error_code)
                }
            };
        }
        if let Some(error) = error.downcast_ref::<QuicConnectError>() {
            return match error {
                QuicConnectError::EndpointStopping
                | QuicConnectError::CidsExhausted
                | QuicConnectError::EndpointInUse => (Local, Unavailable),
                QuicConnectError::Crypto(error) => classify_transport_code(error.code),
                QuicConnectError::InvalidRemoteAddress(address)
                    if address.port() != 0 && !address.ip().is_unspecified() =>
                {
                    // A valid address may have an unsupported family for the
                    // configured endpoint. Other candidates can still work.
                    (Transport, Unavailable)
                }
                _ => (Local, InvalidInput),
            };
        }
        if let Some(error) = error.downcast_ref::<IoError>() {
            return match error.kind() {
                IoErrorKind::TimedOut => (Transport, Timeout),
                IoErrorKind::ConnectionRefused
                | IoErrorKind::ConnectionReset
                | IoErrorKind::ConnectionAborted
                | IoErrorKind::NetworkUnreachable
                | IoErrorKind::HostUnreachable => (Transport, Unavailable),
                _ => (Local, Internal),
            };
        }
    }
    // DNS streams may finish without an address or return resolver-specific errors.
    (Transport, Unavailable)
}

fn classify_transport_code(
    code: TransportErrorCode,
) -> (ConnectionErrorDomain, ConnectionErrorKind) {
    if code == TransportErrorCode::CONNECTION_REFUSED {
        (Transport, Unavailable)
    } else if code.tls_alert() == Some(TLS_NO_APPLICATION_PROTOCOL) {
        (Application, ProtocolError)
    } else if code.tls_alert().is_some() {
        // TLS alerts include certificate failures; fail closed across speculative races.
        (Application, Authentication)
    } else {
        (Application, ProtocolError)
    }
}
