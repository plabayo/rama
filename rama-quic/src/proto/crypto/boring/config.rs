use std::{
    fmt,
    num::NonZeroUsize,
    sync::{Arc, LazyLock},
};

use parking_lot::Mutex;
use rama_core::{
    error::{ArcError, BoxError, BoxErrorExt as _, ErrorContext as _},
    extensions::{Extension, Extensions},
};
use rama_crypto::dep::boring::{
    error::ErrorStack,
    ex_data::Index,
    ssl::{
        Ssl, SslAcceptorBuilder, SslContext, SslOptions, SslRef, SslSessionCacheMode, SslVersion,
    },
};
use rama_net::{
    address::Host,
    client::ConnectorTarget,
    tls::{AlpnPolicy, ServerName, TargetEchConfig, TlsAlpn},
};
use rama_quic_proto::{
    ConnectionId, Side, TransportError, Version, transport_parameters::TransportParameters,
};
use rama_tls::{
    ProtocolVersion, TlsSupportedVersions,
    alpn::{self, AlpnError},
    client::{
        EchRequirement, TargetEchResolution, TlsClientConfig, TlsEncryptedClientHello,
        TlsProfilePreparation, resolve_target_ech,
    },
    keylog::KeyLogLease,
    server::TlsServerConfig,
};
use rama_tls_boring::{
    client::{
        TlsClientSession, TlsClientSessionCache, TlsClientSessionDomain, TlsClientSessionKey,
        TlsConnectorContext, TlsConnectorContextBuilder,
    },
    server::{BoringTlsAcceptorConfig, IssuedCertificate, TlsAcceptorData},
};

use super::{
    ServerVerification, packet,
    session::{TlsSession, crypto_error},
};
use crate::{
    proto::{
        ConnectError, ServerCrypto,
        crypto::{
            self,
            config::{ClientSessionPolicy, ServerSessionPolicy, TlsConfigError, TlsOptions},
        },
    },
    tls::ClientHandshake,
};

/// Per-connection TLS setup, in a TLS configuration's extensions: callbacks a relay needs on
/// one connection only, such as pausing egress at a CertificateRequest.
#[derive(Clone, Extension)]
#[extension(tags(tls))]
pub(crate) struct HandshakeInitializer(
    pub(crate) Arc<dyn Fn(&mut SslRef) -> Result<(), BoxError> + Send + Sync>,
);

impl fmt::Debug for HandshakeInitializer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HandshakeInitializer")
            .finish_non_exhaustive()
    }
}

/// Runs once on a connection whose TLS handshake completed, with its finished session: for
/// state that may only be read once the peer proved what it presented.
#[derive(Clone)]
pub(crate) struct HandshakeCompleted(pub(crate) Arc<dyn Fn(&SslRef) + Send + Sync>);

static HANDSHAKE_COMPLETED_INDEX: LazyLock<Result<Index<Ssl, HandshakeCompleted>, ErrorStack>> =
    LazyLock::new(Ssl::new_ex_index::<HandshakeCompleted>);

/// Run `hook` once this connection's handshake completes.
pub(crate) fn on_handshake_completed(
    ssl: &mut SslRef,
    hook: impl Fn(&SslRef) + Send + Sync + 'static,
) -> Result<(), BoxError> {
    let index = HANDSHAKE_COMPLETED_INDEX.clone()?;
    ssl.set_ex_data(index, HandshakeCompleted(Arc::new(hook)));
    Ok(())
}

/// The hook [`on_handshake_completed`] installed on this connection, if any.
pub(crate) fn handshake_completed_hook(ssl: &SslRef) -> Option<HandshakeCompleted> {
    let index = HANDSHAKE_COMPLETED_INDEX.as_ref().ok()?;
    ssl.ex_data(*index).cloned()
}

struct Ticket {
    session: TlsClientSession,
    params: TransportParameters,
}

/// Tickets by server, security-derived session scope and negotiated QUIC version.
/// A connector cache retains at most 64 such keys, with two tickets per key;
/// native configuration eviction does not change its session domain (RFC 9369 §5).
type Tickets = TlsClientSessionCache<(TlsClientSessionKey, Version), Ticket>;

const MAX_TICKET_HOSTS: NonZeroUsize = NonZeroUsize::new(64).unwrap();
const TICKETS_PER_HOST: NonZeroUsize = NonZeroUsize::new(2).unwrap();

/// One bounded ticket store for a connector cache's sibling native configurations.
#[derive(Clone, Debug, Extension)]
#[extension(tags(tls))]
pub(crate) struct SharedClientSessions {
    tickets: Arc<Tickets>,
    domain: TlsClientSessionDomain,
}

impl SharedClientSessions {
    pub(crate) fn defaults() -> Extensions {
        let shared = Self {
            tickets: Arc::new(Tickets::new(MAX_TICKET_HOSTS, TICKETS_PER_HOST)),
            domain: TlsClientSessionDomain::new(),
        };
        let extensions = Extensions::new();
        extensions.insert(shared.domain);
        extensions.insert(shared);
        extensions
    }
}

struct TicketState {
    /// The connection's version, which compatible negotiation may still change.
    version: Arc<Mutex<Version>>,
    params: Arc<Mutex<Option<TransportParameters>>>,
}

// BoringSSL ex-data indices live for the process lifetime. Register one slot
// for this type; ticket contents and their caches remain connection/config local.
static TICKET_INDEX: LazyLock<Result<Index<Ssl, TicketState>, ErrorStack>> =
    LazyLock::new(Ssl::new_ex_index::<TicketState>);

pub(crate) struct QuicClientConfig {
    ech: Option<ClientEchConfig>,
    context: TlsConnectorContext,
    sessions: Option<ClientSessions>,
    early_data: bool,
    initializer: Option<HandshakeInitializer>,
    prepared: Option<Box<PreparedClient>>,
}

/// Endpoint configuration and effective policy retained for fresh handshakes.
struct ClientEchConfig {
    config: TargetEchConfig,
    requirement: EchRequirement,
}

/// Preparation retains the first native SSL object; retries use the same context
/// and initializer but obtain their own ephemeral handshake state.
struct PreparedClient {
    peer: ServerName,
    first: Mutex<Option<Ssl>>,
}

// Keeping the cache and callback together makes Fresh incapable of consulting
// a ticket store or retaining new tickets. Full offers can retain new
// tickets while suppressing lookup of older ones.
struct ClientSessions {
    tickets: Arc<Tickets>,
    ticket_index: Index<Ssl, TicketState>,
    offer: ClientHandshake,
}

impl ClientSessions {
    fn resume(
        &self,
        context: &TlsConnectorContext,
        ssl: &mut SslRef,
        host: &ServerName,
        version: Version,
        ech: bool,
    ) -> Result<Option<TransportParameters>, BoxError> {
        let required = match self.offer {
            ClientHandshake::Auto => false,
            ClientHandshake::Full => return Ok(None),
            ClientHandshake::Resumed => true,
        };
        if let Some(key) = context.session_key(host).map(|key| key.with_ech(ech))
            && let Some(ticket) = self.tickets.pop(&(key, version))
        {
            ticket.session.resume_on(ssl)?;
            return Ok(Some(ticket.params));
        }
        if required {
            return Err(BoxError::from_static_str(
                "resumed TLS requires a current peer-issued ticket",
            ));
        }
        Ok(None)
    }
}

fn validate_versions(versions: Option<&TlsSupportedVersions>) -> Result<(), TlsConfigError> {
    if versions.is_some_and(|v| !v.0.is_empty() && !v.0.contains(&ProtocolVersion::TLSv1_3)) {
        return Err(TlsConfigError::Tls13Required);
    }
    Ok(())
}

fn validate_alpn(alpn: Option<&TlsAlpn>, options: TlsOptions) -> Result<(), TlsConfigError> {
    alpn::validate_alpn(
        alpn.into_iter()
            .flat_map(|list| list.0.iter().map(|protocol| protocol.as_bytes())),
        AlpnPolicy::Require,
    )
    .map_err(|error| match error {
        AlpnError::Required if options.alpn == AlpnPolicy::OutOfBandAgreement => {
            TlsConfigError::UnsupportedOutOfBandAgreement
        }
        AlpnError::Required => TlsConfigError::AlpnRequired,
        AlpnError::Invalid => TlsConfigError::InvalidAlpn,
    })
}

impl QuicClientConfig {
    pub(crate) fn from_rama(
        config: &TlsClientConfig,
        options: TlsOptions,
    ) -> Result<Self, TlsConfigError> {
        Self::from_rama_with_verification(config, options, None)
    }

    pub(crate) fn for_mitm(
        config: &TlsClientConfig,
        peer: &ServerName,
    ) -> Result<(Self, Option<ServerName>, Option<ServerName>), TlsConfigError> {
        use rama_tls::client::{ServerVerifyMode, TlsClientSni, TlsServerVerify};

        let (config, resolution) = Self::prepare_rama_config(config)?;
        let native = Self::from_rama_with_resolved_ech(
            &config,
            TlsOptions::default(),
            None,
            resolution.as_ref(),
        )?;
        let extensions = config.as_extensions();
        let name = extensions.get_ref::<ServerName>().unwrap_or(peer);
        let authenticated_identity = extensions
            .get_ref::<TlsServerVerify>()
            .is_none_or(|verify| verify.0 != ServerVerifyMode::Disable)
            .then(|| name.clone());
        let sni = extensions
            .get_ref::<TlsClientSni>()
            .copied()
            .unwrap_or_default();
        // The configured inner name does not identify ECH's visible ClientHello.
        let wire_sni = (native.ech.is_none() && sni.sends(name)).then(|| match name.as_domain() {
            Some(domain) if domain.is_fqdn() && sni != TlsClientSni::Verbatim => {
                ServerName::from(domain.as_non_fqdn().into_owned())
            }
            _ => name.clone(),
        });
        Ok((native, authenticated_identity, wire_sni))
    }

    pub(crate) fn from_rama_with_verification(
        config: &TlsClientConfig,
        options: TlsOptions,
        verification: Option<&ServerVerification>,
    ) -> Result<Self, TlsConfigError> {
        let (config, resolution) = Self::prepare_rama_config(config)?;
        Self::from_rama_with_resolved_ech(&config, options, verification, resolution.as_ref())
    }

    fn prepare_rama_config(
        config: &TlsClientConfig,
    ) -> Result<(TlsClientConfig, Option<TargetEchResolution>), TlsConfigError> {
        let config = config.clone();
        let extensions = config.as_extensions();
        let resolution = extensions
            .get_ref::<ConnectorTarget>()
            .map(|target| resolve_target_ech(extensions, &target.as_authority(), true))
            .transpose()?;
        if let Some(resolution) = &resolution {
            TlsProfilePreparation::apply(resolution, extensions, extensions)?;
        }
        Ok((config, resolution))
    }

    pub(crate) fn from_rama_with_resolved_ech(
        config: &TlsClientConfig,
        options: TlsOptions,
        verification: Option<&ServerVerification>,
        resolution: Option<&TargetEchResolution>,
    ) -> Result<Self, TlsConfigError> {
        let resolved;
        let config = if resolution.is_some() {
            resolved = config.clone();
            // With a profile, ECH follows the profile and the target's resolution.
            let extensions = config.as_extensions();
            if resolution.is_some_and(|resolution| resolution.config.is_some())
                && (extensions.contains::<TlsProfilePreparation>()
                    || !extensions.contains::<TlsEncryptedClientHello>())
            {
                resolved
                    .as_extensions()
                    .insert(TlsEncryptedClientHello(true));
            }
            &resolved
        } else {
            config
        };
        let extensions = config.as_extensions();
        let ech = if let Some((target, resolution)) =
            extensions.get_ref::<ConnectorTarget>().zip(resolution)
        {
            let requirement = if resolution.required {
                EchRequirement::Required
            } else {
                EchRequirement::Optional
            };
            resolution.config.clone().map(|bytes| ClientEchConfig {
                config: TargetEchConfig::new(target.as_authority().into_owned(), bytes),
                requirement,
            })
        } else {
            let (requirement, _) = EchRequirement::effective(extensions)?;
            if requirement == EchRequirement::Required {
                return Err(TlsConfigError::InvalidConfiguration(
                    BoxError::from_static_str(if extensions.contains::<TargetEchConfig>() {
                        "required QUIC ECH needs an explicit physical endpoint"
                    } else {
                        "required QUIC ECH has no endpoint configuration"
                    }),
                ));
            }
            None
        };
        validate_versions(extensions.get_ref::<TlsSupportedVersions>())?;
        validate_alpn(extensions.get_ref::<TlsAlpn>(), options)?;
        let handshake = extensions
            .get_ref::<ClientHandshake>()
            .copied()
            .unwrap_or_default();
        if handshake == ClientHandshake::Resumed
            && options.client_sessions == ClientSessionPolicy::Fresh
        {
            return Err(TlsConfigError::InvalidConfiguration(
                BoxError::from_static_str("resumed TLS conflicts with the fresh client policy"),
            ));
        }
        let mut builder = match verification {
            Some(verification) => {
                TlsConnectorContextBuilder::with_server_verification(config, verification)?
            }
            None => TlsConnectorContextBuilder::try_from(config)?,
        };
        if builder
            .max_proto_version()
            .is_some_and(|version| version != SslVersion::TLS1_3)
        {
            return Err(TlsConfigError::Tls13Required);
        }
        let sessions = if options.client_sessions == ClientSessionPolicy::Reuse {
            let tickets = config
                .as_extensions()
                .get_ref::<SharedClientSessions>()
                .map(|shared| shared.tickets.clone())
                .unwrap_or_else(|| Arc::new(Tickets::new(MAX_TICKET_HOSTS, TICKETS_PER_HOST)));
            let callback_tickets = tickets.clone();
            let ticket_index = *TICKET_INDEX
                .as_ref()
                .map_err(|error| TlsConfigError::InvalidConfiguration(error.clone().into()))?;
            builder.set_new_session_callback(move |ssl, session| {
                if let Some(state) = ssl.ex_data(ticket_index)
                    && let Some(params) = state.params.lock().clone()
                {
                    callback_tickets.insert(
                        (session.key().clone(), *state.version.lock()),
                        Ticket { session, params },
                    );
                }
            });
            Some(ClientSessions {
                tickets,
                ticket_index,
                offer: handshake,
            })
        } else {
            None
        };
        let early_data = options.early_data && ech.is_none();
        Ok(Self {
            ech,
            context: builder.build(),
            prepared: None,
            sessions,
            early_data,
            initializer: config
                .as_extensions()
                .get_ref::<HandshakeInitializer>()
                .cloned(),
        })
    }
}

impl QuicClientConfig {
    pub(crate) fn prepare_fresh(
        config: &TlsClientConfig,
        peer: ServerName,
    ) -> Result<Self, TlsConfigError> {
        Self::from_rama(
            config,
            TlsOptions::default().with_client_sessions(ClientSessionPolicy::Fresh),
        )?
        .prepare_ssl(peer)
    }

    pub(crate) fn prepare_client(
        config: &TlsClientConfig,
        options: TlsOptions,
        peer: ServerName,
        handshake: ClientHandshake,
    ) -> Result<Self, TlsConfigError> {
        Self::from_rama(config, options)?.with_handshake(peer, handshake)
    }

    pub(crate) fn with_handshake(
        mut self,
        peer: ServerName,
        handshake: ClientHandshake,
    ) -> Result<Self, TlsConfigError> {
        match (&mut self.sessions, handshake) {
            (Some(sessions), offer) => sessions.offer = offer,
            (None, ClientHandshake::Auto | ClientHandshake::Full) => {}
            (None, ClientHandshake::Resumed) => {
                return Err(TlsConfigError::InvalidConfiguration(
                    BoxError::from_static_str("resumed TLS conflicts with the fresh client policy"),
                ));
            }
        }
        self.prepare_ssl(peer)
    }

    fn prepare_ssl(mut self, peer: ServerName) -> Result<Self, TlsConfigError> {
        let (_, mut ssl) = self.configure_ssl(Some(peer.clone()))?;
        if let Some(initializer) = &self.initializer {
            (initializer.0)(&mut ssl)?;
        }
        self.prepared = Some(Box::new(PreparedClient {
            peer,
            first: Mutex::new(Some(ssl)),
        }));
        Ok(self)
    }

    /// Configure one session for the configured server name, or else `peer`.
    fn configure_ssl(&self, peer: Option<ServerName>) -> Result<(ServerName, Ssl), BoxError> {
        let mut data = self.context.configure()?;
        if let Some(ech) = &self.ech {
            let extensions = Extensions::new();
            extensions.insert(ech.config.clone());
            extensions.insert(ech.requirement);
            extensions.insert(TlsEncryptedClientHello(true));
            data.configure_target_ech(&extensions, ech.config.target())?;
        }
        let server_name = data
            .server_name
            .take()
            .or(peer)
            .context("server identity is not a DNS name or IP address")?;
        data.server_name = Some(server_name.clone());
        Ok((server_name, data.into_ssl()?))
    }
}

impl crypto::ClientConfig for QuicClientConfig {
    fn start_session(
        self: Arc<Self>,
        version: Version,
        server_name: &str,
        params: &TransportParameters,
    ) -> Result<Box<dyn crypto::Session>, ConnectError> {
        let wire = packet::wire(version).ok_or(ConnectError::UnsupportedVersion)?;
        let host = Host::try_from(server_name)
            .map_err(|_error| ConnectError::InvalidServerName(server_name.into()))?;
        // A configured server name still serves a connect name that is not one.
        let peer = ServerName::try_from(host).ok();
        // Reject another destination before consuming the prepared session.
        let (host, mut ssl, initializer) = if let Some(prepared) = &self.prepared {
            if peer.as_ref() != Some(&prepared.peer) {
                return Err(ConnectError::InvalidServerName(server_name.into()));
            }
            let first = prepared.first.lock().take();
            let ssl = if let Some(ssl) = first {
                ssl
            } else {
                let (_, mut ssl) = self
                    .configure_ssl(Some(prepared.peer.clone()))
                    .map_err(|error| ConnectError::Crypto(crypto_error(error)))?;
                if let Some(initializer) = &self.initializer {
                    (initializer.0)(&mut ssl)
                        .map_err(|error| ConnectError::Crypto(crypto_error(error)))?;
                }
                ssl
            };
            (prepared.peer.clone(), ssl, None)
        } else {
            let (host, ssl) = self
                .configure_ssl(peer)
                .map_err(|error| ConnectError::Crypto(crypto_error(error)))?;
            (host, ssl, self.initializer.as_ref())
        };
        let peer_params = Arc::new(Mutex::new(None));
        let negotiated = Arc::new(Mutex::new(version));
        let remembered = if let Some(sessions) = &self.sessions {
            ssl.set_ex_data(
                sessions.ticket_index,
                TicketState {
                    version: negotiated.clone(),
                    params: peer_params.clone(),
                },
            );
            sessions
                .resume(&self.context, &mut ssl, &host, version, self.ech.is_some())
                .map_err(|error| ConnectError::Crypto(crypto_error(error)))?
        } else {
            None
        };
        let mut session = TlsSession::new(
            ssl,
            Side::Client,
            wire,
            wire,
            params,
            TlsOptions::default().with_early_data(self.early_data),
            initializer,
            remembered,
            peer_params,
        )
        .map_err(ConnectError::Crypto)?;
        session.track_version(negotiated);
        session.store_peer_chain = self.context.stores_server_certificate_chain();
        Ok(Box::new(session))
    }
    fn supports_version_switch(&self) -> bool {
        true
    }
    fn resumable_version(&self, server_name: &str) -> Option<Version> {
        let sessions = self.sessions.as_ref()?;
        if sessions.offer == ClientHandshake::Full {
            return None;
        }
        let name = ServerName::try_from(Host::try_from(server_name).ok()?).ok()?;
        let key = self
            .context
            .session_key(&name)?
            .with_ech(self.ech.is_some());
        let keys = [Version::V1, Version::V2].map(|version| (key.clone(), version));
        sessions
            .tickets
            .most_recent(&keys)
            .map(|(_, version)| *version)
    }
}

impl QuicClientConfig {
    /// Tests: relabel the tickets for `server_name` from one version to another, to offer a
    /// ticket from one version to a server session in another.
    #[cfg(test)]
    pub(super) fn relabel_tickets(&self, server_name: &str, from: Version, to: Version) {
        let name = server_name.parse::<ServerName>().unwrap();
        let key = self
            .context
            .session_key(&name)
            .unwrap()
            .with_ech(self.ech.is_some());
        let sessions = self.sessions.as_ref().unwrap();
        let mut tickets = Vec::new();
        while let Some(ticket) = sessions.tickets.pop(&(key.clone(), from)) {
            tickets.push(ticket);
        }
        for ticket in tickets.into_iter().rev() {
            sessions.tickets.insert((key.clone(), to), ticket);
        }
    }
}

pub(crate) struct QuicServerConfig {
    ech: bool,
    /// The certificate issued for this connection, installed on its session; without one the
    /// contexts carry the identity.
    issued: Option<IssuedCertificate>,
    /// One context per standardized version: BoringSSL resumes a session only under the
    /// session-ID context that issued it, which scopes tickets by version (RFC 9369 §5).
    contexts: [Arc<SslContext>; 2],
    early_data: bool,
    early_data_context: Option<[u8; 32]>,
    store_peer_chain: bool,
    initializer: Option<HandshakeInitializer>,
    /// Keeps the contexts' keylog sink in use while this configuration can serve.
    _keylog: Option<KeyLogLease>,
}

/// Issues a certificate per ClientHello, installed on the session of a connection that shares
/// the contexts, and with them the session tickets they issue.
pub(crate) struct QuicServerCertIssuer {
    data: TlsAcceptorData,
    contexts: [Arc<SslContext>; 2],
    early_data: bool,
    early_data_context: Option<[u8; 32]>,
    initializer: Option<HandshakeInitializer>,
    keylog: Option<KeyLogLease>,
}

/// The server TLS configured by `config`: fixed, or resolved per ClientHello when it issues
/// certificates.
pub(crate) fn server_config_from_rama(
    config: &TlsServerConfig,
    options: TlsOptions,
) -> Result<ServerCrypto, TlsConfigError> {
    let data = acceptor_data(config, options)?;
    let initializer = config
        .as_extensions()
        .get_ref::<HandshakeInitializer>()
        .cloned();
    if let Some(provider) = config
        .as_extensions()
        .get_ref::<rama_tls_boring::server::BoringServerEchKeys>()
    {
        return Ok(ServerCrypto::Fixed(Arc::new(QuicServerConfig::with_ech(
            &data,
            provider,
            options,
            initializer,
        )?)));
    }
    Ok(if data.issues_certificates() {
        ServerCrypto::Resolver(Arc::new(QuicServerCertIssuer {
            contexts: contexts(|| data.acceptor_builder_without_identity(), options)?.map(Arc::new),
            keylog: data.keylog_lease(),
            data,
            early_data: options.early_data,
            early_data_context: options.early_data_context,
            initializer,
        }))
    } else {
        ServerCrypto::Fixed(Arc::new(QuicServerConfig::fixed(
            &data,
            options,
            initializer,
        )?))
    })
}

fn acceptor_data(
    config: &TlsServerConfig,
    options: TlsOptions,
) -> Result<TlsAcceptorData, TlsConfigError> {
    options.validate_server()?;
    let pieces = BoringTlsAcceptorConfig::from_extensions(config.as_extensions());
    validate_versions(pieces.versions)?;
    validate_alpn(pieces.alpn, options)?;
    Ok(TlsAcceptorData::try_from(pieces)?)
}

impl QuicServerConfig {
    fn with_ech(
        data: &TlsAcceptorData,
        provider: &rama_tls_boring::server::BoringServerEchKeys,
        options: TlsOptions,
        initializer: Option<HandshakeInitializer>,
    ) -> Result<Self, TlsConfigError> {
        let [v1, v2] = contexts(|| data.callback_acceptor_builder(true), options)?;
        let native = [provider.0.bind_context(v1)?, provider.0.bind_context(v2)?];
        Ok(Self {
            ech: true,
            issued: None,
            contexts: native,
            early_data: options.early_data,
            early_data_context: options.early_data_context,
            store_peer_chain: data.stores_client_certificate_chain(),
            initializer,
            _keylog: data.keylog_lease(),
        })
    }

    /// A fixed identity; [`server_config_from_rama`] also takes certificate issuers.
    #[cfg(test)]
    pub(crate) fn from_rama(
        config: &TlsServerConfig,
        options: TlsOptions,
    ) -> Result<Self, TlsConfigError> {
        let data = acceptor_data(config, options)?;
        if let Some(provider) = config
            .as_extensions()
            .get_ref::<rama_tls_boring::server::BoringServerEchKeys>()
        {
            return Self::with_ech(&data, provider, options, None);
        }
        if data.issues_certificates() {
            return Err(TlsConfigError::UnsupportedDynamicConfig);
        }
        Self::fixed(&data, options, None)
    }

    fn fixed(
        data: &TlsAcceptorData,
        options: TlsOptions,
        initializer: Option<HandshakeInitializer>,
    ) -> Result<Self, TlsConfigError> {
        Ok(Self {
            ech: false,
            issued: None,
            contexts: contexts(|| data.clone().into_static_acceptor_builder(), options)?
                .map(Arc::new),
            early_data: options.early_data,
            early_data_context: options.early_data_context,
            store_peer_chain: data.stores_client_certificate_chain(),
            initializer,
            _keylog: data.keylog_lease(),
        })
    }
}

fn contexts(
    builder: impl Fn() -> Result<SslAcceptorBuilder, BoxError>,
    options: TlsOptions,
) -> Result<[SslContext; 2], TlsConfigError> {
    let context = |version: Version| -> Result<SslContext, TlsConfigError> {
        let mut builder = builder()?;
        if options.server_sessions == ServerSessionPolicy::Fresh {
            builder.set_session_cache_mode(SslSessionCacheMode::OFF);
            builder.set_options(SslOptions::NO_TICKET);
        }
        let invalid = |error: ErrorStack| TlsConfigError::InvalidConfiguration(error.into());
        builder
            .set_min_proto_version(Some(SslVersion::TLS1_3))
            .map_err(invalid)?;
        builder
            .set_max_proto_version(Some(SslVersion::TLS1_3))
            .map_err(invalid)?;
        builder
            .set_session_id_context(&version.to_be_bytes())
            .map_err(invalid)?;
        Ok(builder.build().into_context())
    };
    Ok([context(Version::V1)?, context(Version::V2)?])
}

pub(crate) fn server_initial_keys(
    version: Version,
    cid: &ConnectionId,
) -> Result<crypto::Keys, crypto::InitialKeysError> {
    let wire = packet::wire(version).ok_or(crypto::InitialKeysError::UnsupportedVersion)?;
    packet::initial_keys(wire, cid, Side::Server).map_err(crypto::InitialKeysError::Crypto)
}

pub(crate) fn retry_tag(
    version: Version,
    cid: &ConnectionId,
    packet: &[u8],
) -> Result<[u8; 16], crypto::CryptoError> {
    let wire = packet::wire(version).ok_or(crypto::CryptoError::new())?;
    packet::retry_tag(wire, cid, packet).map_err(|_error| crypto::CryptoError::new())
}

impl crypto::InitialServerConfig for QuicServerConfig {
    fn initial_keys(
        &self,
        version: Version,
        cid: &ConnectionId,
    ) -> Result<crypto::Keys, crypto::InitialKeysError> {
        server_initial_keys(version, cid)
    }
    fn retry_tag(
        &self,
        version: Version,
        cid: &ConnectionId,
        packet: &[u8],
    ) -> Result<[u8; 16], crypto::CryptoError> {
        retry_tag(version, cid, packet)
    }
}

impl crypto::ServerConfig for QuicServerConfig {
    fn start_session(
        self: Arc<Self>,
        version: Version,
        params: &TransportParameters,
    ) -> Result<Box<dyn crypto::Session>, TransportError> {
        self.start_with(version, version, params)
    }
    fn supports_compatible_negotiation(&self) -> bool {
        true
    }
    fn start_negotiated_session(
        self: Arc<Self>,
        original: Version,
        negotiated: Version,
        params: &TransportParameters,
    ) -> Result<Box<dyn crypto::Session>, TransportError> {
        self.start_with(original, negotiated, params)
    }
}

impl crypto::InitialServerConfig for QuicServerCertIssuer {
    fn initial_keys(
        &self,
        version: Version,
        cid: &ConnectionId,
    ) -> Result<crypto::Keys, crypto::InitialKeysError> {
        server_initial_keys(version, cid)
    }
    fn retry_tag(
        &self,
        version: Version,
        cid: &ConnectionId,
        packet: &[u8],
    ) -> Result<[u8; 16], crypto::CryptoError> {
        retry_tag(version, cid, packet)
    }
}

impl crypto::ServerConfigResolver for QuicServerCertIssuer {
    fn resolve(
        self: Arc<Self>,
        client_hello: crypto::ClientHelloMessage,
    ) -> crypto::ServerConfigLookup {
        Box::pin(async move {
            if let Some(certificate) = self
                .data
                .reusable_certificate(client_hello.client_hello())
                .await
            {
                return Ok(crypto::ServerConfigResolution::Ready(
                    self.config_with(certificate),
                ));
            }
            Ok(crypto::ServerConfigResolution::Pending(Box::pin(
                async move {
                    let certificate = self
                        .data
                        .issue_certificate(client_hello.client_hello())
                        .await?;
                    Ok(self.config_with(certificate))
                },
            )))
        })
    }
}

impl QuicServerCertIssuer {
    fn config_with(&self, certificate: IssuedCertificate) -> Arc<dyn crypto::ServerConfig> {
        Arc::new(QuicServerConfig {
            ech: false,
            issued: Some(certificate),
            contexts: self.contexts.clone(),
            early_data: self.early_data,
            early_data_context: self.early_data_context,
            store_peer_chain: self.data.stores_client_certificate_chain(),
            initializer: self.initializer.clone(),
            _keylog: self.keylog.clone(),
        })
    }
}

impl QuicServerConfig {
    fn start_with(
        &self,
        original: Version,
        negotiated: Version,
        params: &TransportParameters,
    ) -> Result<Box<dyn crypto::Session>, TransportError> {
        let unsupported = || TransportError::INTERNAL_ERROR("unsupported QUIC version");
        let wire = packet::wire(negotiated).ok_or_else(unsupported)?;
        let early_wire = packet::wire(original).ok_or_else(unsupported)?;
        let context = &self.contexts[usize::from(negotiated == Version::V2)];
        let mut ssl = Ssl::new(context).map_err(|error| crypto_error(error.into()))?;
        if self.ech {
            rama_tls_boring::server::capture_client_hello(&mut ssl).map_err(|error| {
                TransportError::INTERNAL_ERROR("capture effective ClientHello")
                    .with_cause(ArcError::from_box_error(error))
            })?;
        }
        if let Some(certificate) = &self.issued {
            certificate.install(&mut ssl).map_err(|error| {
                TransportError::INTERNAL_ERROR("install the issued certificate")
                    .with_cause(ArcError::from_box_error(error))
            })?;
        }
        let mut session = TlsSession::new(
            ssl,
            Side::Server,
            wire,
            early_wire,
            params,
            TlsOptions {
                early_data: self.early_data,
                early_data_context: self.early_data_context,
                ..TlsOptions::default()
            },
            self.initializer.as_ref(),
            None,
            Arc::new(Mutex::new(None)),
        )?;
        session.store_peer_chain = self.store_peer_chain;
        session.server_ech = self.ech;
        Ok(Box::new(session))
    }
}

#[cfg(test)]
mod tests {
    use rama_net::tls::ApplicationProtocol;
    use rama_quic_proto::transport_parameters::TransportParameters;

    use super::{
        super::tests::{configs, handshake},
        *,
    };
    use crate::proto::crypto::{ClientConfig as _, ServerConfig as _, config::application_context};

    #[test]
    fn native_builds_prepare_in_an_independent_overlay() {
        let (client, _) = configs();
        client
            .as_extensions()
            .insert(ConnectorTarget::Authority("localhost:443".parse().unwrap()));
        client
            .as_extensions()
            .insert(TlsProfilePreparation::new(|_, effective, request| {
                effective.insert(ClientHandshake::Full);
                request.insert(ClientHandshake::Full);
                Ok(Extensions::new())
            }));
        let entries = client.as_extensions().self_iter_all().count();
        for _ in 0..3 {
            QuicClientConfig::from_rama(&client, TlsOptions::default()).unwrap();
            assert_eq!(client.as_extensions().self_iter_all().count(), entries);
            assert!(
                client
                    .as_extensions()
                    .get_ref::<ClientHandshake>()
                    .is_none()
            );
        }
    }

    #[test]
    fn server_without_ech_keys_reports_no_acceptance() {
        let (client, server) = configs();
        let client = Arc::new(QuicClientConfig::from_rama(&client, TlsOptions::default()).unwrap());
        let server = Arc::new(QuicServerConfig::from_rama(&server, TlsOptions::default()).unwrap());
        let params = |id| TransportParameters {
            initial_src_cid: Some(ConnectionId::new(&[id])),
            ..TransportParameters::default()
        };
        let mut c = client
            .start_session(Version::V1, "localhost", &params(1))
            .unwrap();
        let mut s = server.start_session(Version::V1, &params(2)).unwrap();
        handshake(&mut *c, &mut *s).unwrap();
        assert_eq!(c.ech_accepted(), Some(false));
        assert_eq!(s.ech_accepted(), None);
    }

    #[test]
    fn early_context_changes_reject_old_tickets_and_accept_new_ones() {
        let (client, server) = configs();
        let options = TlsOptions::default()
            .with_early_data(true)
            .with_early_data_context(b"old settings");
        let client = Arc::new(QuicClientConfig::from_rama(&client, options).unwrap());
        let mut server = Arc::new(QuicServerConfig::from_rama(&server, options).unwrap());
        let mut params = TransportParameters {
            initial_src_cid: Some(ConnectionId::new(&[2])),
            ..TransportParameters::default()
        };
        params.initial_max_data = 1024u32.into();
        // Accept the same context, lower application settings, mint a new ticket,
        // flip back, then lower QUIC flow control without changing the application.
        for (context, limit, accepted) in [
            (b"old settings".as_slice(), 1024, false),
            (b"old settings", 1024, true),
            (b"new settings", 1024, false),
            (b"new settings", 1024, true),
            (b"old settings", 1024, false),
            (b"old settings", 1024, true),
            (b"old settings", 512, false),
            (b"old settings", 512, true),
        ] {
            Arc::get_mut(&mut server).unwrap().early_data_context =
                Some(application_context(context));
            params.initial_max_data = (limit as u32).into();
            let mut c = client
                .clone()
                .start_session(
                    Version::V1,
                    "localhost",
                    &TransportParameters {
                        initial_src_cid: Some(ConnectionId::new(&[1])),
                        ..TransportParameters::default()
                    },
                )
                .unwrap();
            let mut s = server.clone().start_session(Version::V1, &params).unwrap();
            handshake(&mut *c, &mut *s).unwrap();
            assert_eq!(
                c.early_data_accepted(),
                Some(accepted),
                "context={context:?}, limit={limit}"
            );
        }
    }

    #[test]
    fn server_early_data_requires_an_application_context() {
        let (_, server) = configs();
        let options = TlsOptions::default().with_early_data(true);
        assert!(matches!(
            QuicServerConfig::from_rama(&server, options),
            Err(TlsConfigError::EarlyDataContextRequired)
        ));
        assert!(matches!(
            server_config_from_rama(&server, options),
            Err(TlsConfigError::EarlyDataContextRequired)
        ));
    }

    #[test]
    fn repeated_client_configs_reuse_the_process_ticket_slot() {
        let config =
            TlsClientConfig::new().with_alpn([ApplicationProtocol::HTTP_3].into_iter().collect());
        let first = QuicClientConfig::from_rama(&config, TlsOptions::default()).unwrap();
        for _ in 0..32 {
            let next = QuicClientConfig::from_rama(&config, TlsOptions::default()).unwrap();
            let first = first.sessions.as_ref().unwrap();
            let next = next.sessions.as_ref().unwrap();
            assert_eq!(next.ticket_index.as_raw(), first.ticket_index.as_raw());
            assert!(!Arc::ptr_eq(&next.tickets, &first.tickets));
        }
    }
}

#[cfg(test)]
mod ech_tests;
