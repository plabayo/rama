use std::{
    borrow::Cow,
    fmt,
    sync::{Arc, LazyLock},
};

use moka::sync::Cache;
use rama_boring::{
    asn1::Asn1Time,
    bn::{BigNum, MsbOption},
    hash::MessageDigest,
    pkey::{PKey, Private},
    rsa::Rsa,
    sha::sha256,
    ssl::{
        ClientHelloShape, ConnectConfiguration, EchGreaseShape, ExtensionType, GreaseLists,
        GreaseValues, Padding, SslConnector, SslConnectorBuilder, SslCredential, SslCurve,
        SslMethod, SslOptions, SslRef, SslSessionCacheMode, SslSignatureAlgorithm, SslVerifyMode,
        SslVersion, UnknownValues,
    },
    x509::{
        X509,
        extension::{BasicConstraints, KeyUsage, SubjectKeyIdentifier},
        store::X509Store,
    },
};
use rama_core::{
    bytes::Bytes,
    combinators::Either,
    conversion::RamaTryInto,
    error::{BoxError, BoxErrorExt as _, ErrorContext, ErrorExt},
    telemetry::tracing::{debug, trace},
};
use rama_crypto::{dep::x509_parser::nom::AsBytes, platform_verifier::PlatformVerifier};
use rama_net::{
    address::HostWithPort,
    tls::{ApplicationProtocol, ServerName, TargetEchConfig},
};
use rama_tls::{
    ExtensionId, KeyLogIntent, ProtocolVersion, SignatureScheme, SupportedGroup,
    client::{
        ClientAuth, ClientHandshake, DynTlsServerCertChainPolicy, ServerVerificationScope,
        ServerVerifyMode, TargetEchResolution, TlsClientConfig, TlsClientSni, TlsPoolId,
        TlsServerCertPins, TlsServerTrust, resolve_target_ech,
    },
    keylog::{KeyLogLease, KeyLogSink, open_intent_sink},
};
use rama_utils::macros::generate_set_and_with;

use crate::{
    certificate_compression::{
        NativeCertificateCompression, SUPPORTED_CERTIFICATE_COMPRESSION,
        add_certificate_compressors, native_certificate_compression,
    },
    client::{
        BoringServerTrustCache, BoringServerVerification,
        config::{BoringExtensionPresence, BoringTlsConnectorConfig},
        negotiable::version_supported,
        server_answer::ServerAnswerRecorder,
        session::{
            self, SessionStore, TlsClientSession, TlsClientSessionKey, TlsClientSessionStore,
        },
    },
    keylog_lease,
    type_conversion::native_unique,
};

/// The resolved native BoringSSL config consumed by [`super::TlsConnector`].
pub struct TlsConnectorData {
    pub config: ConnectConfiguration,
    pub(crate) ech_required: bool,
    pub(crate) ech_intent: Option<bool>,
    ech_configured: Option<TargetEchConfig>,
    pub store_server_certificate_chain: bool,
    pub store_server_hello: bool,
    pub server_name: Option<ServerName>,
    sni_policy: TlsClientSni,
    pub server_verify_mode: ServerVerifyMode,
    pub server_cert_pins: Option<TlsServerCertPins>,
    pub server_cert_chain_policy: Option<DynTlsServerCertChainPolicy>,
    platform_verifier: Option<Arc<PlatformVerifier>>,
    pub(super) client_handshake: ClientHandshake,
    remembers_sessions: bool,
    session_store: Option<SessionStore>,
    pub(crate) offered_versions: Option<Arc<[u16]>>,
    /// This connection is a user of the context's keylog sink until its session ends.
    keylog: Option<KeyLogLease>,
}

/// Shared client configuration, including native context callbacks and session state.
#[derive(Clone, Debug)]
pub struct TlsConnectorContext {
    connector: SslConnector,
    options: ConnectorOptions,
    /// The sink the native keylog callback feeds; each configured connection leases it.
    keylog: Option<Arc<dyn KeyLogSink>>,
}

/// A native context, cached apart from any config, with the keylog sink its callback feeds.
#[derive(Clone)]
pub(super) struct SharedConnector {
    connector: SslConnector,
    keylog: Option<Arc<dyn KeyLogSink>>,
}

impl SharedConnector {
    fn new((builder, keylog): (SslConnectorBuilder, Option<Arc<dyn KeyLogSink>>)) -> Self {
        Self {
            connector: builder.build(),
            keylog,
        }
    }

    #[cfg(test)]
    pub(super) fn connector(&self) -> &SslConnector {
        &self.connector
    }
}

/// Configures a reusable client TLS context before it is shared.
///
/// Conversion from Rama policy pins its native roots for this context.
/// Use [`super::TlsConnector`] to apply reloadable policies on every connection.
pub struct TlsConnectorContextBuilder {
    pub config: SslConnectorBuilder,
    options: ConnectorOptions,
    keylog: Option<Arc<dyn KeyLogSink>>,
}

impl fmt::Debug for TlsConnectorContextBuilder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TlsConnectorContextBuilder")
            .field("server_name", &self.options.server_name)
            .finish_non_exhaustive()
    }
}

#[derive(Clone, Debug)]
struct ConnectorOptions {
    ech_required: bool,
    ech_intent: Option<bool>,
    store_server_certificate_chain: bool,
    store_server_hello: bool,
    server_name: Option<ServerName>,
    sni_policy: TlsClientSni,
    server_verify_mode: ServerVerifyMode,
    server_cert_pins: Option<TlsServerCertPins>,
    server_cert_chain_policy: Option<DynTlsServerCertChainPolicy>,
    platform_verifier: Option<Arc<PlatformVerifier>>,
    wire: WirePlan,
    client_handshake: ClientHandshake,
    remembers_sessions: bool,
    session_store: Option<SessionStore>,
}

/// Every ClientHello setting, applied per connection: a native context carries only the
/// security policy, so one context serves every wire variant of that policy.
#[derive(Clone, Debug)]
struct WirePlan {
    cipher_list: Option<Vec<u16>>,
    alpn_protos: Option<Bytes>,
    curves: Option<ListPlan<SslCurve>>,
    key_shares: Option<ListPlan<SslCurve>>,
    versions: Option<Arc<[u16]>>,
    verify_algorithm_prefs: Option<Vec<SslSignatureAlgorithm>>,
    signature_algorithms: Option<Vec<u16>>,
    min_version: Option<SslVersion>,
    max_version: Option<SslVersion>,
    extension_order: Option<Vec<u16>>,
    permute_extensions: bool,
    requested_trust_anchors: Option<Vec<u8>>,
    grease: GreaseLists,
    grease_values: GreaseValues,
    client_hello_padding: Padding,
    legacy_extensions: bool,
    extension_presence: BoringExtensionPresence,
    unknown_values: UnknownValues,
    extension_bodies: Option<Arc<[(ExtensionId, Bytes)]>>,
    ocsp_stapling: bool,
    signed_cert_timestamps: bool,
    session_tickets: bool,
    certificate_compression: Vec<NativeCertificateCompression>,
    alps: Option<(Vec<ApplicationProtocol>, bool)>,
    record_size_limit: Option<u16>,
    server_padding_request: Option<u16>,
    delegated_credential_schemes: Option<Vec<SslSignatureAlgorithm>>,
    encrypted_client_hello: bool,
    ech_grease: Option<EchGreaseShape>,
}

/// A list set natively (typed, GREASE from the connection's GREASE lists), or exactly as
/// listed: GREASE codepoints are its GREASE slots and unknown values follow the
/// connection's unknown-value policy.
#[derive(Clone, Debug)]
enum ListPlan<T> {
    Native(Vec<T>),
    Raw(Vec<u16>),
}

impl WirePlan {
    /// The connection's ClientHello shape, unless every part of it is the default.
    fn shape(&self) -> Option<ClientHelloShape> {
        let defaults = self.grease.is_empty()
            && self.grease_values == GreaseValues::Fresh
            && self.client_hello_padding == Padding::Native
            && !self.legacy_extensions
            && self.extension_presence == BoringExtensionPresence::default()
            && self.unknown_values == UnknownValues::Drop
            && self.extension_bodies.is_none()
            && self.ech_grease.is_none();
        if defaults {
            return None;
        }
        let mut shape = ClientHelloShape::new();
        if !self.grease.is_empty() {
            shape.set_grease_lists(self.grease);
        }
        shape
            .set_grease_values(self.grease_values)
            .set_padding(self.client_hello_padding)
            .set_unknown_values(self.unknown_values)
            .set_legacy_extensions(self.legacy_extensions)
            .set_ec_point_formats(self.extension_presence.ec_point_formats)
            .set_omit_psk_key_exchange_modes(self.extension_presence.omit_psk_key_exchange_modes)
            .set_omit_renegotiation_info(self.extension_presence.omit_renegotiation_info)
            .set_ech_grease(self.ech_grease);
        for (id, body) in self
            .extension_bodies
            .iter()
            .flat_map(|bodies| bodies.iter())
        {
            shape.set_extension_body(ExtensionType::from(u16::from(*id)), body.to_vec());
        }
        Some(shape)
    }

    fn apply(&self, cfg: &mut ConnectConfiguration) -> Result<(), BoxError> {
        if let Some(shape) = self.shape() {
            cfg.set_client_hello_shape(&shape)
                .context("set ClientHello shape")?;
        }
        if self.permute_extensions {
            cfg.set_permute_extensions(true);
        } else if let Some(order) = &self.extension_order {
            cfg.set_extension_order(order)
                .context("set extension order")?;
        }
        if let Some(ids) = &self.requested_trust_anchors {
            cfg.set_requested_trust_anchors(ids)
                .context("set requested trust anchors")?;
        }
        if let Some(list) = &self.cipher_list {
            cfg.set_raw_cipher_list(list).context("set cipher list")?;
        }
        if let Some(protos) = &self.alpn_protos {
            cfg.set_alpn_protos(protos).context("set alpn protos")?;
        }
        match &self.curves {
            Some(ListPlan::Native(curves)) => cfg.set_curves(curves).context("set curves")?,
            Some(ListPlan::Raw(groups)) => cfg
                .set_raw_supported_groups(groups)
                .context("set supported groups")?,
            None => {}
        }
        match &self.key_shares {
            Some(ListPlan::Native(curves)) => cfg
                .set_client_key_shares(curves)
                .context("set client key shares")?,
            Some(ListPlan::Raw(groups)) => {
                cfg.set_raw_key_shares(groups).context("set key shares")?;
            }
            None => {}
        }
        if self.min_version.is_some() {
            cfg.set_min_proto_version(self.min_version)
                .context("set min proto version")?;
        }
        if self.max_version.is_some() {
            cfg.set_max_proto_version(self.max_version)
                .context("set max proto version")?;
        }
        if let Some(prefs) = &self.verify_algorithm_prefs {
            cfg.set_verify_algorithm_prefs(prefs)
                .context("set signature schemes (verify algorithm prefs)")?;
        }
        if let Some(algorithms) = &self.signature_algorithms {
            cfg.set_raw_signature_algorithms(algorithms)
                .context("set signature algorithms")?;
        }
        if let Some(versions) = &self.versions {
            cfg.set_raw_supported_versions(versions)
                .context("set supported versions")?;
        }
        if self.ocsp_stapling {
            cfg.enable_ocsp_stapling();
        }
        if self.signed_cert_timestamps {
            cfg.enable_signed_cert_timestamps();
        }
        if !self.session_tickets {
            cfg.set_options(SslOptions::NO_TICKET);
        }
        // The context registers every algorithm; a connection offers only its own.
        cfg.set_certificate_compression_algorithms(&self.certificate_compression)
            .context("set certificate compression algorithms")?;
        if let Some((alps_list, new_codepoint)) = &self.alps {
            cfg.set_alps_use_new_codepoint(*new_codepoint);
            for app_proto in alps_list {
                cfg.add_application_settings(app_proto.as_bytes())
                    .context("set alps application settings")?;
            }
        }
        if let Some(limit) = self.record_size_limit {
            cfg.set_record_size_limit(limit)
                .context("set record size limit")?;
        }
        if let Some(bytes) = self.server_padding_request {
            cfg.set_server_padding_request(bytes);
        }
        if let Some(schemes) = &self.delegated_credential_schemes {
            cfg.set_delegated_credential_schemes(schemes)
                .context("set delegated credential schemes")?;
        }
        if self.encrypted_client_hello {
            cfg.set_enable_ech_grease(true);
        }
        Ok(())
    }
}

impl TlsConnectorContextBuilder {
    generate_set_and_with!(
        /// Pass each established client session to `remember`. Resumption requires
        /// the same server, security policy and session domain.
        pub fn new_session_callback(
            mut self,
            remember: impl Fn(&mut SslRef, TlsClientSession) + Send + Sync + 'static,
        ) -> Self {
            self.options.remembers_sessions = true;
            self.config
                .set_session_cache_mode(SslSessionCacheMode::CLIENT);
            self.config.set_new_session_callback(move |ssl, session| {
                if let Some(session) = TlsClientSession::established(ssl, session) {
                    remember(ssl, session);
                }
            });
            self
        }
    );

    generate_set_and_with!(
        /// Keep the sessions this context establishes in `store`, and offer them on
        /// its later connections to the same server identity.
        pub fn session_store(mut self, store: Arc<dyn TlsClientSessionStore>) -> Self {
            let sink = store.clone();
            self.set_new_session_callback(move |_, session| sink.put(session));
            self.options.session_store = Some(SessionStore(store));
            self
        }
    );

    /// The highest version a connection offers, if configured.
    #[must_use]
    pub fn max_proto_version(&self) -> Option<SslVersion> {
        self.options.wire.max_version
    }

    pub fn build(self) -> TlsConnectorContext {
        TlsConnectorContext {
            connector: self.config.build(),
            options: self.options,
            keylog: self.keylog,
        }
    }
}

impl TlsConnectorContext {
    /// Whether the server's certificate chain is kept for the negotiated parameters.
    #[must_use]
    pub fn stores_server_certificate_chain(&self) -> bool {
        self.options.store_server_certificate_chain
    }

    /// Expected key for sessions established with `server` by this context.
    /// Security policy and domain are captured when the native context is built.
    pub fn session_key(&self, server: &ServerName) -> Option<TlsClientSessionKey> {
        session::context_key(
            self.connector.context(),
            self.options.server_name.as_ref().unwrap_or(server),
        )
    }

    /// Configure a connection with `config`'s wire settings and identity on this context,
    /// which carries `config`'s security policy; session settings stay this context's.
    pub(super) fn configure_variant(
        &self,
        config: &BoringTlsConnectorConfig<'_>,
        prepared: Option<&BoringServerVerification>,
    ) -> Result<TlsConnectorData, BoxError> {
        let mut options = ConnectorOptions::from_config(config, prepared)?;
        options.remembers_sessions = self.options.remembers_sessions;
        options.session_store = self.options.session_store.clone();
        Self {
            connector: self.connector.clone(),
            options,
            keylog: self.keylog.clone(),
        }
        .configure()
    }

    /// Create independent connection state while retaining the shared native context.
    pub fn configure(&self) -> Result<TlsConnectorData, BoxError> {
        let mut cfg = self
            .connector
            .configure()
            .context("create ssl connector configuration")?;
        self.options.wire.apply(&mut cfg)?;
        Ok(TlsConnectorData {
            config: cfg,
            ech_required: self.options.ech_required,
            ech_intent: self.options.ech_intent,
            ech_configured: None,
            store_server_certificate_chain: self.options.store_server_certificate_chain,
            store_server_hello: self.options.store_server_hello,
            server_name: self.options.server_name.clone(),
            sni_policy: self.options.sni_policy,
            server_verify_mode: self.options.server_verify_mode,
            server_cert_pins: self.options.server_cert_pins.clone(),
            server_cert_chain_policy: self.options.server_cert_chain_policy.clone(),
            platform_verifier: self.options.platform_verifier.clone(),
            client_handshake: self.options.client_handshake,
            remembers_sessions: self.options.remembers_sessions,
            session_store: self.options.session_store.clone(),
            offered_versions: self.options.wire.versions.clone(),
            keylog: self.keylog.clone().map(KeyLogLease::new),
        })
    }
}

impl TlsConnectorData {
    /// The supported_versions list sent as set, when it is not the native range.
    #[must_use]
    pub fn offered_versions(&self) -> Option<&[u16]> {
        self.offered_versions.as_deref()
    }

    /// Whether this session has endpoint ECH configuration.
    pub(crate) fn has_target_ech(&self) -> bool {
        self.ech_configured.is_some()
    }

    /// Apply endpoint ECH data to this connection, independently of shared contexts.
    /// Call before `into_ssl`, using the actual TLS hop's physical endpoint.
    pub fn configure_target_ech(
        &mut self,
        extensions: &rama_core::extensions::Extensions,
        target: &rama_net::address::HostWithPort,
    ) -> Result<(), BoxError> {
        let inherited;
        let effective = if !extensions.contains::<TargetEchConfig>()
            && let Some(config) = &self.ech_configured
        {
            inherited = extensions.fork();
            inherited.insert(config.clone());
            &inherited
        } else {
            extensions
        };
        let resolution = resolve_target_ech(effective, target, true)?;
        self.configure_resolved_target_ech(target, resolution)
    }

    /// Apply the same endpoint resolution used to prepare this session's profile.
    pub fn configure_resolved_target_ech(
        &mut self,
        target: &HostWithPort,
        resolution: TargetEchResolution,
    ) -> Result<(), BoxError> {
        let config = resolution.config;
        self.ech_required = resolution.required;
        if config.is_none() && self.ech_configured.is_some() {
            return Err(BoxError::from_static_str(
                "prepared ECH configuration conflicts with the target or disabled intent",
            ));
        }
        if let Some(config) = config {
            if self.ech_required && self.server_verify_mode == ServerVerifyMode::Disable {
                return Err(BoxError::from_static_str(
                    "real ECH requires authenticated server verification",
                ));
            }
            self.config
                .set_ech_config_list(&config)
                .context("configure target ECH")?;
            self.ech_configured = Some(TargetEchConfig::new(target.clone(), config));
        }
        Ok(())
    }

    /// Whether preparing this connector installs Rama's name-enforcing platform verifier.
    #[inline(always)]
    pub(crate) fn uses_platform_server_verification(&self) -> bool {
        self.server_verify_mode == ServerVerifyMode::Auto && self.platform_verifier.is_some()
    }

    /// Prepare one TLS session, including peer identity verification and certificate pins.
    /// The caller selects its transport and starts the handshake. A transport
    /// requiring a stored session must supply it before emitting handshake output.
    /// The engine negotiates its min..max range, so a caller must reject a negotiated
    /// version missing from [`Self::offered_versions`].
    pub fn into_ssl(mut self) -> Result<rama_boring::ssl::Ssl, BoxError> {
        if self.ech_required && self.ech_configured.is_none() {
            return Err(BoxError::from_static_str(
                "required ECH has no endpoint configuration",
            ));
        }
        if self.server_verify_mode == ServerVerifyMode::Auto && self.server_name.is_none() {
            return Err(BoxError::from_static_str(
                "server identity required when server verification is enabled",
            ));
        }
        super::verify::configure_server_verification(
            &mut self.config,
            super::verify::ServerVerification {
                mode: self.server_verify_mode,
                pins: self.server_cert_pins,
                chain_policy: self.server_cert_chain_policy,
                platform: self.platform_verifier,
            },
            self.server_name.as_ref(),
        );
        let sni = self
            .server_name
            .as_ref()
            .and_then(|name| self.sni_policy.wire_name(name));
        // The engine compares names exactly, so a DNS name is verified without its trailing dot.
        let verified = self.server_name.as_ref().map(|name| {
            name.as_dns_host().map_or_else(
                || Cow::Owned(name.to_string()),
                |host| Cow::Borrowed(host.as_str()),
            )
        });
        // Under `Auto` the engine names a DNS identity itself from the name it verifies,
        // which leaves its own SNI switch in charge; every other name is set here.
        let engine_names = self.sni_policy == TlsClientSni::Auto && sni.is_some();
        if !engine_names {
            self.config.set_use_server_name_indication(false);
        }
        let mut ssl = self
            .config
            .into_ssl(verified.as_deref())
            .context("prepare boring client TLS session")?;
        if !engine_names && let Some(sni) = sni.as_deref() {
            ssl.set_hostname(sni).context("set SNI")?;
        }
        ssl.set_reject_unusable_ech_config(self.ech_required);
        super::ech::bind_retry_authentication(
            &mut ssl,
            self.server_verify_mode != ServerVerifyMode::Disable,
        )?;
        if self.store_server_hello {
            ServerAnswerRecorder::of(&mut ssl)?;
        }
        if let Some(lease) = self.keylog {
            keylog_lease::bind(&mut ssl, lease)?;
        }
        if self.remembers_sessions
            && let Some(server) = &self.server_name
            && let Some(key) =
                session::bind_session_key(&mut ssl, server, self.ech_configured.is_some())?
            && self.client_handshake != ClientHandshake::Full
            && let Some(SessionStore(store)) = &self.session_store
            && let Some(session) = store.take(&key)
        {
            // TLS 1.2 sessions remain available to concurrent and later connections.
            if !session.is_single_use() {
                store.put(session.clone());
            }
            if let Err(error) = session.resume_on(&mut ssl) {
                debug!(%error, "boring connector: stored session not offered");
            }
        }
        Ok(ssl)
    }

    /// Whether [`Self::into_ssl`] offers a stored session for resumption.
    #[must_use]
    pub fn resumes_sessions(&self) -> bool {
        self.session_store.is_some() && self.client_handshake == ClientHandshake::Auto
    }
}

impl std::fmt::Debug for TlsConnectorData {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TlsConnectorData")
            .field(
                "store_server_certificate_chain",
                &self.store_server_certificate_chain,
            )
            .field("server_name", &self.server_name)
            .field("server_verify_mode", &self.server_verify_mode)
            .field("has_server_cert_pins", &self.server_cert_pins.is_some())
            .field("resumes_sessions", &self.resumes_sessions())
            .finish()
    }
}

impl TryFrom<&TlsClientConfig> for TlsConnectorData {
    type Error = BoxError;

    fn try_from(value: &TlsClientConfig) -> Result<Self, Self::Error> {
        let extensions = value.as_extensions();
        Self::from_config(
            &BoringTlsConnectorConfig::from_extensions(extensions),
            None,
            None,
        )
    }
}

impl TryFrom<BoringTlsConnectorConfig<'_>> for TlsConnectorData {
    type Error = BoxError;

    fn try_from(value: BoringTlsConnectorConfig<'_>) -> Result<Self, Self::Error> {
        Self::from_config(&value, None, None)
    }
}

impl TlsConnectorData {
    pub(crate) fn from_client_config(
        config: &TlsClientConfig,
        verification: Option<&BoringServerVerification>,
        owner: &BoringServerTrustCache,
    ) -> Result<Self, BoxError> {
        Self::from_config(
            &BoringTlsConnectorConfig::from_extensions(config.as_extensions()),
            verification,
            Some(owner),
        )
    }

    pub(super) fn from_config(
        value: &BoringTlsConnectorConfig<'_>,
        prepared: Option<&BoringServerVerification>,
        owner: Option<&BoringServerTrustCache>,
    ) -> Result<Self, BoxError> {
        let verification = value.acquire_verification(prepared)?;
        let shared = shared_security_context(value, verification.as_ref(), owner)?;
        TlsConnectorContext {
            connector: shared.connector,
            options: ConnectorOptions::from_config(value, verification.as_ref())?,
            keylog: shared.keylog,
        }
        .configure()
    }
}

/// The native context for a security policy without a session store or
/// connection-specific state.
fn shared_security_context(
    value: &BoringTlsConnectorConfig<'_>,
    prepared: Option<&BoringServerVerification>,
    owner: Option<&BoringServerTrustCache>,
) -> Result<SharedConnector, BoxError> {
    const MAX_SHARED_CONTEXTS: u64 = 64;
    static CONTEXTS: LazyLock<Cache<TlsPoolId, SharedConnector>> =
        LazyLock::new(|| Cache::new(MAX_SHARED_CONTEXTS));
    shared_security_context_in(&CONTEXTS, value, prepared, owner)
}

// The cache is a parameter so tests can observe sharing without the process-wide one.
pub(super) fn shared_security_context_in(
    shared: &Cache<TlsPoolId, SharedConnector>,
    value: &BoringTlsConnectorConfig<'_>,
    prepared: Option<&BoringServerVerification>,
    owner: Option<&BoringServerTrustCache>,
) -> Result<SharedConnector, BoxError> {
    let uses_derived_store = prepared.is_some()
        && value
            .server_trust
            .is_some_and(super::verification::uses_derived_store);
    // Derived stores stay within their connector's cached or active contexts.
    let contexts = if uses_derived_store {
        let Some(owner) = owner else {
            return Ok(SharedConnector::new(security_context(value, prepared)?));
        };
        owner.stateless_contexts()
    } else {
        shared
    };
    let Some(scope) = value
        .context_scope_with_verification(prepared)
        .filter(TlsPoolId::is_reusable)
    else {
        return Ok(SharedConnector::new(security_context(value, prepared)?));
    };
    if let Some(connector) = contexts.get(&scope) {
        return Ok(connector);
    }
    let connector = SharedConnector::new(security_context(value, prepared)?);
    Ok(contexts.entry(scope).or_insert(connector).into_value())
}

impl TryFrom<&TlsClientConfig> for TlsConnectorContextBuilder {
    type Error = BoxError;

    fn try_from(value: &TlsClientConfig) -> Result<Self, Self::Error> {
        let extensions = value.as_extensions();
        Self::from_config(&BoringTlsConnectorConfig::from_extensions(extensions), None)
    }
}

impl TryFrom<BoringTlsConnectorConfig<'_>> for TlsConnectorContextBuilder {
    type Error = BoxError;

    fn try_from(value: BoringTlsConnectorConfig<'_>) -> Result<Self, Self::Error> {
        Self::from_config(&value, None)
    }
}

impl TlsConnectorContextBuilder {
    /// Build a native TLS context using the supplied server verification.
    ///
    /// Acquire the verifier or store for the same policy as this configuration.
    pub fn with_server_verification(
        config: &TlsClientConfig,
        verification: &BoringServerVerification,
    ) -> Result<Self, BoxError> {
        Self::from_config(
            &BoringTlsConnectorConfig::from_extensions(config.as_extensions()),
            Some(verification),
        )
    }

    pub(super) fn from_config(
        value: &BoringTlsConnectorConfig<'_>,
        prepared: Option<&BoringServerVerification>,
    ) -> Result<Self, BoxError> {
        let verification = value.acquire_verification(prepared)?;
        let (mut config, keylog) = security_context(value, verification.as_ref())?;
        let options = ConnectorOptions::from_config(value, verification.as_ref())?;
        // A caller-retained context cannot see later trust events, so a stored chain is rechecked.
        if options.platform_verifier.is_some() {
            config.set_reverify_on_resume(true);
        }
        Ok(Self {
            config,
            options,
            keylog,
        })
    }
}

impl ConnectorOptions {
    fn from_config(
        value: &BoringTlsConnectorConfig<'_>,
        prepared: Option<&BoringServerVerification>,
    ) -> Result<Self, BoxError> {
        let grease_enabled = value.grease.map(|p| p.0).unwrap_or_default();

        let alpn_protos = value
            .alpn
            .map(|a| {
                ApplicationProtocol::encode_alpns(&a.0)
                    .context("build (boring) ssl connector: encode alpns")
            })
            .transpose()?;

        // A set list is exact: with GREASE on, one naming no GREASE slot gets the native ones.
        let cipher_list: Option<Vec<u16>> = value.cipher_suites.map(|p| {
            let list = p.0.iter().map(|c| (*c).into()).collect();
            if grease_enabled {
                with_native_grease_slots(list, NativeGrease::First)
            } else {
                list
            }
        });
        // An empty order keeps the native layout, GREASE extensions included.
        let extension_order: Option<Vec<u16>> =
            value.extension_order.filter(|p| !p.0.is_empty()).map(|p| {
                let order = p.0.iter().map(|e| u16::from(*e)).collect();
                if grease_enabled {
                    with_native_grease_slots(order, NativeGrease::FirstAndLast)
                } else {
                    order
                }
            });

        // A list naming a GREASE slot, a value BoringSSL cannot negotiate or a repeat is
        // set exactly as listed; otherwise natively, where BoringSSL rejects repeats.
        let curves: Option<ListPlan<SslCurve>> = value.supported_groups.map(|p| {
            list_plan(
                &p.0,
                SupportedGroup::is_grease,
                |g| g.rama_try_into().ok(),
                u16::from,
            )
        });
        // An empty native list means BoringSSL's defaults, which a configuration naming
        // no group never asked for.
        if matches!(&curves, Some(ListPlan::Native(curves)) if curves.is_empty()) {
            return Err(BoxError::from_static_str(
                "build (boring) ssl connector: no supported group",
            ));
        }
        let verify_algorithm_prefs: Option<Vec<SslSignatureAlgorithm>> = value
            .signature_schemes
            .map(|p| native_unique(p.0.iter().filter_map(|s| (*s).rama_try_into().ok())));
        let signature_algorithms: Option<Vec<u16>> = value.signature_schemes.and_then(|p| {
            match list_plan(
                &p.0,
                SignatureScheme::is_grease,
                |s| {
                    let algorithm = SslSignatureAlgorithm::from(u16::from(s));
                    algorithm.name().is_some().then_some(algorithm)
                },
                u16::from,
            ) {
                ListPlan::Raw(raw) => Some(raw),
                ListPlan::Native(_) => None,
            }
        });
        // BoringSSL only accepts key shares for an ordered subset of the offered groups.
        let key_shares: Option<ListPlan<SslCurve>> = value.key_shares.map(|p| {
            let plan = list_plan(
                &p.0,
                SupportedGroup::is_grease,
                |g| g.rama_try_into().ok(),
                u16::from,
            );
            match (plan, &curves) {
                (ListPlan::Native(shares), Some(ListPlan::Native(curves))) => {
                    ListPlan::Native(ordered_subset(shares.into_iter(), curves))
                }
                (ListPlan::Native(shares), None) => {
                    ListPlan::Native(native_unique(shares.into_iter()))
                }
                // Raw groups take raw key shares, which BoringSSL matches to them itself.
                (_, _) => ListPlan::Raw(p.0.iter().map(|g| u16::from(*g)).collect()),
            }
        });
        let delegated_credential_schemes: Option<Vec<SslSignatureAlgorithm>> =
            value.delegated_credentials.map(|p| {
                p.0.iter()
                    .filter_map(|s| (*s).rama_try_into().ok())
                    .collect()
            });

        // Versions: min/max derived from the offered list, explicit overrides win.
        // (The max override also caps a mirrored hello without supported_versions.)
        let mut min_version: Option<SslVersion> = None;
        let mut max_version: Option<SslVersion> = None;
        if let Some(versions) = value.versions {
            if value.min_version.is_none()
                && let Some(min) = versions.0.iter().filter(|v| !v.is_grease()).min()
            {
                min_version = Some((*min).rama_try_into().map_err(|v| {
                    BoxError::from_static_str("boring connector: cast min proto version")
                        .context_field("protocol_version", v)
                })?);
            }
            if value.max_version.is_none()
                && let Some(max) = versions.0.iter().filter(|v| !v.is_grease()).max()
            {
                max_version = Some((*max).rama_try_into().map_err(|v| {
                    BoxError::from_static_str("boring connector: cast max proto version")
                        .context_field("protocol_version", v)
                })?);
            }
        }
        if let Some(p) = value.min_version {
            min_version = Some((p.0).rama_try_into().map_err(|v| {
                BoxError::from_static_str("boring connector: cast min proto version override")
                    .context_field("protocol_version", v)
            })?);
        }
        if let Some(p) = value.max_version {
            max_version = Some((p.0).rama_try_into().map_err(|v| {
                BoxError::from_static_str("boring connector: cast max proto version override")
                    .context_field("protocol_version", v)
            })?);
        }

        let versions = value.versions.and_then(|p| raw_versions(&p.0, value));

        let requested_trust_anchors = value
            .requested_trust_anchors
            .map(|anchors| anchors.identifier_list())
            .transpose()
            .context("build (boring) ssl connector: validate requested trust anchors")?
            .flatten()
            .map(<[u8]>::to_vec);

        // An explicit order replaces native permutation, so only apply it without.
        let permute_extensions = value.permute_extensions.is_some_and(|p| p.0);

        let mut grease = GreaseLists::empty();
        if grease_enabled {
            grease |= GreaseLists::CIPHERS
                | GreaseLists::GROUPS
                | GreaseLists::KEY_SHARES
                | GreaseLists::VERSIONS
                | GreaseLists::EXTENSIONS;
        }
        if value.grease_signature_schemes.is_some_and(|p| p.0) {
            grease |= GreaseLists::SIGNATURE_ALGORITHMS;
        }
        // Native ECH builds the inner and outer together, using native GREASE
        // extensions even with an explicit order. Without real ECH the exact
        // order still owns its GREASE slots and ignores this native mask.
        if value
            .extension_order
            .is_some_and(|order| order.0.iter().any(ExtensionId::is_grease))
        {
            grease |= GreaseLists::EXTENSIONS;
        }

        let wire = WirePlan {
            cipher_list,
            alpn_protos,
            curves,
            key_shares,
            versions,
            verify_algorithm_prefs,
            signature_algorithms,
            min_version,
            max_version,
            extension_order,
            permute_extensions,
            requested_trust_anchors,
            grease,
            grease_values: value.grease_values.map(|p| p.0).unwrap_or_default(),
            client_hello_padding: value.client_hello_padding.map(|p| p.0).unwrap_or_default(),
            legacy_extensions: value.legacy_extensions.is_some_and(|p| p.0),
            extension_presence: value.extension_presence.copied().unwrap_or_default(),
            unknown_values: value.unknown_values.map(|p| p.0).unwrap_or_default(),
            extension_bodies: value.extension_bodies.map(|p| p.0.clone()),
            ocsp_stapling: value.ocsp_stapling.map(|p| p.0).unwrap_or_default(),
            signed_cert_timestamps: value
                .signed_cert_timestamps
                .map(|p| p.0)
                .unwrap_or_default(),
            session_tickets: value.tls12_session_tickets.is_none_or(|p| p.0),
            certificate_compression: value
                .cert_compression
                .map(|p| native_certificate_compression(&p.0))
                .unwrap_or_default(),
            alps: value.alps.map(|p| (p.protocols.clone(), p.new_codepoint)),
            record_size_limit: value.record_size_limit.map(|p| p.0),
            server_padding_request: value.server_padding_request.and_then(|request| request.0),
            delegated_credential_schemes,
            ech_grease: value
                .ech_grease
                .map(|shape| shape.native_shape())
                .transpose()?
                .flatten(),
            // Default intent consumes real endpoint ECH; GREASE stays explicit.
            encrypted_client_hello: value
                .ech_requirement
                .copied()
                .unwrap_or_default()
                .intent(value.encrypted_client_hello)?
                && value.encrypted_client_hello.is_some_and(|intent| intent.0),
        };

        Ok(Self {
            ech_intent: value.encrypted_client_hello.map(|intent| intent.0),
            ech_required: value.ech_requirement
                == Some(&rama_tls::client::EchRequirement::Required),
            store_server_certificate_chain: value.store_chain.map(|p| p.0).unwrap_or_default(),
            store_server_hello: value.store_server_hello.map(|p| p.0).unwrap_or_default(),
            server_name: value.server_name.cloned(),
            sni_policy: value.sni_policy.copied().unwrap_or_default(),
            server_verify_mode: value.verify.map(|v| v.0).unwrap_or_default(),
            server_cert_pins: value.server_cert_pins.cloned(),
            server_cert_chain_policy: value.server_cert_chain_policy.cloned(),
            platform_verifier: match resolve_verification(value, prepared)? {
                Some(ResolvedServerTrustStore::Platform(verifier)) => Some(verifier),
                _ => None,
            },
            wire,
            client_handshake: value.client_handshake.copied().unwrap_or_default(),
            remembers_sessions: false,
            session_store: None,
        })
    }
}

/// How `value` verifies a server: its trust store or platform verifier, or
/// `None` when a custom store is used or verification is disabled.
fn resolve_verification(
    value: &BoringTlsConnectorConfig<'_>,
    prepared: Option<&BoringServerVerification>,
) -> Result<Option<ResolvedServerTrustStore>, BoxError> {
    let server_verify_mode = value.verify.map(|v| v.0).unwrap_or_default();
    match (server_verify_mode, value.server_trust) {
        (ServerVerifyMode::Auto, Some(trust)) => {
            if value.verify_cert_store.is_some() {
                debug!(
                    "boring connector: server trust policy ignored: custom certificate store takes precedence"
                );
                Ok(None)
            } else {
                resolve_server_trust_store(trust, prepared).map(Some)
            }
        }
        (ServerVerifyMode::Auto, None) => Ok(Some(ResolvedServerTrustStore::Default)),
        _ => Ok(None),
    }
}

/// The native context for `value`'s security policy: trust, verification, client
/// credential, keylog and session identity, with the sink its keylog callback feeds.
/// Wire settings are per connection.
fn security_context(
    value: &BoringTlsConnectorConfig<'_>,
    prepared: Option<&BoringServerVerification>,
) -> Result<(SslConnectorBuilder, Option<Arc<dyn KeyLogSink>>), BoxError> {
    let session_policy = value.session_scope_with_verification(prepared);
    let session_domain = value.session_domain.copied();
    let server_verify_mode = value.verify.map(|v| v.0).unwrap_or_default();
    let keylog_intent = value
        .keylog
        .map(|k| k.0.clone())
        .unwrap_or(KeyLogIntent::Environment);
    let server_verify_cert_store = value.verify_cert_store.as_ref().map(|p| p.0.clone());
    if server_verify_mode == ServerVerifyMode::Disable {
        if value.server_trust.is_some() {
            debug!(
                "boring connector: server trust policy ignored: server verification is disabled"
            );
        }
        if server_verify_cert_store.is_some() {
            debug!(
                "boring connector: custom certificate store ignored: server verification is disabled"
            );
        }
    }
    let server_trust_store = resolve_verification(value, prepared)?;
    let reverify_platform = match &server_trust_store {
        Some(ResolvedServerTrustStore::Platform(platform)) => {
            !ServerVerificationScope::allows_resumption::<()>(
                value.server_trust,
                &Either::B(platform.clone()),
            )
        }
        _ => false,
    };
    let client_auth = value
        .client_auth
        .map(|c| ConnectorConfigClientAuth::try_from(c.0.clone()))
        .transpose()?;

    // `no_default_verify_builder` skips boring's per-call
    // `set_default_verify_paths`, which would otherwise parse the entire OS
    // trust store into a throwaway per-connector store on every build. We
    // install exactly the store we need below instead.
    let mut cfg_builder = SslConnector::no_default_verify_builder(SslMethod::tls_client())
        .context("create (boring) ssl connector builder")?;

    if let Some(store) = &server_verify_cert_store {
        trace!("boring connector: set provided cert store to verify as server");
        cfg_builder.set_cert_store_ref(store);
    } else {
        match (server_verify_mode, server_trust_store) {
            (ServerVerifyMode::Disable, _) => {
                // Verification is disabled (a NONE verify callback is
                // installed below), so the trust store is never consulted:
                // leave the empty store from `no_default_verify_builder`
                // and don't parse the OS bundle at all.
                trace!(
                    "boring connector: server verification disabled; no verify cert store loaded"
                );
            }
            (ServerVerifyMode::Auto, Some(ResolvedServerTrustStore::Default) | None) => {
                // Install a process-wide, parse-once shared OS default store
                // so every connector references one copy instead of
                // re-parsing the bundle on every build.
                trace!("boring connector: using shared default verify cert store");
                cfg_builder.set_cert_store_ref(super::verification::native_root_store()?.as_ref());
            }
            (ServerVerifyMode::Auto, Some(ResolvedServerTrustStore::Derived(store))) => {
                trace!("boring connector: using shared derived server verify cert store");
                cfg_builder.set_cert_store_ref(store.as_ref());
            }
            (ServerVerifyMode::Auto, Some(ResolvedServerTrustStore::Platform(_))) => {
                // Each connection hands its chain to the platform verifier, so
                // the context never consults a trust store.
                trace!("boring connector: server chains are verified by the platform");
            }
        }
    }

    let keylog = open_intent_sink(&keylog_intent)?;
    if let Some(sink) = keylog.clone() {
        cfg_builder.set_keylog_callback(move |_, line| {
            let mut buf = String::with_capacity(line.len() + 1);
            buf.push_str(line);
            buf.push('\n');
            sink.write_line(&buf);
        });
    }

    // Each connection selects its own algorithms from these.
    add_certificate_compressors(&mut cfg_builder, SUPPORTED_CERTIFICATE_COMPRESSION)
        .context("build (boring) ssl connector: certificate compression")?;

    // Recheck stored chains when policy or unobservable platform trust can reject them.
    if value.server_cert_pins.is_some()
        || value.server_cert_chain_policy.is_some()
        || reverify_platform
    {
        cfg_builder.set_reverify_on_resume(true);
    }

    match server_verify_mode {
        ServerVerifyMode::Auto => {
            trace!("boring connector: server verify mode: auto (default verifier)");
        }
        ServerVerifyMode::Disable => {
            trace!("boring connector: server verify mode: disable");
            cfg_builder.set_custom_verify_callback(SslVerifyMode::NONE, |_| Ok(()));
        }
    }

    if let Some(auth) = &client_auth {
        trace!("boring connector: client mTls: set private key");
        cfg_builder
            .set_private_key(auth.private_key.as_ref())
            .context("build (boring) ssl connector: set private key")?;
        if auth.cert_chain.is_empty() {
            return Err(BoxError::from_static_str(
                "build (boring) ssl connector: cert chain is empty",
            ));
        }
        trace!("boring connector: client mTls: set cert chain root");
        cfg_builder
            .set_certificate(
                auth.cert_chain
                    .first()
                    .context("build (boring) ssl connector: get primary client cert")?,
            )
            .context("build (boring) ssl connector: add primary client cert")?;
        for cert in &auth.cert_chain[1..] {
            trace!("boring connector: client mTls: set extra cert chain");
            cfg_builder
                .add_extra_chain_cert(cert.clone())
                .context("build (boring) ssl connector: set client cert")?;
        }
    }

    session::identify_context(
        &mut cfg_builder,
        session_domain,
        session_policy,
        client_credential_scope(client_auth.as_ref())?,
    )?;
    Ok((cfg_builder, keylog))
}

// SelfSigned resolves to a new certificate when a native context is built. Keep
// that actual credential separate even when the symbolic input policy is equal.
fn client_credential_scope(
    auth: Option<&ConnectorConfigClientAuth>,
) -> Result<Option<[u8; 32]>, BoxError> {
    let Some(cert) = auth.and_then(|auth| auth.cert_chain.first()) else {
        return Ok(None);
    };
    let encoded = cert
        .to_der()
        .context("encode TLS client credential identity")?;
    Ok(Some(sha256(&encoded)))
}

/// Where BoringSSL's native lists carry GREASE: first, and for extensions also last.
#[derive(Clone, Copy)]
enum NativeGrease {
    First,
    FirstAndLast,
}

/// The supported_versions list to send as set, when a native min..max range would
/// differ from it by more than order: GREASE, a version outside explicit bounds the
/// engine cannot negotiate, or a version inside the range the list skips.
fn raw_versions(
    listed: &[ProtocolVersion],
    value: &BoringTlsConnectorConfig<'_>,
) -> Option<Arc<[u16]>> {
    let real = || listed.iter().copied().filter(|v| !v.is_grease());
    let min = value.min_version.map(|p| p.0).or_else(|| real().min())?;
    let max = value.max_version.map(|p| p.0).or_else(|| real().max())?;
    let outside = |v: ProtocolVersion| v < min || v > max;
    let raw = listed.iter().any(ProtocolVersion::is_grease)
        || real().any(|v| !version_supported(u16::from(v)) && outside(v))
        || [
            ProtocolVersion::TLSv1_0,
            ProtocolVersion::TLSv1_1,
            ProtocolVersion::TLSv1_2,
            ProtocolVersion::TLSv1_3,
        ]
        .into_iter()
        .any(|v| !outside(v) && !listed.contains(&v));
    raw.then(|| listed.iter().map(|v| u16::from(*v)).collect())
}

/// `list` as set, or with GREASE slots where the native list has them when it names none.
fn with_native_grease_slots(mut list: Vec<u16>, slots: NativeGrease) -> Vec<u16> {
    if list.iter().any(|id| ExtensionId::from(*id).is_grease()) {
        return list;
    }
    // Two distinct codepoints: a repeated one would name the same slot twice.
    list.insert(0, 0x0a0a);
    if matches!(slots, NativeGrease::FirstAndLast) {
        list.push(0x1a1a);
    }
    list
}

/// `list` exactly as listed when it names a GREASE slot, a value BoringSSL cannot negotiate
/// natively, or a value twice; otherwise its native values.
fn list_plan<T: Copy + PartialEq, N>(
    list: &[T],
    is_grease: impl Fn(&T) -> bool,
    native: impl Fn(T) -> Option<N>,
    id: impl Fn(T) -> u16,
) -> ListPlan<N> {
    let repeats = list
        .iter()
        .enumerate()
        .any(|(i, value)| list[..i].contains(value));
    let natives: Vec<N> = list.iter().filter_map(|value| native(*value)).collect();
    if repeats || natives.len() != list.len() || list.iter().any(&is_grease) {
        ListPlan::Raw(list.iter().map(|value| id(*value)).collect())
    } else {
        ListPlan::Native(natives)
    }
}

fn ordered_subset<T: PartialEq>(values: impl Iterator<Item = T>, superset: &[T]) -> Vec<T> {
    let mut next = 0;
    values
        .filter(
            |value| match superset[next..].iter().position(|item| item == value) {
                Some(offset) => {
                    next += offset + 1;
                    true
                }
                None => false,
            },
        )
        .collect()
}

enum ResolvedServerTrustStore {
    Default,
    Derived(Arc<X509Store>),
    Platform(Arc<PlatformVerifier>),
}

fn resolve_server_trust_store(
    trust: &TlsServerTrust,
    prepared: Option<&BoringServerVerification>,
) -> Result<ResolvedServerTrustStore, BoxError> {
    let verification = match prepared {
        Some(verification) => verification.clone(),
        None => super::verification::acquire(trust)?,
    };
    Ok(match verification {
        rama_core::combinators::Either::A(store) => ResolvedServerTrustStore::Derived(store),
        rama_core::combinators::Either::B(verifier) => ResolvedServerTrustStore::Platform(verifier),
    })
}

#[derive(Debug, Clone)]
pub struct ConnectorConfigClientAuth {
    pub cert_chain: Vec<X509>,
    pub private_key: PKey<Private>,
}

impl TryFrom<ConnectorConfigClientAuth> for SslCredential {
    type Error = BoxError;

    fn try_from(auth: ConnectorConfigClientAuth) -> Result<Self, Self::Error> {
        let mut credential = Self::builder()?;
        credential.set_certificate_chain(&auth.cert_chain)?;
        credential.set_private_key(&auth.private_key)?;
        Ok(credential.build())
    }
}

impl TryFrom<ClientAuth> for ConnectorConfigClientAuth {
    type Error = BoxError;

    fn try_from(auth: ClientAuth) -> Result<Self, Self::Error> {
        match auth {
            ClientAuth::SelfSigned => {
                let (cert_chain, private_key) =
                    self_signed_client_auth().context("boring/TlsConnectorData")?;
                Ok(Self {
                    cert_chain,
                    private_key,
                })
            }
            ClientAuth::Single(data) => {
                // server TLS Certs
                let cert_chain = data
                    .cert_chain
                    .into_iter()
                    .map(|cert| {
                        X509::from_der(cert.as_bytes()).context(
                            "boring/TlsConnectorData: parse x509 client cert from DER content",
                        )
                    })
                    .collect::<Result<Vec<_>, _>>()?;

                // server TLS key
                let private_key = PKey::private_key_from_der(data.private_key.secret_der())
                    .context("boring/TlsConnectorData: parse private key from DER content")?;

                Ok(Self {
                    cert_chain,
                    private_key,
                })
            }
        }
    }
}

fn self_signed_client_auth() -> Result<(Vec<X509>, PKey<Private>), BoxError> {
    let rsa = Rsa::generate(4096).context("generate 4096 RSA key")?;
    let privkey = PKey::from_rsa(rsa).context("create private key from 4096 RSA key")?;

    let mut cert_builder = X509::builder().context("create x509 (cert) builder")?;
    cert_builder
        .set_version(2)
        .context("x509 cert builder: set version = 2")?;
    let serial_number = {
        let mut serial = BigNum::new().context("x509 cert builder: create big num (serial")?;
        serial
            .rand(159, MsbOption::MAYBE_ZERO, false)
            .context("x509 cert builder: randomise serial number (big num)")?;
        serial
            .to_asn1_integer()
            .context("x509 cert builder: convert serial to ASN1 integer")?
    };
    cert_builder
        .set_serial_number(&serial_number)
        .context("x509 cert builder: set serial number")?;
    cert_builder
        .set_pubkey(&privkey)
        .context("x509 cert builder: set public key using private key (ref)")?;
    let not_before =
        Asn1Time::days_from_now(0).context("x509 cert builder: create ASN1Time for today")?;
    cert_builder
        .set_not_before(&not_before)
        .context("x509 cert builder: set not before to today")?;
    let not_after = Asn1Time::days_from_now(90)
        .context("x509 cert builder: create ASN1Time for 90 days in future")?;
    cert_builder
        .set_not_after(&not_after)
        .context("x509 cert builder: set not after to 90 days in future")?;

    cert_builder
        .append_extension(
            BasicConstraints::new()
                .critical()
                .ca()
                .build()
                .context("x509 cert builder: build basic constraints")?
                .as_ref(),
        )
        .context("x509 cert builder: add basic constraints as x509 extension")?;
    cert_builder
        .append_extension(
            KeyUsage::new()
                .critical()
                .key_cert_sign()
                .crl_sign()
                .build()
                .context("x509 cert builder: create key usage")?
                .as_ref(),
        )
        .context("x509 cert builder: add key usage x509 extension")?;

    let subject_key_identifier = SubjectKeyIdentifier::new()
        .build(&cert_builder.x509v3_context(None, None))
        .context("x509 cert builder: build subject key id")?;
    cert_builder
        .append_extension(subject_key_identifier.as_ref())
        .context("x509 cert builder: add subject key id x509 extension")?;

    cert_builder
        .sign(&privkey, MessageDigest::sha256())
        .context("x509 cert builder: sign cert")?;
    let cert = cert_builder.build();

    Ok((vec![cert], privkey))
}

#[cfg(test)]
mod tests {
    use std::time::Duration;
    #[cfg(any(target_vendor = "apple", windows))]
    use std::time::Instant;

    #[cfg(any(target_vendor = "apple", windows))]
    use rama_boring::ssl::{SslAlert, SslVerifyError};
    use rama_boring::x509::store::X509StoreBuilder;
    #[cfg(any(target_vendor = "apple", windows))]
    use rama_boring_tokio::SslStreamBuilder;
    #[cfg(any(target_vendor = "apple", windows))]
    use rama_core::ServiceInput;
    use rama_core::{combinators::Either, extensions::Extensions};
    use rama_crypto::{
        cert::{GeneratedServerAuthConfig, generate_server_auth},
        pki_types::CertificateDer,
    };
    use rama_net::{address::Domain, tls::TlsAlpn};
    use rama_tls::{
        CipherSuite, ProtocolVersion, SignatureScheme,
        client::{
            ClientHello, ClientHelloExtension, NativeTrustPolicy, TlsServerCertPins,
            TlsServerTrust, TlsServerTrustAnchors, TlsServerVerify, TlsStoreServerCertChain,
        },
    };
    #[cfg(any(target_vendor = "apple", windows))]
    use rama_tls::{
        client::{ChannelReloadTrigger, PlatformTrustPolicy},
        server::{ServerAuthData, TlsServerConfig},
    };
    #[cfg(any(target_vendor = "apple", windows))]
    use rama_utils::octets::kib;
    #[cfg(any(target_vendor = "apple", windows))]
    use tokio::{
        io::{AsyncReadExt as _, AsyncWriteExt as _, duplex},
        time::timeout,
    };

    use super::*;
    use crate::client::{
        BoringClientConfigExt as _, BoringMaxVersion, BoringServerTrustCache,
        BoringSignatureSchemes, verification,
    };
    #[cfg(any(target_vendor = "apple", windows))]
    use crate::{client::session::TlsClientSessionCache, server::TlsAcceptorData};

    #[cfg(any(target_vendor = "apple", windows))]
    #[tokio::test]
    async fn platform_sessions_reverify_stored_chains_without_a_live_signal() {
        check_platform_sessions(true, false).await;
    }

    #[cfg(any(target_vendor = "apple", windows))]
    #[tokio::test]
    async fn platform_session_callbacks_recheck_resumed_chains_without_a_live_signal() {
        check_platform_sessions(false, false).await;
    }

    #[cfg(any(target_vendor = "apple", windows))]
    #[tokio::test]
    async fn retained_platform_context_rechecks_tickets_with_a_live_signal() {
        check_platform_sessions(false, true).await;
    }

    #[cfg(any(target_vendor = "apple", windows))]
    async fn check_platform_sessions(verify_native: bool, live: bool) {
        let (chain, key) = generate_server_auth(GeneratedServerAuthConfig::default()).unwrap();
        let (_sender, trigger) = ChannelReloadTrigger::new();
        let policy = if live {
            PlatformTrustPolicy::new().with_reload_trigger(trigger)
        } else {
            PlatformTrustPolicy::new()
        };
        let trust = TlsServerTrust::from(policy)
            .try_with_additional_anchors([chain.last().unwrap().clone()])
            .unwrap();
        let config = TlsClientConfig::new()
            .with_server_name(Domain::tld_localhost())
            .with_server_trust(trust);
        for version in [SslVersion::TLS1_2, SslVersion::TLS1_3] {
            let auth = ServerAuthData {
                cert_chain: chain.clone(),
                private_key: key.clone_key(),
                ocsp: None,
            };
            let mut server =
                TlsAcceptorData::try_from(&TlsServerConfig::new().with_server_auth(auth))
                    .unwrap()
                    .into_static_acceptor_builder()
                    .unwrap();
            server.set_min_proto_version(Some(version)).unwrap();
            server.set_max_proto_version(Some(version)).unwrap();
            let server = server.build();
            let context = TlsConnectorContextBuilder::try_from(&config)
                .unwrap()
                .with_session_store(Arc::new(TlsClientSessionCache::default()))
                .build();
            for (attempt, distrust) in [false, false, true].into_iter().enumerate() {
                let mut data = context.configure().unwrap();
                if distrust {
                    data.platform_verifier = Some(Arc::new(PlatformVerifier::new()));
                }
                let mut ssl = data.into_ssl().unwrap();
                if !verify_native {
                    ssl.set_custom_verify_callback(SslVerifyMode::PEER, move |_| {
                        if distrust {
                            Err(SslVerifyError::Invalid(SslAlert::UNKNOWN_CA))
                        } else {
                            Ok(())
                        }
                    });
                }
                let (client_io, server_io) = duplex(kib(16));
                let accept = async {
                    if let Ok(mut stream) = rama_boring_tokio::accept(&server, server_io).await {
                        _ = stream.write_u8(b'x').await;
                    }
                };
                let started = Instant::now();
                let connect = async {
                    let mut stream = SslStreamBuilder::new(ssl, ServiceInput::new(client_io))
                        .connect()
                        .await
                        .context("complete session handshake")?;
                    stream.read_u8().await.context("receive session ticket")?;
                    Ok::<_, BoxError>(stream.ssl().session_reused())
                };
                let result = timeout(Duration::from_secs(5), async {
                    tokio::join!(accept, connect).1
                })
                .await
                .unwrap();
                if distrust {
                    assert!(
                        result.is_err(),
                        "a stored chain must be checked against current platform trust"
                    );
                } else {
                    assert_eq!(result.unwrap(), attempt != 0);
                    if attempt != 0 && verify_native {
                        eprintln!(
                            "resumed handshake with platform reverification {version:?}: {:?}",
                            started.elapsed()
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn sni_policy_separates_stateless_native_contexts() {
        // A local cache: the process-wide one is shared with concurrently running tests.
        let contexts = Cache::new(8);
        let context = |config: &TlsClientConfig| {
            let view = BoringTlsConnectorConfig::from_extensions(config.as_extensions());
            shared_security_context_in(&contexts, &view, None, None)
                .unwrap()
                .connector()
                .clone()
        };
        // Connectors stay alive while compared, so a freed context cannot reuse an address.
        let same = |a: &SslConnector, b: &SslConnector| {
            std::ptr::eq(
                a.configure().unwrap().ssl_context(),
                b.configure().unwrap().ssl_context(),
            )
        };
        let config = TlsClientConfig::new().with_server_name(Domain::from_static("127.0.0.1"));
        let baseline = context(&config);
        assert!(same(&baseline, &context(&config)));
        let opted = config.with_sni_policy(TlsClientSni::IncludeIp);
        let first = context(&opted);
        assert!(!same(&baseline, &first));
        assert!(same(&first, &context(&opted)));
    }

    #[test]
    fn shared_context_keeps_connection_configuration_independent() {
        let config = TlsClientConfig::new().with_server_name(Domain::from_static("one.example"));
        let mut builder = TlsConnectorContextBuilder::try_from(&config).unwrap();
        builder
            .config
            .set_max_proto_version(Some(SslVersion::TLS1_3))
            .unwrap();
        let context = builder.build();
        let shared = context.clone();
        let mut first = context.configure().unwrap();
        first
            .config
            .set_max_proto_version(Some(SslVersion::TLS1_2))
            .unwrap();
        first.server_name = Some(ServerName::from(Domain::from_static("two.example")));
        let second = shared.configure().unwrap();
        assert!(std::ptr::eq(
            first.config.ssl_context(),
            second.config.ssl_context()
        ));
        assert_eq!(second.config.max_proto_version(), Some(SslVersion::TLS1_3));
        assert_eq!(second.server_verify_mode, ServerVerifyMode::Auto);
        let first = first.into_ssl().unwrap();
        let second = second.into_ssl().unwrap();
        assert_eq!(
            first.servername(rama_boring::ssl::NameType::HOST_NAME),
            Some("two.example")
        );
        assert_eq!(
            second.servername(rama_boring::ssl::NameType::HOST_NAME),
            Some("one.example")
        );
    }

    #[test]
    fn outgoing_sni_follows_the_policy_for_dotted_and_address_identities() {
        use TlsClientSni::{Auto, Disabled, IncludeIp, Verbatim};
        for (identity, policy, sni) in [
            ("example.test", Auto, Some("example.test")),
            ("example.test.", Auto, Some("example.test")),
            ("192.0.2.1", Auto, None),
            ("192.0.2.1.", Auto, None),
            ("example.test.", IncludeIp, Some("example.test")),
            ("192.0.2.1", IncludeIp, Some("192.0.2.1")),
            ("example.test.", Verbatim, Some("example.test.")),
            ("192.0.2.1.", Verbatim, Some("192.0.2.1.")),
            ("example.test", Disabled, None),
        ] {
            let config = TlsClientConfig::new()
                .with_server_name(Domain::from_static(identity))
                .with_sni_policy(policy);
            let ssl = TlsConnectorContextBuilder::try_from(&config)
                .unwrap()
                .build()
                .configure()
                .unwrap()
                .into_ssl()
                .unwrap();
            assert_eq!(
                ssl.servername(rama_boring::ssl::NameType::HOST_NAME),
                sni,
                "{identity} {policy:?}"
            );
        }
        // The engine's own switch still turns the automatic name off.
        let config = TlsClientConfig::new().with_server_name(Domain::from_static("example.test."));
        let mut data = TlsConnectorContextBuilder::try_from(&config)
            .unwrap()
            .build()
            .configure()
            .unwrap();
        data.config.set_use_server_name_indication(false);
        let ssl = data.into_ssl().unwrap();
        assert_eq!(ssl.servername(rama_boring::ssl::NameType::HOST_NAME), None);
    }

    #[test]
    fn shared_context_still_requires_each_verified_connection_identity() {
        let context = TlsConnectorContextBuilder::try_from(&TlsClientConfig::new())
            .unwrap()
            .build();
        context.configure().unwrap().into_ssl().unwrap_err();
        let mut named = context.configure().unwrap();
        named.server_name = Some(ServerName::from(Domain::example()));
        named.into_ssl().unwrap();
        context.configure().unwrap().into_ssl().unwrap_err();
    }

    #[test]
    fn build_from_common_pieces() {
        let ext = Extensions::new();
        ext.insert(TlsAlpn::http_auto());
        ext.insert(TlsServerVerify(ServerVerifyMode::Disable));
        ext.insert(TlsStoreServerCertChain(true));

        let config = BoringTlsConnectorConfig::from_extensions(&ext);
        let data = TlsConnectorData::try_from(config).unwrap();

        assert!(data.store_server_certificate_chain);
    }

    #[test]
    fn build_dedups_duplicate_signature_schemes() {
        let ext = Extensions::new();
        ext.insert(BoringSignatureSchemes(vec![
            SignatureScheme::RSA_PSS_SHA256,
            SignatureScheme::RSA_PSS_SHA256,
            SignatureScheme::ECDSA_NISTP256_SHA256,
        ]));

        let config = BoringTlsConnectorConfig::from_extensions(&ext);
        // This would crash if we didn't dedup properly
        TlsConnectorData::try_from(config).expect("build with duplicate signature schemes");
    }

    #[test]
    fn build_applies_max_version_clamp() {
        let ext = Extensions::new();
        ext.insert(BoringMaxVersion(ProtocolVersion::TLSv1_2));

        let config = BoringTlsConnectorConfig::from_extensions(&ext);
        let data = TlsConnectorData::try_from(config).unwrap();

        assert_eq!(data.config.max_proto_version(), Some(SslVersion::TLS1_2));
    }

    #[test]
    fn pins_can_be_the_only_certificate_check() {
        let ext = Extensions::new();
        ext.insert(TlsServerVerify(ServerVerifyMode::Disable));
        ext.insert(TlsServerCertPins::new(CertificateDer::from(vec![1, 2, 3])));

        let config = BoringTlsConnectorConfig::from_extensions(&ext);
        TlsConnectorData::try_from(config).unwrap();
    }

    #[test]
    fn custom_server_trust_anchors_build_default_verifier() {
        let (chain, _) = generate_server_auth(GeneratedServerAuthConfig::default()).unwrap();
        let config = TlsClientConfig::new()
            .try_with_server_trust_anchors([chain[1].clone()])
            .unwrap();

        TlsConnectorData::try_from(&config).unwrap();
    }

    #[test]
    fn cached_context_changes_with_reloadable_verification() -> Result<(), BoxError> {
        let config = TlsClientConfig::new()
            .with_server_trust(NativeTrustPolicy::new().with_max_age(Duration::from_secs(60)));
        let view = BoringTlsConnectorConfig::from_extensions(config.as_extensions());
        let cache = BoringServerTrustCache::default();
        let first_verification = Either::A(Arc::new(X509StoreBuilder::new()?.build()));
        let next_verification = Either::A(Arc::new(X509StoreBuilder::new()?.build()));
        let build =
            |verification| TlsConnectorData::from_config(&view, Some(verification), Some(&cache));

        let first = build(&first_verification)?;
        let repeated = build(&first_verification)?;
        let changed = build(&next_verification)?;
        assert!(std::ptr::eq(
            first.config.ssl_context(),
            repeated.config.ssl_context()
        ));
        assert!(!std::ptr::eq(
            first.config.ssl_context(),
            changed.config.ssl_context()
        ));
        Ok(())
    }

    #[test]
    fn exact_builtin_trust_policies_use_shared_stores() -> Result<(), BoxError> {
        for trust in [
            TlsServerTrust::native_roots(),
            TlsServerTrust::webpki_roots(),
        ] {
            let first = verification::acquire(&trust).unwrap();
            let second = verification::acquire(&trust).unwrap();
            match (first, second) {
                (Either::A(first), Either::A(second)) => assert!(Arc::ptr_eq(&first, &second)),
                _ => return Err(BoxError::from_static_str("expected BoringSSL root stores")),
            }
        }
        Ok(())
    }

    #[test]
    fn additional_trust_anchors_extend_native_and_webpki_roots() {
        let (chain, _) = generate_server_auth(GeneratedServerAuthConfig::default()).unwrap();
        let anchor = chain[1].clone();
        let cache = BoringServerTrustCache::default();

        for trust in [
            TlsServerTrust::native_roots()
                .try_with_additional_anchors([anchor.clone()])
                .unwrap(),
            TlsServerTrust::webpki_roots()
                .try_with_additional_anchors([anchor])
                .unwrap(),
        ] {
            let config = TlsClientConfig::new().with_server_trust(trust);
            let extensions = config.as_extensions();
            let Some(Either::A(first)) = cache.server_verification(extensions).unwrap() else {
                panic!("expected derived trust store");
            };
            let Some(Either::A(second)) = cache.server_verification(extensions).unwrap() else {
                panic!("expected derived trust store");
            };
            assert!(Arc::ptr_eq(&first, &second));
            TlsConnectorData::try_from(&config).unwrap();
        }
    }

    #[test]
    fn invalid_server_trust_anchor_is_rejected() {
        let config = TlsClientConfig::new()
            .try_with_server_trust_anchors([CertificateDer::from(vec![1, 2, 3])])
            .unwrap();

        TlsConnectorData::try_from(&config).unwrap_err();
    }

    #[test]
    fn invalid_additional_server_trust_anchor_is_rejected() {
        let trust = TlsServerTrust::webpki_roots()
            .try_with_additional_anchors([CertificateDer::from(vec![1, 2, 3])])
            .unwrap();
        let config = TlsClientConfig::new().with_server_trust(trust);

        TlsConnectorData::try_from(&config).unwrap_err();
    }

    #[test]
    fn custom_cert_store_takes_precedence_over_trust_anchors() {
        let store = X509StoreBuilder::new().unwrap().build();
        // the unparsable anchor proves the anchors are ignored
        let config = TlsClientConfig::new()
            .try_with_server_trust_anchors([CertificateDer::from(vec![1, 2, 3])])
            .unwrap()
            .with_server_verify_cert_store(Arc::new(store));

        TlsConnectorData::try_from(&config).unwrap();
    }

    #[test]
    fn disabled_verification_ignores_invalid_trust_policy() {
        let invalid =
            TlsServerTrustAnchors::try_new([CertificateDer::from(vec![1, 2, 3])]).unwrap();
        let config = TlsClientConfig::new()
            .with_server_verify(ServerVerifyMode::Disable)
            .with_server_trust(TlsServerTrust::custom(invalid));

        TlsConnectorData::try_from(&config).unwrap();
    }

    /// A minimal hello: TLS 1.2 legacy version, carrying the given
    /// supported_versions and cipher suites plus any extra extensions
    /// (cipher suites / sig algs control TLS 1.3 viability).
    fn hello_from(
        versions: Vec<ProtocolVersion>,
        cipher_suites: Vec<CipherSuite>,
        exts_extra: Vec<ClientHelloExtension>,
    ) -> ClientHello {
        let mut exts = vec![ClientHelloExtension::SupportedVersions(versions)];
        exts.extend(exts_extra);
        ClientHello::new(ProtocolVersion::TLSv1_2, cipher_suites, Vec::new(), exts)
    }

    /// Build connector data straight from a captured ClientHello, through the
    /// full pieces pipeline (mirror in `config.rs` + min/max derivation
    /// here).
    fn connector_data_from_hello(hello: &ClientHello) -> TlsConnectorData {
        let config = TlsClientConfig::new_from_client_hello(hello);
        TlsConnectorData::try_from(&config).expect("build connector data from client hello")
    }

    #[test]
    fn tls13_only_but_not_viable_hello_stays_tls13_only() {
        // TLS 1.3 advertised, but no TLS 1.3 cipher suites: not viable, yet the only
        // version listed, so the mirror offers no other.
        let hello = hello_from(vec![ProtocolVersion::TLSv1_3], Vec::new(), Vec::new());
        let mut data = connector_data_from_hello(&hello);
        assert_eq!(data.config.max_proto_version(), Some(SslVersion::TLS1_3));
        assert_eq!(data.config.min_proto_version(), Some(SslVersion::TLS1_3));
    }

    #[test]
    fn valid_tls13_hello_is_not_clamped() {
        let hello = hello_from(
            vec![ProtocolVersion::TLSv1_2, ProtocolVersion::TLSv1_3],
            vec![CipherSuite::TLS13_AES_128_GCM_SHA256],
            vec![ClientHelloExtension::SignatureAlgorithms(vec![
                SignatureScheme::ECDSA_NISTP256_SHA256,
            ])],
        );
        let mut data = connector_data_from_hello(&hello);
        // A coherent TLS 1.3 hello must NOT be clamped down to TLS 1.2.
        assert_eq!(data.config.max_proto_version(), Some(SslVersion::TLS1_3));
        assert_eq!(data.config.min_proto_version(), Some(SslVersion::TLS1_2));
    }

    #[test]
    fn tls13_viability_never_inverts_min_max_or_caps_the_offer() {
        // Drive the whole pipeline for every TLS 1.3 viability combination: the
        // connector must always be internally consistent (boring never sees
        // min > max), and a listed TLS 1.3 is never capped.
        for supported in [false, true] {
            for ciphers in [false, true] {
                for sigalgs in [false, true] {
                    let mut versions = vec![ProtocolVersion::TLSv1_2];
                    if supported {
                        versions.push(ProtocolVersion::TLSv1_3);
                    }
                    let cipher_suites = if ciphers {
                        vec![CipherSuite::TLS13_AES_128_GCM_SHA256]
                    } else {
                        Vec::new()
                    };
                    let exts = if sigalgs {
                        vec![ClientHelloExtension::SignatureAlgorithms(vec![
                            SignatureScheme::ECDSA_NISTP256_SHA256,
                        ])]
                    } else {
                        Vec::new()
                    };

                    let hello = hello_from(versions, cipher_suites, exts);
                    let mut data = connector_data_from_hello(&hello);
                    let min = data.config.min_proto_version();
                    let max = data.config.max_proto_version();

                    assert!(
                        !(min == Some(SslVersion::TLS1_3) && max == Some(SslVersion::TLS1_2)),
                        "inverted min>max (supported={supported} ciphers={ciphers} sigalgs={sigalgs}): min={min:?} max={max:?}"
                    );

                    // A listed TLS 1.3 is offered as listed, viable or not.
                    if supported {
                        assert_eq!(
                            max,
                            Some(SslVersion::TLS1_3),
                            "(ciphers={ciphers} sigalgs={sigalgs})"
                        );
                    }
                }
            }
        }
    }
}
