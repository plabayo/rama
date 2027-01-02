use std::{
    borrow::Cow,
    sync::{Arc, LazyLock},
};

use moka::future::Cache;
use parking_lot::Mutex;
use rama_boring::{
    error::ErrorStack,
    ex_data::Index,
    ssl::{
        AlpnError, ClientHello, ExtensionType, NameType, SelectCertError, Ssl, SslAcceptor,
        SslAcceptorBuilder, SslCurve, SslMethod, SslOptions, SslRef, SslSignatureAlgorithm,
        SslVerifyMode,
    },
    x509::{store::X509StoreBuilder, verify::X509VerifyFlags},
};
use rama_boring_tokio::{AsyncSelectCertError, BoxSelectCertFinish};
use rama_core::{
    conversion::{RamaTryFrom, RamaTryInto},
    error::{ArcError, BoxError, BoxErrorExt as _, ErrorContext, ErrorExt as _},
    telemetry::tracing,
};
use rama_crypto::dep::x509_parser::nom::AsBytes;
use rama_net::{
    address::Host,
    tls::{AlpnPolicy, ApplicationProtocol, ServerName},
};
use rama_tls::{
    CertificateCompressionAlgorithm, ProtocolVersion,
    client::ClientHello as RamaClientHello,
    keylog::{KeyLogLease, KeyLogSink, open_intent_sink},
    server::{
        CertificateAuthorityData, CertificateIdentity, CertificateIssuanceContext,
        ClientVerifyMode, LeafCertConfig, LeafCertRequest, ServerAuthData,
    },
};

use super::{
    cert_issuer::{
        CaMaterial, DynamicIssuer, IssuedCert, ServerCertIssuerData, ServerCertIssuerKind,
    },
    config::BoringTlsAuth,
};
use crate::{
    certificate_compression::add_certificate_compressors,
    core::{
        pkey::{PKey, Private},
        x509::X509,
    },
    type_conversion::{native_unique, openssl_cipher_list_str_from_cipher_list},
};

pub(super) async fn prepare_server_cert_issuer(
    issuer_data: ServerCertIssuerData,
) -> Result<(), BoxError> {
    if issuer_data.ca_material_is_initialized()
        || matches!(issuer_data.kind(), ServerCertIssuerKind::Dynamic(_))
    {
        return Ok(());
    }

    let kind = issuer_data.kind().clone();
    tokio::task::spawn_blocking(move || match kind {
        ServerCertIssuerKind::GeneratedCa { ca, .. } => issuer_data
            .ca_material(|| {
                let (cert, key) =
                    rama_crypto::cert::boring::generate_certificate_authority_x509(&ca)
                        .context("boring/TlsAcceptorData: CA: self-signed ca")?;
                Ok(CaMaterial {
                    key,
                    chain: vec![cert],
                })
            })
            .map(|_| ()),
        ServerCertIssuerKind::ProvidedCa { ca, .. } => issuer_data
            .ca_material(|| {
                let (chain, key) = certificate_authority_data_to_chain_and_key(&ca)?;
                Ok(CaMaterial { key, chain })
            })
            .map(|_| ()),
        ServerCertIssuerKind::Dynamic(_) => Ok(()),
    })
    .await
    .context("join certificate authority initialization task")?
}

/// Leaf issuance is CPU work (key generation + signing) that must not run on a
/// runtime worker: the callback is driven from inside the handshake poll.
async fn issue_blocking(
    issue: impl FnOnce() -> Result<IssuedCert, BoxError> + Send + 'static,
) -> Result<IssuedCert, BoxError> {
    tokio::task::spawn_blocking(issue)
        .await
        .context("join certificate issuance task")?
}

fn canonical_identity(identity: &CertificateIdentity) -> Cow<'_, CertificateIdentity> {
    match identity {
        CertificateIdentity::Dns(domain) => match domain.as_str().parse() {
            Ok(ip) => Cow::Owned(CertificateIdentity::Ip(ip)),
            Err(_) => Cow::Borrowed(identity),
        },
        CertificateIdentity::Ip(_) => Cow::Borrowed(identity),
    }
}

/// Concurrent misses for one identity share a single issuance.
async fn get_or_issue_cached(
    cert_cache: &Cache<CertificateIdentity, IssuedCert>,
    identity: &CertificateIdentity,
    issue: impl Future<Output = Result<IssuedCert, BoxError>>,
) -> Result<IssuedCert, BoxError> {
    let identity = canonical_identity(identity);
    if let Some(cached) = cert_cache.get(identity.as_ref()).await {
        if cached.is_valid() {
            return Ok(cached);
        }
        cert_cache.invalidate(identity.as_ref()).await;
    }

    cert_cache
        .try_get_with_by_ref(identity.as_ref(), async {
            issue.await.map_err(ArcError::from_box_error)
        })
        .await
        .map_err(|err: Arc<ArcError>| -> BoxError { ArcError::clone(&err).into() })
}

/// The cached certificate for `identity`, unless it expired, which issuance replaces.
async fn valid_cached(
    cert_cache: &Cache<CertificateIdentity, IssuedCert>,
    identity: &CertificateIdentity,
) -> Option<IssuedCert> {
    cert_cache
        .get(canonical_identity(identity).as_ref())
        .await
        .filter(IssuedCert::is_valid)
}

#[derive(Debug, Clone)]
/// Internal data used as configuration/input for the [`super::TlsAcceptorService`].
pub struct TlsAcceptorData {
    pub(super) config: TlsConfig,
}

impl TlsAcceptorData {
    /// Install certificate selection after ECH decryption, including asynchronous
    /// issuers. The transport must drive BoringSSL's asynchronous handshake API.
    pub fn callback_acceptor_builder(
        &self,
        store_client_hello: bool,
    ) -> Result<SslAcceptorBuilder, BoxError> {
        self.config.cert_source.clone().install(
            self.config.acceptor_builder()?,
            store_client_hello,
            self.config.require_alpn,
        )
    }

    /// A new user of the keylog sink this configuration's contexts feed, if any; hold
    /// it as long as a context built from this data serves handshakes.
    #[must_use]
    pub fn keylog_lease(&self) -> Option<KeyLogLease> {
        self.config.keylog.clone().map(KeyLogLease::new)
    }

    /// Whether certificates are issued per handshake, which needs its ClientHello first.
    #[must_use]
    pub fn issues_certificates(&self) -> bool {
        self.config.cert_source.issues_per_identity()
    }

    /// Whether the client's certificate chain is kept for the negotiated parameters.
    #[must_use]
    pub fn stores_client_certificate_chain(&self) -> bool {
        self.config.store_client_certificate_chain
    }

    /// Issue the certificate `client_hello` asks for, or reuse it from the issuer's cache.
    ///
    /// The identity is the ClientHello's server name, else the issuer's fallback identity.
    /// For TLS stacks that cannot wait on issuance in the middle of a handshake, such as
    /// QUIC's: install the result on the session before it starts, over a context from
    /// [`Self::acceptor_builder_without_identity`]. A fixed identity is returned as is.
    pub async fn issue_certificate(
        &self,
        client_hello: &RamaClientHello,
    ) -> Result<IssuedCertificate, BoxError> {
        let source = self.config.cert_source.clone();
        let identity = source.identity_for(client_hello);
        let signing_prefs = source.signing_prefs.clone();
        let cert = source
            .issue_for(identity.clone(), Some(client_hello.clone()))
            .await?;
        Ok(IssuedCertificate {
            identity,
            cert,
            signing_prefs,
        })
    }

    /// The certificate [`Self::issue_certificate`] hands out for `client_hello` without
    /// issuing one: the fixed identity, or a valid one the issuer's cache holds.
    ///
    /// The result holds the certificate itself, so a later eviction cannot change it.
    pub async fn reusable_certificate(
        &self,
        client_hello: &RamaClientHello,
    ) -> Option<IssuedCertificate> {
        let source = &self.config.cert_source;
        let identity = source.identity_for(client_hello);
        let cert = source.reusable_for(identity.as_ref()).await?;
        Some(IssuedCertificate {
            identity,
            cert,
            signing_prefs: source.signing_prefs.clone(),
        })
    }

    /// A server context builder with every setting of this configuration but its identity,
    /// which is installed per session instead; see [`Self::issue_certificate`].
    pub fn acceptor_builder_without_identity(&self) -> Result<SslAcceptorBuilder, BoxError> {
        self.config.acceptor_builder()
    }

    /// Prepare a server context with a fixed identity, without starting a transport.
    /// Certificate issuers require the asynchronous acceptor path and are rejected here;
    /// see [`Self::issue_certificate`].
    pub fn into_static_acceptor_builder(self) -> Result<SslAcceptorBuilder, BoxError> {
        let mut builder = self.config.acceptor_builder()?;
        let source = self.config.cert_source;
        let TlsCertSourceKind::InMemory(cert) = &source.kind else {
            return Err(BoxError::from_static_str(
                "static TLS context requires a fixed server identity",
            ));
        };
        install_identity(&mut builder, cert, source.signing_prefs.as_deref())?;
        Ok(builder)
    }
}

/// A certificate issued for one handshake, with its private key.
#[derive(Debug, Clone)]
pub struct IssuedCertificate {
    identity: Option<CertificateIdentity>,
    cert: IssuedCert,
    signing_prefs: Option<Arc<[SslSignatureAlgorithm]>>,
}

impl IssuedCertificate {
    /// The identity it was issued for, if the handshake named one.
    #[must_use]
    pub fn identity(&self) -> Option<&CertificateIdentity> {
        self.identity.as_ref()
    }

    /// Present this certificate on `ssl`, before its handshake starts.
    pub fn install(&self, ssl: &mut SslRef) -> Result<(), BoxError> {
        add_issued_cert_to_ssl_ref(
            self.identity.as_ref(),
            &self.cert,
            self.signing_prefs.as_deref(),
            ssl,
        )
    }
}

fn install_identity(
    builder: &mut SslAcceptorBuilder,
    cert: &IssuedCert,
    signing_prefs: Option<&[SslSignatureAlgorithm]>,
) -> Result<(), BoxError> {
    let credential = cert.credential(signing_prefs)?;
    builder
        .add_credential(&credential)
        .context("boring acceptor: add server credential")
}

#[derive(Debug, Clone)]
pub(super) struct TlsConfig {
    /// source for certs
    pub(super) cert_source: TlsCertSource,
    /// Optionally set the ALPN protocols supported by the service's inner application service.
    pub(super) alpn_protocols: Option<Vec<ApplicationProtocol>>,
    /// Whether a handshake that agrees on no application protocol fails.
    pub(super) require_alpn: bool,
    /// The sink every context built from this config feeds, resolved once.
    pub(super) keylog: Option<Arc<dyn KeyLogSink>>,
    /// optionally define protocol versions to support
    pub(super) protocol_versions: Option<Vec<ProtocolVersion>>,
    /// optionally define client certificates in case client auth is enabled
    pub(super) client_cert_chain: Option<Vec<X509>>,
    /// store client certificate chain if true and client provided this
    pub store_client_certificate_chain: bool,
    /// OpenSSL cipher string for TLS 1.2 and below, in preference order.
    pub(super) cipher_list: Option<String>,
    /// Ordered signature schemes to request for client authentication.
    client_signature_schemes: Option<Vec<SslSignatureAlgorithm>>,
    /// Key exchange groups, in preference order.
    pub(super) curves: Option<Vec<SslCurve>>,
    /// Algorithms the server can compress its certificate with.
    pub(super) cert_compression: Option<Vec<CertificateCompressionAlgorithm>>,
}

impl TlsConfig {
    pub(super) fn acceptor_builder(&self) -> Result<SslAcceptorBuilder, BoxError> {
        let mut builder = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls_server())?;
        if self.require_alpn {
            // The ALPN selection only runs for a client that offers protocols.
            builder.set_select_certificate_callback(|client_hello| {
                if offers_alpn(&client_hello) {
                    Ok(())
                } else {
                    Err(SelectCertError::ERROR)
                }
            });
        }
        builder.set_grease_enabled(true);
        for (version, minimum) in [
            (self.protocol_versions.iter().flatten().min(), true),
            (self.protocol_versions.iter().flatten().max(), false),
        ] {
            if let Some(version) = version {
                let version = (*version).rama_try_into().map_err(|v| {
                    BoxError::from_static_str("invalid TLS protocol version")
                        .context_field("version", v)
                })?;
                if minimum {
                    builder.set_min_proto_version(Some(version))?;
                } else {
                    builder.set_max_proto_version(Some(version))?;
                }
            }
        }
        if let Some(prefs) = &self.client_signature_schemes {
            builder.set_verify_algorithm_prefs(prefs)?;
        }
        if let Some(certs) = &self.client_cert_chain {
            let mut store = X509StoreBuilder::new()?;
            store.try_set_flags(X509VerifyFlags::PARTIAL_CHAIN)?;
            for cert in certs {
                builder.add_client_ca(cert)?;
                store.add_cert(cert.clone())?;
            }
            builder.set_cert_store(store.build());
            builder.set_verify(SslVerifyMode::PEER | SslVerifyMode::FAIL_IF_NO_PEER_CERT);
        }
        if let Some(protocols) = self.alpn_protocols.clone() {
            let require_alpn = self.require_alpn;
            builder.set_alpn_select_callback(move |_, offered| {
                // RFC 7301 3.2: without a shared protocol "the server SHALL respond with a fatal "no_application_protocol" alert".
                select_alpn_by_server_preference(&protocols, offered).map_err(|error| {
                    if require_alpn {
                        AlpnError::ALERT_FATAL
                    } else {
                        error
                    }
                })
            });
        }
        if let Some(sink) = self.keylog.clone() {
            builder.set_keylog_callback(move |_, line| {
                let mut output = String::with_capacity(line.len() + 1);
                output.push_str(line);
                output.push('\n');
                sink.write_line(&output);
            });
        }
        if let Some(cipher_list) = &self.cipher_list {
            builder
                .set_cipher_list(cipher_list)
                .context("boring acceptor: set cipher list")?;
        }
        if let Some(curves) = &self.curves {
            builder
                .set_curves(curves)
                .context("boring acceptor: set curves")?;
        }
        // Configured lists are preference orders, as for ALPN.
        if self.cipher_list.is_some() || self.curves.is_some() {
            builder.set_options(SslOptions::CIPHER_SERVER_PREFERENCE);
        }
        if let Some(algorithms) = &self.cert_compression {
            add_certificate_compressors(&mut builder, algorithms)
                .context("boring acceptor: certificate compression")?;
        }
        Ok(builder)
    }
}

#[derive(Debug, Clone)]
pub(super) struct TlsCertSource {
    kind: TlsCertSourceKind,
    /// Signing preferences of every installed credential.
    signing_prefs: Option<Arc<[SslSignatureAlgorithm]>>,
}

#[derive(Debug, Clone)]
enum TlsCertSourceKind {
    InMemory(IssuedCert),
    InMemoryIssuer {
        /// Cache for certs already issued
        cert_cache: Option<Cache<CertificateIdentity, IssuedCert>>,
        /// Private Key for issueing
        ca_key: PKey<Private>,
        /// Issuing CA first, followed by any parent certificates.
        ca_chain: Vec<X509>,
        leaf_config: LeafCertConfig,
        fallback_identity: Option<CertificateIdentity>,
    },
    DynamicIssuer {
        issuer: DynamicIssuer,
        /// Cache for certs already issued
        cert_cache: Option<Cache<CertificateIdentity, IssuedCert>>,
        fallback_identity: Option<CertificateIdentity>,
    },
}

impl TlsCertSource {
    fn issues_per_identity(&self) -> bool {
        !matches!(self.kind, TlsCertSourceKind::InMemory(_))
    }

    fn fallback_identity(&self) -> Option<&CertificateIdentity> {
        match &self.kind {
            TlsCertSourceKind::InMemory(_) => None,
            TlsCertSourceKind::InMemoryIssuer {
                fallback_identity, ..
            }
            | TlsCertSourceKind::DynamicIssuer {
                fallback_identity, ..
            } => fallback_identity.as_ref(),
        }
    }

    /// The identity a handshake asks a certificate for: its server name, else the fallback.
    fn identity_for(&self, client_hello: &RamaClientHello) -> Option<CertificateIdentity> {
        client_hello
            .ext_server_name()
            .and_then(|name| CertificateIdentity::try_from(Host::from(name)).ok())
            .or_else(|| self.fallback_identity().cloned())
    }

    /// The certificate [`Self::issue_for`] returns for `identity` without issuing one.
    async fn reusable_for(&self, identity: Option<&CertificateIdentity>) -> Option<IssuedCert> {
        match &self.kind {
            TlsCertSourceKind::InMemory(cert) => Some(cert.clone()),
            TlsCertSourceKind::InMemoryIssuer { cert_cache, .. } => {
                valid_cached(cert_cache.as_ref()?, identity?).await
            }
            TlsCertSourceKind::DynamicIssuer {
                issuer, cert_cache, ..
            } => {
                let identity = identity?;
                let normalized = issuer.normalize_identity(identity);
                valid_cached(
                    cert_cache.as_ref()?,
                    normalized.as_ref().unwrap_or(identity),
                )
                .await
            }
        }
    }

    /// The certificate for `identity`, issued now or reused from the cache.
    ///
    /// A dynamic issuer decides from the ClientHello and may accept no identity at all;
    /// leaves issued by an in-memory CA need one.
    async fn issue_for(
        self,
        identity: Option<CertificateIdentity>,
        client_hello: Option<RamaClientHello>,
    ) -> Result<IssuedCert, BoxError> {
        match self.kind {
            TlsCertSourceKind::InMemory(issued_cert) => Ok(issued_cert),
            TlsCertSourceKind::InMemoryIssuer {
                cert_cache,
                ca_key,
                ca_chain,
                leaf_config,
                ..
            } => {
                let identity = identity.ok_or_else(|| {
                    BoxError::from_static_str("no DNS SNI or target identity for leaf issuance")
                })?;
                tracing::trace!(
                    ?identity,
                    "try to use cached issued cert or generate new one"
                );
                let issue = {
                    let identity = identity.clone();
                    issue_blocking(move || {
                        issue_cert_for_ca(&identity, &leaf_config, &ca_chain, &ca_key)
                    })
                };
                match &cert_cache {
                    None => issue.await.context("fresh issue of cert"),
                    Some(cert_cache) => get_or_issue_cached(cert_cache, &identity, issue).await,
                }
            }
            TlsCertSourceKind::DynamicIssuer {
                issuer, cert_cache, ..
            } => {
                let client_hello = client_hello.ok_or_else(|| {
                    BoxError::from_static_str("dynamic cert issuer requires the client hello")
                })?;
                let cache_key = identity.as_ref().map(|identity| {
                    issuer
                        .normalize_identity(identity)
                        .unwrap_or_else(|| identity.clone())
                });
                let issue = async move {
                    let auth_data = issuer
                        .issue_cert(CertificateIssuanceContext {
                            client_hello,
                            server_identity: identity,
                        })
                        .await
                        .context("dynamic cert issuer")?;
                    // DER parsing of the returned material is cheap; only the
                    // issuer's own work (remote or local signing) is async here.
                    server_auth_data_to_private_key_and_ca_chain(&auth_data)
                        .context("server_auth_data to key and ca chain")
                };
                match (cache_key.as_ref(), cert_cache.as_ref()) {
                    (Some(cache_key), Some(cert_cache)) => {
                        get_or_issue_cached(cert_cache, cache_key, issue).await
                    }
                    _ => issue.await,
                }
            }
        }
    }

    /// Present this source's certificates on every connection of the context `builder`
    /// builds, reading each connection's [`ConnectionState`].
    ///
    /// With `require_alpn` a ClientHello that offers no ALPN at all is refused here:
    /// the ALPN selection only runs for clients that offer protocols.
    pub(super) fn install(
        self,
        mut builder: SslAcceptorBuilder,
        store_client_hello: bool,
        require_alpn: bool,
    ) -> Result<SslAcceptorBuilder, BoxError> {
        let state_index = connection_state_index()?;
        if let TlsCertSourceKind::InMemory(issued_cert) = &self.kind {
            install_identity(&mut builder, issued_cert, self.signing_prefs.as_deref())?;

            if store_client_hello || require_alpn {
                builder.set_select_certificate_callback(move |boring_client_hello| {
                    if require_alpn && !offers_alpn(&boring_client_hello) {
                        return Err(SelectCertError::ERROR);
                    }
                    if let Some(sink) = boring_client_hello
                        .ssl()
                        .ex_data(state_index)
                        .and_then(|state| state.client_hello.as_ref())
                    {
                        *sink.lock() = rama_client_hello(&boring_client_hello);
                    }
                    Ok(())
                });
            }
            return Ok(builder);
        }

        builder.set_async_select_certificate_callback(move |client_hello| {
            if require_alpn && !offers_alpn(client_hello) {
                return Err(AsyncSelectCertError {});
            }
            let rama_client_hello = rama_client_hello(client_hello);
            let ssl_ref = client_hello.ssl_mut();
            let state = ssl_ref.ex_data(state_index);
            if let Some(sink) = state.and_then(|state| state.client_hello.as_ref()) {
                *sink.lock() = rama_client_hello.clone();
            }
            let fallback_identity = state
                .and_then(|state| state.target_identity.clone())
                .or_else(|| self.fallback_identity().cloned());
            let identity = to_opt_identity(ssl_ref, fallback_identity.as_ref()).map_err(|err| {
                tracing::error!("boring: failed getting host: {err:?}");
                AsyncSelectCertError {}
            })?;

            let source = self.clone();
            Ok(Box::pin(async move {
                let signing_prefs = source.signing_prefs.clone();
                let issued_cert = source
                    .issue_for(identity.clone(), rama_client_hello)
                    .await
                    .map_err(|err| {
                        tracing::error!(
                            "boring: select certificate callback: issue failed: {err:?}"
                        );
                        AsyncSelectCertError {}
                    })?;

                let apply_cert = Box::new(move |client_hello: ClientHello<'_>| {
                    let mut client_hello = client_hello;
                    let ssl_ref = client_hello.ssl_mut();

                    add_issued_cert_to_ssl_ref(
                        identity.as_ref(),
                        &issued_cert,
                        signing_prefs.as_deref(),
                        ssl_ref,
                    )
                    .map_err(|err| {
                        tracing::error!(
                            "boring: select certificate callback: add certs to ssl ref: {err:?}"
                        );
                        AsyncSelectCertError {}
                    })?;
                    Ok(())
                }) as BoxSelectCertFinish;

                Ok(apply_cert)
            }))
        });

        Ok(builder)
    }
}

fn offers_alpn(client_hello: &ClientHello<'_>) -> bool {
    client_hello
        .get_extension(ExtensionType::APPLICATION_LAYER_PROTOCOL_NEGOTIATION)
        .is_some()
}

fn rama_client_hello(client_hello: &ClientHello<'_>) -> Option<RamaClientHello> {
    RamaClientHello::rama_try_from(client_hello)
        .inspect_err(|err| tracing::warn!("failed to extract boringssl client hello: {err:?}"))
        .ok()
}

/// What the callbacks of a shared server context need to know about one connection.
#[derive(Debug)]
pub(super) struct ConnectionState {
    /// Where to keep the connection's ClientHello, when it is stored.
    pub(super) client_hello: Option<Arc<Mutex<Option<RamaClientHello>>>>,
    /// The identity to issue a certificate for when the ClientHello names none.
    pub(super) target_identity: Option<CertificateIdentity>,
}

// The slot lives for the process lifetime; each value belongs to one connection.
static CONNECTION_STATE: LazyLock<Result<Index<Ssl, ConnectionState>, ErrorStack>> =
    LazyLock::new(Ssl::new_ex_index);

fn connection_state_index() -> Result<Index<Ssl, ConnectionState>, BoxError> {
    CONNECTION_STATE.as_ref().copied().map_err(|error| {
        error
            .clone()
            .context("register connection state ex-data slot")
    })
}

/// Hand `state` to the callbacks of the context `ssl` was created from.
pub(super) fn bind_connection(ssl: &mut SslRef, state: ConnectionState) -> Result<(), BoxError> {
    ssl.set_ex_data(connection_state_index()?, state);
    Ok(())
}

/// Enable effective ClientHello capture on a session using the certificate
/// callback installed by [`TlsAcceptorData::callback_acceptor_builder`].
pub fn capture_client_hello(ssl: &mut SslRef) -> Result<(), BoxError> {
    bind_connection(
        ssl,
        ConnectionState {
            client_hello: Some(Arc::new(Mutex::new(None))),
            target_identity: None,
        },
    )
}

/// The effective hello observed by the certificate callback; after accepted
/// ECH this is the decrypted inner, never the wire outer.
pub fn captured_client_hello(ssl: &SslRef) -> Option<RamaClientHello> {
    ssl.ex_data(connection_state_index().ok()?)?
        .client_hello
        .as_ref()?
        .lock()
        .clone()
}

impl TryFrom<&rama_tls::server::TlsServerConfig> for TlsAcceptorData {
    type Error = BoxError;

    fn try_from(value: &rama_tls::server::TlsServerConfig) -> Result<Self, Self::Error> {
        Self::try_from(super::config::BoringTlsAcceptorConfig::from_extensions(
            value.as_extensions(),
        ))
    }
}

impl TryFrom<super::config::BoringTlsAcceptorConfig<'_>> for TlsAcceptorData {
    type Error = BoxError;

    /// Build [`TlsAcceptorData`] from the gathered common pieces.
    fn try_from(value: super::config::BoringTlsAcceptorConfig<'_>) -> Result<Self, Self::Error> {
        Ok(Self {
            config: TlsConfig::try_from(value)?,
        })
    }
}

impl TryFrom<super::config::BoringTlsAcceptorConfig<'_>> for TlsConfig {
    type Error = BoxError;

    /// Build [`TlsConfig`] from the gathered common pieces.
    fn try_from(value: super::config::BoringTlsAcceptorConfig<'_>) -> Result<Self, Self::Error> {
        let client_cert_chain = match value.client_verify.map(|c| &c.0) {
            // no client auth
            None | Some(ClientVerifyMode::Auto | ClientVerifyMode::Disable) => None,
            // client auth enabled
            Some(ClientVerifyMode::ClientAuth(certs)) => Some(
                certs
                    .iter()
                    .map(|cert| {
                        X509::from_der(cert.as_bytes()).context(
                            "boring/TlsAcceptorData: parse x509 client cert from DER content",
                        )
                    })
                    .collect::<Result<Vec<_>, _>>()?,
            ),
        };

        let cert_source_kind = match value.auth {
            Some(BoringTlsAuth::CertIssuer(cert_issuer)) => {
                let issuer_data = cert_issuer.0.clone();
                let cert_cache = issuer_data.cache();
                let fallback_identity = issuer_data.fallback_identity().cloned();

                match issuer_data.kind().clone() {
                    ServerCertIssuerKind::GeneratedCa { ca, leaf } => {
                        let ca_material = issuer_data.ca_material(|| {
                            let (cert, key) =
                                rama_crypto::cert::boring::generate_certificate_authority_x509(&ca)
                                    .context("boring/TlsAcceptorData: CA: self-signed ca")?;
                            Ok(CaMaterial {
                                key,
                                chain: vec![cert],
                            })
                        })?;
                        TlsCertSourceKind::InMemoryIssuer {
                            cert_cache,
                            ca_key: ca_material.key,
                            ca_chain: ca_material.chain,
                            leaf_config: leaf,
                            fallback_identity,
                        }
                    }
                    ServerCertIssuerKind::ProvidedCa { ca, leaf } => {
                        let ca_material = issuer_data.ca_material(|| {
                            let (chain, key) = certificate_authority_data_to_chain_and_key(&ca)?;
                            Ok(CaMaterial { key, chain })
                        })?;
                        TlsCertSourceKind::InMemoryIssuer {
                            cert_cache,
                            ca_key: ca_material.key,
                            ca_chain: ca_material.chain,
                            leaf_config: leaf,
                            fallback_identity,
                        }
                    }
                    ServerCertIssuerKind::Dynamic(issuer) => TlsCertSourceKind::DynamicIssuer {
                        issuer,
                        cert_cache,
                        fallback_identity,
                    },
                }
            }

            other => {
                let server_auth = match other {
                    Some(BoringTlsAuth::ServerAuth(server_auth)) => &server_auth.0,
                    _ => {
                        return Err(BoxError::from_static_str(
                            "boring/TlsAcceptorData: no server auth configured: provide a certificate \
                             (e.g. via TlsServerConfig::single_cert or generated_server_auth)",
                        ));
                    }
                };
                let issued_cert = server_auth_data_to_private_key_and_ca_chain(server_auth)?;
                TlsCertSourceKind::InMemory(issued_cert)
            }
        };

        let cipher_list = value.cipher_suites.and_then(|suites| {
            let suites: Vec<_> = suites.0.iter().copied().filter(|s| !s.is_tls13()).collect();
            openssl_cipher_list_str_from_cipher_list(&suites)
        });
        let curves = value
            .supported_groups
            .map(|groups| native_unique(groups.0.iter().filter_map(|g| (*g).rama_try_into().ok())));
        let client_signature_schemes = if let Some(schemes) = value.client_signature_schemes {
            let prefs = native_unique(schemes.0.iter().filter_map(|s| (*s).rama_try_into().ok()));
            if prefs.len() != schemes.0.len() || prefs.is_empty() {
                return Err(
                    "empty, duplicate or unsupported client authentication signature schemes"
                        .into(),
                );
            }
            Some(prefs)
        } else {
            None
        };
        let signing_prefs = value.signature_schemes.map(|schemes| {
            native_unique(schemes.0.iter().filter_map(|s| (*s).rama_try_into().ok())).into()
        });

        let alpn_protocols = value.alpn.map(|a| a.0.to_vec());
        let require_alpn = matches!(value.alpn_policy, Some(AlpnPolicy::Require));
        if require_alpn && alpn_protocols.as_ref().is_none_or(Vec::is_empty) {
            return Err(BoxError::from_static_str(
                "boring/TlsAcceptorData: ALPN is required but no ALPN protocols are configured",
            ));
        }

        Ok(Self {
            cert_source: TlsCertSource {
                kind: cert_source_kind,
                signing_prefs,
            },
            cipher_list,
            curves,
            client_signature_schemes,
            cert_compression: value.cert_compression.map(|c| c.0.clone()),
            alpn_protocols,
            require_alpn,
            keylog: open_intent_sink(&value.keylog.map(|k| k.0.clone()).unwrap_or_default())?,
            protocol_versions: value.versions.map(|v| v.0.clone()),
            client_cert_chain,
            store_client_certificate_chain: value
                .store_client_chain
                .map(|s| s.0)
                .unwrap_or_default(),
        })
    }
}

/// Select the first configured protocol the client offers: configured order is preference order.
pub(crate) fn select_alpn_by_server_preference<'a>(
    protocols: &[ApplicationProtocol],
    offered: &'a [u8],
) -> Result<&'a [u8], AlpnError> {
    let mut reader = std::io::Cursor::new(offered);
    let mut candidates = Vec::new();
    while (reader.position() as usize) < offered.len() {
        let start = reader.position() as usize;
        let protocol = ApplicationProtocol::decode_wire_format(&mut reader)
            .map_err(|_malformed| AlpnError::ALERT_FATAL)?;
        candidates.push((protocol, &offered[start + 1..reader.position() as usize]));
    }
    protocols
        .iter()
        .find_map(|preferred| {
            candidates
                .iter()
                .find(|(protocol, _)| protocol == preferred)
                .map(|(_, wire)| *wire)
        })
        .ok_or(AlpnError::NOACK)
}

fn to_opt_identity(
    ssl_ref: &SslRef,
    fallback: Option<&CertificateIdentity>,
) -> Result<Option<CertificateIdentity>, BoxError> {
    let identity = match (ssl_ref.servername(NameType::HOST_NAME), fallback) {
        (Some(sni), _) => {
            tracing::trace!("boring: use client SNI as certificate identity: {sni}");
            let name = sni.parse::<ServerName>()?;
            Some(CertificateIdentity::try_from(Host::from(name))?)
        }
        (_, Some(identity)) => {
            tracing::trace!(?identity, "boring: no SNI; use target certificate identity");
            Some(identity.clone())
        }
        (None, None) => {
            tracing::debug!("boring: no certificate identity found in SNI or context");
            None
        }
    };
    Ok(identity)
}

fn server_auth_data_to_private_key_and_ca_chain(
    data: &ServerAuthData,
) -> Result<IssuedCert, BoxError> {
    let private_key = PKey::private_key_from_der(data.private_key.secret_der())
        .context("boring/TlsAcceptorData: parse private key from DER content")?;

    let cert_chain = data
        .cert_chain
        .iter()
        .map(|raw_data| {
            X509::from_der(&raw_data[..])
                .context("boring/TlsAcceptorData: parse x509 server cert from DER content")
        })
        .collect::<Result<Vec<_>, _>>()?;

    IssuedCert::try_new_with_ocsp(&cert_chain, &private_key, data.ocsp.as_deref())
}

fn certificate_authority_data_to_chain_and_key(
    data: &CertificateAuthorityData,
) -> Result<(Vec<X509>, PKey<Private>), BoxError> {
    let key = PKey::private_key_from_der(data.private_key().secret_der())
        .context("boring/TlsAcceptorData: parse CA private key")?;
    let chain = data
        .certificate_chain()
        .iter()
        .map(|raw| X509::from_der(raw.as_ref()).context("parse CA certificate chain"))
        .collect::<Result<Vec<_>, _>>()?;
    let issuer = chain
        .first()
        .ok_or_else(|| BoxError::from_static_str("certificate authority chain cannot be empty"))?;
    let public_key = issuer.public_key().context("read issuing CA public key")?;
    if !key.public_eq(&public_key) {
        return Err(BoxError::from_static_str(
            "certificate authority private key does not match its certificate",
        ));
    }
    Ok((chain, key))
}

fn issue_cert_for_ca(
    identity: &CertificateIdentity,
    leaf_config: &LeafCertConfig,
    ca_chain: &[X509],
    ca_key: &PKey<Private>,
) -> Result<IssuedCert, BoxError> {
    tracing::trace!(?identity, "generate certificate using in-memory CA");
    let ca_cert = ca_chain
        .first()
        .ok_or_else(|| BoxError::from_static_str("certificate authority chain cannot be empty"))?;
    let (cert, key) = rama_crypto::cert::boring::issue_leaf_certificate(
        &LeafCertRequest {
            config: leaf_config.clone(),
            identities: vec![identity.clone()],
        },
        ca_cert,
        ca_key,
    )
    .context("issue certs in memory")
    .with_context_debug_field("identity", || identity.clone())?;

    let mut cert_chain = Vec::with_capacity(ca_chain.len() + 1);
    cert_chain.push(cert);
    cert_chain.extend(ca_chain.iter().cloned());
    IssuedCert::try_new(&cert_chain, &key)
}

fn add_issued_cert_to_ssl_ref(
    identity: Option<&CertificateIdentity>,
    issued_cert: &IssuedCert,
    signing_prefs: Option<&[SslSignatureAlgorithm]>,
    builder: &mut SslRef,
) -> Result<(), BoxError> {
    tracing::trace!(?identity, "add issued cert to BoringSSL acceptor");
    let credential = issued_cert.credential(signing_prefs)?;
    builder
        .add_credential(&credential)
        .context("boring add issued cert to ssl ref: add server credential")
}

#[cfg(test)]
mod tests {
    use std::{
        sync::atomic::{AtomicUsize, Ordering},
        time::Duration,
    };

    use rama_crypto::cert::{
        CertificateValidity,
        boring::{generate_certificate_authority_x509, issue_leaf_certificate},
    };
    use rama_net::address::Domain;
    use rama_tls::{
        client::ClientHelloExtension,
        server::{DynamicCertIssuer, SelfSignedCaConfig, TlsServerConfig},
    };
    use tokio::sync::Barrier;

    use super::*;
    use crate::server::{
        BoringServerConfigExt as _, CacheKind, ServerCertIssuerData, ServerCertIssuerKind,
    };

    #[test]
    fn generated_ca_is_shared_across_config_conversions() {
        let config = rama_tls::server::TlsServerConfig::new()
            .with_cert_issuer(ServerCertIssuerData::default());
        let first = TlsAcceptorData::try_from(&config).expect("first acceptor config");
        let second = TlsAcceptorData::try_from(&config).expect("second acceptor config");

        fn generated_ca_der(data: TlsAcceptorData) -> Vec<u8> {
            match data.config.cert_source.kind {
                TlsCertSourceKind::InMemoryIssuer { ca_chain, .. } => ca_chain[0]
                    .to_der()
                    .expect("serialize generated CA certificate"),
                other => panic!("expected in-memory issuer, got {other:?}"),
            }
        }

        assert_eq!(generated_ca_der(first), generated_ca_der(second));
    }

    #[tokio::test]
    async fn certificate_cache_keys_classify_numeric_dns_spellings() {
        let (ca, key) =
            generate_certificate_authority_x509(&SelfSignedCaConfig::default()).unwrap();
        let (cert, leaf_key) =
            issue_leaf_certificate(&LeafCertRequest::default(), &ca, &key).unwrap();
        let issued = IssuedCert::try_new(&[cert], &leaf_key).unwrap();
        let bare = CertificateIdentity::Dns(Domain::from_static("192.0.2.1"));
        let dotted = CertificateIdentity::Dns(Domain::from_static("192.0.2.1."));
        let address = CertificateIdentity::Ip([192, 0, 2, 1].into());
        let cache = Cache::new(4);
        get_or_issue_cached(&cache, &bare, async { Ok(issued) })
            .await
            .unwrap();
        assert!(valid_cached(&cache, &address).await.is_some());
        assert!(valid_cached(&cache, &dotted).await.is_none());
        let fallback = ServerCertIssuerData::default().with_fallback_identity(bare);
        assert_eq!(fallback.fallback_identity(), Some(&address));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn concurrent_cache_misses_coalesce_certificate_issuance() {
        const WORKERS: usize = 8;
        let (ca_cert, ca_key) = rama_crypto::cert::boring::generate_certificate_authority_x509(
            &rama_tls::server::SelfSignedCaConfig::default(),
        )
        .expect("generate CA");
        let (cert, key) = rama_crypto::cert::boring::issue_leaf_certificate(
            &LeafCertRequest::default(),
            &ca_cert,
            &ca_key,
        )
        .expect("issue leaf");
        let issued = IssuedCert::try_new(&[cert], &key).expect("issued certificate");
        let identity = CertificateIdentity::Dns(Domain::from_static("coalesced.example"));
        let cache = Cache::new(16);
        let calls = Arc::new(AtomicUsize::new(0));
        let barrier = Arc::new(Barrier::new(WORKERS));

        let workers: Vec<_> = (0..WORKERS)
            .map(|_| {
                let cache = cache.clone();
                let calls = calls.clone();
                let barrier = barrier.clone();
                let identity = identity.clone();
                let issued = issued.clone();
                tokio::spawn(async move {
                    barrier.wait().await;
                    get_or_issue_cached(&cache, &identity, async move {
                        calls.fetch_add(1, Ordering::Relaxed);
                        tokio::time::sleep(Duration::from_millis(25)).await;
                        Ok(issued)
                    })
                    .await
                    .expect("get or issue certificate")
                })
            })
            .collect();

        for worker in workers {
            worker.await.expect("join cache worker");
        }
        assert_eq!(calls.load(Ordering::Relaxed), 1);
    }

    fn hello(name: &'static str) -> RamaClientHello {
        RamaClientHello::new(
            ProtocolVersion::TLSv1_3,
            Vec::new(),
            Vec::new(),
            vec![ClientHelloExtension::ServerName(Some(
                Domain::from_static(name).into(),
            ))],
        )
    }

    fn acceptor_data(issuer: ServerCertIssuerData) -> TlsAcceptorData {
        let config = TlsServerConfig::new().with_cert_issuer(issuer);
        TlsAcceptorData::try_from(&config).expect("acceptor config")
    }

    #[tokio::test]
    async fn only_certificates_issued_before_are_reusable() {
        let cached = acceptor_data(ServerCertIssuerData::default());
        assert!(
            cached
                .reusable_certificate(&hello("a.example"))
                .await
                .is_none()
        );
        cached
            .issue_certificate(&hello("a.example"))
            .await
            .expect("issue a.example");
        let reused = cached
            .reusable_certificate(&hello("a.example"))
            .await
            .expect("a.example is cached");
        assert_eq!(
            reused.identity(),
            Some(&CertificateIdentity::Dns(Domain::from_static("a.example")))
        );
        assert!(
            cached
                .reusable_certificate(&hello("b.example"))
                .await
                .is_none()
        );

        let uncached =
            acceptor_data(ServerCertIssuerData::default().with_cache_kind(CacheKind::Disabled));
        uncached
            .issue_certificate(&hello("a.example"))
            .await
            .expect("issue a.example");
        assert!(
            uncached
                .reusable_certificate(&hello("a.example"))
                .await
                .is_none()
        );

        let fixed = TlsAcceptorData::try_from(
            &TlsServerConfig::new().with_server_auth(
                ServerAuthData::new_self_signed_leaf(LeafCertRequest::default())
                    .expect("self-signed leaf"),
            ),
        )
        .expect("acceptor config");
        assert!(
            fixed
                .reusable_certificate(&hello("a.example"))
                .await
                .is_some()
        );
    }

    /// A cached certificate that expired is issued again, so it is not reusable.
    #[tokio::test]
    async fn an_expired_cached_certificate_is_not_reusable() {
        let expiring = acceptor_data(ServerCertIssuerData::new(
            ServerCertIssuerKind::GeneratedCa {
                ca: SelfSignedCaConfig::default(),
                leaf: LeafCertConfig {
                    validity: CertificateValidity::new(
                        Duration::from_secs(1),
                        Duration::from_secs(1),
                    ),
                    ..LeafCertConfig::default()
                },
            },
        ));
        expiring
            .issue_certificate(&hello("a.example"))
            .await
            .expect("issue a.example");
        assert!(
            expiring
                .reusable_certificate(&hello("a.example"))
                .await
                .is_none()
        );
    }

    #[test]
    fn alpn_selection_follows_server_preference_order() {
        let server = [ApplicationProtocol::HTTP_2, ApplicationProtocol::HTTP_11];
        let wire = |protocols: &[ApplicationProtocol]| {
            ApplicationProtocol::encode_alpns(protocols).expect("encode ALPN offer")
        };
        for (offered, selected) in [
            (
                vec![ApplicationProtocol::HTTP_11, ApplicationProtocol::HTTP_2],
                Some("h2"),
            ),
            (
                vec![ApplicationProtocol::HTTP_2, ApplicationProtocol::HTTP_11],
                Some("h2"),
            ),
            (vec![ApplicationProtocol::HTTP_11], Some("http/1.1")),
            (vec![ApplicationProtocol::HTTP_3], None),
        ] {
            let offer = wire(&offered);
            let result = select_alpn_by_server_preference(&server, &offer);
            assert_eq!(
                result.ok(),
                selected.map(str::as_bytes),
                "offered: {offered:?}"
            );
        }
    }

    /// Issues one certificate for every name, cached under one identity.
    struct OneIdentity(Arc<CertificateAuthorityData>);

    impl DynamicCertIssuer for OneIdentity {
        async fn issue_cert(
            &self,
            _: CertificateIssuanceContext,
        ) -> Result<ServerAuthData, BoxError> {
            ServerAuthData::new_issued_by(&self.0, LeafCertRequest::default())
        }

        fn normalize_identity(&self, _: &CertificateIdentity) -> Option<CertificateIdentity> {
            Some(CertificateIdentity::Dns(Domain::from_static("one.example")))
        }
    }

    #[tokio::test]
    async fn a_dynamic_issuer_counts_names_by_their_normalized_identity() {
        let ca =
            CertificateAuthorityData::generate(SelfSignedCaConfig::default()).expect("generate CA");
        let data = acceptor_data(ServerCertIssuerData::new(OneIdentity(Arc::new(ca))));
        assert!(
            data.reusable_certificate(&hello("a.example"))
                .await
                .is_none()
        );
        data.issue_certificate(&hello("a.example"))
            .await
            .expect("issue a.example");
        assert!(
            data.reusable_certificate(&hello("b.example"))
                .await
                .is_some()
        );
    }
}
