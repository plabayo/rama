use std::sync::Arc;

use rama_core::{
    combinators::Either,
    conversion::{RamaTryFrom, RamaTryInto},
    error::{BoxError, BoxErrorExt as _, ErrorContext as _},
    extensions::Extensions,
    telemetry::tracing,
};
#[cfg(any(feature = "aws-lc", feature = "ring"))]
use rama_crypto::pki_types::PrivatePkcs8KeyDer;
use rama_crypto::{
    pki_types::{CertificateDer, PrivateKeyDer},
    platform_verifier::PlatformVerifier,
};
use rama_net::tls::ServerName;
use rama_tls::{
    client::{
        ClientAuth, ClientHandshake, EchRequirement, ServerTrustKey, ServerVerificationScope,
        ServerVerifyMode, TlsClientSni, TlsServerTrust,
    },
    keylog::{KeyLogLease, KeyLogSink, open_intent_sink},
};
use rustls::crypto::CryptoProvider;

use crate::{
    RamaTlsRustlsCrateMarker,
    client::{
        RustlsServerTrustCache, RustlsServerVerification, config::RustlsTlsConnectorConfig,
        resumption::PlatformSessions,
    },
    dep::rustls::{
        ALL_VERSIONS, ClientConfig, RootCertStore,
        client::{Resumption, WebPkiServerVerifier, danger::ServerCertVerifier},
    },
    key_log::RamaKeyLog,
    verify::{NoServerCertVerifier, PinnedServerCertVerifier},
    verify_chain::{ChainSource, ChainVerifier},
};

#[derive(Debug, Clone)]
/// The resolved native rustls config consumed by [`super::TlsConnector`].
pub(crate) struct TlsConnectorData {
    pub client_config: Arc<ClientConfig>,
    pub verification_enabled: bool,
    pub server_name: Option<ServerName>,
    pub store_server_certificate_chain: bool,
    /// The connection using this data is a user of the configuration's keylog sink.
    pub keylog: Option<KeyLogLease>,
}

/// A native configuration with the keylog sink it feeds, which each connection leases.
#[derive(Clone, Debug)]
pub(super) struct NativeClientConfig {
    pub(super) config: Arc<ClientConfig>,
    pub(super) keylog: Option<Arc<dyn KeyLogSink>>,
}

impl TryFrom<RustlsTlsConnectorConfig<'_>> for TlsConnectorData {
    type Error = BoxError;

    fn try_from(value: RustlsTlsConnectorConfig<'_>) -> Result<Self, Self::Error> {
        Self::from_config(&value, None)
    }
}

impl TlsConnectorData {
    /// Connector data for one connection. A configuration whose policy can be
    /// keyed is shared through `cache`, together with its session tickets.
    pub(super) fn from_extensions(
        extensions: &Extensions,
        verification: Option<&RustlsServerVerification>,
        cache: &RustlsServerTrustCache,
    ) -> Result<Self, BoxError> {
        let value = RustlsTlsConnectorConfig::from_extensions(extensions);
        crate::ensure_default_crypto_provider();
        // A cached configuration must not let a later policy skip a rejection.
        reject_unsupported(&value)?;
        let build = || {
            build_native_client_config(&value, None, verification, ConfigOwner::Connector).map(
                |(config, keylog)| NativeClientConfig {
                    config: Arc::new(config),
                    keylog,
                },
            )
        };
        let native = match value.native_config_key(verification) {
            Some(key) => cache.client_config(key, build)?,
            None => build()?,
        };
        Ok(Self::with_client_config(&value, native))
    }

    /// Build connector data from the supplied TLS configuration.
    fn from_config(
        value: &RustlsTlsConnectorConfig<'_>,
        prepared: Option<&RustlsServerVerification>,
    ) -> Result<Self, BoxError> {
        crate::ensure_default_crypto_provider();
        let (config, keylog) =
            build_native_client_config(value, None, prepared, ConfigOwner::Caller)?;
        Ok(Self::with_client_config(
            value,
            NativeClientConfig {
                config: Arc::new(config),
                keylog,
            },
        ))
    }

    /// Construct connector data around the supplied native configuration.
    fn with_client_config(
        value: &RustlsTlsConnectorConfig<'_>,
        native: NativeClientConfig,
    ) -> Self {
        Self {
            verification_enabled: value.authenticates_server(),
            server_name: value.server_name.cloned(),
            store_server_certificate_chain: value.store_chain.is_some_and(|flag| flag.0),
            client_config: native.config,
            keylog: native.keylog.map(KeyLogLease::new),
        }
    }
}

impl RamaTryFrom<rama_tls::client::TlsClientConfig, RamaTlsRustlsCrateMarker> for ClientConfig {
    type Error = BoxError;

    fn rama_try_from(value: rama_tls::client::TlsClientConfig) -> Result<Self, Self::Error> {
        <Self as RamaTryFrom<_, RamaTlsRustlsCrateMarker>>::rama_try_from(&value)
    }
}

impl RamaTryFrom<&rama_tls::client::TlsClientConfig, RamaTlsRustlsCrateMarker> for ClientConfig {
    type Error = BoxError;

    fn rama_try_from(value: &rama_tls::client::TlsClientConfig) -> Result<Self, Self::Error> {
        crate::ensure_default_crypto_provider();
        let extensions = value.as_extensions();
        build_client_config(
            &RustlsTlsConnectorConfig::from_extensions(extensions),
            None,
            None,
            ConfigOwner::Caller,
        )
    }
}

impl TryFrom<RustlsTlsConnectorConfig<'_>> for ClientConfig {
    type Error = BoxError;

    fn try_from(value: RustlsTlsConnectorConfig<'_>) -> Result<Self, Self::Error> {
        crate::ensure_default_crypto_provider();
        build_client_config(&value, None, None, ConfigOwner::Caller)
    }
}

/// Reject settings this backend cannot honour, whatever configuration is cached.
pub(super) fn reject_unsupported(value: &RustlsTlsConnectorConfig<'_>) -> Result<(), BoxError> {
    match value.sni_policy {
        Some(TlsClientSni::IncludeIp) => {
            return Err(BoxError::from_static_str(
                "IP literal SNI requires the BoringSSL backend",
            ));
        }
        Some(TlsClientSni::Verbatim) => {
            return Err(BoxError::from_static_str(
                "verbatim SNI requires the BoringSSL backend",
            ));
        }
        Some(TlsClientSni::Auto | TlsClientSni::Disabled) | None => {}
    }
    if value.ech_requirement == Some(&EchRequirement::Required) {
        return Err(BoxError::from_static_str(
            "required ECH is not supported by the rustls connector",
        ));
    }
    if value.client_handshake == Some(&ClientHandshake::Resumed) {
        return Err(BoxError::from_static_str(
            "required session offers are not supported by the TCP TLS backend",
        ));
    }
    Ok(())
}

/// Who keeps a native configuration and so decides when its sessions stop applying.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum ConfigOwner {
    /// The connector, which keys each configuration by its trust generation.
    Connector,
    /// A caller, which can retain the configuration across trust events.
    Caller,
}

pub(super) fn build_client_config(
    value: &RustlsTlsConnectorConfig<'_>,
    provider: Option<Arc<rustls::crypto::CryptoProvider>>,
    prepared: Option<&RustlsServerVerification>,
    owner: ConfigOwner,
) -> Result<ClientConfig, BoxError> {
    build_native_client_config(value, provider, prepared, owner).map(|(config, _)| config)
}

/// [`build_client_config`] with the keylog sink the configuration feeds.
fn build_native_client_config(
    value: &RustlsTlsConnectorConfig<'_>,
    provider: Option<Arc<rustls::crypto::CryptoProvider>>,
    prepared: Option<&RustlsServerVerification>,
    owner: ConfigOwner,
) -> Result<(ClientConfig, Option<Arc<dyn KeyLogSink>>), BoxError> {
    reject_unsupported(value)?;
    let server_verify_mode = value.verify.map(|verify| verify.0).unwrap_or_default();

    if server_verify_mode == ServerVerifyMode::Disable {
        if value.server_trust.is_some() {
            tracing::debug!(
                "rustls connector: server trust policy ignored: server verification is disabled"
            );
        }
        if value.verifier.is_some() {
            tracing::debug!(
                "rustls connector: custom certificate verifier ignored: server verification is disabled"
            );
        }
    }

    let trust = match (
        server_verify_mode,
        value.verifier.as_ref(),
        value.server_trust,
    ) {
        (ServerVerifyMode::Disable, _, _) | (ServerVerifyMode::Auto, Some(_), None) => {
            ResolvedTrust::Roots(Arc::new(RootCertStore::empty()))
        }
        (ServerVerifyMode::Auto, Some(_), Some(_)) => {
            tracing::debug!(
                "rustls connector: server trust policy ignored: custom certificate verifier takes precedence"
            );
            ResolvedTrust::Roots(Arc::new(RootCertStore::empty()))
        }
        (ServerVerifyMode::Auto, None, trust) => {
            if let Some(verification) = prepared {
                ResolvedTrust::from_verification(verification.clone())
            } else if let Some(trust) = trust {
                resolve_trust(trust)?
            } else {
                ResolvedTrust::Roots(client_root_certs())
            }
        }
    };
    let resumption = match &trust {
        ResolvedTrust::Roots(_) => SessionPolicy::Keep,
        ResolvedTrust::Platform(platform, _)
            if !ServerVerificationScope::allows_resumption::<()>(
                value.server_trust,
                &Either::B(platform.clone()),
            ) =>
        {
            SessionPolicy::Disabled
        }
        ResolvedTrust::Platform(..) if owner == ConfigOwner::Connector => SessionPolicy::Keep,
        // Sessions of a retained configuration end with the generation its verifier was read from.
        ResolvedTrust::Platform(platform, key) => {
            let trust = value
                .server_trust
                .context("platform resumption requires a reload policy")?;
            SessionPolicy::Platform(Arc::new(PlatformSessions::new(
                trust,
                key.clone(),
                platform.clone(),
            )))
        }
    };
    let root_certs = match &trust {
        ResolvedTrust::Roots(roots) => roots.clone(),
        // The platform decides; no roots are consulted.
        ResolvedTrust::Platform(..) => Arc::new(RootCertStore::empty()),
    };

    // Map common protocol versions to rustls, rustls only models TLS 1.2/1.3,
    // anything else (incl. GREASE) is dropped. Empty = all supported versions.
    let versions: Vec<&'static rustls::SupportedProtocolVersion> = value
        .versions
        .map(|v| {
            v.0.iter()
                .filter_map(|pv| (*pv).rama_try_into().ok())
                .collect()
        })
        .unwrap_or_default();

    let versions = if versions.is_empty() {
        ALL_VERSIONS
    } else {
        &versions
    };
    let builder = match provider {
        Some(provider) => {
            ClientConfig::builder_with_provider(provider).with_protocol_versions(versions)?
        }
        None => ClientConfig::builder_with_protocol_versions(versions),
    };
    let provider = builder.crypto_provider().clone();

    let builder = builder.with_root_certificates(root_certs);
    let mut client_config = match value.client_auth.map(|auth| &auth.0) {
        Some(client_auth) => {
            let (cert_chain, private_key) = rustls_client_auth(client_auth)?;
            builder.with_client_auth_cert(cert_chain, private_key)?
        }
        None => builder.with_no_client_auth(),
    };

    let chain_policy = value.server_cert_chain_policy.cloned();
    let verifier: Option<Arc<dyn ServerCertVerifier>> = match server_verify_mode {
        ServerVerifyMode::Disable => match (value.server_cert_pins, chain_policy) {
            (None, None) => Some(Arc::new(NoServerCertVerifier::default())),
            (Some(pins), None) => {
                let roots = match prepared.map(RustlsServerVerification::verifier) {
                    Some(Either::A(roots)) => roots.clone(),
                    _ => client_root_certs(),
                };
                Some(Arc::new(PinnedServerCertVerifier::pin_only(
                    pins.clone(),
                    roots_verifier(roots, provider)?,
                )))
            }
            (pins, Some(policy)) => {
                let checked: Arc<dyn ServerCertVerifier> = Arc::new(ChainVerifier::new(
                    ChainSource::Presented,
                    Some(policy),
                    provider,
                ));
                Some(match pins {
                    Some(pins) => Arc::new(PinnedServerCertVerifier::new(pins.clone(), checked)),
                    None => checked,
                })
            }
        },
        ServerVerifyMode::Auto => {
            let base: Option<Arc<dyn ServerCertVerifier>> =
                match (&value.verifier, trust) {
                    (Some(verifier), _) => Some(match chain_policy {
                        Some(policy) => Arc::new(ChainVerifier::new(
                            ChainSource::Delegate(verifier.0.clone()),
                            Some(policy),
                            provider,
                        )),
                        None => verifier.0.clone(),
                    }),
                    (None, ResolvedTrust::Platform(platform, _)) => Some(Arc::new(
                        ChainVerifier::new(ChainSource::Platform(platform), chain_policy, provider),
                    )),
                    (None, ResolvedTrust::Roots(roots)) => match chain_policy {
                        Some(policy) => Some(Arc::new(ChainVerifier::new(
                            ChainSource::Roots(roots),
                            Some(policy),
                            provider,
                        ))),
                        None if value.server_cert_pins.is_some() => {
                            Some(roots_verifier(roots, provider)?)
                        }
                        None => None,
                    },
                };
            match (value.server_cert_pins, base) {
                (Some(pins), Some(child)) => {
                    Some(Arc::new(PinnedServerCertVerifier::new(pins.clone(), child)))
                }
                (_, base) => base,
            }
        }
    };
    if let Some(verifier) = verifier {
        client_config.dangerous().set_certificate_verifier(verifier);
    }

    if let Some(alpn) = value.alpn {
        client_config.alpn_protocols = alpn
            .0
            .iter()
            .map(|proto| proto.as_bytes().to_vec())
            .collect();
    }

    let keylog = value
        .keylog
        .map(|keylog| open_intent_sink(&keylog.0))
        .transpose()?
        .flatten();
    if let Some(sink) = &keylog {
        client_config.key_log = Arc::new(RamaKeyLog::new(sink.clone()));
    }

    if let Some(modify) = &value.modify {
        client_config = modify.apply(client_config)?;
    }

    if let Some(sni_policy) = value.sni_policy {
        client_config.enable_sni = *sni_policy != TlsClientSni::Disabled;
    }

    // Apply the explicit offer after custom configuration so a hook cannot
    // silently turn a full-handshake request into a resumed offer.
    match resumption {
        SessionPolicy::Keep => {}
        SessionPolicy::Disabled => client_config.resumption = Resumption::disabled(),
        SessionPolicy::Platform(sessions) => {
            client_config.resumption = Resumption::store(sessions);
        }
    }
    match value.client_handshake.copied().unwrap_or_default() {
        ClientHandshake::Full => client_config.resumption = Resumption::disabled(),
        // A required offer is rejected before any configuration is built.
        ClientHandshake::Auto | ClientHandshake::Resumed => {}
    }
    Ok((client_config, keylog))
}

/// Verify chains against `roots`. An empty store, as a reloaded snapshot can be,
/// rejects every certificate at handshake time like any other unknown issuer.
fn roots_verifier(
    roots: Arc<RootCertStore>,
    provider: Arc<CryptoProvider>,
) -> Result<Arc<dyn ServerCertVerifier>, BoxError> {
    if roots.is_empty() {
        return Ok(Arc::new(ChainVerifier::new(
            ChainSource::Roots(roots),
            None,
            provider,
        )));
    }
    Ok(WebPkiServerVerifier::builder_with_provider(roots, provider).build()?)
}

/// How a trust policy verifies server chains with rustls.
enum ResolvedTrust {
    Roots(Arc<RootCertStore>),
    Platform(Arc<PlatformVerifier>, ServerTrustKey),
}

impl ResolvedTrust {
    fn from_verification(verification: RustlsServerVerification) -> Self {
        match verification.verifier {
            Either::A(store) => Self::Roots(store),
            Either::B(verifier) => Self::Platform(verifier, verification.trust_key),
        }
    }
}

/// What the built configuration does with the sessions it establishes.
enum SessionPolicy {
    Keep,
    Disabled,
    Platform(Arc<PlatformSessions>),
}

fn resolve_trust(trust: &TlsServerTrust) -> Result<ResolvedTrust, BoxError> {
    super::verification::acquire(trust).map(ResolvedTrust::from_verification)
}

/// Resolve a common [`ClientAuth`] into the native rustls cert chain + private
/// key consumed by [`rustls::ConfigBuilder::with_client_auth_cert`].
///
/// `SelfSigned` generates a throwaway client identity.
fn rustls_client_auth(
    client_auth: &ClientAuth,
) -> Result<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>), BoxError> {
    let data = match client_auth {
        ClientAuth::SelfSigned => return self_signed_client_auth(),
        ClientAuth::Single(data) => data,
    };

    let cert_chain = data.cert_chain.clone();
    let private_key = data.private_key.clone_key();

    Ok((cert_chain, private_key))
}

/// The default client root certificate store used to verify servers.
///
/// By default this is built from the platform's native trust store (the system
/// root certificates), loaded once and shared process-wide via
/// [`rama_crypto::native_certs::shared_native_trust_anchors`]. On systems where
/// no native roots are found, that loader warns and falls back to the bundled
/// webpki (Mozilla CCADB) roots.
pub fn client_root_certs() -> Arc<RootCertStore> {
    super::verification::native()
}

#[cfg(all(test, any(feature = "aws-lc", feature = "ring")))]
fn webpki_root_certs() -> Arc<RootCertStore> {
    super::verification::webpki()
}

#[cfg(not(any(feature = "aws-lc", feature = "ring")))]
#[cfg_attr(docsrs, doc(cfg(not(any(feature = "aws-lc", feature = "ring")))))]
pub fn self_signed_client_auth()
-> Result<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>), BoxError> {
    Err(BoxError::from_static_str(
        "enable aws-lc or ring feature to use fn self_signed_client_auth",
    ))
}

#[cfg(any(feature = "aws-lc", feature = "ring"))]
#[cfg_attr(docsrs, doc(cfg(any(feature = "aws-lc", feature = "ring"))))]
pub fn self_signed_client_auth()
-> Result<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>), BoxError> {
    // Create a client end entity cert.
    let alg = &rcgen::PKCS_ECDSA_P256_SHA256;
    let client_key_pair = rcgen::KeyPair::generate_for(alg)
        .context("self-signed client auth: generate client key pair")?;
    let mut client_ee_params = rcgen::CertificateParams::new(vec![])
        .context("self-signed client auth: create client EE Params")?;
    client_ee_params.is_ca = rcgen::IsCa::NoCa;
    client_ee_params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ClientAuth];

    let client_cert = client_ee_params
        .self_signed(&client_key_pair)
        .context("create client self-signed cert")?;
    let client_cert_der = client_cert.into();
    let client_key_der = PrivatePkcs8KeyDer::from(client_key_pair.serialize_der());

    Ok((
        vec![client_cert_der],
        PrivatePkcs8KeyDer::from(client_key_der.secret_pkcs8_der().to_owned()).into(),
    ))
}

// build() needs an installed CryptoProvider so feature gate these tests
#[cfg(all(test, any(feature = "aws-lc", feature = "ring")))]
mod tests {
    use rama_core::{
        combinators::Either,
        error::{BoxErrorExt, CauseExt as _},
        extensions::Extensions,
    };
    use rama_crypto::{
        cert::{GeneratedServerAuthConfig, generate_server_auth},
        pki_types::UnixTime,
    };
    use rama_net::{address::Domain, tls::TlsAlpn};
    use rama_tls::client::{
        ClientAuthData, ServerTrustSnapshot, TlsClientAuth, TlsClientConfig, TlsServerCertPinSet,
        TlsServerCertPins, TlsServerTrust, TlsServerTrustAnchors, TlsServerVerify,
        TlsStoreServerCertChain,
    };

    use super::*;
    use crate::{
        client::{RustlsClientConfigExt as _, RustlsServerTrustCache},
        dep::rustls::{
            CertificateError, Error as RustlsError, crypto::CryptoProvider, pki_types::ServerName,
        },
    };

    #[test]
    fn required_ech_is_rejected_by_low_level_config_builder() {
        let config = TlsClientConfig::new().with_ech_requirement(EchRequirement::Required);
        let error = TlsConnectorData::try_from(RustlsTlsConnectorConfig::from_extensions(
            config.as_extensions(),
        ))
        .unwrap_err();
        assert!(error.to_string().contains("required ECH"));
    }

    #[test]
    fn ip_literal_sni_is_rejected_before_native_cache_lookup() {
        let baseline = TlsClientConfig::new().with_server_verify(ServerVerifyMode::Disable);
        let valid = ClientConfig::try_from(RustlsTlsConnectorConfig::from_extensions(
            baseline.as_extensions(),
        ))
        .unwrap();
        let unsupported = baseline.with_sni_policy(TlsClientSni::IncludeIp);
        let view = RustlsTlsConnectorConfig::from_extensions(unsupported.as_extensions());
        let cache = RustlsServerTrustCache::default();
        cache
            .client_config(view.native_config_key(None).unwrap(), || {
                Ok(NativeClientConfig {
                    config: Arc::new(valid),
                    keylog: None,
                })
            })
            .unwrap();
        let error = TlsConnectorData::from_extensions(unsupported.as_extensions(), None, &cache)
            .unwrap_err();
        assert!(
            error
                .to_string()
                .contains("IP literal SNI requires the BoringSSL backend")
        );
        let verbatim = unsupported.with_sni_policy(TlsClientSni::Verbatim);
        let error =
            TlsConnectorData::from_extensions(verbatim.as_extensions(), None, &cache).unwrap_err();
        assert!(
            error
                .to_string()
                .contains("verbatim SNI requires the BoringSSL backend")
        );
    }

    #[test]
    fn build_from_pieces_sets_alpn_and_flags() {
        crate::ensure_default_crypto_provider();
        let ext = Extensions::new();
        ext.insert(TlsAlpn::http_auto());
        ext.insert(TlsServerVerify(ServerVerifyMode::Disable));
        ext.insert(TlsStoreServerCertChain(true));

        let config = RustlsTlsConnectorConfig::from_extensions(&ext);
        let data = TlsConnectorData::try_from(config).unwrap();

        assert_eq!(
            data.client_config.alpn_protocols,
            vec![b"h2".to_vec(), b"http/1.1".to_vec()],
        );
        assert!(data.store_server_certificate_chain);
    }

    #[test]
    fn build_empty_uses_defaults() {
        crate::ensure_default_crypto_provider();
        let ext = Extensions::new();
        let config = RustlsTlsConnectorConfig::from_extensions(&ext);
        let data = TlsConnectorData::try_from(config).unwrap();

        assert!(data.client_config.alpn_protocols.is_empty());
        assert!(!data.store_server_certificate_chain);
        assert!(data.server_name.is_none());
        assert!(!data.client_config.client_auth_cert_resolver.has_certs());
    }

    #[test]
    fn build_applies_client_auth_from_der() {
        crate::ensure_default_crypto_provider();

        let (cert_chain, private_key) = self_signed_client_auth().unwrap();
        let ext = Extensions::new();
        ext.insert(TlsClientAuth(ClientAuth::Single(ClientAuthData {
            cert_chain,
            private_key,
        })));

        let config = RustlsTlsConnectorConfig::from_extensions(&ext);
        let data = TlsConnectorData::try_from(config).unwrap();

        assert!(data.client_config.client_auth_cert_resolver.has_certs());
    }

    #[test]
    fn modify_rustls_config_runs_last_and_overrides_common_pieces() {
        crate::ensure_default_crypto_provider();

        let cfg = TlsClientConfig::new()
            .with_alpn_http_auto()
            .with_modify_rustls_config(|mut config| {
                config.alpn_protocols = vec![b"my-proto".to_vec()];
                Ok(config)
            });

        let ext = Extensions::new();
        cfg.write_to(&ext);

        let config = RustlsTlsConnectorConfig::from_extensions(&ext);
        let data = TlsConnectorData::try_from(config).unwrap();

        assert_eq!(
            data.client_config.alpn_protocols,
            vec![b"my-proto".to_vec()]
        );
    }

    #[test]
    fn modify_rustls_config_error_propagates() {
        crate::ensure_default_crypto_provider();

        let cfg = TlsClientConfig::new()
            .with_modify_rustls_config(|_| Err(BoxError::from_static_str("boom")));

        let ext = Extensions::new();
        cfg.write_to(&ext);

        let config = RustlsTlsConnectorConfig::from_extensions(&ext);
        let err = TlsConnectorData::try_from(config).unwrap_err();

        assert!(err.to_string().contains("boom"));
    }

    #[test]
    fn pins_can_be_the_only_certificate_check() {
        crate::ensure_default_crypto_provider();

        let ext = Extensions::new();
        ext.insert(TlsServerVerify(ServerVerifyMode::Disable));
        ext.insert(TlsServerCertPins::new(CertificateDer::from(vec![1, 2, 3])));

        let config = RustlsTlsConnectorConfig::from_extensions(&ext);
        TlsConnectorData::try_from(config).unwrap();
    }

    #[test]
    fn custom_server_trust_anchors_build_default_verifier() {
        crate::ensure_default_crypto_provider();
        let (chain, _) = generate_server_auth(GeneratedServerAuthConfig::default()).unwrap();
        let config = TlsClientConfig::new()
            .try_with_server_trust_anchors([chain[1].clone()])
            .unwrap();

        TlsConnectorData::try_from(RustlsTlsConnectorConfig::from_extensions(
            config.as_extensions(),
        ))
        .unwrap();
    }

    fn rustls_root_certs(trust: &TlsServerTrust) -> Result<Arc<RootCertStore>, BoxError> {
        match resolve_trust(trust)? {
            ResolvedTrust::Roots(roots) => Ok(roots),
            ResolvedTrust::Platform(..) => {
                Err(BoxError::from_static_str("expected a rustls root store"))
            }
        }
    }

    #[test]
    fn exact_builtin_trust_policies_reuse_cached_stores() {
        crate::ensure_default_crypto_provider();

        let roots = rustls_root_certs(&TlsServerTrust::native_roots()).unwrap();
        assert!(Arc::ptr_eq(&roots, &client_root_certs()));

        let roots = rustls_root_certs(&TlsServerTrust::webpki_roots()).unwrap();
        assert!(Arc::ptr_eq(&roots, &webpki_root_certs()));
    }

    #[test]
    fn additional_trust_anchors_extend_native_and_webpki_roots() {
        crate::ensure_default_crypto_provider();
        let (chain, _) = generate_server_auth(GeneratedServerAuthConfig::default()).unwrap();
        let anchor = chain[1].clone();

        let default = TlsServerTrust::native_roots()
            .try_with_additional_anchors([anchor.clone()])
            .unwrap();
        assert_eq!(
            rustls_root_certs(&default).unwrap().len(),
            client_root_certs().len() + 1
        );

        let webpki = TlsServerTrust::webpki_roots()
            .try_with_additional_anchors([anchor])
            .unwrap();
        assert_eq!(
            rustls_root_certs(&webpki).unwrap().len(),
            webpki_root_certs().len() + 1
        );
    }

    #[test]
    fn invalid_server_trust_anchor_is_rejected() {
        crate::ensure_default_crypto_provider();
        let config = TlsClientConfig::new()
            .try_with_server_trust_anchors([CertificateDer::from(vec![1, 2, 3])])
            .unwrap();

        TlsConnectorData::try_from(RustlsTlsConnectorConfig::from_extensions(
            config.as_extensions(),
        ))
        .unwrap_err();
    }

    #[test]
    fn invalid_additional_server_trust_anchor_is_rejected() {
        crate::ensure_default_crypto_provider();
        let trust = TlsServerTrust::webpki_roots()
            .try_with_additional_anchors([CertificateDer::from(vec![1, 2, 3])])
            .unwrap();
        let config = TlsClientConfig::new().with_server_trust(trust);

        TlsConnectorData::try_from(RustlsTlsConnectorConfig::from_extensions(
            config.as_extensions(),
        ))
        .unwrap_err();
    }

    #[test]
    fn custom_verifier_takes_precedence_over_trust_anchors() {
        crate::ensure_default_crypto_provider();
        // the unparsable anchor proves the anchors are ignored
        let config = TlsClientConfig::new()
            .try_with_server_trust_anchors([CertificateDer::from(vec![1, 2, 3])])
            .unwrap()
            .with_cert_verifier(Arc::new(NoServerCertVerifier::default()));

        TlsConnectorData::try_from(RustlsTlsConnectorConfig::from_extensions(
            config.as_extensions(),
        ))
        .unwrap();
    }

    #[test]
    fn disabled_verification_ignores_invalid_trust_policy() {
        crate::ensure_default_crypto_provider();
        let invalid =
            TlsServerTrustAnchors::try_new([CertificateDer::from(vec![1, 2, 3])]).unwrap();
        let config = TlsClientConfig::new()
            .with_server_verify(ServerVerifyMode::Disable)
            .with_server_trust(TlsServerTrust::custom(invalid));

        TlsConnectorData::try_from(RustlsTlsConnectorConfig::from_extensions(
            config.as_extensions(),
        ))
        .unwrap();
    }

    #[test]
    fn empty_root_store_with_pins_rejects_at_handshake() {
        crate::ensure_default_crypto_provider();
        let (chain, _) = generate_server_auth(GeneratedServerAuthConfig::default()).unwrap();
        // A pin set scoped to another name makes the verifier pin-aware without applying.
        let config = TlsClientConfig::new().with_server_cert_pins(TlsServerCertPins::new(
            TlsServerCertPinSet::new(chain[0].clone())
                .with_server_name(Domain::from_static("other.test")),
        ));
        let empty = RustlsServerVerification {
            verifier: Either::A(Arc::new(RootCertStore::empty())),
            trust_key: ServerTrustSnapshot::read(&TlsServerTrust::webpki_roots())
                .unwrap()
                .key(),
        };
        TlsConnectorData::from_extensions(
            config.as_extensions(),
            Some(&empty),
            &RustlsServerTrustCache::default(),
        )
        .unwrap();

        let provider = CryptoProvider::get_default().unwrap().clone();
        let verifier = roots_verifier(Arc::new(RootCertStore::empty()), provider).unwrap();
        let error = verifier
            .verify_server_cert(
                &chain[0],
                &chain[1..],
                &ServerName::try_from("localhost").unwrap(),
                &[],
                UnixTime::now(),
            )
            .unwrap_err();
        assert_eq!(
            error,
            RustlsError::InvalidCertificate(CertificateError::UnknownIssuer)
        );
    }

    #[test]
    fn cached_verification_errors_keep_their_source() {
        crate::ensure_default_crypto_provider();
        let invalid =
            TlsServerTrustAnchors::try_new([CertificateDer::from(vec![1, 2, 3])]).unwrap();
        let config = TlsClientConfig::new().with_server_trust(TlsServerTrust::custom(invalid));
        let error = RustlsServerTrustCache::default()
            .server_verification(config.as_extensions())
            .unwrap_err();
        assert!(error.find_cause::<RustlsError>().is_some());
    }
}
