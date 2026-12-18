use std::sync::Arc;

use rama_core::{
    conversion::RamaTryFrom as _,
    error::BoxError,
    extensions::{Extension, Extensions, FromExtensions},
};
use rama_crypto::pki_types::CertificateDer;
use rama_net::{
    client::pool::ReuseKey,
    tls::{AlpnPolicy, ServerName, TlsAlpn},
};
use rama_tls::{
    KeyLogIntent, TlsKeyLog, TlsSupportedVersions,
    client::{
        ClientAuth, ClientHandshake, DynTlsServerCertChainPolicy, EchRequirement,
        ServerTrustSource, ServerVerificationScope, TlsClientAuth, TlsClientConfig,
        TlsClientConfigProvider, TlsClientSni, TlsComponentIdentity, TlsPoolComponent, TlsPoolId,
        TlsPoolIdBuilder, TlsServerCertPinCheck, TlsServerCertPins, TlsServerTrust,
        TlsServerVerify, TlsSessionProfileScope, TlsStoreServerCertChain,
    },
};
use rama_utils::macros::generate_set_and_with;

use crate::{
    client::connector_data::ConfigOwner,
    dep::rustls::{
        ClientConfig,
        client::{danger::ServerCertVerifier, verify_server_name},
        server::ParsedCertificate,
    },
};

/// Gather all the TLS extensions supported by rustls
#[derive(Clone, FromExtensions)]
pub struct RustlsTlsConnectorConfig<'a> {
    pub ech_requirement: Option<&'a EchRequirement>,
    pub session_profile_scope: Option<&'a TlsSessionProfileScope>,
    pub client_handshake: Option<&'a ClientHandshake>,
    pub alpn: Option<&'a TlsAlpn>,
    pub alpn_policy: Option<&'a AlpnPolicy>,
    pub versions: Option<&'a TlsSupportedVersions>,
    pub verify: Option<&'a TlsServerVerify>,
    pub keylog: Option<&'a TlsKeyLog>,
    pub server_name: Option<&'a ServerName>,
    pub sni_policy: Option<&'a TlsClientSni>,
    pub store_chain: Option<&'a TlsStoreServerCertChain>,
    pub client_auth: Option<&'a TlsClientAuth>,
    pub server_cert_pins: Option<&'a TlsServerCertPins>,
    pub server_trust: Option<&'a TlsServerTrust>,
    pub server_cert_chain_policy: Option<&'a DynTlsServerCertChainPolicy>,
    pub verifier: Option<Arc<RustlsServerCertVerifier>>,
    pub modify: Option<Arc<ModifyRustlsClientConfig>>,
}

impl RustlsTlsConnectorConfig<'_> {
    /// Compact identity of request-level overrides, or `None` for the baseline.
    ///
    /// Explicit defaults remain distinct from absence. Equivalent settings compare
    /// independently of the TLS implementation. Shared hooks, verifiers and log
    /// sinks reuse connections while retaining their original instance identity.
    /// Connector defaults are fixed for the lifetime of the pool and must not
    /// be layered onto this request-only view.
    pub fn pool_id(&self) -> Option<TlsPoolId> {
        if self.is_empty() {
            return None;
        }
        self.pool_id_builder().build()
    }

    /// Cache identity of the native configuration for this effective policy
    /// and `verification`, or `None` when every connection builds its own.
    pub(super) fn native_config_key(
        &self,
        verification: Option<&super::RustlsServerVerification>,
    ) -> Option<NativeConfigKey> {
        // Resumption skips verification decisions a key cannot capture, so those never share.
        if self
            .client_handshake
            .is_some_and(|handshake| *handshake != ClientHandshake::Auto)
            || self
                .client_auth
                .is_some_and(|auth| matches!(auth.0, ClientAuth::SelfSigned))
            || self.server_cert_chain_policy.is_some()
            || self.verifier.is_some()
            || self.modify.is_some()
            // The destination is read from the environment on every build.
            || self
                .keylog
                .is_some_and(|keylog| matches!(keylog.0, KeyLogIntent::Environment))
            || verification.is_some_and(|verification| {
                !ServerVerificationScope::allows_resumption(
                    self.server_trust,
                    verification.verifier(),
                )
            })
        {
            return None;
        }
        let mut builder = self.pool_id_builder();
        if let Some(scope) = verification.and_then(|verification| {
            ServerVerificationScope::reloadable(self.server_trust, verification.verifier())
        }) {
            builder.set_component(&scope);
        }
        match builder.build() {
            Some(id) if !id.is_reusable() => None,
            id => Some(NativeConfigKey {
                policy: id,
                ech_requirement: self.ech_requirement.copied(),
            }),
        }
    }

    /// Every request-level override, to build [`Self::pool_id`] and [`Self::native_config_key`] from.
    fn pool_id_builder(&self) -> TlsPoolIdBuilder<'_> {
        // New fields must also be reviewed for whether they shape the native configuration.
        let Self {
            ech_requirement: _,
            session_profile_scope,
            client_handshake: _,
            alpn,
            alpn_policy,
            versions,
            verify,
            keylog,
            server_name,
            sni_policy,
            store_chain,
            client_auth,
            server_cert_pins,
            server_trust,
            server_cert_chain_policy,
            verifier,
            modify,
        } = self;
        let mut builder = TlsPoolId::builder()
            .maybe_with_alpn(*alpn)
            .maybe_with_alpn_policy(*alpn_policy)
            .maybe_with_versions(*versions)
            .maybe_with_verify(*verify)
            .maybe_with_keylog(*keylog)
            .maybe_with_server_name(*server_name)
            .maybe_with_store_chain(*store_chain)
            .maybe_with_client_auth(*client_auth)
            .maybe_with_server_cert_pins(*server_cert_pins)
            .maybe_with_server_trust(*server_trust);
        if let Some(sni_policy) = sni_policy {
            builder.set_component(*sni_policy);
        }
        if let Some(scope) = session_profile_scope {
            builder.set_component(*scope);
        }
        if let Some(verifier) = verifier {
            builder.set_component(verifier.as_ref());
        }
        if let Some(policy) = server_cert_chain_policy {
            builder.set_component(*policy);
        }
        if let Some(modify) = modify {
            builder.set_shared_instance(modify);
        }
        builder
    }

    /// Whether the `leaf` of a connection authenticated under this configuration
    /// is also valid for `name`, including pins scoped to that name.
    ///
    /// A chain policy, and the platform verifier with its per-name trust
    /// settings, judge a chain for one server name, so such a connection is
    /// never reused for another name.
    pub fn peer_matches_name(&self, leaf: &CertificateDer<'_>, name: &ServerName) -> bool {
        if !self.authenticates_server()
            || self.server_cert_chain_policy.is_some()
            || self
                .server_trust
                .is_some_and(|trust| matches!(trust.source(), ServerTrustSource::Platform(_)))
            || self.server_cert_pins.is_some_and(|pins| {
                pins.check(Some(name), leaf) == TlsServerCertPinCheck::Mismatched
            })
        {
            return false;
        }
        let Ok(certificate) = ParsedCertificate::try_from(leaf) else {
            return false;
        };
        let Ok(name) = rama_crypto::pki_types::ServerName::rama_try_from(name) else {
            return false;
        };
        verify_server_name(&certificate, &name).is_ok()
    }

    /// Whether a successful handshake establishes the configured server identity.
    pub fn authenticates_server(&self) -> bool {
        // New fields must also be reviewed for their effect on authentication.
        let Self {
            ech_requirement: _,
            session_profile_scope: _,
            client_handshake: _,
            alpn: _,
            alpn_policy: _,
            versions: _,
            verify,
            keylog: _,
            server_name: _,
            sni_policy: _,
            store_chain: _,
            client_auth: _,
            server_cert_pins: _,
            server_trust: _,
            // Reject-only: it never establishes an identity on its own.
            server_cert_chain_policy: _,
            verifier,
            modify,
        } = self;

        verifier.is_none()
            && modify.is_none()
            && verify.is_none_or(|verify| verify.0 != rama_tls::client::ServerVerifyMode::Disable)
    }

    /// Build a native TLS client configuration using the supplied cryptographic provider.
    ///
    /// The resulting native config is pinned to the selected trust generation.
    /// Use [`super::TlsConnector`] to apply reloadable policies on every connection.
    ///
    /// This does not read or install the process-wide default provider. Certificate
    /// verification uses the same provider. The modify hook runs last and may replace
    /// the configuration, including its provider.
    pub fn try_into_client_config_with_provider(
        self,
        provider: Arc<crate::dep::rustls::crypto::CryptoProvider>,
    ) -> Result<ClientConfig, BoxError> {
        super::connector_data::build_client_config(&self, Some(provider), None, ConfigOwner::Caller)
    }

    /// Build a native client configuration with the supplied server verification.
    ///
    /// Acquire the verifier or store for the same policy as this configuration.
    pub fn try_into_client_config_with_verification(
        self,
        provider: Arc<crate::dep::rustls::crypto::CryptoProvider>,
        verification: &super::RustlsServerVerification,
    ) -> Result<ClientConfig, BoxError> {
        super::connector_data::build_client_config(
            &self,
            Some(provider),
            Some(verification),
            ConfigOwner::Caller,
        )
    }
}

/// Cache identity of a native client configuration: the effective policy,
/// `None` for the baseline, and the verification of a reloadable trust source.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(super) struct NativeConfigKey {
    policy: Option<TlsPoolId>,
    ech_requirement: Option<EchRequirement>,
}

/// Rustls specific setters for [`TlsClientConfig`].
pub trait RustlsClientConfigExt: Sized {
    generate_set_and_with! {
        /// Set a custom server certificate verifier
        ///
        /// Ignored with [`ServerVerifyMode::Disable`]; takes precedence over
        /// common server trust policy. With server certificate pins
        /// configured, it verifies certificates that pass the pin check.
        ///
        /// [`ServerVerifyMode::Disable`]: rama_tls::client::ServerVerifyMode::Disable
        fn cert_verifier(self, verifier: Arc<dyn ServerCertVerifier>) -> Self;
    }

    generate_set_and_with! {
        /// Take over the final rustls [`ClientConfig`] build: see [`ModifyRustlsClientConfig`].
        fn modify_rustls_config(
            self,
            modify: impl Fn(ClientConfig) -> Result<ClientConfig, BoxError> + Send + Sync + 'static,
        ) -> Self;
    }
}

impl RustlsClientConfigExt for TlsClientConfig {
    generate_set_and_with! {
        fn cert_verifier(mut self, verifier: Arc<dyn ServerCertVerifier>) -> Self {
            self.insert(RustlsServerCertVerifier(verifier));
            self
        }
    }

    generate_set_and_with! {
        fn modify_rustls_config(
            mut self,
            modify: impl Fn(ClientConfig) -> Result<ClientConfig, BoxError> + Send + Sync + 'static,
        ) -> Self {
            self.insert(ModifyRustlsClientConfig::new(modify));
            self
        }
    }
}

#[derive(Debug, Clone, Extension)]
#[extension(tags(tls), scope(connection))]
/// A custom rustls server certificate verifier
pub struct RustlsServerCertVerifier(pub Arc<dyn ServerCertVerifier>);

impl TlsPoolComponent for RustlsServerCertVerifier {
    type Identity = TlsComponentIdentity<dyn ServerCertVerifier>;

    fn pool_component_identity(&self) -> Self::Identity {
        TlsComponentIdentity::shared(&self.0)
    }
}

#[derive(Extension)]
#[extension(tags(tls), scope(connection))]
/// Escape hatch: take over the final rustls [`ClientConfig`] build.
///
/// Rama builds the config from the common [`TlsClientConfig`] pieces and hands
/// it to this function. Either tweak the input and return it, or build a fresh
/// config through the full rustls builder for settings the common pieces cannot
/// express. An explicit [`ClientHandshake`] offer policy is applied afterward.
/// This backend supports automatic and full offers; required offers are rejected.
///
/// For request overrides, pool reuse follows the shared extension owner. Share
/// its `Arc` across requests to retain the same hook identity. Its TLS policy
/// must remain fixed while connections or cached configurations can be reused;
/// replace the extension owner when captured mutable state changes that policy.
pub struct ModifyRustlsClientConfig(pub Box<ModifyFn>);

type ModifyFn = dyn Fn(ClientConfig) -> Result<ClientConfig, BoxError> + Send + Sync + 'static;

impl ModifyRustlsClientConfig {
    pub fn new<F>(modify: F) -> Self
    where
        F: Fn(ClientConfig) -> Result<ClientConfig, BoxError> + Send + Sync + 'static,
    {
        Self(Box::new(modify))
    }

    pub(crate) fn apply(&self, config: ClientConfig) -> Result<ClientConfig, BoxError> {
        (self.0)(config)
    }
}

impl std::fmt::Debug for ModifyRustlsClientConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ModifyRustlsClientConfig")
            .finish_non_exhaustive()
    }
}

/// Classification of request overrides understood by Rustls.
#[derive(Debug, Clone, Copy, Default)]
pub struct RustlsTlsClientConfigProvider;

impl TlsClientConfigProvider for RustlsTlsClientConfigProvider {
    fn pool_id(&self, extensions: &Extensions) -> Option<TlsPoolId> {
        RustlsTlsConnectorConfig::from_extensions(extensions).pool_id()
    }

    fn pool_classifier(&self) -> ReuseKey {
        ReuseKey::of::<RustlsTlsConnectorConfig>()
    }

    fn authenticates_server(&self, extensions: &Extensions) -> bool {
        RustlsTlsConnectorConfig::from_extensions(extensions).authenticates_server()
    }
}

#[cfg(test)]
mod pool_tests {
    use rama_core::extensions::Extensions;
    use rama_tls::{
        ProtocolVersion,
        client::{ClientAuth, ServerVerifyMode, TlsServerCertPin, TlsServerTrustAnchors},
        keylog::NoopKeyLogSink,
    };

    use super::*;
    use crate::verify::NoServerCertVerifier;

    #[test]
    fn sni_policy_partitions_pools_and_native_configs() {
        let base = TlsClientConfig::new();
        let base = RustlsTlsConnectorConfig::from_extensions(base.as_extensions());
        for sni_policy in [
            TlsClientSni::Auto,
            TlsClientSni::IncludeIp,
            TlsClientSni::Verbatim,
            TlsClientSni::Disabled,
        ] {
            let config = TlsClientConfig::new().with_sni_policy(sni_policy);
            let view = RustlsTlsConnectorConfig::from_extensions(config.as_extensions());
            assert_ne!(view.pool_id(), base.pool_id());
            assert_ne!(view.native_config_key(None), base.native_config_key(None));
            for other in [
                TlsClientSni::Auto,
                TlsClientSni::IncludeIp,
                TlsClientSni::Verbatim,
                TlsClientSni::Disabled,
            ] {
                let config = TlsClientConfig::new().with_sni_policy(other);
                let other = RustlsTlsConnectorConfig::from_extensions(config.as_extensions());
                assert_eq!(
                    view.pool_id() == other.pool_id(),
                    view.sni_policy == other.sni_policy
                );
                assert_eq!(
                    view.native_config_key(None) == other.native_config_key(None),
                    view.sni_policy == other.sni_policy
                );
            }
        }
    }

    #[test]
    fn the_ech_intent_is_not_read_by_rustls() {
        for enabled in [false, true] {
            let config = TlsClientConfig::new().with_encrypted_client_hello(enabled);
            let view = RustlsTlsConnectorConfig::from_extensions(config.as_extensions());
            assert!(view.is_empty());
            assert_eq!(view.pool_id(), None);
        }
    }

    #[test]
    fn every_comparable_override_preserves_presence_and_value() {
        type Insert = fn(&Extensions, u8);
        let cases: &[(&str, Insert)] = &[
            ("session_profile_scope", |ext, value| {
                ext.insert(TlsSessionProfileScope(if value == 0 {
                    "first".into()
                } else {
                    "second".into()
                }));
            }),
            ("empty_alpn", |ext, value| {
                ext.insert(if value == 0 {
                    TlsAlpn::empty()
                } else {
                    TlsAlpn::http_2()
                });
            }),
            ("keylog_environment_disabled", |ext, value| {
                ext.insert(TlsKeyLog(if value == 0 {
                    KeyLogIntent::Environment
                } else {
                    KeyLogIntent::Disabled
                }));
            }),
            ("alpn", |ext, value| {
                ext.insert(if value == 0 {
                    TlsAlpn::http_1()
                } else {
                    TlsAlpn::http_2()
                });
            }),
            ("versions", |ext, value| {
                ext.insert(TlsSupportedVersions(vec![if value == 0 {
                    ProtocolVersion::TLSv1_2
                } else {
                    ProtocolVersion::TLSv1_3
                }]));
            }),
            ("verify", |ext, value| {
                ext.insert(TlsServerVerify(if value == 0 {
                    ServerVerifyMode::Auto
                } else {
                    ServerVerifyMode::Disable
                }));
            }),
            ("keylog", |ext, value| {
                ext.insert(TlsKeyLog(KeyLogIntent::File(format!("pool-test-{value}"))));
            }),
            ("server_name", |ext, value| {
                ext.insert(
                    if value == 0 {
                        "one.example"
                    } else {
                        "two.example"
                    }
                    .parse::<ServerName>()
                    .unwrap(),
                );
            }),
            ("store_chain", |ext, value| {
                ext.insert(TlsStoreServerCertChain(value != 0));
            }),
            ("pins", |ext, value| {
                ext.insert(TlsServerCertPins::new(TlsServerCertPin::SpkiSha256(
                    [value; 32],
                )));
            }),
            ("trust", |ext, value| {
                ext.insert(TlsServerTrust::custom(
                    TlsServerTrustAnchors::try_new([vec![value; 4096].into()]).unwrap(),
                ));
            }),
        ];
        for (name, insert) in cases {
            let first = Extensions::new();
            let empty = RustlsTlsConnectorConfig::from_extensions(&first);
            assert!(empty.is_empty(), "{name}");
            assert_eq!(empty.pool_id(), None, "{name}");
            insert(&first, 0);
            let view = RustlsTlsConnectorConfig::from_extensions(&first);
            assert!(!view.is_empty(), "{name}");
            let id = view.pool_id().unwrap();
            assert!(id.is_reusable(), "{name}");
            let equal = Extensions::new();
            insert(&equal, 0);
            assert_eq!(
                Some(id.clone()),
                RustlsTlsConnectorConfig::from_extensions(&equal).pool_id(),
                "{name}"
            );
            let changed = Extensions::new();
            insert(&changed, 1);
            assert_ne!(
                Some(id),
                RustlsTlsConnectorConfig::from_extensions(&changed).pool_id(),
                "{name}"
            );
            // Newest request settings replace older values of the same type.
            insert(&first, 1);
            assert_eq!(
                RustlsTlsConnectorConfig::from_extensions(&first).pool_id(),
                RustlsTlsConnectorConfig::from_extensions(&changed).pool_id(),
                "{name}"
            );
        }
    }

    #[test]
    fn custom_overrides_reuse_their_shared_policy() {
        let cases: &[fn(&Extensions)] = &[
            |ext| {
                ext.insert(TlsClientAuth(ClientAuth::SelfSigned));
            },
            |ext| {
                ext.insert(TlsKeyLog(KeyLogIntent::Custom(Arc::new(NoopKeyLogSink))));
            },
            |ext| {
                ext.insert(ModifyRustlsClientConfig::new(Ok));
            },
            |ext| {
                ext.insert(RustlsServerCertVerifier(Arc::new(
                    NoServerCertVerifier::new(),
                )));
            },
        ];
        for insert in cases {
            let extensions = Extensions::new();
            insert(&extensions);
            let view = RustlsTlsConnectorConfig::from_extensions(&extensions);
            assert!(!view.is_empty());
            let id = view.pool_id().unwrap();
            assert!(id.is_reusable());
            assert_eq!(Some(id), view.pool_id());
        }
    }

    #[test]
    fn cloned_native_components_match_but_replacements_do_not() {
        let verifier = RustlsServerCertVerifier(Arc::new(NoServerCertVerifier::new()));
        let modify = Arc::new(ModifyRustlsClientConfig::new(Ok));
        let first = Extensions::new();
        first.insert(verifier.clone());
        first.insert_arc(modify.clone());
        let same = Extensions::new();
        same.insert_arc(modify);
        same.insert(verifier);
        let identity = RustlsTlsClientConfigProvider.pool_id(&first);
        assert_eq!(identity, RustlsTlsClientConfigProvider.pool_id(&same));
        same.insert(ModifyRustlsClientConfig::new(Ok));
        assert_ne!(identity, RustlsTlsClientConfigProvider.pool_id(&same));
        let same = first.fork();
        same.insert(RustlsServerCertVerifier(Arc::new(
            NoServerCertVerifier::new(),
        )));
        assert_ne!(identity, RustlsTlsClientConfigProvider.pool_id(&same));
    }

    #[test]
    fn hook_pool_identity_keeps_the_extension_owner_alive() {
        let hook = Arc::new(ModifyRustlsClientConfig::new(Ok));
        let weak = Arc::downgrade(&hook);
        let extensions = Extensions::new();
        extensions.insert_arc(hook.clone());
        let identity = RustlsTlsClientConfigProvider.pool_id(&extensions).unwrap();

        drop((hook, extensions));
        assert!(weak.upgrade().is_some());
        drop(identity);
        assert!(weak.upgrade().is_none());
    }
}

#[cfg(all(test, any(feature = "aws-lc", feature = "ring")))]
mod authenticated_alias_tests {
    use rama_net::address::Domain;
    use rama_tls::{
        client::{ServerVerifyMode, TlsServerCertPinSet, TlsServerCertPins},
        server::{CertificateIdentity, LeafCertRequest, ServerAuthData},
    };

    use super::*;

    fn matches(policy: &Extensions, leaf: &CertificateDer<'_>, name: &ServerName) -> bool {
        RustlsTlsConnectorConfig::from_extensions(policy).peer_matches_name(leaf, name)
    }

    #[test]
    fn additional_names_preserve_the_actual_leaf_and_scoped_pin_policy() {
        let first = ServerName::from(Domain::from_static("a.example"));
        let second = ServerName::from(Domain::from_static("b.example"));
        let identity = ServerAuthData::new_self_signed_leaf(LeafCertRequest {
            identities: vec![
                CertificateIdentity::Dns("a.example".parse().unwrap()),
                CertificateIdentity::Dns("b.example".parse().unwrap()),
            ],
            ..LeafCertRequest::default()
        })
        .unwrap();
        let other = ServerAuthData::new_self_signed_leaf(LeafCertRequest::default()).unwrap();
        let leaf = identity.cert_chain.first().unwrap();
        let policy = Extensions::new();
        assert!(matches(&policy, leaf, &first));
        assert!(matches(&policy, leaf, &second));
        assert!(!matches(
            &policy,
            leaf,
            &ServerName::from(Domain::from_static("wrong.example"))
        ));
        policy.insert(TlsServerCertPins::new(
            TlsServerCertPinSet::new(other.cert_chain.first().unwrap().clone())
                .with_server_name(second.clone()),
        ));
        assert!(
            matches(&policy, leaf, &first),
            "A's valid primary policy has no applicable B pin"
        );
        assert!(
            !matches(&policy, leaf, &second),
            "B cannot borrow A's NotApplicable pin result"
        );
        policy.insert(TlsServerVerify(ServerVerifyMode::Disable));
        assert!(
            !matches(&policy, leaf, &first),
            "disabled verification cannot authorize names"
        );
    }

    #[test]
    fn per_name_trust_never_authorizes_additional_names() {
        let identity = ServerAuthData::new_self_signed_leaf(LeafCertRequest {
            identities: vec![
                CertificateIdentity::Dns("a.example".parse().unwrap()),
                CertificateIdentity::Dns("b.example".parse().unwrap()),
            ],
            ..LeafCertRequest::default()
        })
        .unwrap();
        let leaf = identity.cert_chain.first().unwrap();
        let second = ServerName::from(Domain::from_static("b.example"));

        let native = Extensions::new();
        native.insert(rama_tls::client::TlsServerTrust::native_roots());
        assert!(matches(&native, leaf, &second));

        let platform = Extensions::new();
        platform.insert(rama_tls::client::TlsServerTrust::platform_verifier());
        assert!(
            !matches(&platform, leaf, &second),
            "platform trust settings may be specific to the first name"
        );

        let policy = Extensions::new();
        policy.insert(DynTlsServerCertChainPolicy::new(
            rama_tls::client::DistrustedServerKeys::new(),
        ));
        assert!(
            !matches(&policy, leaf, &second),
            "a chain policy may judge by server name"
        );
    }
}
