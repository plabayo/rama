use std::{pin::Pin, sync::Arc};

use rama_core::{
    conversion::{RamaTryFrom, RamaTryInto},
    error::{BoxError, BoxErrorExt as _, ErrorContext},
    extensions::Extension,
    telemetry::tracing,
};
use rama_crypto::cert::{ensure_certificate_public_key_matches, generate_server_auth};
use rama_net::tls::{AlpnPolicy, ServerName};
use rama_tls::{
    keylog::{KeyLogLease, KeyLogSink, open_intent_sink},
    server::{ClientVerifyMode, GeneratedServerAuthConfig, ServerAuthData},
};

use super::config::RustlsTlsAcceptorConfig;

use crate::{
    RamaTlsRustlsCrateMarker,
    dep::rustls::{
        self, ALL_VERSIONS, InconsistentKeys,
        crypto::CryptoProvider,
        server::danger::ClientCertVerifier,
        sign::{CertifiedKey, SingleCertAndKey},
    },
    key_log::RamaKeyLog,
};

#[derive(Clone, Debug, Extension)]
#[extension(tags(tls))]
/// Internal data used as configuration/input for the [`super::TlsAcceptorService`].
///
/// Built from a [`TlsServerConfig`] by gathering its common pieces.
///
/// [`TlsServerConfig`]: rama_tls::server::TlsServerConfig
pub struct TlsAcceptorData {
    pub(super) server_config: ServerConfig,
    pub(super) client_verifier: Option<Arc<dyn ClientCertVerifier>>,
    pub(super) resumption_safe: bool,
    /// Keeps the configuration's keylog sink in use for as long as this data can serve;
    /// a connection takes its copy into its stream.
    pub(super) keylog: Option<KeyLogLease>,
}

#[derive(Clone)]
/// [`ServerConfig`] used to configure rustls
///
/// This can either be a directly stored [`rustls::ServerConfig`], or a [`rustls::ServerConfig`]
/// returned by a [`DynamicConfigProvider`] based on the received client hello
pub(super) enum ServerConfig {
    Stored(Arc<rustls::ServerConfig>),
    Async(Arc<dyn DynDynamicConfigProvider + Send + Sync>),
}

impl std::fmt::Debug for ServerConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Stored(arg0) => f.debug_tuple("Stored").field(arg0).finish(),
            Self::Async(_) => f
                .debug_tuple("Async")
                .field(&"dynamic config provider")
                .finish(),
        }
    }
}

impl TryFrom<&rama_tls::server::TlsServerConfig> for TlsAcceptorData {
    type Error = BoxError;

    fn try_from(value: &rama_tls::server::TlsServerConfig) -> Result<Self, Self::Error> {
        Self::try_from(super::config::RustlsTlsAcceptorConfig::from_extensions(
            value.as_extensions(),
        ))
    }
}

impl TryFrom<super::config::RustlsTlsAcceptorConfig<'_>> for TlsAcceptorData {
    type Error = BoxError;

    fn try_from(value: super::config::RustlsTlsAcceptorConfig<'_>) -> Result<Self, Self::Error> {
        crate::ensure_default_crypto_provider();

        // Dynamic escape hatch: resolve a full config per ClientHello, ignoring
        // the static pieces.
        if let Some(dynamic) = value.dynamic {
            Ok(Self {
                server_config: ServerConfig::Async(dynamic.0.clone()),
                client_verifier: None,
                resumption_safe: false,
                keylog: None,
            })
        } else {
            let (config, client_verifier, keylog) = build_server_config_inner(&value, None)?;
            Ok(Self {
                server_config: ServerConfig::Stored(Arc::new(config)),
                client_verifier,
                resumption_safe: value.modify.is_none(),
                keylog: keylog.map(KeyLogLease::new),
            })
        }
    }
}

impl RamaTryFrom<rama_tls::server::TlsServerConfig, RamaTlsRustlsCrateMarker>
    for rustls::ServerConfig
{
    type Error = BoxError;

    fn rama_try_from(value: rama_tls::server::TlsServerConfig) -> Result<Self, Self::Error> {
        Self::try_from(super::config::RustlsTlsAcceptorConfig::from_extensions(
            value.as_extensions(),
        ))
    }
}

impl RamaTryFrom<&rama_tls::server::TlsServerConfig, RamaTlsRustlsCrateMarker>
    for rustls::ServerConfig
{
    type Error = BoxError;

    fn rama_try_from(value: &rama_tls::server::TlsServerConfig) -> Result<Self, Self::Error> {
        Self::try_from(super::config::RustlsTlsAcceptorConfig::from_extensions(
            value.as_extensions(),
        ))
    }
}

impl TryFrom<super::config::RustlsTlsAcceptorConfig<'_>> for rustls::ServerConfig {
    type Error = BoxError;

    fn try_from(value: super::config::RustlsTlsAcceptorConfig<'_>) -> Result<Self, Self::Error> {
        crate::ensure_default_crypto_provider();
        build_server_config(&value, None)
    }
}

pub(super) fn build_server_config(
    value: &super::config::RustlsTlsAcceptorConfig<'_>,
    provider: Option<Arc<rustls::crypto::CryptoProvider>>,
) -> Result<rustls::ServerConfig, BoxError> {
    build_server_config_inner(value, provider).map(|(config, _, _)| config)
}

type ClientVerifier = Arc<dyn ClientCertVerifier>;

fn build_server_config_inner(
    value: &RustlsTlsAcceptorConfig<'_>,
    provider: Option<Arc<CryptoProvider>>,
) -> Result<
    (
        rustls::ServerConfig,
        Option<ClientVerifier>,
        Option<Arc<dyn KeyLogSink>>,
    ),
    BoxError,
> {
    if value.dynamic.is_some() {
        tracing::debug!(
            "ignoring dynamic field when converting RustlsTlsAcceptorConfig into rustls::ServerConfig directly",
        )
    }

    // Versions: rustls only models TLS 1.2/1.3; anything else (incl. GREASE)
    // is dropped. Empty = all supported versions.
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
        Some(provider) => rustls::ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(versions)?,
        None => rustls::ServerConfig::builder_with_protocol_versions(versions),
    };
    let provider = builder.crypto_provider().clone();

    let mut client_verifier = None;
    let builder = match value.client_verify.map(|v| &v.0) {
        None | Some(ClientVerifyMode::Auto | ClientVerifyMode::Disable) => {
            builder.with_no_client_auth()
        }
        Some(ClientVerifyMode::ClientAuth(certs)) => {
            let mut roots = rustls::RootCertStore::empty();
            for cert in certs {
                roots
                    .add(cert.to_owned())
                    .context("rustls server: add client CA cert to root store")?;
            }
            let verifier = rustls::server::WebPkiClientVerifier::builder_with_provider(
                Arc::new(roots),
                provider,
            )
            .build()
            .context("rustls server: build client cert verifier")?;
            client_verifier = Some(verifier.clone());
            builder.with_client_cert_verifier(verifier)
        }
    };

    let (cert_chain, key, ocsp) = match value.server_auth.map(|a| a.0.clone()) {
        Some(ServerAuthData {
            cert_chain,
            ocsp,
            private_key,
        }) => (cert_chain, private_key, ocsp),
        // No server identity configured. If a modify hook is present, build a
        // self-signed scaffold so the hook can install its own cert source.
        // Without a modify hook there is nothing to serve, so this is an error.
        None if value.modify.is_some() => {
            let (chain, key) = generate_server_auth(GeneratedServerAuthConfig::default())?;
            (chain, key, None)
        }
        None => {
            return Err(BoxError::from_static_str(
                "rustls server: no server auth configured (set TlsServerConfig::with_server_auth)",
            ));
        }
    };

    let signing_key = builder
        .crypto_provider()
        .key_provider
        .load_private_key(key)?;
    let mut certified_key = CertifiedKey::new(cert_chain, signing_key);
    let leaf = certified_key.end_entity_cert()?;
    if let Some(public_key) = certified_key.key.public_key() {
        // Challenge certificates carry a critical extension intended for their validator.
        ensure_certificate_public_key_matches(leaf, &public_key)?;
    } else {
        certified_key.keys_match().or_else(|error| match error {
            rustls::Error::InconsistentKeys(InconsistentKeys::Unknown) => Ok(()),
            error => Err(error),
        })?;
    }
    certified_key.ocsp = ocsp.filter(|response| !response.is_empty());
    let mut server_config =
        builder.with_cert_resolver(Arc::new(SingleCertAndKey::from(certified_key)));

    if let Some(alpn) = value.alpn {
        server_config.alpn_protocols = alpn.0.iter().map(|p| p.as_bytes().to_vec()).collect();
    }

    let keylog = value
        .keylog
        .map(|keylog| open_intent_sink(&keylog.0))
        .transpose()?
        .flatten();
    if let Some(sink) = &keylog {
        server_config.key_log = Arc::new(RamaKeyLog::new(sink.clone()));
    }

    if let Some(modify) = value.modify {
        server_config = modify.apply(server_config)?;
    }

    if matches!(value.alpn_policy, Some(AlpnPolicy::Require)) {
        if server_config.alpn_protocols.is_empty() {
            return Err(BoxError::from_static_str(
                "rustls server: ALPN is required but no ALPN protocols are configured",
            ));
        }
        server_config.cert_resolver = Arc::new(RequireAlpn(server_config.cert_resolver));
    }

    Ok((server_config, client_verifier, keylog))
}

/// Certificate selection runs for every ClientHello, including a resumed session.
#[derive(Debug)]
struct RequireAlpn(Arc<dyn rustls::server::ResolvesServerCert>);

impl rustls::server::ResolvesServerCert for RequireAlpn {
    fn resolve(
        &self,
        client_hello: rustls::server::ClientHello<'_>,
    ) -> Option<Arc<rustls::sign::CertifiedKey>> {
        if client_hello
            .alpn()
            .is_none_or(|mut protocols| protocols.next().is_none())
        {
            return None;
        }
        self.0.resolve(client_hello)
    }

    fn only_raw_public_keys(&self) -> bool {
        self.0.only_raw_public_keys()
    }
}

impl From<rustls::ServerConfig> for TlsAcceptorData {
    #[inline]
    fn from(value: rustls::ServerConfig) -> Self {
        Arc::new(value).into()
    }
}

impl From<Arc<rustls::ServerConfig>> for TlsAcceptorData {
    fn from(value: Arc<rustls::ServerConfig>) -> Self {
        Self {
            server_config: ServerConfig::Stored(value),
            client_verifier: None,
            resumption_safe: false,
            keylog: None,
        }
    }
}

impl<D: DynamicConfigProvider> From<D> for TlsAcceptorData {
    fn from(value: D) -> Self {
        Arc::new(value).into()
    }
}

impl<D: DynamicConfigProvider> From<Arc<D>> for TlsAcceptorData {
    fn from(value: Arc<D>) -> Self {
        Self {
            server_config: ServerConfig::Async(value),
            client_verifier: None,
            resumption_safe: false,
            keylog: None,
        }
    }
}

/// Resolve a server configuration using the native hello and its observed SNI.
/// The observed name retains IP literals omitted by the native hello view.
pub trait DynamicConfigProvider: Send + Sync + 'static {
    fn get_config(
        &self,
        client_hello: rustls::server::ClientHello<'_>,
        server_name: Option<&ServerName>,
    ) -> impl Future<Output = Result<Arc<rustls::ServerConfig>, BoxError>> + Send;
}

/// Internal trait to support dynamic dispatch of trait with async fn.
/// See trait [`rama_core::service::svc::DynService`] for more info about this pattern.
pub(crate) trait DynDynamicConfigProvider {
    fn get_config<'a, 'b: 'a>(
        &'a self,
        client_hello: rustls::server::ClientHello<'b>,
        server_name: Option<&'b ServerName>,
    ) -> Pin<Box<dyn Future<Output = Result<Arc<rustls::ServerConfig>, BoxError>> + Send + 'a>>;
}

impl<T> DynDynamicConfigProvider for T
where
    T: DynamicConfigProvider,
{
    fn get_config<'a, 'b: 'a>(
        &'a self,
        client_hello: rustls::server::ClientHello<'b>,
        server_name: Option<&'b ServerName>,
    ) -> Pin<Box<dyn Future<Output = Result<Arc<rustls::ServerConfig>, BoxError>> + Send + 'a>>
    {
        Box::pin(self.get_config(client_hello, server_name))
    }
}

#[cfg(all(test, any(feature = "aws-lc", feature = "ring")))]
mod server_pieces_tests {
    use rama_tls::server::{GeneratedServerAuthConfig, TlsServerConfig};

    use super::*;
    use crate::server::config::RustlsServerConfigExt;

    #[test]
    fn configured_certificate_requires_its_matching_private_key() {
        let (cert_chain, private_key) =
            generate_server_auth(GeneratedServerAuthConfig::default()).unwrap();
        let (_, other_key) = generate_server_auth(GeneratedServerAuthConfig::default()).unwrap();
        let auth = ServerAuthData {
            cert_chain,
            private_key,
            ocsp: None,
        };
        TlsAcceptorData::try_from(&TlsServerConfig::new().with_server_auth(auth.clone())).unwrap();
        TlsAcceptorData::try_from(&TlsServerConfig::new().with_server_auth(ServerAuthData {
            private_key: other_key,
            ..auth
        }))
        .unwrap_err();
    }

    fn stored(data: &TlsAcceptorData) -> Option<&Arc<rustls::ServerConfig>> {
        match &data.server_config {
            ServerConfig::Stored(cfg) => Some(cfg),
            ServerConfig::Async(_) => None,
        }
    }

    #[test]
    fn build_from_pieces_self_signed_with_alpn() {
        crate::ensure_default_crypto_provider();
        let cfg = TlsServerConfig::new()
            .try_with_generated_server_auth(GeneratedServerAuthConfig::default())
            .unwrap()
            .with_alpn_http_auto();
        let data = TlsAcceptorData::try_from(&cfg).unwrap();
        assert_eq!(
            stored(&data).unwrap().alpn_protocols,
            vec![b"h2".to_vec(), b"http/1.1".to_vec()],
        );
    }

    #[test]
    fn modify_rustls_config_runs_last() {
        crate::ensure_default_crypto_provider();
        let cfg = TlsServerConfig::new()
            .try_with_generated_server_auth(GeneratedServerAuthConfig::default())
            .unwrap()
            .with_alpn_http_auto()
            .with_modify_rustls_config(|mut c| {
                c.alpn_protocols = vec![b"my-proto".to_vec()];
                Ok(c)
            });
        let data = TlsAcceptorData::try_from(&cfg).unwrap();
        assert_eq!(
            stored(&data).unwrap().alpn_protocols,
            vec![b"my-proto".to_vec()]
        );
    }

    #[test]
    fn missing_server_auth_errors() {
        crate::ensure_default_crypto_provider();
        let cfg = TlsServerConfig::new().with_alpn_http_auto();
        TlsAcceptorData::try_from(&cfg).unwrap_err();
    }
}
