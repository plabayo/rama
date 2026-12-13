use std::sync::Arc;

use rama_net::{client::ConnectorTarget, tls::AlpnPolicy};
use rama_tls::{
    KeyLogIntent, ProtocolVersion, TlsKeyLog, TlsSupportedVersions,
    client::{ClientHandshake, TlsClientConfig, TlsProfilePreparation, resolve_target_ech},
    keylog::{KeyLogLease, KeyLogSink, open_intent_sink},
    server::TlsServerConfig,
};
use rama_tls_rustls::{
    client::{RustlsServerVerification, RustlsTlsConnectorConfig},
    server::RustlsTlsAcceptorConfig,
};

use super::{
    QuicClientConfig, QuicDynamicServerConfig, QuicServerConfig, rustls,
    rustls::{client::Resumption, crypto::CryptoProvider},
};
use crate::proto::ServerCrypto;
pub(crate) use crate::proto::crypto::config::{
    ClientSessionPolicy, ServerSessionPolicy, TlsConfigError, TlsOptions,
};

/// Issues no tickets and opens none.
#[derive(Debug)]
struct NoTickets;

impl rustls::server::ProducesTickets for NoTickets {
    fn enabled(&self) -> bool {
        false
    }
    fn lifetime(&self) -> u32 {
        0
    }
    fn encrypt(&self, _plain: &[u8]) -> Option<Vec<u8>> {
        None
    }
    fn decrypt(&self, _cipher: &[u8]) -> Option<Vec<u8>> {
        None
    }
}

/// Carry a backend error as the cause, without that conversion being part of this crate's API.
fn invalid_configuration(error: rustls::Error) -> TlsConfigError {
    TlsConfigError::InvalidConfiguration(Box::new(error))
}

impl QuicClientConfig {
    pub(crate) fn from_rama(
        config: &TlsClientConfig,
        provider: Arc<rustls::crypto::CryptoProvider>,
        options: TlsOptions,
    ) -> Result<Self, TlsConfigError> {
        Self::from_rama_with_verification(config, provider, options, None)
    }

    pub(crate) fn from_rama_with_verification(
        config: &TlsClientConfig,
        provider: Arc<rustls::crypto::CryptoProvider>,
        options: TlsOptions,
        verification: Option<&RustlsServerVerification>,
    ) -> Result<Self, TlsConfigError> {
        let config = config.clone();
        let extensions = config.as_extensions();
        let resolution = extensions
            .get_ref::<ConnectorTarget>()
            .map(|target| resolve_target_ech(extensions, &target.as_authority(), false))
            .transpose()?;
        if let Some(resolution) = &resolution {
            TlsProfilePreparation::apply(resolution, extensions, extensions)?;
        }
        Self::from_rama_with_resolved_ech(&config, provider, options, verification)
    }

    pub(crate) fn from_rama_with_resolved_ech(
        config: &TlsClientConfig,
        provider: Arc<CryptoProvider>,
        options: TlsOptions,
        verification: Option<&RustlsServerVerification>,
    ) -> Result<Self, TlsConfigError> {
        let mut resolved_keylog = None;
        let mut pieces = RustlsTlsConnectorConfig::from_extensions(config.as_extensions());
        // Resolved once, so the native configuration logs to the sink its sessions lease.
        let keylog = resolve_keylog(&mut pieces.keylog, &mut resolved_keylog)?;
        let store_peer_chain = pieces.store_chain.is_some_and(|store| store.0);
        validate_versions(pieces.versions)?;
        let versions = TlsSupportedVersions(vec![ProtocolVersion::TLSv1_3]);
        pieces.versions = Some(&versions);
        let modify = pieces.modify.take();
        let handshake = pieces.client_handshake.copied().unwrap_or_default();
        let mut native = match verification {
            Some(verification) => {
                pieces.try_into_client_config_with_verification(provider, verification)?
            }
            None => pieces.try_into_client_config_with_provider(provider)?,
        };
        native.enable_early_data = options.early_data;
        if let Some(modify) = modify {
            native = (modify.0)(native)?;
        }
        if options.client_sessions == ClientSessionPolicy::Fresh
            || handshake == ClientHandshake::Full
        {
            // Apply after the application's hook, including any custom store.
            native.resumption = Resumption::disabled();
        }
        validate_alpn(&native.alpn_protocols, options.alpn)?;
        if native.enable_early_data && !options.early_data {
            return Err(TlsConfigError::EarlyDataNotEnabled);
        }
        // Rustls protects initial packets with the AES-128-GCM suite the hook's
        // provider offers, so a provider without it cannot carry QUIC.
        let initial = super::initial_suite_from_provider(native.crypto_provider())
            .ok_or(super::NoInitialCipherSuite { specific: false })?;
        // Validate the final hook result through Rustls's actual QUIC constructor.
        // Never consume tickets from the application's resumption cache in a probe.
        let mut probe = native.clone();
        probe.resumption = Resumption::disabled();
        probe.key_log = Arc::new(rustls::NoKeyLog);
        rustls::quic::ClientConnection::new(
            Arc::new(probe),
            rustls::quic::Version::V1,
            rustls::pki_types::ServerName::IpAddress(std::net::Ipv4Addr::LOCALHOST.into()),
            Vec::new(),
        )
        .map_err(invalid_configuration)?;
        let mut config = Self::with_initial(Arc::new(native), initial)?;
        config.alpn_policy = options.alpn;
        config.client_sessions = options.client_sessions;
        config.store_peer_chain = store_peer_chain;
        config.keylog = keylog;
        Ok(config)
    }
}

/// The server TLS configuration for QUIC: fixed, or resolved per ClientHello when the
/// common configuration carries a rustls dynamic configuration.
pub(crate) fn server_config_from_rama(
    config: &TlsServerConfig,
    provider: Arc<rustls::crypto::CryptoProvider>,
    options: TlsOptions,
) -> Result<ServerCrypto, TlsConfigError> {
    options.validate_server()?;
    let pieces = RustlsTlsAcceptorConfig::from_extensions(config.as_extensions());
    let store_peer_chain = pieces.store_client_chain.is_some_and(|store| store.0);
    Ok(match pieces.dynamic {
        Some(dynamic) => ServerCrypto::Resolver(Arc::new(QuicDynamicServerConfig::new(
            dynamic.clone(),
            &provider,
            options,
            store_peer_chain,
        )?)),
        None => ServerCrypto::Fixed(Arc::new(QuicServerConfig::from_rama(
            config, provider, options,
        )?)),
    })
}

impl QuicServerConfig {
    pub(crate) fn from_rama(
        config: &TlsServerConfig,
        provider: Arc<rustls::crypto::CryptoProvider>,
        options: TlsOptions,
    ) -> Result<Self, TlsConfigError> {
        let mut resolved_keylog = None;
        let mut pieces = RustlsTlsAcceptorConfig::from_extensions(config.as_extensions());
        let store_peer_chain = pieces.store_client_chain.is_some_and(|store| store.0);
        if pieces.dynamic.is_some() {
            return Err(TlsConfigError::UnsupportedDynamicConfig);
        }
        let keylog = resolve_keylog(&mut pieces.keylog, &mut resolved_keylog)?;
        validate_versions(pieces.versions)?;
        let versions = TlsSupportedVersions(vec![ProtocolVersion::TLSv1_3]);
        pieces.versions = Some(&versions);
        let modify = pieces.modify.take();
        let mut native = pieces.try_into_server_config_with_provider(provider)?;
        native.max_early_data_size = if options.early_data { u32::MAX } else { 0 };
        if let Some(modify) = modify {
            native = (modify.0)(native)?;
        }
        let mut config = Self::from_native(native, options, store_peer_chain)?;
        config.keylog = keylog.map(KeyLogLease::new);
        Ok(config)
    }

    /// Check a native configuration against QUIC's requirements, then take it.
    pub(super) fn from_native(
        mut native: rustls::ServerConfig,
        options: TlsOptions,
        store_peer_chain: bool,
    ) -> Result<Self, TlsConfigError> {
        options.validate_server()?;
        if options.server_sessions == ServerSessionPolicy::Fresh {
            // After any application hook: a shared ticketer must not decrypt older tickets.
            native.send_tls13_tickets = 0;
            native.session_storage = Arc::new(rustls::server::NoServerSessionStorage {});
            native.ticketer = Arc::new(NoTickets);
        }
        validate_alpn(&native.alpn_protocols, options.alpn)?;
        if native.max_early_data_size != 0 && !options.early_data {
            return Err(TlsConfigError::EarlyDataNotEnabled);
        }
        let mut config = Self::try_from(Arc::new(native))?;
        config
            .inner
            .quic_initial_suite()
            .map_err(invalid_configuration)?;
        config.alpn_policy = options.alpn;
        // Disabling 0-RTT must not discard an explicitly retained ticket
        // compatibility context: ordinary resumption can still use it.
        config.early_data_context = options.early_data_context;
        config.store_peer_chain = store_peer_chain;
        Ok(config)
    }
}

/// Open the sink `keylog` asks for and point `keylog` at exactly that sink.
fn resolve_keylog<'a>(
    keylog: &mut Option<&'a TlsKeyLog>,
    resolved: &'a mut Option<TlsKeyLog>,
) -> Result<Option<Arc<dyn KeyLogSink>>, TlsConfigError> {
    let Some(intent) = keylog else {
        return Ok(None);
    };
    let sink = open_intent_sink(&intent.0)?;
    *keylog = sink
        .clone()
        .map(|sink| &*resolved.insert(TlsKeyLog(KeyLogIntent::Custom(sink))));
    Ok(sink)
}

fn validate_versions(versions: Option<&TlsSupportedVersions>) -> Result<(), TlsConfigError> {
    if versions.is_some_and(|v| !v.0.is_empty() && !v.0.contains(&ProtocolVersion::TLSv1_3)) {
        return Err(TlsConfigError::Tls13Required);
    }
    Ok(())
}

fn validate_alpn(protocols: &[Vec<u8>], policy: AlpnPolicy) -> Result<(), TlsConfigError> {
    rama_tls::alpn::validate_alpn(protocols.iter().map(Vec::as_slice), policy).map_err(|error| {
        match error {
            rama_tls::alpn::AlpnError::Required => TlsConfigError::AlpnRequired,
            rama_tls::alpn::AlpnError::Invalid => TlsConfigError::InvalidAlpn,
        }
    })
}

#[cfg(test)]
mod tests {
    use std::{
        assert_matches,
        error::Error as _,
        net::SocketAddr,
        sync::atomic::{AtomicIsize, AtomicUsize, Ordering},
        time::Duration,
    };

    use rama_core::extensions::Extensions;
    use rama_core::{error::BoxError, extensions::ExtensionsRef as _, graceful::WeakScope};
    use rama_net::tls::TargetEchServiceBinding;
    use rama_net::tls::{ApplicationProtocol, TlsAlpn};
    #[cfg(feature = "boring")]
    use rama_quic_proto::{ConnectionId, packet::SpaceId};
    use rama_quic_proto::{Side, VarInt, Version, transport_parameters::TransportParameters};
    #[cfg(feature = "boring")]
    use rama_tls::client::{
        ClientHelloHandshakePrefix, ServerVerifyMode, TlsClientSni,
        parse_client_hello_message_prefix,
    };
    use rama_tls::{
        client::{ClientAuth, ClientAuthData, TlsServerCertPins},
        keylog::KeyLogSink,
        server::{ClientVerifyMode, GeneratedServerAuthConfig, ServerAuthData},
    };
    use rama_tls_rustls::{
        client::{RustlsClientConfigExt, client_root_certs, self_signed_client_auth},
        server::{DynamicConfigProvider, RustlsServerConfigExt},
    };

    use super::{
        rustls::{
            NamedGroup,
            client::{ClientSessionStore, Tls12ClientSessionValue, Tls13ClientSessionValue},
            pki_types::ServerName,
        },
        *,
    };
    #[cfg(feature = "boring")]
    use crate::proto::crypto::ClientHelloMessage;
    #[cfg(feature = "boring")]
    use crate::tls::{BoringTlsProvider, QuicServerConfigProvider as _};
    use crate::tls::{ClientConfigCache, QuicClientConfigProvider, RustlsTlsProvider};
    use crate::{
        driver::Endpoint,
        proto::{
            ClientConfig, ConnectError, ServerConfig,
            crypto::{
                ClientConfig as _, HandshakeEvent, ServerConfig as _, Session,
                config::application_context, rustls::configured_provider,
            },
        },
    };

    fn handshake(
        client: &mut dyn Session,
        server: &mut dyn Session,
    ) -> Result<(), rama_quic_proto::TransportError> {
        for _ in 0..32 {
            let mut progress = false;
            for client_sends in [true, false] {
                let (sender, receiver) = if client_sends {
                    (&mut *client, &mut *server)
                } else {
                    (&mut *server, &mut *client)
                };
                while let Some(event) = sender.poll_handshake()? {
                    progress = true;
                    if let HandshakeEvent::Data(level, bytes) = event {
                        receiver.read_handshake(level, &bytes)?;
                    }
                }
            }
            if !progress {
                assert!(!client.is_handshaking());
                assert!(!server.is_handshaking());
                return Ok(());
            }
        }
        panic!("TLS handshake did not settle");
    }

    fn configs() -> (TlsClientConfig, TlsServerConfig) {
        let auth = ServerAuthData::new_generated(GeneratedServerAuthConfig::default()).unwrap();
        let alpn = || {
            [ApplicationProtocol::from(b"rama-quic-test".as_slice())]
                .into_iter()
                .collect()
        };
        let client = TlsClientConfig::new()
            .with_server_cert_pins(TlsServerCertPins::new(auth.cert_chain[0].clone()))
            .with_alpn(alpn())
            .try_with_server_trust_anchors([auth.cert_chain.last().unwrap().clone()])
            .unwrap();
        (
            client,
            TlsServerConfig::new()
                .with_server_auth(auth)
                .with_alpn(alpn()),
        )
    }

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
            QuicClientConfig::from_rama(&client, configured_provider(), TlsOptions::default())
                .unwrap();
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
    fn unsupported_native_session_rejects_required_ech() {
        let (client, _) = configs();
        QuicClientConfig::from_rama(&client, configured_provider(), TlsOptions::default()).unwrap();
        client
            .as_extensions()
            .insert(ConnectorTarget::Authority("localhost:443".parse().unwrap()));
        client.as_extensions().insert(TargetEchServiceBinding {
            target: "localhost:443".parse().unwrap(),
            reliant: false,
            mandatory: true,
        });
        assert!(matches!(
            QuicClientConfig::from_rama(&client, configured_provider(), TlsOptions::default()),
            Err(TlsConfigError::InvalidConfiguration(_))
        ));
    }

    #[test]
    fn ordinary_sessions_resume_across_transport_setting_changes() {
        let (client_tls, server_tls) = configs();
        let client = Arc::new(
            QuicClientConfig::from_rama(&client_tls, configured_provider(), TlsOptions::default())
                .unwrap(),
        );
        let server = Arc::new(
            QuicServerConfig::from_rama(&server_tls, configured_provider(), TlsOptions::default())
                .unwrap(),
        );
        for (limit, resumed) in [(1024u32, false), (512, true)] {
            let mut params = TransportParameters::default();
            params.initial_max_data = limit.into();
            let mut c = client
                .clone()
                .start_session(Version::V1, "localhost", &params)
                .unwrap();
            assert!(c.early_crypto().is_none());
            let mut s = server.clone().start_session(Version::V1, &params).unwrap();
            handshake(&mut *c, &mut *s).unwrap();
            assert_eq!(s.handshake_summary().unwrap().resumed, Some(resumed));
            assert_eq!(server.scoped.lock().configs.len(), 1);
        }
    }

    #[test]
    fn ordinary_and_early_capable_ticket_domains_do_not_cross() {
        let (client_tls, server_tls) = configs();
        let client = Arc::new(
            QuicClientConfig::from_rama(
                &client_tls,
                configured_provider(),
                TlsOptions::default().with_early_data(true),
            )
            .unwrap(),
        );
        let base =
            QuicServerConfig::from_rama(&server_tls, configured_provider(), TlsOptions::default())
                .unwrap();
        let params = TransportParameters::default();
        for (early, resumed) in [
            (false, false),
            (true, false),
            (true, true),
            (false, false),
            (false, true),
        ] {
            let mut native = (*base.inner).clone();
            native.max_early_data_size = if early { u32::MAX } else { 0 };
            let mut options = TlsOptions::default().with_early_data(early);
            if early {
                options = options.with_early_data_context(b"settings");
            }
            let server = Arc::new(QuicServerConfig::from_native(native, options, false).unwrap());
            let mut c = client
                .clone()
                .start_session(Version::V1, "localhost", &params)
                .unwrap();
            let mut s = server.start_session(Version::V1, &params).unwrap();
            handshake(&mut *c, &mut *s).unwrap();
            assert_eq!(s.handshake_summary().unwrap().resumed, Some(resumed));
            assert_eq!(c.early_data_accepted(), Some(early && resumed));
        }
    }

    #[test]
    fn negotiated_version_keeps_early_capable_context_but_refuses_early_keys() {
        let (client_tls, server_tls) = configs();
        let options = TlsOptions::default()
            .with_early_data(true)
            .with_early_data_context(b"settings");
        let client = Arc::new(
            QuicClientConfig::from_rama(&client_tls, configured_provider(), options).unwrap(),
        );
        let server = Arc::new(
            QuicServerConfig::from_rama(&server_tls, configured_provider(), options).unwrap(),
        );
        let params = TransportParameters::default();
        let mut c = client
            .clone()
            .start_session(Version::V2, "localhost", &params)
            .unwrap();
        let mut s = server.clone().start_session(Version::V2, &params).unwrap();
        handshake(&mut *c, &mut *s).unwrap();
        let mut c = client
            .start_session(Version::V2, "localhost", &params)
            .unwrap();
        assert!(c.early_crypto().is_some());
        let mut s = server
            .clone()
            .start_negotiated_session(Version::V1, Version::V2, &params)
            .unwrap();
        handshake(&mut *c, &mut *s).unwrap();
        assert_eq!(c.early_data_accepted(), Some(false));
        assert_eq!(s.handshake_summary().unwrap().resumed, Some(true));
        let scoped = server.scoped.lock();
        let context = scoped.configs[&(Version::V2, false)].0;
        assert!(
            context.is_some(),
            "capability uses the base native config, not the per-call flag"
        );
        assert_eq!(context, scoped.configs[&(Version::V2, true)].0);
    }

    #[test]
    fn disabling_early_data_keeps_compatible_ordinary_resumption() {
        let (client_tls, server_tls) = configs();
        let options = TlsOptions::default()
            .with_early_data(true)
            .with_early_data_context(b"unchanged settings");
        let client = Arc::new(
            QuicClientConfig::from_rama(&client_tls, configured_provider(), options).unwrap(),
        );
        let server = Arc::new(
            QuicServerConfig::from_rama(&server_tls, configured_provider(), options).unwrap(),
        );
        let params = TransportParameters::default();
        let mut c = client
            .clone()
            .start_session(Version::V1, "localhost", &params)
            .unwrap();
        let mut s = server.clone().start_session(Version::V1, &params).unwrap();
        handshake(&mut *c, &mut *s).unwrap();

        // Turning early data back on first resumes the non-early ticket; only
        // the next ticket permits early keys again. Ordinary resumption persists.
        for (enabled, offered) in [(false, true), (true, false), (true, true)] {
            let mut native = (*server.inner).clone();
            native.max_early_data_size = if enabled { u32::MAX } else { 0 };
            let configured = Arc::new(
                QuicServerConfig::from_native(native, options.with_early_data(enabled), false)
                    .unwrap(),
            );
            let mut c = client
                .clone()
                .start_session(Version::V1, "localhost", &params)
                .unwrap();
            assert_eq!(c.early_crypto().is_some(), offered);
            let mut s = configured.start_session(Version::V1, &params).unwrap();
            handshake(&mut *c, &mut *s).unwrap();
            assert_eq!(c.early_data_accepted(), Some(enabled && offered));
            assert_eq!(s.handshake_summary().unwrap().resumed, Some(true));
        }
    }

    #[test]
    fn early_context_changes_reject_old_tickets_and_accept_new_ones() {
        let (client, server) = configs();
        let options = TlsOptions::default()
            .with_early_data(true)
            .with_early_data_context(b"old settings");
        let client =
            Arc::new(QuicClientConfig::from_rama(&client, configured_provider(), options).unwrap());
        let mut server =
            Arc::new(QuicServerConfig::from_rama(&server, configured_provider(), options).unwrap());
        let mut params = TransportParameters::default();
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
                .start_session(Version::V1, "localhost", &TransportParameters::default())
                .unwrap();
            let mut s = server.clone().start_session(Version::V1, &params).unwrap();
            handshake(&mut *c, &mut *s).unwrap();
            assert_eq!(
                c.early_data_accepted(),
                Some(accepted),
                "context={context:?}, limit={limit}"
            );
            assert_eq!(server.scoped.lock().configs.len(), 1);
        }
    }

    /// Readable tickets, shared across configurations like an application's own ticketer.
    #[derive(Debug)]
    struct SharedTickets;

    impl rustls::server::ProducesTickets for SharedTickets {
        fn enabled(&self) -> bool {
            true
        }
        fn lifetime(&self) -> u32 {
            3600
        }
        fn encrypt(&self, plain: &[u8]) -> Option<Vec<u8>> {
            Some(plain.to_vec())
        }
        fn decrypt(&self, cipher: &[u8]) -> Option<Vec<u8>> {
            Some(cipher.to_vec())
        }
    }

    #[test]
    fn fresh_servers_refuse_tickets_a_shared_ticketer_issued_before() {
        let (client, server) = configs();
        let server = server.with_modify_rustls_config(|mut native| {
            native.ticketer = Arc::new(SharedTickets);
            Ok(native)
        });
        let client = Arc::new(
            QuicClientConfig::from_rama(&client, configured_provider(), TlsOptions::default())
                .unwrap(),
        );
        let params = TransportParameters::default();
        for version in [Version::V1, Version::V2] {
            for (policy, resumed) in [
                (ServerSessionPolicy::Resume, false),
                (ServerSessionPolicy::Resume, true),
                (ServerSessionPolicy::Fresh, false),
            ] {
                let options = TlsOptions::default().with_server_sessions(policy);
                let server = Arc::new(
                    QuicServerConfig::from_rama(&server, configured_provider(), options).unwrap(),
                );
                let mut c = client
                    .clone()
                    .start_session(version, "localhost", &params)
                    .unwrap();
                let mut s = server.start_session(version, &params).unwrap();
                handshake(&mut *c, &mut *s).unwrap();
                assert_eq!(
                    s.handshake_summary().unwrap().resumed,
                    Some(resumed),
                    "{version:?} {policy:?}"
                );
            }
        }
    }

    #[test]
    fn server_early_data_requires_an_application_context() {
        let (_, server) = configs();
        let options = TlsOptions::default().with_early_data(true);
        assert!(matches!(
            QuicServerConfig::from_rama(&server, configured_provider(), options),
            Err(TlsConfigError::EarlyDataContextRequired)
        ));
        assert!(matches!(
            server_config_from_rama(&server, configured_provider(), options),
            Err(TlsConfigError::EarlyDataContextRequired)
        ));
        let dynamic = TlsServerConfig::new().with_dynamic_config(Arc::new(Dynamic));
        assert!(matches!(
            server_config_from_rama(&dynamic, configured_provider(), options),
            Err(TlsConfigError::EarlyDataContextRequired)
        ));
        let native =
            QuicServerConfig::from_rama(&server, configured_provider(), TlsOptions::default())
                .unwrap();
        assert!(matches!(
            QuicServerConfig::from_native((*native.inner).clone(), options, false),
            Err(TlsConfigError::EarlyDataContextRequired)
        ));
    }

    #[test]
    fn explicit_alpn_options_override_common_config() {
        for configured in [AlpnPolicy::Require, AlpnPolicy::OutOfBandAgreement] {
            for explicit in [AlpnPolicy::Require, AlpnPolicy::OutOfBandAgreement] {
                let config = TlsClientConfig::new().with_alpn_policy(configured);
                let result = QuicClientConfig::from_rama(
                    &config,
                    configured_provider(),
                    TlsOptions::default().with_alpn(explicit),
                );
                if explicit == AlpnPolicy::Require {
                    assert!(matches!(result, Err(TlsConfigError::AlpnRequired)));
                } else {
                    result.unwrap();
                }
            }
        }
    }

    #[test]
    fn common_config_requires_alpn_and_tls13() {
        let (client, server) = configs();
        QuicClientConfig::from_rama(&client, configured_provider(), TlsOptions::default()).unwrap();
        QuicServerConfig::from_rama(&server, configured_provider(), TlsOptions::default()).unwrap();
        client.insert(TlsSupportedVersions(vec![ProtocolVersion::TLSv1_2]));
        server.insert(TlsSupportedVersions(vec![ProtocolVersion::TLSv1_2]));
        assert!(matches!(
            QuicClientConfig::from_rama(&client, configured_provider(), TlsOptions::default()),
            Err(TlsConfigError::Tls13Required)
        ));
        assert!(matches!(
            QuicServerConfig::from_rama(&server, configured_provider(), TlsOptions::default()),
            Err(TlsConfigError::Tls13Required)
        ));
        client.insert(TlsSupportedVersions(vec![]));
        server.insert(TlsSupportedVersions(vec![]));
        client.insert(TlsAlpn(Default::default()));
        server.insert(TlsAlpn(Default::default()));
        assert!(matches!(
            QuicClientConfig::from_rama(&client, configured_provider(), TlsOptions::default()),
            Err(TlsConfigError::AlpnRequired)
        ));
        assert!(matches!(
            QuicServerConfig::from_rama(&server, configured_provider(), TlsOptions::default()),
            Err(TlsConfigError::AlpnRequired)
        ));
        let options = TlsOptions {
            alpn: AlpnPolicy::OutOfBandAgreement,
            ..Default::default()
        };
        QuicClientConfig::from_rama(&client, configured_provider(), options).unwrap();
        QuicServerConfig::from_rama(&server, configured_provider(), options).unwrap();
    }

    #[test]
    fn modify_hooks_cannot_bypass_quic_requirements() {
        let (client, server) = configs();
        let client = client.with_modify_rustls_config(|mut native| {
            native.alpn_protocols = vec![vec![]];
            Ok(native)
        });
        assert!(matches!(
            QuicClientConfig::from_rama(&client, configured_provider(), TlsOptions::default()),
            Err(TlsConfigError::InvalidAlpn)
        ));
        let client = client.with_modify_rustls_config(|mut native| {
            native.enable_early_data = true;
            Ok(native)
        });
        assert!(matches!(
            QuicClientConfig::from_rama(&client, configured_provider(), TlsOptions::default()),
            Err(TlsConfigError::EarlyDataNotEnabled)
        ));
        let client = client.with_modify_rustls_config(|native| {
            Ok(
                rustls::ClientConfig::builder_with_provider(native.crypto_provider().clone())
                    .with_protocol_versions(&[&rustls::version::TLS12])?
                    .with_root_certificates(client_root_certs())
                    .with_no_client_auth(),
            )
        });
        let options = TlsOptions {
            alpn: AlpnPolicy::OutOfBandAgreement,
            ..Default::default()
        };
        let error = QuicClientConfig::from_rama(&client, configured_provider(), options)
            .err()
            .unwrap();
        assert_matches!(error, TlsConfigError::InvalidConfiguration(_));
        assert!(
            error
                .source()
                .unwrap()
                .downcast_ref::<rustls::Error>()
                .is_some()
        );

        let server = server.with_modify_rustls_config(|mut native| {
            native.max_early_data_size = 17;
            Ok(native)
        });
        let options = TlsOptions::default()
            .with_early_data(true)
            .with_early_data_context(b"rama-quic-test");
        assert!(matches!(
            QuicServerConfig::from_rama(&server, configured_provider(), options),
            Err(TlsConfigError::InvalidConfiguration(_))
        ));
        let server = server.with_modify_rustls_config(|native| {
            Ok(
                rustls::ServerConfig::builder_with_provider(native.crypto_provider().clone())
                    .with_protocol_versions(&[&rustls::version::TLS12])?
                    .with_no_client_auth()
                    .with_cert_resolver(native.cert_resolver),
            )
        });
        let options = TlsOptions {
            alpn: AlpnPolicy::OutOfBandAgreement,
            ..Default::default()
        };
        assert!(matches!(
            QuicServerConfig::from_rama(&server, configured_provider(), options),
            Err(TlsConfigError::InvalidConfiguration(_))
        ));
    }

    #[test]
    fn initial_cipher_and_alpn_wire_lengths_are_validated() {
        let (client, server) = configs();
        let mut provider = (*configured_provider()).clone();
        provider
            .cipher_suites
            .retain(|suite| suite.suite() != rustls::CipherSuite::TLS13_AES_128_GCM_SHA256);
        let provider = Arc::new(provider);
        assert!(matches!(
            QuicClientConfig::from_rama(&client, provider.clone(), TlsOptions::default()),
            Err(TlsConfigError::NoInitialCipherSuite(_))
        ));
        assert!(matches!(
            QuicServerConfig::from_rama(&server, provider, TlsOptions::default()),
            Err(TlsConfigError::NoInitialCipherSuite(_))
        ));
        for protocols in [vec![vec![]], vec![vec![0; 256]], vec![vec![0; 255]; 256]] {
            assert_matches!(
                validate_alpn(&protocols, AlpnPolicy::OutOfBandAgreement),
                Err(TlsConfigError::InvalidAlpn),
            );
        }
        validate_alpn(&vec![vec![0; 255]; 255], AlpnPolicy::Require).unwrap();
    }

    #[cfg(feature = "boring")]
    struct ObservedNameConfig {
        config: Arc<rustls::ServerConfig>,
        expected: Option<rama_net::tls::ServerName>,
    }

    #[cfg(feature = "boring")]
    impl DynamicConfigProvider for ObservedNameConfig {
        async fn get_config(
            &self,
            native: rustls::server::ClientHello<'_>,
            server_name: Option<&rama_net::tls::ServerName>,
        ) -> Result<Arc<rustls::ServerConfig>, BoxError> {
            assert!(native.server_name().is_none());
            assert_eq!(server_name, self.expected.as_ref());
            Ok(self.config.clone())
        }
    }

    #[cfg(feature = "boring")]
    #[tokio::test]
    async fn dynamic_resolution_receives_ip_literal_sni_and_absence() {
        for literal in [None, Some("192.0.2.1"), Some("2001:db8::1")] {
            let (client, server) = configs();
            let client = client
                .with_sni_policy(if literal.is_some() {
                    TlsClientSni::IncludeIp
                } else {
                    TlsClientSni::Disabled
                })
                .with_server_verify(ServerVerifyMode::Disable);
            let client = Arc::new(
                crate::proto::crypto::boring::QuicClientConfig::from_rama(
                    &client,
                    TlsOptions::default(),
                )
                .unwrap(),
            );
            let provider = configured_provider();
            let native =
                QuicServerConfig::from_rama(&server, provider.clone(), TlsOptions::default())
                    .unwrap();
            let server = TlsServerConfig::new().with_dynamic_config(Arc::new(ObservedNameConfig {
                config: native.inner,
                expected: literal.map(|name| name.parse().unwrap()),
            }));
            let dynamic = RustlsTlsAcceptorConfig::from_extensions(server.as_extensions())
                .dynamic
                .unwrap()
                .clone();
            let resolver = Arc::new(
                QuicDynamicServerConfig::new(dynamic, &provider, TlsOptions::default(), false)
                    .unwrap(),
            );
            let params = TransportParameters {
                initial_src_cid: Some(ConnectionId::new(&[1])),
                ..TransportParameters::default()
            };
            let mut client = client
                .start_session(Version::V1, literal.unwrap_or("localhost"), &params)
                .unwrap();
            let mut message = Vec::new();
            while let Some(event) = client.poll_handshake().unwrap() {
                let HandshakeEvent::Data(_, bytes) = event else {
                    panic!("the initial flight contains only handshake bytes");
                };
                message.extend_from_slice(&bytes);
            }
            let ClientHelloHandshakePrefix::Complete(hello) =
                parse_client_hello_message_prefix(&message)
            else {
                panic!("the client emitted a complete hello");
            };
            let config = resolver
                .native_config(ClientHelloMessage::new(message.clone().into(), hello))
                .await
                .unwrap();
            let mut server = config.start_session(Version::V1, &params).unwrap();
            server.read_handshake(SpaceId::Initial, &message).unwrap();
            handshake(&mut *client, &mut *server).unwrap();
            assert_eq!(
                server.handshake_summary().unwrap().server_name,
                literal.map(|name| name.parse().unwrap())
            );
        }
    }

    struct Dynamic;
    impl DynamicConfigProvider for Dynamic {
        async fn get_config(
            &self,
            _: rustls::server::ClientHello<'_>,
            _: Option<&rama_net::tls::ServerName>,
        ) -> Result<Arc<rustls::ServerConfig>, BoxError> {
            panic!("resolution happens only for an accepted ClientHello");
        }
    }

    #[test]
    fn dynamic_config_resolves_per_client_hello() {
        let config = TlsServerConfig::new().with_dynamic_config(Arc::new(Dynamic));
        assert!(matches!(
            QuicServerConfig::from_rama(&config, configured_provider(), TlsOptions::default()),
            Err(TlsConfigError::UnsupportedDynamicConfig)
        ));
        let resolving =
            server_config_from_rama(&config, configured_provider(), TlsOptions::default()).unwrap();
        assert!(matches!(resolving, ServerCrypto::Resolver(_)));
    }

    #[test]
    fn both_roles_reject_a_completed_handshake_without_required_alpn() {
        for strict_side in [Side::Client, Side::Server] {
            let (client, server) = configs();
            client.insert(TlsAlpn(Default::default()));
            server.insert(TlsAlpn(Default::default()));
            let options = TlsOptions {
                alpn: AlpnPolicy::OutOfBandAgreement,
                ..Default::default()
            };
            let mut client =
                QuicClientConfig::from_rama(&client, configured_provider(), options).unwrap();
            let mut server =
                QuicServerConfig::from_rama(&server, configured_provider(), options).unwrap();
            // Exercise the session guard against a peer completing TLS without ALPN.
            match strict_side {
                Side::Client => client.alpn_policy = AlpnPolicy::Require,
                Side::Server => server.alpn_policy = AlpnPolicy::Require,
            }
            let params = TransportParameters::default();
            let mut client = Arc::new(client)
                .start_session(Version::V1, "localhost", &params)
                .unwrap();
            let mut server = Arc::new(server)
                .start_session(Version::V1, &params)
                .unwrap();
            let mut rejected = None;
            'handshake: for _ in 0..16 {
                for side in [Side::Server, Side::Client] {
                    let (sender, receiver) = match side {
                        Side::Server => (&mut client, &mut server),
                        Side::Client => (&mut server, &mut client),
                    };
                    while let Some(event) = sender.poll_handshake().unwrap() {
                        if let crate::proto::crypto::HandshakeEvent::Data(level, bytes) = event
                            && let Err(error) = receiver.read_handshake(level, &bytes)
                        {
                            rejected = Some((side, error));
                            break 'handshake;
                        }
                    }
                }
            }
            let (side, error) = rejected.expect("missing ALPN was accepted");
            assert_eq!(side, strict_side);
            assert_eq!(u64::from(error.code), 0x0178);
        }
    }

    #[derive(Debug, Default)]
    struct SessionStore {
        reads: AtomicUsize,
    }

    impl ClientSessionStore for SessionStore {
        fn set_kx_hint(&self, _: ServerName<'static>, _: NamedGroup) {}
        fn kx_hint(&self, _: &ServerName<'_>) -> Option<NamedGroup> {
            self.reads.fetch_add(1, Ordering::Relaxed);
            None
        }
        fn set_tls12_session(&self, _: ServerName<'static>, _: Tls12ClientSessionValue) {}
        fn tls12_session(&self, _: &ServerName<'_>) -> Option<Tls12ClientSessionValue> {
            self.reads.fetch_add(1, Ordering::Relaxed);
            None
        }
        fn remove_tls12_session(&self, _: &ServerName<'static>) {}
        fn insert_tls13_ticket(&self, _: ServerName<'static>, _: Tls13ClientSessionValue) {}
        fn take_tls13_ticket(&self, _: &ServerName<'static>) -> Option<Tls13ClientSessionValue> {
            self.reads.fetch_add(1, Ordering::Relaxed);
            None
        }
    }

    #[test]
    fn validation_does_not_consume_application_session_tickets() {
        let (client, _) = configs();
        let store = Arc::new(SessionStore::default());
        let captured = store.clone();
        let client = client.with_modify_rustls_config(move |mut native| {
            native.resumption = Resumption::store(captured.clone());
            Ok(native)
        });
        let client =
            QuicClientConfig::from_rama(&client, configured_provider(), TlsOptions::default())
                .unwrap();
        assert_eq!(store.reads.load(Ordering::Relaxed), 0);
        Arc::new(client)
            .start_session(Version::V1, "localhost", &TransportParameters::default())
            .unwrap();
        assert!(store.reads.load(Ordering::Relaxed) > 0);
    }

    #[test]
    fn full_offers_ignore_stores_installed_by_native_hooks() {
        for (retention, mode) in [
            (ClientSessionPolicy::Fresh, ClientHandshake::Auto),
            (ClientSessionPolicy::Reuse, ClientHandshake::Full),
        ] {
            let (client, _) = configs();
            let store = Arc::new(SessionStore::default());
            let captured = store.clone();
            let client = client
                .with_client_handshake(mode)
                .with_modify_rustls_config(move |mut native| {
                    native.resumption = Resumption::store(captured.clone());
                    Ok(native)
                });
            let client = Arc::new(
                QuicClientConfig::from_rama(
                    &client,
                    configured_provider(),
                    TlsOptions::default().with_client_sessions(retention),
                )
                .unwrap(),
            );
            for version in [Version::V1, Version::V2] {
                for _ in 0..3 {
                    let mut session = client
                        .clone()
                        .start_session(version, "localhost", &TransportParameters::default())
                        .unwrap();
                    assert!(session.poll_handshake().unwrap().is_some());
                }
            }
            assert_eq!(store.reads.load(Ordering::Relaxed), 0);
        }
    }

    #[test]
    fn invalid_native_sessions_return_errors_instead_of_panicking() {
        let (client, server) = configs();
        let mut client =
            QuicClientConfig::from_rama(&client, configured_provider(), TlsOptions::default())
                .unwrap();
        let mut server =
            QuicServerConfig::from_rama(&server, configured_provider(), TlsOptions::default())
                .unwrap();
        client.inner = Arc::new(
            rustls::ClientConfig::builder_with_provider(configured_provider())
                .with_protocol_versions(&[&rustls::version::TLS12])
                .unwrap()
                .with_root_certificates(client_root_certs())
                .with_no_client_auth(),
        );
        Arc::make_mut(&mut server.inner).max_early_data_size = 23;
        let params = TransportParameters::default();
        assert!(matches!(
            Arc::new(client).start_session(Version::V1, "localhost", &params),
            Err(ConnectError::Crypto(_))
        ));
        let error = Arc::new(server)
            .start_session(Version::V1, &params)
            .err()
            .unwrap();
        assert!(
            error
                .source()
                .unwrap()
                .downcast_ref::<rustls::Error>()
                .is_some()
        );
    }

    #[test]
    fn chacha_only_hook_has_no_initial_cipher() {
        let (mut client_tls, _) = configs();
        let policy = client_tls.clone();
        client_tls.set_modify_rustls_config(move |_| {
            let mut provider = (*configured_provider()).clone();
            provider.cipher_suites.retain(|suite| {
                suite.suite() == rustls::CipherSuite::TLS13_CHACHA20_POLY1305_SHA256
            });
            RustlsTlsConnectorConfig::from_extensions(policy.as_extensions())
                .try_into_client_config_with_provider(Arc::new(provider))
        });
        assert!(matches!(
            QuicClientConfig::from_rama(&client_tls, configured_provider(), TlsOptions::default()),
            Err(TlsConfigError::NoInitialCipherSuite(_))
        ));
    }

    #[tokio::test]
    async fn chacha_first_hook_negotiates_chacha_with_aes_initial() {
        tokio::time::timeout(Duration::from_secs(15), async {
            let (mut client_tls, server_tls) = configs();
            let policy = client_tls.clone();
            client_tls.set_modify_rustls_config(move |_| {
                let mut provider = (*configured_provider()).clone();
                provider.cipher_suites.retain(|suite| {
                    matches!(
                        suite.suite(),
                        rustls::CipherSuite::TLS13_CHACHA20_POLY1305_SHA256
                            | rustls::CipherSuite::TLS13_AES_128_GCM_SHA256
                    )
                });
                provider.cipher_suites.sort_by_key(|suite| {
                    suite.suite() != rustls::CipherSuite::TLS13_CHACHA20_POLY1305_SHA256
                });
                RustlsTlsConnectorConfig::from_extensions(policy.as_extensions())
                    .try_into_client_config_with_provider(Arc::new(provider))
            });
            let client_config = ClientConfig::new(Arc::new(
                QuicClientConfig::from_rama(
                    &client_tls,
                    configured_provider(),
                    TlsOptions::default(),
                )
                .unwrap(),
            ));
            let server_config = ServerConfig::with_crypto(Arc::new(
                QuicServerConfig::from_rama(
                    &server_tls,
                    configured_provider(),
                    TlsOptions::default(),
                )
                .unwrap(),
            ));
            let server = Endpoint::bind_server(
                WeakScope::detached(),
                server_config,
                "127.0.0.1:0".parse::<SocketAddr>().unwrap(),
            )
            .await
            .unwrap();
            let client = Endpoint::bind_client(
                WeakScope::detached(),
                "127.0.0.1:0".parse::<SocketAddr>().unwrap(),
            )
            .await
            .unwrap();
            let connecting = client
                .connect_with(client_config, server.local_addr().unwrap(), "localhost")
                .unwrap();
            let (outgoing, incoming) =
                tokio::join!(connecting, async { server.accept().await.unwrap().await });
            let outgoing = outgoing.unwrap();
            let incoming = incoming.unwrap();
            for connection in [&outgoing, &incoming] {
                assert_eq!(
                    connection
                        .extensions()
                        .get_ref::<crate::NegotiatedTlsParameters>()
                        .unwrap()
                        .algorithms
                        .cipher_suite,
                    Some(rama_tls::CipherSuite::TLS13_CHACHA20_POLY1305_SHA256)
                );
            }
            let mut send = outgoing.open_uni().await.unwrap();
            send.write_all(b"ChaCha with AES Initial").await.unwrap();
            send.finish().unwrap();
            assert_eq!(
                incoming
                    .accept_uni()
                    .await
                    .unwrap()
                    .read_to_end(64)
                    .await
                    .unwrap(),
                b"ChaCha with AES Initial"
            );
            outgoing.close(0u32, b"done");
            tokio::join!(client.shutdown(), server.shutdown());
        })
        .await
        .unwrap();
    }

    #[test]
    fn hook_can_supply_initial_cipher_missing_from_outer_provider() {
        let (client, _) = configs();
        let policy = client.clone();
        let client = client.with_modify_rustls_config(move |_| {
            RustlsTlsConnectorConfig::from_extensions(policy.as_extensions())
                .try_into_client_config_with_provider(configured_provider())
        });
        let mut outer = (*configured_provider()).clone();
        outer
            .cipher_suites
            .retain(|suite| suite.suite() != rustls::CipherSuite::TLS13_AES_128_GCM_SHA256);
        QuicClientConfig::from_rama(&client, Arc::new(outer), TlsOptions::default()).unwrap();
    }

    #[tokio::test]
    async fn early_server_handle_reports_failed_client_authentication() {
        tokio::time::timeout(Duration::from_secs(15), async {
            let (client_tls, server_tls) = configs();
            let (chain, _) = self_signed_client_auth().unwrap();
            let server_tls = server_tls.with_client_verify(ClientVerifyMode::ClientAuth(chain));
            let client_config = ClientConfig::new(Arc::new(
                QuicClientConfig::from_rama(
                    &client_tls,
                    configured_provider(),
                    TlsOptions::default(),
                )
                .unwrap(),
            ));
            let server_config = ServerConfig::with_crypto(Arc::new(
                QuicServerConfig::from_rama(
                    &server_tls,
                    configured_provider(),
                    TlsOptions::default(),
                )
                .unwrap(),
            ));
            let server = Endpoint::bind_server(
                WeakScope::detached(),
                server_config,
                "127.0.0.1:0".parse::<SocketAddr>().unwrap(),
            )
            .await
            .unwrap();
            let client = Endpoint::bind_client(
                WeakScope::detached(),
                "127.0.0.1:0".parse::<SocketAddr>().unwrap(),
            )
            .await
            .unwrap();
            let connecting = client
                .connect_with(client_config, server.local_addr().unwrap(), "localhost")
                .unwrap();
            let (_, (connection, error)) = tokio::join!(connecting, async {
                let incoming = server.accept().await.unwrap().accept().unwrap();
                let (connection, established) = incoming.into_0rtt().unwrap();
                let error = established.await.unwrap_err();
                (connection, error)
            });
            assert_matches!(error, crate::ConnectionError::TransportError(_));
            assert!(
                error
                    .source()
                    .unwrap()
                    .source()
                    .unwrap()
                    .downcast_ref::<rustls::Error>()
                    .is_some()
            );
            assert!(connection.close_reason().is_some());
            // A rejected handshake can leave the peer waiting for a lost close.
            // Stop both drivers instead of waiting for the transport idle timeout.
            tokio::join!(client.shutdown(), server.shutdown());
        })
        .await
        .unwrap();
    }

    #[derive(Debug, Default)]
    struct KeyLogCount(AtomicUsize);

    impl KeyLogSink for KeyLogCount {
        fn write_line(&self, line: &str) {
            assert!(line.ends_with('\n'));
            self.0.fetch_add(1, Ordering::Relaxed);
        }

        fn acquire(&self) {}

        fn release(&self) {}
    }

    /// Records how the TLS layers use a sink.
    #[derive(Debug, Default)]
    struct RecordingKeyLog {
        lines: AtomicUsize,
        idle_lines: AtomicUsize,
        users: AtomicIsize,
        acquires: AtomicUsize,
        releases: AtomicUsize,
    }

    impl KeyLogSink for RecordingKeyLog {
        fn write_line(&self, _line: &str) {
            if self.users.load(Ordering::SeqCst) <= 0 {
                self.idle_lines.fetch_add(1, Ordering::SeqCst);
            }
            self.lines.fetch_add(1, Ordering::SeqCst);
        }

        fn acquire(&self) {
            self.users.fetch_add(1, Ordering::SeqCst);
            self.acquires.fetch_add(1, Ordering::SeqCst);
        }

        fn release(&self) {
            self.users.fetch_sub(1, Ordering::SeqCst);
            self.releases.fetch_add(1, Ordering::SeqCst);
        }
    }

    impl RecordingKeyLog {
        fn lines(&self) -> usize {
            self.lines.load(Ordering::SeqCst)
        }

        fn users(&self) -> isize {
            self.users.load(Ordering::SeqCst)
        }
    }

    async fn eventually(done: impl Fn() -> bool) {
        tokio::time::timeout(Duration::from_secs(5), async {
            while !done() {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        })
        .await
        .expect("condition reached");
    }

    fn quic_providers() -> Vec<Arc<dyn QuicClientConfigProvider>> {
        vec![
            Arc::new(RustlsTlsProvider::new(configured_provider())),
            #[cfg(feature = "boring")]
            Arc::new(BoringTlsProvider::new()),
        ]
    }

    /// A cached QUIC client configuration is no user; each of its connections leases the
    /// sink, a cache hit on the same sink included. The server configuration is a user for
    /// as long as it lives.
    #[tokio::test]
    async fn cached_quic_configs_lease_their_keylog_sinks_per_connection() {
        tokio::time::timeout(Duration::from_secs(20), async {
            for provider in quic_providers() {
                let (client_tls, server_tls) = configs();
                let client_sink = Arc::new(RecordingKeyLog::default());
                let client_dyn: Arc<dyn KeyLogSink> = client_sink.clone();
                let server_sink = Arc::new(RecordingKeyLog::default());
                let client_tls =
                    client_tls.with_keylog(rama_tls::KeyLogIntent::Custom(client_dyn.clone()));
                let server_tls =
                    server_tls.with_keylog(rama_tls::KeyLogIntent::Custom(server_sink.clone()));
                let options = TlsOptions::default();
                let server_crypto =
                    QuicServerConfig::from_rama(&server_tls, configured_provider(), options)
                        .unwrap();
                assert_eq!(server_sink.users(), 1, "the server configuration is a user");
                let server = Endpoint::bind_server(
                    WeakScope::detached(),
                    ServerConfig::with_crypto(Arc::new(server_crypto)),
                    "127.0.0.1:0".parse::<SocketAddr>().unwrap(),
                )
                .await
                .unwrap();

                let cache = ClientConfigCache::new(provider, options);
                let fresh = cache
                    .client_config(&client_tls, &Extensions::new())
                    .unwrap();
                let hit = cache
                    .client_config(&client_tls, &Extensions::new())
                    .unwrap();
                assert!(Arc::ptr_eq(&fresh.crypto, &hit.crypto), "a cache hit");
                assert_eq!(
                    client_sink.users(),
                    0,
                    "a cached configuration alone is no user"
                );

                for (round, config) in [fresh, hit].into_iter().enumerate() {
                    let before = client_sink.lines();
                    let client = Endpoint::bind_client(
                        WeakScope::detached(),
                        "127.0.0.1:0".parse::<SocketAddr>().unwrap(),
                    )
                    .await
                    .unwrap();
                    let connecting = client
                        .connect_with(config, server.local_addr().unwrap(), "localhost")
                        .unwrap();
                    let (client_conn, server_conn) =
                        tokio::join!(connecting, async { server.accept().await.unwrap().await });
                    let (client_conn, server_conn) = (client_conn.unwrap(), server_conn.unwrap());
                    assert!(
                        client_sink.lines() > before,
                        "round {round}: real handshake lines"
                    );
                    assert_eq!(
                        client_sink.users(),
                        1,
                        "round {round}: the connection is a user"
                    );
                    client_conn.close(VarInt::from_u32(0), b"done");
                    client.wait_idle().await;
                    drop((client_conn, server_conn, client));
                    eventually(|| client_sink.users() == 0).await;
                    assert!(
                        Arc::strong_count(&client_dyn) > 1,
                        "round {round}: the cache retains the idle sink"
                    );
                }
                assert_eq!(client_sink.acquires.load(Ordering::SeqCst), 2);
                assert_eq!(client_sink.releases.load(Ordering::SeqCst), 2);
                assert_eq!(client_sink.idle_lines.load(Ordering::SeqCst), 0);
                assert!(server_sink.lines() > 0);
                assert_eq!(server_sink.idle_lines.load(Ordering::SeqCst), 0);

                server.wait_idle().await;
                drop(server);
                eventually(|| server_sink.users() == 0).await;
            }
        })
        .await
        .unwrap();
    }

    /// A BoringSSL QUIC server configuration leases the sink of its contexts while it lives.
    #[cfg(feature = "boring")]
    #[test]
    fn boring_server_configs_lease_their_keylog_sink() {
        let (_, server_tls) = configs();
        let sink = Arc::new(RecordingKeyLog::default());
        let server_tls = server_tls.with_keylog(rama_tls::KeyLogIntent::Custom(sink.clone()));
        let config = BoringTlsProvider::new()
            .server_config(&server_tls, TlsOptions::default())
            .unwrap();
        assert_eq!(sink.users(), 1);
        drop(config);
        assert_eq!(sink.users(), 0);
    }

    #[tokio::test]
    async fn authenticated_common_tls_over_quic_streams() {
        tokio::time::timeout(Duration::from_secs(15), async {
            for policy in [AlpnPolicy::Require, AlpnPolicy::OutOfBandAgreement] {
                let (client_tls, server_tls) = configs();
                let (chain, key) = self_signed_client_auth().unwrap();
                let client_tls = client_tls.with_client_auth(ClientAuth::Single(ClientAuthData {
                    cert_chain: chain.clone(),
                    private_key: key,
                }));
                let server_tls = server_tls.with_client_verify(ClientVerifyMode::ClientAuth(chain));
                let client_log = Arc::new(KeyLogCount::default());
                let server_log = Arc::new(KeyLogCount::default());
                let client_tls =
                    client_tls.with_keylog(rama_tls::KeyLogIntent::Custom(client_log.clone()));
                let server_tls =
                    server_tls.with_keylog(rama_tls::KeyLogIntent::Custom(server_log.clone()));

                // Select the trusted certificate by SNI, replacing an unrelated base
                // identity so success proves the resolver was actually used.
                let auth = RustlsTlsAcceptorConfig::from_extensions(server_tls.as_extensions())
                    .server_auth
                    .unwrap()
                    .0
                    .clone();
                let cert = rustls::sign::CertifiedKey::from_der(
                    auth.cert_chain,
                    auth.private_key,
                    &configured_provider(),
                )
                .unwrap();
                let mut resolver = rustls::server::ResolvesServerCertUsingSni::new();
                resolver.add("localhost", cert).unwrap();
                let resolver = Arc::new(resolver);
                let server_tls = server_tls
                    .try_with_generated_server_auth(GeneratedServerAuthConfig::default())
                    .unwrap()
                    .with_modify_rustls_config(move |mut native| {
                        native.cert_resolver = resolver.clone();
                        Ok(native)
                    });
                if policy == AlpnPolicy::OutOfBandAgreement {
                    client_tls.insert(TlsAlpn(Default::default()));
                    server_tls.insert(TlsAlpn(Default::default()));
                }
                let options = TlsOptions {
                    alpn: policy,
                    ..Default::default()
                };
                let client_config = ClientConfig::new(Arc::new(
                    QuicClientConfig::from_rama(&client_tls, configured_provider(), options)
                        .unwrap(),
                ));
                let server_config = ServerConfig::with_crypto(Arc::new(
                    QuicServerConfig::from_rama(&server_tls, configured_provider(), options)
                        .unwrap(),
                ));
                let server = Endpoint::bind_server(
                    WeakScope::detached(),
                    server_config,
                    "127.0.0.1:0".parse::<SocketAddr>().unwrap(),
                )
                .await
                .unwrap();
                let client = Endpoint::bind_client(
                    WeakScope::detached(),
                    "127.0.0.1:0".parse::<SocketAddr>().unwrap(),
                )
                .await
                .unwrap();
                let connecting = client
                    .connect_with(client_config, server.local_addr().unwrap(), "localhost")
                    .unwrap();
                let (client_conn, server_conn) =
                    tokio::join!(connecting, async { server.accept().await.unwrap().await });
                let client_conn = client_conn.unwrap();
                let server_conn = server_conn.unwrap();
                assert!(client_log.0.load(Ordering::Relaxed) > 0);
                assert!(server_log.0.load(Ordering::Relaxed) > 0);
                let mut send = client_conn.open_uni().await.unwrap();
                send.write_all(b"common TLS over QUIC").await.unwrap();
                send.finish().unwrap();
                let mut receive = server_conn.accept_uni().await.unwrap();
                assert_eq!(
                    receive.read_to_end(64).await.unwrap(),
                    b"common TLS over QUIC"
                );
                client_conn.close(VarInt::from_u32(0), b"done");
                tokio::join!(client.shutdown(), server.shutdown());
            }
        })
        .await
        .unwrap();
    }
}
