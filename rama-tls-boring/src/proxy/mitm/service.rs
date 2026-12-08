use rama_core::{
    Service,
    error::{BoxError, ErrorExt},
    extensions::{self, Extensions, ExtensionsRef},
    io::{BridgeIo, Io},
    telemetry::tracing,
};
use rama_net::{client::ConnectorTarget, tls::ServerName};
use rama_tls::{
    SecureTransport,
    client::{ClientHello, TlsClientConfig, TlsClientSni},
    server::InputWithClientHello,
};
#[cfg(feature = "http")]
use {
    crate::client::{AlpsCoupling, set_alpn_with_coupled_alps},
    rama_net::http::{FallbackHttpVersion, TargetHttpVersion},
    rama_net::tls::ApplicationProtocol,
};

use super::egress::{
    server_name as relay_server_name, tls_client_config as egress_tls_client_config,
};
use super::handshake::EgressConfig;
use crate::{
    TlsStream,
    client::TlsConnectorData,
    proxy::{TlsMitmRelay, TlsMitmRelayError, TlsMitmRelayErrorDirection},
};

/// Prefer a concrete target HTTP version only when the ingress side can use the
/// same protocol. The TLS relay is not an HTTP version adapter, so the
/// intercepted client's capabilities remain authoritative.
///
/// A peeked ingress ClientHello without ALPN does not reveal the application
/// protocol. In that case a preference is compatible only when it matches the
/// flow's configured [`FallbackHttpVersion`]. A preference is ignored when no
/// ClientHello was peeked or compatibility cannot be established.
///
/// When applicable, ALPN and ALPS are narrowed together by
/// [`set_alpn_with_coupled_alps`], which retains mirrored ALPS only for the
/// selected protocol.
#[cfg(feature = "http")]
fn apply_target_http_version(
    client_hello: Option<&ClientHello>,
    flow_extensions: &Extensions,
    config: &TlsClientConfig,
) {
    let Some(target_version) = flow_extensions.get_ref::<TargetHttpVersion>() else {
        return;
    };

    let Some(client_hello) = client_hello else {
        tracing::debug!(
            ?target_version,
            "ignoring preferred target HTTP version without a peeked ingress ClientHello"
        );
        return;
    };

    let target_alpn = match ApplicationProtocol::try_from(target_version.0) {
        Ok(protocol) => protocol,
        Err(error) => {
            tracing::debug!(
                ?target_version,
                %error,
                "ignoring target HTTP version without a corresponding TLS ALPN protocol"
            );
            return;
        }
    };
    let ingress_alpn = client_hello.ext_alpn();
    let fallback_version = flow_extensions.get_ref::<FallbackHttpVersion>();
    let compatible = match ingress_alpn {
        Some(protocols) => protocols.contains(&target_alpn),
        None => fallback_version.is_some_and(|fallback| fallback.0 == target_version.0),
    };
    if !compatible {
        tracing::debug!(
            ?target_version,
            ?ingress_alpn,
            ?fallback_version,
            "ignoring target HTTP version without compatible ingress protocol evidence"
        );
        return;
    }

    // Compatibility above proves that narrowing the offer does not invent a
    // capability which was absent from the intercepted ClientHello.
    if set_alpn_with_coupled_alps(config.as_extensions(), target_alpn) == AlpsCoupling::Suppressed {
        tracing::debug!(
            ?target_version,
            "suppressing mirrored ALPS unsupported for preferred ALPN protocol"
        );
    }
}

fn connector_target(input: &impl ExtensionsRef) -> Option<rama_net::address::HostWithPort> {
    input
        .extensions()
        .get_ref::<ConnectorTarget>()
        .map(|target| target.as_authority().into_owned())
}

fn config_sni(config: &TlsClientConfig) -> Option<ServerName> {
    let server_name = config.as_extensions().get_ref::<ServerName>()?;
    let policy = config
        .as_extensions()
        .get_ref::<TlsClientSni>()
        .copied()
        .unwrap_or_default();
    // The name as it is sent, which can lack the identity's trailing dot.
    policy.wire_name(server_name)?.parse().ok()
}

#[derive(Debug, Clone, ExtensionsRef)]
/// A utility that can be used by MITM services such as transparent proxies,
/// in order to relay (and MITM a TLS connection between a client and server,
/// as part of a deep protocol inspection protocol (DPI) flow.
///
/// Normal transparent-proxy stacks wrap this service in
/// [`rama_tls::server::PeekTlsClientHelloService`], which invokes the
/// [`InputWithClientHello`] implementation. The plain [`BridgeIo`] service
/// implementation remains available for direct callers that do not install a
/// ClientHello peeker; that fallback cannot mirror ClientHello-only details.
pub struct TlsMitmRelayService<Issuer, Inner> {
    relay: TlsMitmRelay<Issuer>,
    inner: Inner,
}

struct PreparedEgress {
    connector_data: TlsConnectorData,
    connector_target: Option<rama_net::address::HostWithPort>,
    effective_sni: Option<ServerName>,
}

impl<Issuer, Inner> TlsMitmRelayService<Issuer, Inner> {
    #[inline(always)]
    #[must_use]
    /// Create a new [`TlsMitmRelayService`] which is ready to serve,
    /// bridged Io streams. It's a [`Service`] (layer) implementation
    /// on top of [`TlsMitmRelay`].
    pub fn new(relay: TlsMitmRelay<Issuer>, inner: Inner) -> Self {
        Self { relay, inner }
    }

    async fn prepare_egress(
        &self,
        flow_extensions: &Extensions,
        client_hello: Option<&ClientHello>,
    ) -> Result<PreparedEgress, TlsMitmRelayError> {
        let maybe_sni = client_hello.and_then(ClientHello::ext_server_name);
        let connector_target = connector_target(flow_extensions);
        let server_auth = self.relay.egress_server_auth_ref();
        let server_name = relay_server_name(maybe_sni, connector_target.as_ref(), server_auth)
            .map_err(|error| {
                TlsMitmRelayError::config(
                    error.context("tls mitm relay: resolve egress server name"),
                )
                .maybe_with_connector_target(connector_target.clone())
            })?;
        let keylog = self.relay.keylog_intent_ref().clone();

        let config = egress_tls_client_config(
            client_hello,
            server_name.clone(),
            keylog.clone(),
            server_auth,
        );
        #[cfg(feature = "http")]
        apply_target_http_version(client_hello, flow_extensions, &config);
        let effective_sni = config_sni(&config);
        let config_error = |error: BoxError| {
            TlsMitmRelayError::config(error.context("tls mitm relay: build egress connector data"))
                .maybe_with_connector_target(connector_target.clone())
                .maybe_with_sni(effective_sni.clone())
        };
        let verification = self
            .relay
            .egress_server_trust
            .server_verification_async(config.as_extensions())
            .await
            .map_err(config_error)?;

        let connector_data = match TlsConnectorData::from_client_config(
            &config,
            verification.as_ref(),
            &self.relay.egress_server_trust,
        ) {
            Ok(data) => Ok(data),
            Err(error) if client_hello.is_some() => {
                tracing::warn!(
                    ?maybe_sni,
                    %error,
                    "tls mitm relay: build TlsConnectorData from ClientHello failed; falling back without mirrored fingerprint"
                );
                // Keep identity, relay policy, and per-flow preferences; only
                // discard fingerprint pieces which BoringSSL could not model.
                let mut fallback =
                    egress_tls_client_config(None, server_name, keylog, server_auth);
                // Dropping unsupported wire details must not enable ECH for a
                // mirrored client which did not offer it.
                if let Some(hello) = client_hello {
                    fallback.set_encrypted_client_hello(hello.has_encrypted_client_hello());
                    fallback.set_sni_policy(config.as_extensions().get_ref::<TlsClientSni>().copied().unwrap_or_default());
                }
                #[cfg(feature = "http")]
                apply_target_http_version(client_hello, flow_extensions, &fallback);
                TlsConnectorData::from_client_config(
                    &fallback,
                    verification.as_ref(),
                    &self.relay.egress_server_trust,
                )
            }
            Err(error) => Err(error),
        }
        .map_err(config_error)?;

        Ok(PreparedEgress {
            connector_data,
            connector_target,
            effective_sni,
        })
    }

    async fn serve_bridge<Ingress, Egress>(
        &self,
        input: BridgeIo<Ingress, Egress>,
        client_hello: Option<&ClientHello>,
    ) -> Result<(), TlsMitmRelayError>
    where
        Issuer: super::issuer::BoringMitmCertIssuer<Error: Into<BoxError>>,
        Inner: Service<BridgeIo<TlsStream<Ingress>, TlsStream<Egress>>, Error: Into<BoxError>>,
        Ingress: Io + Unpin + extensions::ExtensionsRef,
        Egress: Io + Unpin + extensions::ExtensionsRef,
    {
        if let Some(client_hello) = client_hello {
            input
                .ingress
                .extensions()
                .insert(SecureTransport::with_client_hello(client_hello.clone()));
        }
        let PreparedEgress {
            connector_data,
            connector_target,
            effective_sni,
        } = self
            .prepare_egress(input.extensions(), client_hello)
            .await?;

        let tls_input = self
            .relay
            .handshake_with_config(input, EgressConfig::Relay(connector_data))
            .await
            .map_err(|err| {
                let err = err.maybe_with_connector_target(connector_target);
                // A handshake error carries the name its own side used.
                match err.direction() {
                    _ if err.sni().is_some() => err,
                    Some(TlsMitmRelayErrorDirection::Ingress) => err.maybe_with_sni(
                        client_hello.and_then(ClientHello::ext_server_name).cloned(),
                    ),
                    Some(TlsMitmRelayErrorDirection::Egress) => err,
                    None => err.maybe_with_sni(effective_sni),
                }
            })?;

        self.inner
            .serve(tls_input)
            .await
            .map(drop)
            .map_err(TlsMitmRelayError::tls_serve)
    }
}

impl<Issuer, Inner, Ingress, Egress> Service<BridgeIo<Ingress, Egress>>
    for TlsMitmRelayService<Issuer, Inner>
where
    Issuer: super::issuer::BoringMitmCertIssuer<Error: Into<BoxError>>,
    Inner: Service<BridgeIo<TlsStream<Ingress>, TlsStream<Egress>>, Error: Into<BoxError>>,
    Ingress: Io + Unpin + extensions::ExtensionsRef,
    Egress: Io + Unpin + extensions::ExtensionsRef,
{
    type Output = ();
    type Error = TlsMitmRelayError;

    async fn serve(&self, input: BridgeIo<Ingress, Egress>) -> Result<Self::Output, Self::Error> {
        // No-CH path: egress cannot mirror a fingerprint. A configured
        // authentication policy can still use the connector target for its
        // identity; legacy verification-disabled mode preserves no SNI.
        tracing::warn!(
            "tls mitm relay: BridgeIo (no ClientHello) impl invoked; \
             egress will ship boring defaults without a mirrored fingerprint"
        );

        self.serve_bridge(input, None).await
    }
}

impl<Issuer, Inner, Ingress, Egress> Service<InputWithClientHello<BridgeIo<Ingress, Egress>>>
    for TlsMitmRelayService<Issuer, Inner>
where
    Issuer: super::issuer::BoringMitmCertIssuer<Error: Into<BoxError>>,
    Inner: Service<BridgeIo<TlsStream<Ingress>, TlsStream<Egress>>, Error: Into<BoxError>>,
    Ingress: Io + Unpin + extensions::ExtensionsRef,
    Egress: Io + Unpin + extensions::ExtensionsRef,
{
    type Output = ();
    type Error = TlsMitmRelayError;

    async fn serve(
        &self,
        InputWithClientHello {
            input,
            client_hello,
        }: InputWithClientHello<BridgeIo<Ingress, Egress>>,
    ) -> Result<Self::Output, Self::Error> {
        self.serve_bridge(input, Some(&client_hello)).await
    }
}

#[cfg(test)]
mod tests {
    use std::{
        assert_matches,
        net::{IpAddr, Ipv6Addr},
        sync::Arc,
    };

    use parking_lot::Mutex;
    use rama_boring::{
        ssl::{
            NameType, Ssl, SslConnector, SslContentType, SslMethod, SslRef, SslVerifyMode,
            SslVersion,
        },
        x509::store::X509StoreBuilder,
    };
    use rama_boring_tokio::SslStreamBuilder;
    use rama_core::{Layer, ServiceInput, io::Bridge, service::service_fn};
    use rama_crypto::{
        cert::{
            CertificateAuthorityData, CertificateIdentity, LeafCertRequest,
            boring::generate_certificate_authority_x509, generate_server_auth,
        },
        pki_types::CertificateDer,
    };
    use rama_net::{
        address::{Domain, Host, HostWithPort},
        stream::service::EchoService,
        tls::{ApplicationProtocol, TlsAlpn},
    };
    use rama_tls::{
        CipherSuite, KeyLogIntent, ProtocolVersion, TlsKeyLog,
        client::{
            ClientHelloExtension, DistrustedServerKeys, DynTlsServerCertChainPolicy,
            ServerTrustSource, ServerVerifyMode, TlsServerAuthentication, TlsServerCertPins,
            TlsServerTrust, TlsServerVerify,
        },
        fingerprint::Ja4S,
        server::{
            GeneratedServerAuthConfig, SelfSignedCaConfig, ServerAuthData, ServerHello,
            TlsServerConfig, peek_client_hello_from_input,
        },
    };
    use rama_utils::octets::kib;
    use tokio::io::duplex;
    #[cfg(feature = "compression")]
    use {
        crate::certificate_compression::test_util::CountingBrotli,
        crate::server::BoringServerConfigExt as _,
        rama_tls::CertificateCompressionAlgorithm,
        std::sync::atomic::{AtomicUsize, Ordering},
    };
    #[cfg(feature = "http")]
    use {
        crate::client::BoringAlps,
        rama_net::http::{TargetHttpVersion, Version},
    };

    use super::*;
    use crate::{
        client::{
            BoringCipherSuites, BoringClientConfigExt as _, BoringServerVerifyCertStore,
            tls_connect,
        },
        proxy::mitm::{
            HandshakeRelayClassification, TlsMitmEgressServerAuth, TlsMitmRelayErrorDirection,
            TlsMitmRelayErrorKind,
        },
        server::{TlsAcceptorData, TlsAcceptorLayer},
        tests::keylog::RecordingKeyLog,
    };

    fn hello_with_sni(sni: &Domain) -> ClientHello {
        ClientHello::new(
            ProtocolVersion::TLSv1_3,
            Vec::new(),
            Vec::new(),
            vec![ClientHelloExtension::ServerName(Some(sni.clone().into()))],
        )
    }

    #[derive(Clone, Copy)]
    struct CaptureHello;

    impl<S: Io + Unpin + ExtensionsRef> Service<TlsStream<S>> for CaptureHello {
        type Output = ClientHello;

        type Error = BoxError;

        async fn serve(&self, stream: TlsStream<S>) -> Result<Self::Output, Self::Error> {
            Ok(stream
                .extensions()
                .get_ref::<SecureTransport>()
                .and_then(SecureTransport::client_hello)
                .cloned()
                .unwrap())
        }
    }

    // Regression (boring extensions refactor): `new_from_client_hello`
    // strips the SNI and the relay's `tls_connect` path can't re-derive it
    // from a transport authority, so the egress config MUST carry the peeked
    // SNI or the upstream gets an SNI-less hello (wrong cert / handshake
    // failure). Pin that the egress connector data keeps the ingress SNI.
    #[test]
    fn egress_config_carries_ingress_sni() {
        let sni = Domain::example();
        let hello = hello_with_sni(&sni);

        let config = egress_tls_client_config(
            Some(&hello),
            Some(sni.clone().into()),
            KeyLogIntent::Disabled,
            None,
        );
        let data = TlsConnectorData::try_from(&config).expect("build egress connector data");
        assert_eq!(data.server_name, Some(sni.into()));
        assert_eq!(data.server_verify_mode, ServerVerifyMode::Disable);

        // Guard the contract the re-attach compensates for: the config taken
        // straight from the hello carries no SNI on its own.
        let stripped = TlsClientConfig::new_from_client_hello(&hello);
        let stripped_data =
            TlsConnectorData::try_from(&stripped).expect("build stripped connector data");
        assert_eq!(stripped_data.server_name, None);
    }

    #[test]
    fn configured_server_auth_enables_normal_verification() {
        let policy = TlsMitmEgressServerAuth::new()
            .with_server_verify(ServerVerifyMode::Auto)
            .with_webpki_roots();
        let config = egress_tls_client_config(
            None,
            Some(ServerName::from(Domain::example())),
            KeyLogIntent::Disabled,
            Some(&policy),
        );

        let data = TlsConnectorData::try_from(&config).expect("build verified connector data");
        assert_eq!(data.server_verify_mode, ServerVerifyMode::Auto);
        assert_matches!(
            config.as_extensions().get_ref::<TlsServerVerify>(),
            Some(TlsServerVerify(ServerVerifyMode::Auto)),
        );
        let trust = config
            .as_extensions()
            .get_ref::<TlsServerTrust>()
            .expect("WebPKI trust policy");
        assert_eq!(trust.source(), &ServerTrustSource::WebPki);
    }

    #[test]
    fn configured_server_auth_supports_custom_and_additive_roots() {
        let custom = CertificateDer::from(vec![1, 2, 3]);
        let additional = CertificateDer::from(vec![4, 5, 6]);
        let policy = TlsMitmEgressServerAuth::new()
            .try_with_server_trust_anchors([custom.clone()])
            .unwrap()
            .try_with_extra_server_trust_anchors([additional.clone()])
            .unwrap();
        let config = egress_tls_client_config(None, None, KeyLogIntent::Disabled, Some(&policy));

        let trust = config
            .as_extensions()
            .get_ref::<TlsServerTrust>()
            .expect("custom trust policy");
        let ServerTrustSource::Custom(anchors) = trust.source() else {
            panic!("expected custom roots");
        };
        assert_eq!(anchors.certificates(), &[custom]);
        assert_eq!(
            trust
                .additional_anchors()
                .expect("additional roots")
                .certificates(),
            &[additional]
        );
    }

    #[test]
    fn configured_server_auth_defaults_to_disabled_verification() {
        let policy = TlsMitmEgressServerAuth::new();
        let config = egress_tls_client_config(
            None,
            Some(ServerName::from(Domain::example())),
            KeyLogIntent::Disabled,
            Some(&policy),
        );

        let data = TlsConnectorData::try_from(&config).expect("build insecure connector data");
        assert_eq!(data.server_verify_mode, ServerVerifyMode::Disable);
        assert_matches!(
            config.as_extensions().get_ref::<TlsServerVerify>(),
            Some(TlsServerVerify(ServerVerifyMode::Disable)),
        );
    }

    async fn connect_to_private_ca_with_server_name<F>(
        server_name: ServerName,
        make_policy: F,
    ) -> bool
    where
        F: FnOnce(CertificateDer<'static>) -> Option<TlsMitmEgressServerAuth>,
    {
        let (cert_chain, private_key) = generate_server_auth(GeneratedServerAuthConfig::default())
            .expect("generate private upstream identity");
        let trust_anchor = cert_chain.last().expect("certificate chain").clone();
        let server =
            TlsAcceptorLayer::new(TlsServerConfig::new().with_single_cert(ServerAuthData {
                cert_chain,
                private_key,
                ocsp: None,
            }))
            .into_layer(EchoService::new());

        let policy = make_policy(trust_anchor);
        let config = egress_tls_client_config(
            None,
            Some(server_name),
            KeyLogIntent::Disabled,
            policy.as_ref(),
        );
        let connector_data =
            TlsConnectorData::try_from(&config).expect("build egress connector data");
        let (client_io, server_io) = tokio::io::duplex(usize::MAX);
        let server_handle =
            tokio::spawn(async move { server.serve(ServiceInput::new(server_io)).await });
        let connected = match tls_connect(ServiceInput::new(client_io), Some(connector_data)).await
        {
            Ok(stream) => {
                drop(stream);
                true
            }
            Err(_) => false,
        };
        drop(server_handle.await);
        connected
    }

    async fn connect_to_private_ca_with_policy<F>(make_policy: F) -> bool
    where
        F: FnOnce(CertificateDer<'static>) -> Option<TlsMitmEgressServerAuth>,
    {
        connect_to_private_ca_with_server_name(
            ServerName::from(Domain::tld_localhost()),
            make_policy,
        )
        .await
    }

    #[tokio::test]
    async fn egress_policy_controls_live_certificate_verification() {
        assert!(
            connect_to_private_ca_with_policy(|_| None).await,
            "legacy no-policy mode accepts an untrusted upstream"
        );
        assert!(
            connect_to_private_ca_with_policy(|_| Some(TlsMitmEgressServerAuth::new())).await,
            "default server-auth policy accepts an untrusted upstream"
        );
        assert!(
            !connect_to_private_ca_with_policy(|_| {
                Some(
                    TlsMitmEgressServerAuth::new()
                        .with_server_verify(ServerVerifyMode::Auto)
                        .with_webpki_roots(),
                )
            })
            .await,
            "WebPKI policy rejects an untrusted upstream"
        );
        assert!(
            connect_to_private_ca_with_policy(|anchor| {
                Some(
                    TlsMitmEgressServerAuth::new()
                        .with_server_verify(ServerVerifyMode::Auto)
                        .try_with_server_trust_anchors([anchor])
                        .unwrap(),
                )
            })
            .await,
            "custom trust anchors accept their upstream"
        );
        assert!(
            connect_to_private_ca_with_policy(|anchor| {
                Some(
                    TlsMitmEgressServerAuth::new()
                        .with_server_verify(ServerVerifyMode::Auto)
                        .with_webpki_roots()
                        .try_with_extra_server_trust_anchors([anchor])
                        .unwrap(),
                )
            })
            .await,
            "additive trust anchors accept their upstream"
        );
        assert!(
            connect_to_private_ca_with_policy(|_| {
                Some(TlsMitmEgressServerAuth::new().with_server_verify(ServerVerifyMode::Disable))
            })
            .await,
            "explicitly disabled verification accepts an untrusted upstream"
        );
        assert!(
            !connect_to_private_ca_with_policy(|_| {
                Some(TlsMitmEgressServerAuth::new().with_platform_verifier())
            })
            .await,
            "platform verifier rejects an untrusted upstream"
        );
        assert!(
            connect_to_private_ca_with_policy(|anchor| {
                Some(
                    TlsMitmEgressServerAuth::new()
                        .with_platform_verifier()
                        .try_with_extra_server_trust_anchors([anchor])
                        .unwrap(),
                )
            })
            .await,
            "platform verifier accepts an upstream under an additional anchor"
        );
        assert!(
            !connect_to_private_ca_with_policy(|anchor| {
                Some(
                    TlsMitmEgressServerAuth::new().with_server_cert_chain_policy(
                        DynTlsServerCertChainPolicy::new(
                            DistrustedServerKeys::new()
                                .try_with_key_of(&anchor)
                                .unwrap(),
                        ),
                    ),
                )
            })
            .await,
            "a distrusted key is rejected while verification stays disabled"
        );
    }

    #[tokio::test]
    async fn relay_publishes_the_authenticated_egress_identity_without_sni() {
        use rama_tls::client::{TlsClientSni, TlsServerAuthentication};

        for mode in [ServerVerifyMode::Auto, ServerVerifyMode::Disable] {
            let (cert_chain, private_key) =
                generate_server_auth(GeneratedServerAuthConfig::default())
                    .expect("generate private upstream identity");
            let trust_anchor = cert_chain.last().unwrap().clone();
            let origin = TlsAcceptorLayer::new(
                TlsServerConfig::new()
                    .with_single_cert(ServerAuthData::new(cert_chain, private_key)),
            )
            .into_layer(EchoService::new());
            let relay =
                TlsMitmRelay::try_new_with_self_signed_issuer(&SelfSignedCaConfig::default())
                    .unwrap()
                    .with_keylog_intent(KeyLogIntent::Disabled);
            let name = ServerName::from(Domain::tld_localhost());
            let client_tls = TlsClientConfig::new()
                .with_server_name(name.clone())
                .with_server_verify(ServerVerifyMode::Disable);
            let egress_tls = client_tls
                .clone()
                .with_server_verify(mode)
                .with_sni_policy(TlsClientSni::Disabled)
                .try_with_server_trust_anchors([trust_anchor])
                .unwrap();
            let (client_io, ingress_io) = tokio::io::duplex(usize::MAX);
            let (egress_io, origin_io) = tokio::io::duplex(usize::MAX);
            let serving =
                tokio::spawn(async move { origin.serve(ServiceInput::new(origin_io)).await });
            let egress_data = TlsConnectorData::try_from(&egress_tls).unwrap();
            let ingress_data = TlsConnectorData::try_from(&client_tls).unwrap();
            let (bridge, client) = tokio::join!(
                relay.handshake_with_config(
                    Bridge::io(ServiceInput::new(ingress_io), ServiceInput::new(egress_io)),
                    EgressConfig::Relay(egress_data)
                ),
                tls_connect(ServiceInput::new(client_io), Some(ingress_data)),
            );
            let bridge = bridge.unwrap();
            assert_eq!(
                bridge
                    .egress
                    .extensions()
                    .self_get_ref::<TlsServerAuthentication>(),
                Some(&TlsServerAuthentication(
                    (mode == ServerVerifyMode::Auto).then_some(name)
                )),
            );
            drop(bridge);
            drop(client.unwrap());
            drop(serving.await);
        }
    }

    #[tokio::test]
    async fn chain_policy_rejection_is_an_egress_trust_failure() {
        let (cert_chain, private_key) = generate_server_auth(GeneratedServerAuthConfig::default())
            .expect("generate private upstream identity");
        let leaf = cert_chain[0].clone();
        let upstream =
            TlsAcceptorLayer::new(TlsServerConfig::new().with_single_cert(ServerAuthData {
                cert_chain,
                private_key,
                ocsp: None,
            }))
            .into_layer(EchoService::new());

        let relay = TlsMitmRelay::try_new_with_self_signed_issuer(&SelfSignedCaConfig::default())
            .expect("build MITM relay")
            .with_keylog_intent(KeyLogIntent::Disabled)
            .with_egress_server_auth(
                TlsMitmEgressServerAuth::new().with_server_cert_chain_policy(
                    DynTlsServerCertChainPolicy::new(
                        DistrustedServerKeys::new().try_with_key_of(&leaf).unwrap(),
                    ),
                ),
            );

        let (client_io, relay_ingress_io) = tokio::io::duplex(usize::MAX);
        let (relay_egress_io, upstream_io) = tokio::io::duplex(usize::MAX);
        let upstream_handle =
            tokio::spawn(async move { upstream.serve(ServiceInput::new(upstream_io)).await });
        let ingress_connector_data = TlsConnectorData::try_from(
            &TlsClientConfig::new()
                .with_server_name(Domain::tld_localhost())
                .with_server_verify(ServerVerifyMode::Disable)
                .with_keylog(KeyLogIntent::Disabled),
        )
        .expect("build ingress TLS client config");

        let (relay_result, ingress_result) = tokio::join!(
            relay.handshake(
                Bridge::io(
                    ServiceInput::new(relay_ingress_io),
                    ServiceInput::new(relay_egress_io),
                ),
                None,
            ),
            tls_connect(ServiceInput::new(client_io), Some(ingress_connector_data)),
        );

        let Err(err) = relay_result else {
            panic!("relay rejects the distrusted upstream");
        };
        assert_eq!(
            err.kind(),
            TlsMitmRelayErrorKind::Handshake {
                direction: TlsMitmRelayErrorDirection::Egress,
                classification: HandshakeRelayClassification::CertTrust,
            },
            "{err}"
        );
        assert!(
            ingress_result.is_err(),
            "the client never gets a re-signed certificate"
        );
        drop(upstream_handle.await);
    }

    #[tokio::test]
    async fn direct_handshake_derives_the_relay_server_auth_policy() {
        let (cert_chain, private_key) = generate_server_auth(GeneratedServerAuthConfig::default())
            .expect("generate private upstream identity");
        let trust_anchor = cert_chain.last().expect("certificate chain").clone();
        let upstream =
            TlsAcceptorLayer::new(TlsServerConfig::new().with_single_cert(ServerAuthData {
                cert_chain,
                private_key,
                ocsp: None,
            }))
            .into_layer(EchoService::new());

        let relay = TlsMitmRelay::try_new_with_self_signed_issuer(&SelfSignedCaConfig::default())
            .expect("build MITM relay")
            .with_keylog_intent(KeyLogIntent::Disabled)
            .with_egress_server_auth(
                TlsMitmEgressServerAuth::new()
                    .with_server_verify(ServerVerifyMode::Auto)
                    .try_with_server_trust_anchors([trust_anchor])
                    .expect("configure private upstream trust"),
            );

        let (client_io, relay_ingress_io) = tokio::io::duplex(usize::MAX);
        let (relay_egress_io, upstream_io) = tokio::io::duplex(usize::MAX);
        let upstream_handle =
            tokio::spawn(async move { upstream.serve(ServiceInput::new(upstream_io)).await });

        let relay_ingress = ServiceInput::new(relay_ingress_io);
        relay_ingress
            .extensions()
            .insert(ConnectorTarget::Authority(HostWithPort::new(
                Domain::tld_localhost().into_host(),
                443,
            )));
        let ingress_connector_data = TlsConnectorData::try_from(
            &TlsClientConfig::new()
                .with_server_verify(ServerVerifyMode::Disable)
                .with_keylog(KeyLogIntent::Disabled),
        )
        .expect("build ingress TLS client config");

        let (relay_result, ingress_result) = tokio::join!(
            relay.handshake(
                Bridge::io(relay_ingress, ServiceInput::new(relay_egress_io),),
                None,
            ),
            tls_connect(ServiceInput::new(client_io), Some(ingress_connector_data)),
        );

        let bridged = relay_result
            .expect("direct relay handshake applies its trusted egress authentication policy");
        assert_eq!(
            bridged
                .egress
                .extensions()
                .get_ref::<TlsServerAuthentication>()
                .unwrap()
                .0,
            Some(ServerName::from(Domain::tld_localhost()))
        );
        let ingress_tls = ingress_result.expect("ingress TLS handshake succeeds");
        drop(bridged);
        drop(ingress_tls);
        drop(upstream_handle.await);
    }

    #[tokio::test]
    async fn caller_supplied_chain_only_verification_does_not_authenticate_the_wrong_name() {
        let auth = ServerAuthData::new_generated(GeneratedServerAuthConfig::default()).unwrap();
        let trust_anchor = auth.cert_chain.last().unwrap().clone();
        let upstream = TlsAcceptorLayer::new(TlsServerConfig::new().with_single_cert(auth))
            .into_layer(EchoService::new());
        let mut data = TlsConnectorData::try_from(
            &TlsClientConfig::new()
                .with_server_name(Domain::from_static("wrong.example"))
                .with_server_verify(ServerVerifyMode::Auto)
                .with_keylog(KeyLogIntent::Disabled)
                .try_with_server_trust_anchors([trust_anchor])
                .unwrap(),
        )
        .unwrap();
        data.config.set_verify_hostname(false);
        assert!(data.config.verify_mode().contains(SslVerifyMode::PEER));

        let relay = TlsMitmRelay::try_new_with_self_signed_issuer(&SelfSignedCaConfig::default())
            .unwrap()
            .with_keylog_intent(KeyLogIntent::Disabled);
        let (client_io, relay_ingress) = duplex(kib(64));
        let (relay_egress, upstream_io) = duplex(kib(64));
        let upstream_handle =
            tokio::spawn(async move { upstream.serve(ServiceInput::new(upstream_io)).await });
        let ingress_config = TlsConnectorData::try_from(
            &TlsClientConfig::new()
                .with_server_verify(ServerVerifyMode::Disable)
                .with_keylog(KeyLogIntent::Disabled),
        )
        .unwrap();

        let (bridged, ingress) = tokio::join!(
            relay.handshake(
                Bridge::io(
                    ServiceInput::new(relay_ingress),
                    ServiceInput::new(relay_egress)
                ),
                Some(data),
            ),
            tls_connect(ServiceInput::new(client_io), Some(ingress_config)),
        );
        let bridged = bridged.unwrap();
        bridged.egress.ssl_ref().verify_result().unwrap();
        assert_eq!(
            bridged
                .egress
                .extensions()
                .get_ref::<TlsServerAuthentication>()
                .unwrap()
                .0,
            None
        );
        drop((bridged, ingress.unwrap()));
        drop(upstream_handle.await);
    }

    /// Both legs of a bridged flow lease the relay's sink; cached ingress acceptors are
    /// no user once their flows are gone, and lease again when reused.
    #[tokio::test]
    async fn relayed_flows_lease_the_relay_keylog_sink() {
        let (cert_chain, private_key) = generate_server_auth(GeneratedServerAuthConfig::default())
            .expect("generate private upstream identity");
        let trust_anchor = cert_chain.last().expect("certificate chain").clone();
        let upstream =
            TlsAcceptorLayer::new(TlsServerConfig::new().with_single_cert(ServerAuthData {
                cert_chain,
                private_key,
                ocsp: None,
            }))
            .into_layer(EchoService::new());
        let sink = Arc::new(RecordingKeyLog::default());
        let relay = TlsMitmRelay::try_new_with_self_signed_issuer(&SelfSignedCaConfig::default())
            .expect("build MITM relay")
            .with_keylog_intent(KeyLogIntent::Custom(sink.clone()))
            .with_egress_server_auth(
                TlsMitmEgressServerAuth::new()
                    .with_server_verify(ServerVerifyMode::Auto)
                    .try_with_server_trust_anchors([trust_anchor])
                    .expect("configure private upstream trust"),
            );

        for flow in 0..2 {
            let (client_io, relay_ingress_io) = tokio::io::duplex(usize::MAX);
            let (relay_egress_io, upstream_io) = tokio::io::duplex(usize::MAX);
            let upstream = upstream.clone();
            let upstream_handle =
                tokio::spawn(async move { upstream.serve(ServiceInput::new(upstream_io)).await });
            let relay_ingress = ServiceInput::new(relay_ingress_io);
            relay_ingress
                .extensions()
                .insert(ConnectorTarget::Authority(HostWithPort::new(
                    Domain::tld_localhost().into_host(),
                    443,
                )));
            let client = TlsConnectorData::try_from(
                &TlsClientConfig::new()
                    .with_server_verify(ServerVerifyMode::Disable)
                    .with_keylog(KeyLogIntent::Disabled),
            )
            .expect("build client TLS config");
            let before = sink.lines();
            let (relay_result, client_result) = tokio::join!(
                relay.handshake(
                    Bridge::io(relay_ingress, ServiceInput::new(relay_egress_io)),
                    None,
                ),
                tls_connect(ServiceInput::new(client_io), Some(client)),
            );
            let bridged = relay_result.expect("relay handshake");
            assert!(sink.lines() > before, "flow {flow}: both legs log");
            assert_eq!(sink.users(), 2, "flow {flow}: ingress and egress sessions");
            drop(bridged);
            drop(client_result);
            drop(upstream_handle.await);
            assert_eq!(sink.users(), 0, "flow {flow}: gone with its sessions");
        }
        assert_eq!(sink.acquires(), sink.releases());
        assert_eq!(sink.idle_lines(), 0, "every line arrived while in use");
    }

    /// Relay a client that targets `target` to an upstream whose leaf names
    /// `identities`, and report whether the client verified the minted certificate.
    async fn relay_to_ip_target(target: IpAddr, identities: Vec<CertificateIdentity>) -> bool {
        let upstream_ca =
            CertificateAuthorityData::generate(SelfSignedCaConfig::default()).unwrap();
        let upstream_auth = ServerAuthData::new_issued_by(
            &upstream_ca,
            LeafCertRequest {
                config: Default::default(),
                identities,
            },
        )
        .unwrap();
        let upstream =
            TlsAcceptorLayer::new(TlsServerConfig::new().with_single_cert(upstream_auth))
                .into_layer(EchoService::new());
        let (ca_cert, ca_key) =
            generate_certificate_authority_x509(&SelfSignedCaConfig::default()).unwrap();
        let mitm_anchor = CertificateDer::from(ca_cert.to_der().unwrap());
        let relay =
            TlsMitmRelay::new_in_memory(ca_cert, ca_key).with_keylog_intent(KeyLogIntent::Disabled);

        let (client_io, relay_ingress_io) = duplex(usize::MAX);
        let (relay_egress_io, upstream_io) = duplex(usize::MAX);
        let upstream_handle =
            tokio::spawn(async move { upstream.serve(ServiceInput::new(upstream_io)).await });
        let relay_ingress = ServiceInput::new(relay_ingress_io);
        relay_ingress
            .extensions()
            .insert(ConnectorTarget::Authority(HostWithPort::new(
                Host::Address(target),
                443,
            )));
        // The client verifies the minted certificate against the address it dialled.
        let client = TlsConnectorData::try_from(
            &TlsClientConfig::new()
                .with_server_name(target)
                .try_with_server_trust_anchors([mitm_anchor])
                .unwrap()
                .with_keylog(KeyLogIntent::Disabled),
        )
        .unwrap();
        let (_relay, client) = tokio::join!(
            relay.handshake(
                Bridge::io(relay_ingress, ServiceInput::new(relay_egress_io)),
                None,
            ),
            tls_connect(ServiceInput::new(client_io), Some(client)),
        );
        let verified = client.is_ok();
        drop(client);
        upstream_handle.abort();
        verified
    }

    #[tokio::test]
    async fn relayed_ip_targets_verify_against_mirrored_address_names() {
        let v4 = IpAddr::from([127, 0, 0, 1]);
        let v6 = IpAddr::from(Ipv6Addr::LOCALHOST);
        for target in [v4, v6] {
            assert!(
                relay_to_ip_target(target, vec![CertificateIdentity::Ip(target)]).await,
                "{target}"
            );
        }
        // An upstream without the address keeps the minted certificate without it.
        assert!(
            !relay_to_ip_target(v4, vec![CertificateIdentity::Dns(Domain::tld_localhost())]).await
        );
        assert!(!relay_to_ip_target(v6, vec![CertificateIdentity::Ip(v4)]).await);
    }

    #[tokio::test]
    async fn relay_names_the_origin_with_or_without_the_root_dot_as_the_client_did() {
        let target = Domain::from_static("localhost.").into_host();
        for (policy, relayed) in [
            (TlsClientSni::Auto, "localhost"),
            (TlsClientSni::Verbatim, "localhost."),
        ] {
            let upstream_ca =
                CertificateAuthorityData::generate(SelfSignedCaConfig::default()).unwrap();
            let auth = ServerAuthData::new_issued_by(
                &upstream_ca,
                LeafCertRequest {
                    identities: vec![CertificateIdentity::Dns(Domain::tld_localhost())],
                    ..Default::default()
                },
            )
            .unwrap();
            let upstream = TlsAcceptorLayer::new(TlsServerConfig::new().with_server_auth(auth))
                .with_store_client_hello(true)
                .into_layer(CaptureHello);
            let (ca_cert, ca_key) =
                generate_certificate_authority_x509(&SelfSignedCaConfig::default()).unwrap();
            let anchor = CertificateDer::from(ca_cert.to_der().unwrap());
            let relay = TlsMitmRelay::new_in_memory(ca_cert, ca_key).with_egress_server_auth(
                TlsMitmEgressServerAuth::new()
                    .with_server_verify(ServerVerifyMode::Auto)
                    .try_with_server_trust_anchors([upstream_ca.certificate_chain()[0].clone()])
                    .unwrap(),
            );
            let service = TlsMitmRelayService::new(
                relay,
                service_fn(|_input| async { Ok::<_, BoxError>(()) }),
            );
            let (client_io, ingress_io) = duplex(64 * 1024);
            let (egress_io, upstream_io) = duplex(64 * 1024);
            let upstream =
                tokio::spawn(async move { upstream.serve(ServiceInput::new(upstream_io)).await });
            let client = TlsConnectorData::try_from(
                &TlsClientConfig::new()
                    .with_server_name(ServerName::try_from(target.clone()).unwrap())
                    .with_sni_policy(policy)
                    .try_with_server_trust_anchors([anchor])
                    .unwrap(),
            )
            .unwrap();
            let relaying = async {
                let (ingress, hello) = peek_client_hello_from_input(ServiceInput::new(ingress_io))
                    .await
                    .unwrap();
                ingress
                    .extensions()
                    .insert(ConnectorTarget::Authority(HostWithPort::new(
                        target.clone(),
                        443,
                    )));
                service
                    .serve(InputWithClientHello {
                        input: Bridge::io(ingress, ServiceInput::new(egress_io)),
                        client_hello: hello.unwrap(),
                    })
                    .await
                    .unwrap();
            };
            let (_, connected) = tokio::join!(
                relaying,
                tls_connect(ServiceInput::new(client_io), Some(client))
            );
            connected.unwrap();
            let hello = upstream.await.unwrap().unwrap();
            assert_eq!(
                hello.ext_server_domain().map(Domain::as_str),
                Some(relayed),
                "{policy:?}"
            );
        }
    }

    #[tokio::test]
    async fn relay_mirrors_ip_literal_sni_and_its_absence() {
        for target in [
            Host::Address(IpAddr::from([127, 0, 0, 1])),
            Host::Address(IpAddr::from(Ipv6Addr::LOCALHOST)),
            Domain::tld_localhost().into_host(),
        ] {
            for policy in [TlsClientSni::IncludeIp, TlsClientSni::Disabled] {
                let upstream_ca =
                    CertificateAuthorityData::generate(SelfSignedCaConfig::default()).unwrap();
                let auth = ServerAuthData::new_issued_by(
                    &upstream_ca,
                    LeafCertRequest {
                        identities: vec![CertificateIdentity::try_from(&target).unwrap()],
                        ..Default::default()
                    },
                )
                .unwrap();
                let upstream = TlsAcceptorLayer::new(TlsServerConfig::new().with_server_auth(auth))
                    .with_store_client_hello(true)
                    .into_layer(CaptureHello);
                let (ca_cert, ca_key) =
                    generate_certificate_authority_x509(&SelfSignedCaConfig::default()).unwrap();
                let anchor = CertificateDer::from(ca_cert.to_der().unwrap());
                let relay = TlsMitmRelay::new_in_memory(ca_cert, ca_key).with_egress_server_auth(
                    TlsMitmEgressServerAuth::new()
                        .with_server_verify(ServerVerifyMode::Auto)
                        .try_with_server_trust_anchors([upstream_ca.certificate_chain()[0].clone()])
                        .unwrap(),
                );
                let service = TlsMitmRelayService::new(
                    relay,
                    service_fn(|_input| async { Ok::<_, BoxError>(()) }),
                );
                let (client_io, ingress_io) = duplex(64 * 1024);
                let (egress_io, upstream_io) = duplex(64 * 1024);
                let upstream =
                    tokio::spawn(
                        async move { upstream.serve(ServiceInput::new(upstream_io)).await },
                    );
                let client = TlsConnectorData::try_from(
                    &TlsClientConfig::new()
                        .with_server_name(ServerName::try_from(target.clone()).unwrap())
                        .with_sni_policy(policy)
                        .try_with_server_trust_anchors([anchor])
                        .unwrap(),
                )
                .unwrap();
                let relaying = async {
                    let (ingress, hello) =
                        peek_client_hello_from_input(ServiceInput::new(ingress_io))
                            .await
                            .unwrap();
                    ingress
                        .extensions()
                        .insert(ConnectorTarget::Authority(HostWithPort::new(
                            target.clone(),
                            443,
                        )));
                    service
                        .serve(InputWithClientHello {
                            input: Bridge::io(ingress, ServiceInput::new(egress_io)),
                            client_hello: hello.unwrap(),
                        })
                        .await
                        .unwrap();
                };
                let (_, connected) = tokio::join!(
                    relaying,
                    tls_connect(ServiceInput::new(client_io), Some(client))
                );
                connected.unwrap();
                let hello = upstream.await.unwrap().unwrap();
                if policy == TlsClientSni::Disabled {
                    assert!(
                        hello
                            .ext_server_name()
                            .and_then(|name| name.as_ip())
                            .is_none()
                    );
                    assert!(hello.ext_server_domain().is_none());
                } else {
                    match CertificateIdentity::try_from(&target).unwrap() {
                        CertificateIdentity::Ip(ip) => assert_eq!(
                            hello.ext_server_name().and_then(|name| name.as_ip()),
                            Some(ip)
                        ),
                        CertificateIdentity::Dns(name) => {
                            assert_eq!(hello.ext_server_domain(), Some(&name))
                        }
                    }
                }
            }
        }
    }

    /// A full client, relay and upstream handshake whose upstream leg is
    /// verified by the platform, trusting the upstream's private CA in addition.
    async fn relay_with_platform_verified_upstream(trust_upstream_ca: bool) -> bool {
        let (cert_chain, private_key) = generate_server_auth(GeneratedServerAuthConfig::default())
            .expect("generate private upstream identity");
        let trust_anchor = cert_chain.last().expect("certificate chain").clone();
        let upstream =
            TlsAcceptorLayer::new(TlsServerConfig::new().with_single_cert(ServerAuthData {
                cert_chain,
                private_key,
                ocsp: None,
            }))
            .into_layer(EchoService::new());

        let mut server_auth = TlsMitmEgressServerAuth::new().with_platform_verifier();
        if trust_upstream_ca {
            server_auth = server_auth
                .try_with_extra_server_trust_anchors([trust_anchor])
                .unwrap();
        }
        let relay = TlsMitmRelay::try_new_with_self_signed_issuer(&SelfSignedCaConfig::default())
            .expect("build MITM relay")
            .with_keylog_intent(KeyLogIntent::Disabled)
            .with_egress_server_auth(server_auth);

        let (client_io, relay_ingress_io) = tokio::io::duplex(usize::MAX);
        let (relay_egress_io, upstream_io) = tokio::io::duplex(usize::MAX);
        let upstream_handle =
            tokio::spawn(async move { upstream.serve(ServiceInput::new(upstream_io)).await });
        // A direct handshake peeks no ClientHello: the upstream is the target.
        let relay_ingress = ServiceInput::new(relay_ingress_io);
        relay_ingress
            .extensions()
            .insert(ConnectorTarget::Authority(HostWithPort::new(
                Domain::tld_localhost().into_host(),
                443,
            )));
        let ingress_connector_data = TlsConnectorData::try_from(
            &TlsClientConfig::new()
                .with_server_verify(ServerVerifyMode::Disable)
                .with_keylog(KeyLogIntent::Disabled),
        )
        .expect("build ingress TLS client config");

        let (relay_result, ingress_result) = tokio::join!(
            relay.handshake(
                Bridge::io(relay_ingress, ServiceInput::new(relay_egress_io)),
                None,
            ),
            tls_connect(ServiceInput::new(client_io), Some(ingress_connector_data)),
        );
        let relayed = relay_result.is_ok() && ingress_result.is_ok();
        drop((relay_result, ingress_result));
        drop(upstream_handle.await);
        relayed
    }

    #[tokio::test]
    async fn relay_verifies_the_upstream_with_the_platform() {
        assert!(
            relay_with_platform_verified_upstream(true).await,
            "an upstream under an additional anchor is relayed"
        );
        assert!(
            !relay_with_platform_verified_upstream(false).await,
            "an upstream the platform does not trust is refused"
        );
    }

    #[tokio::test]
    async fn trusted_upstream_still_checks_the_effective_dns_identity() {
        assert!(
            connect_to_private_ca_with_server_name(
                ServerName::from(Domain::tld_localhost()),
                |anchor| {
                    Some(
                        TlsMitmEgressServerAuth::new()
                            .with_server_verify(ServerVerifyMode::Auto)
                            .try_with_server_trust_anchors([anchor])
                            .unwrap(),
                    )
                }
            )
            .await,
            "trusted upstream accepts its certificate identity"
        );
        let mismatch_accepted = connect_to_private_ca_with_server_name(
            ServerName::from(Domain::from_static("wrong.example")),
            |anchor| {
                Some(
                    TlsMitmEgressServerAuth::new()
                        .with_server_verify(ServerVerifyMode::Auto)
                        .try_with_server_trust_anchors([anchor])
                        .unwrap(),
                )
            },
        )
        .await;
        assert!(
            !mismatch_accepted,
            "trusted upstream still rejects a hostname mismatch"
        );
    }

    #[tokio::test]
    async fn ingress_extensions_cannot_disable_verification_or_hide_fallback_identity() {
        let (cert_chain, private_key) = generate_server_auth(GeneratedServerAuthConfig::default())
            .expect("generate private upstream identity");
        let upstream =
            TlsAcceptorLayer::new(TlsServerConfig::new().with_single_cert(ServerAuthData {
                cert_chain,
                private_key,
                ocsp: None,
            }))
            .into_layer(EchoService::new());

        let relay = TlsMitmRelay::try_new_with_self_signed_issuer(&SelfSignedCaConfig::default())
            .expect("build MITM relay")
            .with_egress_server_auth(
                TlsMitmEgressServerAuth::new()
                    .with_server_verify(ServerVerifyMode::Auto)
                    .with_webpki_roots(),
            );
        let inner = service_fn(
            |_: BridgeIo<
                TlsStream<ServiceInput<tokio::io::DuplexStream>>,
                TlsStream<ServiceInput<tokio::io::DuplexStream>>,
            >| async { Ok::<(), BoxError>(()) },
        );
        let service = TlsMitmRelayService::new(relay, inner);

        let (_client_io, relay_ingress) = tokio::io::duplex(usize::MAX);
        let (relay_egress, upstream_io) = tokio::io::duplex(usize::MAX);
        let upstream_handle =
            tokio::spawn(async move { upstream.serve(ServiceInput::new(upstream_io)).await });

        let effective_sni = Domain::tld_localhost();
        let target = HostWithPort::new(effective_sni.clone().into(), 443);
        let ingress = ServiceInput::new(relay_ingress);
        ingress
            .extensions()
            .insert(ConnectorTarget::Authority(target.clone()));
        ingress
            .extensions()
            .insert(TlsServerVerify(ServerVerifyMode::Disable));
        ingress.extensions().insert(TlsAlpn::http_1());
        let error = service
            .serve(InputWithClientHello {
                input: Bridge::io(ingress, ServiceInput::new(relay_egress)),
                client_hello: ClientHello::new(
                    ProtocolVersion::TLSv1_3,
                    Vec::new(),
                    Vec::new(),
                    Vec::new(),
                ),
            })
            .await
            .expect_err("private upstream must fail WebPKI verification");

        assert_eq!(
            error.kind(),
            TlsMitmRelayErrorKind::Handshake {
                direction: TlsMitmRelayErrorDirection::Egress,
                classification: HandshakeRelayClassification::CertTrust,
            }
        );
        assert_eq!(error.connector_target(), Some(&target));
        assert!(error.sni().is_none());
        drop(upstream_handle.await);
    }

    #[test]
    fn no_policy_preserves_no_sni_for_a_domain_connector_target() {
        let target = HostWithPort::new(Host::from_static("target.example"), 443);
        let config = egress_tls_client_config(
            None,
            relay_server_name(None, Some(&target), None).unwrap(),
            KeyLogIntent::Disabled,
            None,
        );

        let data = TlsConnectorData::try_from(&config).expect("build no-policy connector data");
        assert_eq!(data.server_name, None);
    }

    #[test]
    fn default_disabled_policy_preserves_no_sni_for_a_domain_target() {
        let target = HostWithPort::new(Host::from_static("target.example"), 443);
        let policy = TlsMitmEgressServerAuth::new();
        let config = egress_tls_client_config(
            None,
            relay_server_name(None, Some(&target), Some(&policy)).unwrap(),
            KeyLogIntent::Disabled,
            Some(&policy),
        );

        let data = TlsConnectorData::try_from(&config).expect("build disabled connector data");
        assert_eq!(data.server_name, None);
    }

    #[test]
    fn verifying_server_auth_uses_connector_target_ip_as_identity() {
        let target = HostWithPort::new(Host::from(std::net::Ipv4Addr::LOCALHOST), 443);
        let policy = TlsMitmEgressServerAuth::new().with_server_verify(ServerVerifyMode::Auto);
        let config = egress_tls_client_config(
            None,
            relay_server_name(None, Some(&target), Some(&policy)).unwrap(),
            KeyLogIntent::Disabled,
            Some(&policy),
        );

        let data = TlsConnectorData::try_from(&config).expect("build fallback connector data");
        assert_eq!(data.server_name.map(Host::from), Some(target.host));
    }

    #[test]
    fn verifying_server_auth_refuses_a_connector_target_that_is_not_a_server_name() {
        let target = HostWithPort::new("[v1.foo]".parse::<Host>().unwrap(), 443);
        let policy = TlsMitmEgressServerAuth::new().with_server_verify(ServerVerifyMode::Auto);
        relay_server_name(None, Some(&target), Some(&policy)).unwrap_err();
        assert_eq!(relay_server_name(None, Some(&target), None).unwrap(), None);
    }

    #[test]
    fn pinning_policy_uses_connector_target_as_effective_identity() {
        let target = HostWithPort::new(Host::from_static("target.example"), 443);
        let policy = TlsMitmEgressServerAuth::new()
            .with_server_cert_pins(TlsServerCertPins::new(CertificateDer::from(vec![1, 2, 3])));
        let config = egress_tls_client_config(
            None,
            relay_server_name(None, Some(&target), Some(&policy)).unwrap(),
            KeyLogIntent::Disabled,
            Some(&policy),
        );

        let data = TlsConnectorData::try_from(&config).expect("build pinned connector data");
        assert_eq!(data.server_name.map(Host::from), Some(target.host));
    }

    #[tokio::test]
    async fn handshake_errors_report_the_name_of_the_failed_side() {
        let ingress_name = Domain::from_static("ingress.test");
        let egress_name = Domain::from_static("egress.test");
        for (reject_ingress, peek) in [(false, false), (false, true), (true, false), (true, true)] {
            let (cert_chain, private_key) =
                generate_server_auth(GeneratedServerAuthConfig::default()).unwrap();
            let upstream =
                TlsAcceptorLayer::new(TlsServerConfig::new().with_server_auth(ServerAuthData {
                    cert_chain,
                    private_key,
                    ocsp: None,
                }))
                .into_layer(EchoService::new());
            let policy = TlsMitmEgressServerAuth::new()
                .with_server_name(egress_name.clone())
                .with_server_verify(if reject_ingress {
                    ServerVerifyMode::Disable
                } else {
                    ServerVerifyMode::Auto
                })
                .with_webpki_roots();
            let relay =
                TlsMitmRelay::try_new_with_self_signed_issuer(&SelfSignedCaConfig::default())
                    .unwrap()
                    .with_egress_server_auth(policy);
            let service = TlsMitmRelayService::new(
                relay,
                service_fn(async |_: BridgeIo<_, _>| Ok::<_, BoxError>(())),
            );
            let (client_io, relay_ingress) = duplex(kib(16));
            let (relay_egress, upstream_io) = duplex(kib(16));
            let upstream =
                tokio::spawn(async move { upstream.serve(ServiceInput::new(upstream_io)).await });
            let client = TlsConnectorData::try_from(
                &TlsClientConfig::new()
                    .with_server_name(ingress_name.clone())
                    .with_webpki_roots(),
            )
            .unwrap();
            let input = Bridge::io(
                ServiceInput::new(relay_ingress),
                ServiceInput::new(relay_egress),
            );
            let relayed = async {
                if peek {
                    service
                        .serve(InputWithClientHello {
                            input,
                            client_hello: hello_with_sni(&ingress_name),
                        })
                        .await
                } else {
                    service.serve(input).await
                }
            };
            let (relayed, client) = tokio::join!(
                relayed,
                tls_connect(ServiceInput::new(client_io), Some(client))
            );
            client.unwrap_err();
            let error = relayed.unwrap_err();
            let (direction, name) = if reject_ingress {
                (TlsMitmRelayErrorDirection::Ingress, &ingress_name)
            } else {
                (TlsMitmRelayErrorDirection::Egress, &egress_name)
            };
            assert_eq!(
                error.kind(),
                TlsMitmRelayErrorKind::Handshake {
                    direction,
                    classification: HandshakeRelayClassification::CertTrust,
                }
            );
            assert_eq!(error.sni(), Some(&ServerName::from(name.clone())));
            drop(upstream.await.unwrap());
        }
    }

    #[test]
    fn configured_identity_overrides_ingress_sni() {
        let ingress_sni = Domain::from_static("ingress.example");
        let policy =
            TlsMitmEgressServerAuth::new().with_server_name(Domain::from_static("policy.example"));
        let config = egress_tls_client_config(
            Some(&hello_with_sni(&ingress_sni)),
            Some(ingress_sni.into()),
            KeyLogIntent::Disabled,
            Some(&policy),
        );

        let data = TlsConnectorData::try_from(&config).expect("build connector data");
        assert_eq!(
            data.server_name,
            Some(ServerName::from(Domain::from_static("policy.example")))
        );
    }

    #[test]
    fn server_auth_policy_preserves_mirrored_fingerprint_and_keylog() {
        let mirrored_cipher = CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256;
        let hello = ClientHello::new(
            ProtocolVersion::TLSv1_2,
            vec![mirrored_cipher],
            Vec::new(),
            vec![ClientHelloExtension::ApplicationLayerProtocolNegotiation(
                vec![ApplicationProtocol::HTTP_2, ApplicationProtocol::HTTP_11],
            )],
        );

        let policy = TlsMitmEgressServerAuth::new()
            .with_server_verify(ServerVerifyMode::Auto)
            .with_webpki_roots();
        let mirrored =
            egress_tls_client_config(Some(&hello), None, KeyLogIntent::Disabled, Some(&policy));
        assert_eq!(
            mirrored
                .as_extensions()
                .get_ref::<BoringCipherSuites>()
                .map(|suites| suites.0.as_slice()),
            Some([mirrored_cipher].as_slice())
        );
        assert_eq!(
            mirrored
                .as_extensions()
                .get_ref::<TlsAlpn>()
                .map(|alpn| alpn.0.as_slice()),
            Some([ApplicationProtocol::HTTP_2, ApplicationProtocol::HTTP_11].as_slice())
        );
        assert_matches!(
            mirrored.as_extensions().get_ref::<TlsKeyLog>(),
            Some(TlsKeyLog(KeyLogIntent::Disabled)),
        );
    }

    #[cfg(feature = "http")]
    #[test]
    fn target_resolution_ignores_unrelated_ingress_tls_extensions() {
        let hello = ClientHello::new(
            ProtocolVersion::TLSv1_3,
            Vec::new(),
            Vec::new(),
            vec![ClientHelloExtension::ApplicationLayerProtocolNegotiation(
                vec![ApplicationProtocol::HTTP_2],
            )],
        );
        let policy = TlsMitmEgressServerAuth::new().with_server_verify(ServerVerifyMode::Auto);
        let config = egress_tls_client_config(
            Some(&hello),
            Some(ServerName::from(Domain::example())),
            KeyLogIntent::Disabled,
            Some(&policy),
        );
        let flow = Extensions::new();
        flow.insert(TlsServerVerify(ServerVerifyMode::Disable));
        flow.insert(TlsAlpn::http_1());
        flow.insert(TargetHttpVersion(Version::HTTP_2));
        apply_target_http_version(Some(&hello), &flow, &config);

        let data = TlsConnectorData::try_from(&config).expect("build connector data");
        assert_eq!(data.server_verify_mode, ServerVerifyMode::Auto);
        assert_eq!(
            config
                .as_extensions()
                .get_ref::<TlsAlpn>()
                .map(|alpn| alpn.0.as_slice()),
            Some([ApplicationProtocol::HTTP_2].as_slice())
        );
    }

    #[test]
    fn server_auth_policy_carries_pins_and_boring_store() {
        let pins = TlsServerCertPins::new(CertificateDer::from(vec![1, 2, 3]));
        let store = Arc::new(X509StoreBuilder::new().unwrap().build());
        let policy = TlsMitmEgressServerAuth::new()
            .with_server_cert_pins(pins)
            .with_server_verify_cert_store(store);
        let config = egress_tls_client_config(
            None,
            Some(ServerName::from(Domain::example())),
            KeyLogIntent::Disabled,
            Some(&policy),
        );

        assert!(
            config
                .as_extensions()
                .get_ref::<TlsServerCertPins>()
                .is_some()
        );
        assert!(
            config
                .as_extensions()
                .get_ref::<BoringServerVerifyCertStore>()
                .is_some()
        );
    }

    #[cfg(feature = "http")]
    #[tokio::test]
    async fn target_http_version_keeps_alps_coupled_to_narrowed_alpn() {
        let hello = ClientHello::new(
            ProtocolVersion::TLSv1_3,
            Vec::new(),
            Vec::new(),
            vec![
                ClientHelloExtension::ApplicationLayerProtocolNegotiation(vec![
                    ApplicationProtocol::HTTP_2,
                    ApplicationProtocol::HTTP_11,
                ]),
                ClientHelloExtension::ApplicationSettings {
                    protocols: vec![ApplicationProtocol::HTTP_2],
                    new_codepoint: true,
                },
            ],
        );
        for (version, expected_alpn, expected_alps) in [
            (Version::HTTP_11, ApplicationProtocol::HTTP_11, Vec::new()),
            (
                Version::HTTP_2,
                ApplicationProtocol::HTTP_2,
                vec![ApplicationProtocol::HTTP_2],
            ),
        ] {
            let config = egress_tls_client_config(
                Some(&hello),
                Some(ServerName::from(Domain::example())),
                KeyLogIntent::Disabled,
                None,
            );
            let flow = Extensions::new();
            flow.insert(TargetHttpVersion(version));
            apply_target_http_version(Some(&hello), &flow, &config);

            assert_eq!(
                config
                    .as_extensions()
                    .get_ref::<TlsAlpn>()
                    .map(|alpn| alpn.0.as_slice()),
                Some([expected_alpn.clone()].as_slice())
            );
            assert_eq!(
                config
                    .as_extensions()
                    .get_ref::<BoringAlps>()
                    .map(|alps| (alps.protocols.as_slice(), alps.new_codepoint)),
                Some((expected_alps.as_slice(), true))
            );

            // Validate the effective BoringSSL ClientHello, not just Rama's
            // intermediate config. An empty override must suppress the ALPS
            // extension on the wire while retaining the narrowed ALPN offer.
            let connector_data = TlsConnectorData::try_from(&config)
                .expect("build connector data for narrowed ALPN/ALPS");
            let (client_io, server_io) = tokio::io::duplex(64 * 1024);
            let connect_handle = tokio::spawn(tls_connect(
                ServiceInput::new(client_io),
                Some(connector_data),
            ));
            let (peeked_io, emitted_hello) = tokio::time::timeout(
                std::time::Duration::from_secs(5),
                peek_client_hello_from_input(ServiceInput::new(server_io)),
            )
            .await
            .expect("peek generated egress ClientHello in time")
            .expect("peek generated egress ClientHello");
            drop(peeked_io);
            assert!(
                connect_handle
                    .await
                    .expect("join egress TLS client")
                    .is_err(),
                "TLS client must stop after the peer side is closed"
            );

            let emitted_hello = emitted_hello.expect("egress emitted a TLS ClientHello");
            assert_eq!(emitted_hello.ext_alpn(), Some([expected_alpn].as_slice()));
            assert_eq!(
                emitted_hello.ext_alps(),
                (!expected_alps.is_empty()).then_some(expected_alps.as_slice())
            );
        }
    }

    #[cfg(feature = "http")]
    #[test]
    fn incompatible_target_http_version_is_ignored() {
        let hello = ClientHello::new(
            ProtocolVersion::TLSv1_3,
            Vec::new(),
            Vec::new(),
            vec![ClientHelloExtension::ApplicationLayerProtocolNegotiation(
                vec![ApplicationProtocol::HTTP_11],
            )],
        );
        let flow = Extensions::new();
        flow.insert(TargetHttpVersion(Version::HTTP_2));
        let config = egress_tls_client_config(Some(&hello), None, KeyLogIntent::Disabled, None);

        apply_target_http_version(Some(&hello), &flow, &config);
        assert_eq!(
            config
                .as_extensions()
                .get_ref::<TlsAlpn>()
                .map(|alpn| alpn.0.as_slice()),
            Some([ApplicationProtocol::HTTP_11].as_slice())
        );
    }

    #[cfg(feature = "http")]
    #[test]
    fn target_without_a_peeked_client_hello_is_ignored() {
        let flow = Extensions::new();
        flow.insert(TargetHttpVersion(Version::HTTP_11));
        let config = egress_tls_client_config(None, None, KeyLogIntent::Disabled, None);

        apply_target_http_version(None, &flow, &config);
        assert!(config.as_extensions().get_ref::<TlsAlpn>().is_none());
    }

    #[cfg(feature = "http")]
    #[tokio::test]
    async fn service_allows_upstream_to_decline_preferred_http2_alpn() {
        let (cert_chain, private_key) = generate_server_auth(GeneratedServerAuthConfig::default())
            .expect("generate private upstream identity");
        let upstream =
            TlsAcceptorLayer::new(TlsServerConfig::new().with_single_cert(ServerAuthData {
                cert_chain,
                private_key,
                ocsp: None,
            }))
            .into_layer(EchoService::new());

        let relay = TlsMitmRelay::try_new_with_self_signed_issuer(&SelfSignedCaConfig::default())
            .expect("build MITM relay");
        let inner = service_fn(
            |input: BridgeIo<
                TlsStream<ServiceInput<tokio::io::DuplexStream>>,
                TlsStream<ServiceInput<tokio::io::DuplexStream>>,
            >| async move {
                assert!(
                    input
                        .ingress
                        .extensions()
                        .get_ref::<SecureTransport>()
                        .and_then(SecureTransport::client_hello)
                        .is_some(),
                    "the intercepted ClientHello remains attached to ingress"
                );
                let negotiated = input
                    .ingress
                    .extensions()
                    .get_ref::<rama_tls::client::NegotiatedTlsParameters>()
                    .expect("ingress carries its negotiated TLS parameters");
                assert_eq!(negotiated.protocol_version, ProtocolVersion::TLSv1_3);
                assert!(negotiated.application_layer_protocol.is_none());
                Ok::<(), BoxError>(())
            },
        );
        let service = TlsMitmRelayService::new(relay, inner);

        let (client_io, relay_ingress) = tokio::io::duplex(usize::MAX);
        let (relay_egress, upstream_io) = tokio::io::duplex(usize::MAX);
        let upstream_handle =
            tokio::spawn(async move { upstream.serve(ServiceInput::new(upstream_io)).await });
        let ingress = ServiceInput::new(relay_ingress);
        ingress
            .extensions()
            .insert(TargetHttpVersion(Version::HTTP_2));
        let client_hello = ClientHello::new(
            ProtocolVersion::TLSv1_3,
            Vec::new(),
            Vec::new(),
            vec![ClientHelloExtension::ApplicationLayerProtocolNegotiation(
                vec![ApplicationProtocol::HTTP_2],
            )],
        );

        let ingress_connector_data = TlsConnectorData::try_from(
            &TlsClientConfig::new()
                .with_server_verify(ServerVerifyMode::Disable)
                .with_alpn_http_2()
                .with_keylog(KeyLogIntent::Disabled),
        )
        .expect("build ingress TLS client config");
        let (service_result, ingress_result) = tokio::join!(
            service.serve(InputWithClientHello {
                input: Bridge::io(ingress, ServiceInput::new(relay_egress)),
                client_hello,
            }),
            tls_connect(ServiceInput::new(client_io), Some(ingress_connector_data),),
        );
        let ingress_tls =
            ingress_result.expect("ingress TLS succeeds when upstream declines preferred HTTP/2");
        assert!(ingress_tls.ssl_ref().selected_alpn_protocol().is_none());
        drop(ingress_tls);
        service_result.expect("relay accepts upstream ALPN decision");
        drop(upstream_handle.await);
    }

    #[cfg(feature = "http")]
    #[tokio::test]
    async fn service_reports_each_side_actual_alpn() {
        let (cert_chain, private_key) = generate_server_auth(GeneratedServerAuthConfig::default())
            .expect("generate private upstream identity");
        let upstream = TlsAcceptorLayer::new(
            TlsServerConfig::new()
                .with_single_cert(ServerAuthData {
                    cert_chain,
                    private_key,
                    ocsp: None,
                })
                .with_alpn_http_2(),
        )
        .into_layer(EchoService::new());

        let relay = TlsMitmRelay::try_new_with_self_signed_issuer(&SelfSignedCaConfig::default())
            .expect("build MITM relay");
        let inner = service_fn(
            |input: BridgeIo<
                TlsStream<ServiceInput<tokio::io::DuplexStream>>,
                TlsStream<ServiceInput<tokio::io::DuplexStream>>,
            >| async move {
                let ingress = input
                    .ingress
                    .extensions()
                    .get_ref::<rama_tls::client::NegotiatedTlsParameters>()
                    .expect("ingress negotiated parameters");
                let egress = input
                    .egress
                    .extensions()
                    .get_ref::<rama_tls::client::NegotiatedTlsParameters>()
                    .expect("egress negotiated parameters");
                assert!(ingress.application_layer_protocol.is_none());
                assert_eq!(
                    egress.application_layer_protocol,
                    Some(ApplicationProtocol::HTTP_2),
                );
                for algorithms in [ingress.algorithms, egress.algorithms] {
                    assert!(algorithms.cipher_suite.is_some(), "{algorithms:?}");
                    assert!(algorithms.key_exchange_group.is_some(), "{algorithms:?}");
                }
                // Only the upstream server signs; the intercepted client does not authenticate.
                assert!(egress.algorithms.peer_signature_scheme.is_some());
                assert!(ingress.algorithms.peer_signature_scheme.is_none());
                Ok::<(), BoxError>(())
            },
        );
        let service = TlsMitmRelayService::new(relay, inner);

        let (client_io, relay_ingress) = tokio::io::duplex(usize::MAX);
        let (relay_egress, upstream_io) = tokio::io::duplex(usize::MAX);
        let upstream_handle =
            tokio::spawn(async move { upstream.serve(ServiceInput::new(upstream_io)).await });
        let ingress = ServiceInput::new(relay_ingress);
        ingress
            .extensions()
            .insert(TargetHttpVersion(Version::HTTP_2));
        let client_hello = ClientHello::new(
            ProtocolVersion::TLSv1_3,
            Vec::new(),
            Vec::new(),
            vec![ClientHelloExtension::ApplicationLayerProtocolNegotiation(
                vec![ApplicationProtocol::HTTP_2],
            )],
        );

        let ingress_connector_data = TlsConnectorData::try_from(
            &TlsClientConfig::new()
                .with_server_verify(ServerVerifyMode::Disable)
                .with_keylog(KeyLogIntent::Disabled),
        )
        .expect("build ingress TLS client config");
        let (service_result, ingress_result) = tokio::join!(
            service.serve(InputWithClientHello {
                input: Bridge::io(ingress, ServiceInput::new(relay_egress)),
                client_hello,
            }),
            tls_connect(ServiceInput::new(client_io), Some(ingress_connector_data),),
        );
        let ingress_tls = ingress_result.expect("ingress TLS succeeds without ALPN");
        assert!(ingress_tls.ssl_ref().selected_alpn_protocol().is_none());
        drop(ingress_tls);
        service_result.expect("relay reports each TLS session independently");
        drop(upstream_handle.await);
    }

    /// Relay one flow for `client_hello`, with `client` connecting on ingress.
    async fn relay_flow<U>(
        client_hello: ClientHello,
        client: rama_boring::ssl::ConnectConfiguration,
        upstream: U,
    ) -> rama_boring_tokio::SslStream<tokio::io::DuplexStream>
    where
        U: FnOnce(tokio::io::DuplexStream) -> tokio::task::JoinHandle<()>,
    {
        let relay = TlsMitmRelay::try_new_with_self_signed_issuer(&SelfSignedCaConfig::default())
            .expect("build MITM relay");
        let service = TlsMitmRelayService::new(
            relay,
            service_fn(|_: BridgeIo<_, _>| async { Ok::<(), BoxError>(()) }),
        );
        let (client_io, relay_ingress) = tokio::io::duplex(usize::MAX);
        let (relay_egress, upstream_io) = tokio::io::duplex(usize::MAX);
        let upstream_handle = upstream(upstream_io);
        let (service_result, client_result) = tokio::join!(
            service.serve(InputWithClientHello {
                input: Bridge::io(
                    ServiceInput::new(relay_ingress),
                    ServiceInput::new(relay_egress)
                ),
                client_hello,
            }),
            rama_boring_tokio::connect(client, Some("localhost"), client_io),
        );
        let client = client_result.expect("ingress TLS");
        service_result.expect("relay");
        upstream_handle.await.expect("upstream assertions");
        client
    }

    /// Keeps the ServerHello `ssl` writes (`written`) or receives.
    fn keep_server_hello(ssl: &mut SslRef, written: bool) -> Arc<Mutex<Option<Vec<u8>>>> {
        let kept = Arc::new(Mutex::new(None));
        let slot = kept.clone();
        ssl.set_msg_callback(move |_, message| {
            if message.is_written() == written
                && message.content_type() == SslContentType::HANDSHAKE
                && message.bytes().first() == Some(&2)
            {
                *slot.lock() = Some(message.bytes().to_vec());
            }
        });
        kept
    }

    #[tokio::test]
    async fn the_client_gets_the_answer_the_upstream_gave() {
        // TLS 1.3 pins AES-256 and orders supported_versions before key_share (not native);
        // TLS 1.2 pins an AES-256 suite through the strict cipher list.
        for version in [SslVersion::TLS1_3, SslVersion::TLS1_2] {
            let (cert_chain, private_key) =
                generate_server_auth(GeneratedServerAuthConfig::default())
                    .expect("generate private upstream identity");
            let upstream = crate::server::TlsAcceptorData::try_from(
                &TlsServerConfig::new().with_single_cert(ServerAuthData {
                    cert_chain,
                    private_key,
                    ocsp: None,
                }),
            )
            .unwrap()
            .into_static_acceptor_builder()
            .unwrap()
            .build();

            let mut client = SslConnector::builder(SslMethod::tls_client()).unwrap();
            client.set_verify(SslVerifyMode::NONE);
            client.set_max_proto_version(Some(version)).unwrap();
            let mut client = client.build().configure().unwrap();
            let received = keep_server_hello(&mut client, false);
            let (hello_version, ciphers) = if version == SslVersion::TLS1_3 {
                (
                    ProtocolVersion::TLSv1_3,
                    vec![
                        CipherSuite::TLS13_AES_128_GCM_SHA256,
                        CipherSuite::TLS13_AES_256_GCM_SHA384,
                        CipherSuite::TLS13_CHACHA20_POLY1305_SHA256,
                    ],
                )
            } else {
                (
                    ProtocolVersion::TLSv1_2,
                    vec![
                        CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
                        CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
                        CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
                        CipherSuite::TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
                    ],
                )
            };
            let client_hello = ClientHello::new(hello_version, ciphers, Vec::new(), Vec::new());
            let sent = Arc::new(Mutex::new(None));
            let kept = sent.clone();
            let stream = relay_flow(client_hello, client, |io| {
                tokio::spawn(async move {
                    let mut ssl = rama_boring::ssl::Ssl::new(upstream.context()).unwrap();
                    ssl.set_max_proto_version(Some(version)).unwrap();
                    if version == SslVersion::TLS1_3 {
                        ssl.set_strict_tls13_server_ciphers(&[u16::from(
                            CipherSuite::TLS13_AES_256_GCM_SHA384,
                        )])
                        .unwrap();
                        ssl.set_server_extension_order(&[0x002b, 0x0033]).unwrap();
                    } else {
                        ssl.set_strict_cipher_list(
                            "ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384",
                        )
                        .unwrap();
                    }
                    *kept.lock() = Some(keep_server_hello(&mut ssl, true));
                    drop(
                        rama_boring_tokio::SslStreamBuilder::new(ssl, io)
                            .accept()
                            .await
                            .expect("upstream TLS"),
                    );
                })
            })
            .await;
            drop(stream);
            let sent = sent.lock().clone().unwrap().lock().clone().unwrap();
            let received = received.lock().clone().unwrap();
            let ja4s = |bytes: &[u8]| {
                Ja4S::compute_from_server_hello(&ServerHello::parse_handshake(bytes).unwrap())
                    .unwrap()
                    .to_human_string()
            };
            assert_eq!(ja4s(&received), ja4s(&sent), "{version:?}");
        }
    }

    #[tokio::test]
    async fn an_ip_literal_ingress_servername_is_relayed() {
        for literal in ["127.0.0.1", "::1"] {
            let (cert_chain, private_key) =
                generate_server_auth(GeneratedServerAuthConfig::default())
                    .expect("generate private upstream identity");
            let upstream = TlsAcceptorData::try_from(&TlsServerConfig::new().with_single_cert(
                ServerAuthData {
                    cert_chain,
                    private_key,
                    ocsp: None,
                },
            ))
            .unwrap()
            .into_static_acceptor_builder()
            .unwrap()
            .build();
            let mut client = SslConnector::builder(SslMethod::tls_client()).unwrap();
            client.set_verify(SslVerifyMode::NONE);
            let mut client = client.build().configure().unwrap();
            // Send the literal as SNI, as some clients do, instead of the connect name.
            client.set_use_server_name_indication(false);
            client.set_hostname(literal).unwrap();
            let client_hello = ClientHello::new(
                ProtocolVersion::TLSv1_3,
                vec![CipherSuite::TLS13_AES_128_GCM_SHA256],
                Vec::new(),
                Vec::new(),
            );
            let stream = relay_flow(client_hello, client, |io| {
                tokio::spawn(async move {
                    let ssl = Ssl::new(upstream.context()).unwrap();
                    drop(
                        SslStreamBuilder::new(ssl, io)
                            .accept()
                            .await
                            .expect("upstream TLS"),
                    );
                })
            })
            .await;
            assert_eq!(
                stream.ssl().servername(NameType::HOST_NAME),
                Some(literal),
                "{literal}"
            );
        }
    }

    /// Without a ClientHello the client's ciphers are unknown, so the ingress never pins the
    /// upstream's cipher: the client would fail when it did not offer that one.
    #[tokio::test]
    async fn an_unknown_client_is_not_held_to_the_upstream_cipher() {
        let (cert_chain, private_key) = generate_server_auth(GeneratedServerAuthConfig::default())
            .expect("generate private upstream identity");
        let upstream = crate::server::TlsAcceptorData::try_from(
            &TlsServerConfig::new().with_single_cert(ServerAuthData {
                cert_chain,
                private_key,
                ocsp: None,
            }),
        )
        .unwrap()
        .into_static_acceptor_builder()
        .unwrap()
        .build();
        let mut client = SslConnector::builder(SslMethod::tls_client()).unwrap();
        client.set_verify(SslVerifyMode::NONE);
        client
            .set_max_proto_version(Some(SslVersion::TLS1_3))
            .unwrap();
        let mut client = client.build().configure().unwrap();
        let offered = CipherSuite::TLS13_AES_128_GCM_SHA256;
        client.set_raw_cipher_list(&[u16::from(offered)]).unwrap();

        let relay = TlsMitmRelay::try_new_with_self_signed_issuer(&SelfSignedCaConfig::default())
            .expect("build MITM relay");
        let service = TlsMitmRelayService::new(
            relay,
            service_fn(|_: BridgeIo<_, _>| async { Ok::<(), BoxError>(()) }),
        );
        let (client_io, relay_ingress) = tokio::io::duplex(usize::MAX);
        let (relay_egress, upstream_io) = tokio::io::duplex(usize::MAX);
        let upstream_handle = tokio::spawn(async move {
            let mut ssl = rama_boring::ssl::Ssl::new(upstream.context()).unwrap();
            ssl.set_max_proto_version(Some(SslVersion::TLS1_3)).unwrap();
            ssl.set_strict_tls13_server_ciphers(&[u16::from(
                CipherSuite::TLS13_AES_256_GCM_SHA384,
            )])
            .unwrap();
            drop(
                rama_boring_tokio::SslStreamBuilder::new(ssl, upstream_io)
                    .accept()
                    .await
                    .expect("upstream TLS"),
            );
        });
        let (service_result, client_result) = tokio::join!(
            service.serve(Bridge::io(
                ServiceInput::new(relay_ingress),
                ServiceInput::new(relay_egress)
            )),
            rama_boring_tokio::connect(client, Some("localhost"), client_io),
        );
        let client = client_result.expect("the client keeps a cipher it offered");
        service_result.expect("relay");
        upstream_handle.await.expect("upstream");
        let negotiated = client.ssl().current_cipher().unwrap().protocol_id();
        assert_eq!(negotiated, u16::from(offered));
    }

    #[cfg(feature = "compression")]
    #[tokio::test]
    async fn ingress_compresses_the_certificate_exactly_as_the_upstream_did() {
        for upstream_compresses in [false, true] {
            let (cert_chain, private_key) =
                generate_server_auth(GeneratedServerAuthConfig::default())
                    .expect("generate private upstream identity");
            let mut config = TlsServerConfig::new().with_single_cert(ServerAuthData {
                cert_chain,
                private_key,
                ocsp: None,
            });
            if upstream_compresses {
                config.set_cert_compression(vec![CertificateCompressionAlgorithm::Brotli]);
            }
            let upstream = TlsAcceptorLayer::new(config).into_layer(EchoService::new());

            let decompressed = Arc::new(AtomicUsize::new(0));
            let mut client = SslConnector::builder(SslMethod::tls_client()).unwrap();
            client.set_verify(SslVerifyMode::NONE);
            client
                .add_certificate_compression_algorithm(CountingBrotli(decompressed.clone()))
                .unwrap();
            let client_hello = ClientHello::new(
                ProtocolVersion::TLSv1_3,
                Vec::new(),
                Vec::new(),
                vec![ClientHelloExtension::CertificateCompression(vec![
                    CertificateCompressionAlgorithm::Brotli,
                ])],
            );
            relay_flow(client_hello, client.build().configure().unwrap(), |io| {
                tokio::spawn(async move {
                    drop(upstream.serve(ServiceInput::new(io)).await);
                })
            })
            .await;
            assert_eq!(
                decompressed.load(Ordering::SeqCst),
                usize::from(upstream_compresses),
                "upstream compresses: {upstream_compresses}"
            );
        }
    }

    #[tokio::test]
    async fn ingress_relays_the_upstream_alps_settings() {
        const UPSTREAM_SETTINGS: &[u8] = b"upstream settings";
        for new_codepoint in [false, true] {
            let (cert_chain, private_key) =
                generate_server_auth(GeneratedServerAuthConfig::default())
                    .expect("generate private upstream identity");
            let upstream = crate::server::TlsAcceptorData::try_from(
                &TlsServerConfig::new()
                    .with_single_cert(ServerAuthData {
                        cert_chain,
                        private_key,
                        ocsp: None,
                    })
                    .with_alpn_http_2(),
            )
            .unwrap()
            .into_static_acceptor_builder()
            .unwrap()
            .build();

            let mut client = SslConnector::builder(SslMethod::tls_client()).unwrap();
            client.set_verify(SslVerifyMode::NONE);
            client.set_alpn_protos(b"\x02h2").unwrap();
            let mut client = client.build().configure().unwrap();
            client.set_alps_use_new_codepoint(new_codepoint);
            client
                .add_application_settings_value(b"h2", b"client settings")
                .unwrap();
            let client_hello = ClientHello::new(
                ProtocolVersion::TLSv1_3,
                Vec::new(),
                Vec::new(),
                vec![
                    ClientHelloExtension::ApplicationLayerProtocolNegotiation(vec![
                        ApplicationProtocol::HTTP_2,
                    ]),
                    ClientHelloExtension::ApplicationSettings {
                        protocols: vec![ApplicationProtocol::HTTP_2],
                        new_codepoint,
                    },
                ],
            );
            let stream = relay_flow(client_hello, client, |io| {
                tokio::spawn(async move {
                    let mut ssl = rama_boring::ssl::Ssl::new(upstream.context()).unwrap();
                    ssl.set_alps_use_new_codepoint(new_codepoint);
                    ssl.add_application_settings_value(b"h2", UPSTREAM_SETTINGS)
                        .unwrap();
                    let stream = rama_boring_tokio::SslStreamBuilder::new(ssl, io)
                        .accept()
                        .await
                        .expect("upstream TLS");
                    // The relay finishes egress before the client's settings exist.
                    assert_eq!(stream.ssl().peer_application_settings(), Some(&[][..]));
                })
            })
            .await;
            assert_eq!(
                stream.ssl().peer_application_settings(),
                Some(UPSTREAM_SETTINGS),
                "new codepoint: {new_codepoint}"
            );
        }
    }

    #[cfg(feature = "http")]
    #[test]
    fn no_alpn_client_hello_applies_only_matching_fallback() {
        let hello = ClientHello::new(ProtocolVersion::TLSv1_2, Vec::new(), Vec::new(), Vec::new());
        for (version, fallback, expected_alpn) in [
            (
                Version::HTTP_10,
                Some(Version::HTTP_10),
                Some(ApplicationProtocol::HTTP_10),
            ),
            (
                Version::HTTP_11,
                Some(Version::HTTP_11),
                Some(ApplicationProtocol::HTTP_11),
            ),
            (
                Version::HTTP_2,
                Some(Version::HTTP_2),
                Some(ApplicationProtocol::HTTP_2),
            ),
            (Version::HTTP_11, Some(Version::HTTP_10), None),
            (Version::HTTP_11, None, None),
        ] {
            let flow = Extensions::new();
            flow.insert(TargetHttpVersion(version));
            if let Some(fallback) = fallback {
                flow.insert(FallbackHttpVersion(fallback));
            }
            let config = egress_tls_client_config(Some(&hello), None, KeyLogIntent::Disabled, None);
            assert_eq!(
                {
                    apply_target_http_version(Some(&hello), &flow, &config);
                    config
                        .as_extensions()
                        .get_ref::<TlsAlpn>()
                        .and_then(|alpn| alpn.0.first().cloned())
                },
                expected_alpn
            );
        }
    }
}
