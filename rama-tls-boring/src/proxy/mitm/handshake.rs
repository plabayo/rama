use std::sync::Arc;

use rama_boring::{
    ssl::{
        AsyncSelectCertError, BoxCertificateFinish, CertificateSelection, NameType,
        SelectCertError, Ssl, SslCredential, SslRef, SslVersion,
    },
    x509::X509,
};
use rama_core::{
    Service,
    conversion::{RamaInto as _, RamaTryInto as _},
    error::{ArcError, BoxError, BoxErrorExt as _, ErrorContext as _, ErrorExt as _},
    extensions::{self, Extensions, ExtensionsRef as _},
    io::{Bridge, BridgeIo, Io},
    telemetry::tracing,
};
#[cfg(feature = "http")]
use rama_net::http::{TargetHttpVersion, Version};
use rama_net::{
    client::ConnectorTarget,
    extensions::StreamTransformed,
    tls::{ApplicationProtocol, ServerName, TargetEchConfig, TargetEchServiceBinding},
};
use rama_tls::{
    CertificateCompressionAlgorithm, SecureTransport,
    client::{EchRequirement, NegotiatedTlsParameters, TlsEncryptedClientHello, TlsServerVerify},
    keylog::KeyLogLease,
};
use tokio::sync::oneshot;

use super::{
    AcceptorKey, HandshakeRelayClassification, MintedAcceptor, TlsMitmRelay, TlsMitmRelayError,
    TlsMitmRelayErrorDirection, TlsMitmRelayErrorKind,
    client_auth::{
        TlsMitmCertificateRequest, TlsMitmClientAuthInput, TlsMitmClientAuthPolicy,
        TlsMitmClientIdentity,
    },
};
use crate::{
    TlsStream,
    client::{self, ServerAnswerRecorder, TlsConnectError},
    keylog_lease,
    type_conversion::peer_certificate_chain,
};

pub(super) enum EgressConfig {
    Direct,
    Relay(client::TlsConnectorData),
    Caller(client::TlsConnectorData),
}

struct Snapshot {
    cert: X509,
    version: Option<SslVersion>,
    params: Option<NegotiatedTlsParameters>,
    alpn: Option<ApplicationProtocol>,
    /// How the upstream compressed its certificate, mirrored on ingress.
    certificate_compression: Option<CertificateCompressionAlgorithm>,
    /// The upstream's ALPS settings, relayed to the client.
    application_settings: Option<Box<[u8]>>,
}

impl Snapshot {
    fn new(ssl: &SslRef, store_chain: bool) -> Result<Self, TlsMitmRelayError> {
        let cert = ssl.peer_certificate().ok_or_else(|| {
            TlsMitmRelayError::config(BoxError::from_static_str(
                "tls mitm relay: upstream has no certificate",
            ))
        })?;
        let version = ssl.version();
        let alpn = ssl.selected_alpn_protocol().map(ApplicationProtocol::from);
        let certificate_compression = ssl
            .peer_certificate_compression_algorithm()
            .and_then(|algorithm| algorithm.rama_try_into().ok());
        let application_settings = ssl.peer_application_settings().map(Box::from);
        let params = version
            .map(|version| {
                Ok::<_, TlsMitmRelayError>(NegotiatedTlsParameters {
                    protocol_version: version.rama_try_into().map_err(|version| {
                        TlsMitmRelayError::config(
                            BoxError::from_static_str(
                                "tls mitm relay: invalid upstream TLS version",
                            )
                            .context_field("protocol_version", version),
                        )
                    })?,
                    application_layer_protocol: alpn.clone(),
                    peer_certificate_chain: if store_chain {
                        peer_certificate_chain(ssl).map_err(TlsMitmRelayError::config)?
                    } else {
                        None
                    },
                    server_name: None,
                    resumed: Some(ssl.session_reused()),
                    algorithms: ssl.rama_into(),
                    server_hello: None,
                })
            })
            .transpose()?;
        Ok(Self {
            cert,
            version,
            params,
            alpn,
            certificate_compression,
            application_settings,
        })
    }
}

impl<Issuer> TlsMitmRelay<Issuer>
where
    Issuer: super::issuer::BoringMitmCertIssuer<Error: Into<BoxError>>,
{
    /// Establish both TLS legs. Explicit connector data supplies upstream TLS
    /// settings, but the relay's client-auth policy remains authoritative.
    /// With no policy, upstream client-certificate requests are rejected.
    /// Configured server verification and pins are preserved.
    /// Caller-supplied native verification settings are opaque to the relay,
    /// so they cannot attest an upstream name for HTTP authority checks.
    ///
    /// Ingress authentication disables ingress resumption. Preselected egress
    /// sessions are rejected, so authentication cannot be skipped or shared across flows.
    /// TLS 1.3 completion does not establish upstream acceptance of our certificate;
    /// later TLS alerts still propagate through the returned stream.
    /// Dropping this future drops in-flight policy futures and the supplied I/O.
    /// Callers retain ownership when supplying borrowed I/O. Detached work spawned
    /// by a policy remains that policy's responsibility.
    #[inline(always)]
    pub async fn handshake<Ingress, Egress>(
        &self,
        input: BridgeIo<Ingress, Egress>,
        connector_data: Option<client::TlsConnectorData>,
    ) -> Result<BridgeIo<TlsStream<Ingress>, TlsStream<Egress>>, TlsMitmRelayError>
    where
        Ingress: Io + Unpin + extensions::ExtensionsRef,
        Egress: Io + Unpin + extensions::ExtensionsRef,
    {
        let config = connector_data.map_or(EgressConfig::Direct, EgressConfig::Caller);
        self.handshake_with_config(input, config).await
    }

    pub(super) async fn handshake_with_config<Ingress, Egress>(
        &self,
        input: BridgeIo<Ingress, Egress>,
        config: EgressConfig,
    ) -> Result<BridgeIo<TlsStream<Ingress>, TlsStream<Egress>>, TlsMitmRelayError>
    where
        Ingress: Io + Unpin + extensions::ExtensionsRef,
        Egress: Io + Unpin + extensions::ExtensionsRef,
    {
        let handshake = self.handshake_inner(input, config);
        match self.handshake_timeout {
            Some(deadline) => tokio::time::timeout(deadline, handshake)
                .await
                .map_err(|error| {
                    TlsMitmRelayError::new(TlsMitmRelayErrorKind::Timeout, error, None, None)
                })?,
            None => handshake.await,
        }
    }

    async fn acceptor_for(
        &self,
        snapshot: &Snapshot,
        ingress_auth: bool,
    ) -> Result<MintedAcceptor, TlsMitmRelayError> {
        let mint = self.mint_acceptor(
            snapshot.cert.clone(),
            snapshot.version,
            snapshot.alpn.clone(),
            snapshot.certificate_compression,
            ingress_auth,
        );
        match &self.acceptors {
            Some(cache) => {
                let key = AcceptorKey {
                    upstream_signature: Arc::from(snapshot.cert.signature().as_slice()),
                    protocol_version: snapshot.params.as_ref().map(|p| p.protocol_version),
                    alpn: snapshot.alpn.clone(),
                    certificate_compression: snapshot.certificate_compression,
                    ingress_auth,
                };
                cache
                    .try_get_with(key, async {
                        mint.await
                            .map_err(|err| ArcError::from_box_error(err.into()))
                    })
                    .await
                    .map_err(|err: Arc<ArcError>| TlsMitmRelayError::config(ArcError::clone(&err)))
            }
            None => mint.await,
        }
    }

    async fn handshake_inner<Ingress, Egress>(
        &self,
        input: BridgeIo<Ingress, Egress>,
        config: EgressConfig,
    ) -> Result<BridgeIo<TlsStream<Ingress>, TlsStream<Egress>>, TlsMitmRelayError>
    where
        Ingress: Io + Unpin + extensions::ExtensionsRef,
        Egress: Io + Unpin + extensions::ExtensionsRef,
    {
        // Flow extensions are only cloned when a policy will receive them.
        let policy: Option<(TlsMitmClientAuthPolicy, Extensions)> = input
            .extensions()
            .get_ref::<TlsMitmClientAuthPolicy>()
            .cloned()
            .or_else(|| self.client_auth.clone())
            .map(|policy| (policy, input.extensions().clone()));
        let relay_configured = !matches!(&config, EgressConfig::Caller(_));
        let mut data = match config {
            EgressConfig::Relay(data) | EgressConfig::Caller(data) => data,
            EgressConfig::Direct => {
                let target = input
                    .extensions()
                    .get_ref::<ConnectorTarget>()
                    .map(ConnectorTarget::as_authority);
                let target = target.as_deref();
                let auth = self.egress_server_auth_ref();
                let config = super::egress::tls_client_config(
                    None,
                    super::egress::server_name(None, target, auth)
                        .context("tls mitm relay: resolve direct egress server name")
                        .map_err(TlsMitmRelayError::config)?,
                    self.keylog_intent.clone(),
                    auth,
                );
                let verification = self
                    .egress_server_trust
                    .server_verification_async(config.as_extensions())
                    .await
                    .context("tls mitm relay: acquire direct egress server verification")
                    .map_err(TlsMitmRelayError::config)?;
                client::TlsConnectorData::from_client_config(
                    &config,
                    verification.as_ref(),
                    &self.egress_server_trust,
                )
                .context("tls mitm relay: build direct egress connector data")
                .map_err(TlsMitmRelayError::config)?
            }
        };
        if data.ech_required
            || data.has_target_ech()
            || input.extensions().contains::<EchRequirement>()
            || input.extensions().contains::<TlsEncryptedClientHello>()
            || input.extensions().contains::<TargetEchConfig>()
            || input.extensions().contains::<TargetEchServiceBinding>()
        {
            // Bridge knowledge describes the upstream hop, while authentication stays
            // owned by the relay's resolved egress policy. A single stream cannot retry.
            let effective = input.extensions().fork();
            if !effective.contains::<TlsEncryptedClientHello>()
                && let Some(intent) = data.ech_intent
            {
                effective.insert(TlsEncryptedClientHello(intent));
            }
            effective.insert(TlsServerVerify(data.server_verify_mode));
            if !effective.contains::<EchRequirement>() && data.ech_required {
                effective.insert(EchRequirement::Required);
            }
            let (requirement, _) =
                EchRequirement::effective(&effective).map_err(TlsMitmRelayError::config)?;
            if let Some(target) = effective.get_ref::<ConnectorTarget>() {
                data.configure_target_ech(&effective, &target.as_authority())
                    .map_err(TlsMitmRelayError::config)?;
            } else if requirement == EchRequirement::Required || data.has_target_ech() {
                return Err(TlsMitmRelayError::config(BoxError::from_static_str(
                    "configured or required relay ECH needs an explicit upstream endpoint",
                )));
            }
            if let Some(intent) = effective.get_ref::<TlsEncryptedClientHello>() {
                data.config.set_enable_ech_grease(intent.0);
            }
        }

        if data.config.session().is_some() || data.resumes_sessions() {
            return Err(TlsMitmRelayError::config(BoxError::from_static_str(
                "tls mitm client auth: preselected egress sessions can bypass authentication",
            )));
        }
        // The relay's own native configuration enforces the name with BoringSSL.
        // A caller can disable that check or override the native verifier, but when
        // Rama installs the platform verifier it always checks the supplied name.
        let verifies_server_name = data.uses_platform_server_verification()
            || (relay_configured
                && data.server_verify_mode == rama_tls::client::ServerVerifyMode::Auto);
        let server_name = data.server_name.clone();
        let store_chain = data.store_server_certificate_chain;
        // The ingress answers its client as the origin answers the egress.
        let answer =
            ServerAnswerRecorder::of(&mut data.config).map_err(TlsMitmRelayError::config)?;
        let client_ciphers = input
            .ingress
            .extensions()
            .get_ref::<SecureTransport>()
            .and_then(SecureTransport::client_hello)
            .map(|hello| hello.cipher_suites().to_vec());
        let request_rx = if policy.is_some() {
            let (request_tx, request_rx) = oneshot::channel();
            let exchange = parking_lot::Mutex::new(Some(request_tx));
            data.config
                .set_async_certificate_callback(move |selection| {
                    let request = exchange.lock().take().ok_or(AsyncSelectCertError)?;
                    let (reply, credential) =
                        oneshot::channel::<Option<SslCredential>>();
                    let snapshot = Snapshot::new(selection.ssl(), store_chain).map_err(|error| {
                        tracing::debug!(%error, "cannot snapshot upstream certificate request");
                        AsyncSelectCertError
                    })?;
                    let hints = TlsMitmCertificateRequest::from_selection(selection);
                    request
                        .send((snapshot, hints, reply))
                        .map_err(|_error| AsyncSelectCertError)?;
                    Ok(Box::pin(async move {
                        let credential = credential.await.map_err(|_error| AsyncSelectCertError)?;
                        Ok(Box::new(
                            move |mut selection: CertificateSelection<'_>| {
                                let ssl = selection.ssl_mut();
                                ssl.clear_certificates();
                                if let Some(credential) = credential {
                                    ssl.add_credential(&credential)
                                        .map_err(|error| {
                                            tracing::debug!(%error, "cannot install relay client credential");
                                            AsyncSelectCertError
                                        })?;
                                }
                                Ok(())
                            },
                        ) as BoxCertificateFinish)
                    }))
                });
            Some(request_rx)
        } else {
            data.config
                .set_certificate_callback(|_| Err(SelectCertError::ERROR));
            None
        };
        let Bridge { ingress, egress } = input;
        let ingress = ingress.into_inner();
        let egress = egress.into_inner();
        let connect = async {
            client::tls_connect(egress, Some(data))
                .await
                .map_err(egress_error)
        };
        tokio::pin!(connect);
        let (snapshot, request, completed_egress) = if let Some(request_rx) = request_rx {
            tokio::select! {
                biased;
                // The callback can report a request and fail in the same poll.
                result = &mut connect => {
                    let stream = result?;
                    (Snapshot::new(stream.ssl_ref(), store_chain)?, None, Some(stream))
                }
                request = request_rx => {
                    let (snapshot, request, reply) = request.map_err(|_error| TlsMitmRelayError::config(
                        BoxError::from_static_str("tls mitm client auth: request channel closed"),
                    ))?;
                    (snapshot, Some((request, reply)), None)
                }
            }
        } else {
            let stream = (&mut connect).await?;
            (
                Snapshot::new(stream.ssl_ref(), store_chain)?,
                None,
                Some(stream),
            )
        };
        let (request, reply) = match request {
            Some((request, reply)) => (Some(request), Some(reply)),
            None => (None, None),
        };
        let plan = if let Some((policy, extensions)) = policy {
            Some(
                policy
                    .0
                    .serve(TlsMitmClientAuthInput {
                        request,
                        extensions,
                        server_name: server_name.clone(),
                        server_certificate: snapshot.cert.clone(),
                    })
                    .await
                    .map_err(TlsMitmRelayError::client_auth)?,
            )
        } else {
            None
        };
        let authenticates_ingress = plan.as_ref().is_some_and(|plan| plan.configure.is_some());
        let minted = self.acceptor_for(&snapshot, authenticates_ingress).await?;
        let mut ssl = Ssl::new(minted.acceptor.context()).map_err(TlsMitmRelayError::config)?;
        if let Some(sink) = minted.keylog {
            keylog_lease::bind(&mut ssl, KeyLogLease::new(sink))
                .map_err(TlsMitmRelayError::config)?;
        }
        ssl.set_shed_handshake_config(true);
        answer
            .mirror_for(client_ciphers.as_deref(), false)
            .apply(&mut ssl);
        if let (Some(protocol), Some(settings)) = (&snapshot.alpn, &snapshot.application_settings) {
            ssl.add_application_settings_value(protocol.as_bytes(), settings)
                .map_err(TlsMitmRelayError::config)?;
        }
        let ingress_handshake = async move {
            let mut plan = plan;
            if let Some(plan) = plan.as_mut() {
                plan.configure_ingress(&mut ssl)
                    .map_err(TlsMitmRelayError::client_auth)?;
            }
            let stream = rama_boring_tokio::SslStreamBuilder::new(ssl, ingress)
                .accept()
                .await
                .map_err(|error| {
                    let error = ingress_error(&error);
                    // A trust failure under client-auth policy must not teach
                    // transparent-proxy callers to bypass that policy.
                    if plan.is_some()
                        && matches!(
                            error.kind(),
                            TlsMitmRelayErrorKind::Handshake {
                                classification: HandshakeRelayClassification::CertTrust,
                                ..
                            }
                        )
                    {
                        TlsMitmRelayError::client_auth(error)
                    } else {
                        error
                    }
                })?;
            // Without a plan, ingress never requests a client certificate.
            let mut peer_chain = None;
            if let Some(plan) = plan {
                if authenticates_ingress && stream.ssl().session_reused() {
                    return Err(TlsMitmRelayError::config(BoxError::from_static_str(
                        "tls mitm client auth: resumed ingress session",
                    )));
                }
                peer_chain =
                    peer_certificate_chain(stream.ssl()).map_err(TlsMitmRelayError::config)?;
                let identity = TlsMitmClientIdentity::from_completed_handshake(stream.ssl())
                    .ok_or_else(|| {
                        TlsMitmRelayError::config(BoxError::from_static_str(
                            "tls mitm client auth: ingress handshake incomplete",
                        ))
                    })?;
                let credential = plan
                    .resolve
                    .serve(identity)
                    .await
                    .map_err(TlsMitmRelayError::client_auth)?;
                if let Some(reply) = reply {
                    reply.send(credential).map_err(|_error| {
                        TlsMitmRelayError::config(BoxError::from_static_str(
                            "tls mitm client auth: upstream handshake closed",
                        ))
                    })?;
                } else if credential.is_some() {
                    return Err(TlsMitmRelayError::client_auth(BoxError::from_static_str(
                        "tls mitm client auth: credential supplied without an upstream request",
                    )));
                }
            }
            Ok((stream, peer_chain))
        };
        let ((ingress, peer_chain), egress) = if let Some(egress) = completed_egress {
            (ingress_handshake.await?, egress)
        } else {
            tokio::try_join!(ingress_handshake, &mut connect)?
        };
        let ssl = ingress.ssl();
        let ingress_params = NegotiatedTlsParameters {
            protocol_version: ssl
                .version()
                .ok_or_else(|| {
                    TlsMitmRelayError::config(BoxError::from_static_str(
                        "tls mitm relay: ingress has no TLS version",
                    ))
                })?
                .rama_try_into()
                .map_err(|version| {
                    TlsMitmRelayError::config(
                        BoxError::from_static_str("tls mitm relay: invalid ingress TLS version")
                            .context_field("protocol_version", version),
                    )
                })?,
            application_layer_protocol: ssl.selected_alpn_protocol().map(ApplicationProtocol::from),
            peer_certificate_chain: peer_chain,
            server_name: ssl
                .servername(NameType::HOST_NAME)
                .map(|name| {
                    ServerName::parse(name).ok_or_else(|| {
                        TlsMitmRelayError::config(BoxError::from_static_str(
                            "tls mitm relay: ingress servername is no DNS name or IP literal",
                        ))
                    })
                })
                .transpose()?,
            resumed: Some(ssl.session_reused()),
            algorithms: ssl.rama_into(),
            server_hello: None,
        };
        if let Some(params) = snapshot.params {
            #[cfg(feature = "http")]
            if let Some(proto) = params.application_layer_protocol.as_ref()
                && let Ok(version) = Version::try_from(proto)
            {
                egress.extensions().insert(TargetHttpVersion(version));
            }
            egress.extensions().insert(params);
        }
        let authenticated_name =
            server_name.filter(|_| verifies_server_name && !egress.ssl_ref().session_reused());
        egress
            .extensions()
            .insert(rama_tls::client::TlsServerAuthentication(
                authenticated_name,
            ));
        let ingress = TlsStream::new(ingress);
        ingress.extensions().insert(ingress_params);
        for extensions in [ingress.extensions(), egress.extensions()] {
            extensions.insert(StreamTransformed {
                by: "rama-tls-boring::TlsMitmRelay",
            });
        }
        Ok(Bridge::io(ingress, egress))
    }
}

fn ingress_error<T>(error: &rama_boring_tokio::HandshakeError<T>) -> TlsMitmRelayError {
    let sni = error
        .ssl()
        .and_then(|ssl| ssl.servername(NameType::HOST_NAME))
        .and_then(ServerName::parse);
    let code = error.code();
    let error = if let Some(io) = error.as_io_error() {
        TlsMitmRelayError::handshake_io(
            TlsMitmRelayErrorDirection::Ingress,
            BoxError::from_static_str("tls mitm relay: ingress TLS I/O failed")
                .context_field("io_error", io.to_string())
                .context_debug_field("code", code),
        )
    } else if let Some(stack) = error.as_ssl_error_stack() {
        TlsMitmRelayError::handshake_ssl(TlsMitmRelayErrorDirection::Ingress, stack)
    } else {
        TlsMitmRelayError::handshake(
            TlsMitmRelayErrorDirection::Ingress,
            BoxError::from_static_str("tls mitm relay: ingress handshake failed")
                .context_debug_field("code", code),
            code,
        )
    };
    error.maybe_with_sni(sni)
}

fn egress_error<T>(error: client::TlsConnectError<T>) -> TlsMitmRelayError {
    match error {
        client::TlsConnectError::Builder(error) => TlsMitmRelayError::handshake(
            TlsMitmRelayErrorDirection::Egress,
            error.context("tls connect builder error"),
            None,
        ),
        TlsConnectError::Handshake {
            error,
            server_name,
            outgoing_sni,
        } => {
            let code = error.code();
            let error = if let Some(io) = error.as_io_error() {
                TlsMitmRelayError::handshake_io(
                    TlsMitmRelayErrorDirection::Egress,
                    BoxError::from_static_str("tls mitm relay: egress TLS I/O failed")
                        .context_field("io_error", io.to_string())
                        .context_debug_field("code", code)
                        .context_debug_field("server_identity", server_name),
                )
            } else if let Some(stack) = error.as_ssl_error_stack() {
                TlsMitmRelayError::handshake_ssl(TlsMitmRelayErrorDirection::Egress, stack)
            } else {
                TlsMitmRelayError::handshake(
                    TlsMitmRelayErrorDirection::Egress,
                    BoxError::from_static_str("tls mitm relay: egress handshake failed")
                        .context_debug_field("code", code)
                        .context_debug_field("server_identity", server_name),
                    code,
                )
            };
            error.maybe_with_sni(outgoing_sni)
        }
    }
}
