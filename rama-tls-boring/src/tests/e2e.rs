use std::{
    num::NonZeroU64,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
};

use rama_boring_tokio::{SslStreamBuilder, accept};
use rama_core::{
    Layer, Service as _, ServiceInput, error::BoxError, extensions::ExtensionsRef,
    service::service_fn, telemetry::tracing,
};
use rama_crypto::{
    cert::generate_server_auth, dep::x509_parser::parse_x509_certificate, pki_types::CertificateDer,
};
use rama_net::{
    address::{Domain, Host, HostWithPort},
    client::ConnectorTarget,
    stream::service::EchoService,
    tls::ServerName,
};
use rama_tls::{
    ProtocolVersion, SecureTransport, SignatureScheme, SupportedGroup,
    client::{
        ClientAuth, ClientAuthData, DistrustedServerKeys, DynTlsServerCertChainPolicy,
        ServerCertChain, ServerCertChainKind, ServerVerifyMode, TlsClientConfig,
        TlsServerCertChainPolicy, TlsServerCertPin, TlsServerCertPinSet, TlsServerCertPins,
        TlsServerTrust,
    },
    server::{
        CertificateAuthorityData, CertificateIdentity, CertificateIssuanceContext,
        CertificateKeyKind, ClientVerifyMode, DynamicCertIssuer, GeneratedServerAuthConfig,
        LeafCertConfig, LeafCertRequest, SelfSignedCaConfig, ServerAuthData, TlsServerConfig,
    },
};
use tokio::io::{AsyncReadExt, AsyncWriteExt as _};

use crate::{
    client::{BoringClientConfigExt as _, TlsConnectorData, tls_connect},
    server::{
        BoringServerConfigExt as _, CacheKind, ServerCertIssuerData, ServerCertIssuerKind,
        TlsAcceptorData, TlsAcceptorLayer,
    },
};

#[derive(Debug)]
struct ConnectionObservation {
    client_connected: bool,
    server: ServerObservation,
}

#[derive(Debug, PartialEq, Eq)]
enum ServerObservation {
    Failed,
    Connected { sni: Option<Domain> },
}

struct CountingCertIssuer {
    calls: Arc<AtomicUsize>,
    auth: ServerAuthData,
    normalized_identity: CertificateIdentity,
}

impl DynamicCertIssuer for CountingCertIssuer {
    async fn issue_cert(
        &self,
        _context: CertificateIssuanceContext,
    ) -> Result<ServerAuthData, BoxError> {
        self.calls.fetch_add(1, Ordering::Relaxed);
        Ok(self.auth.clone())
    }

    fn normalize_identity(&self, _identity: &CertificateIdentity) -> Option<CertificateIdentity> {
        Some(self.normalized_identity.clone())
    }
}

async fn observed_sni(
    stream: crate::TlsStream<ServiceInput<tokio::io::DuplexStream>>,
) -> Result<Option<Domain>, BoxError> {
    Ok(stream
        .extensions()
        .get_ref::<SecureTransport>()
        .and_then(SecureTransport::client_hello)
        .and_then(|hello| hello.ext_server_domain())
        .cloned())
}

async fn connect_to_server(
    generated_auth: GeneratedServerAuthConfig,
    server_name: Host,
) -> ConnectionObservation {
    let (cert_chain, private_key) =
        generate_server_auth(generated_auth).expect("generated server auth");
    let trust_anchor = cert_chain.last().expect("certificate chain").clone();
    let server = TlsAcceptorLayer::new(TlsServerConfig::new().with_single_cert(ServerAuthData {
        cert_chain,
        private_key,
        ocsp: None,
    }))
    .with_store_client_hello(true)
    .into_layer(service_fn(observed_sni));

    let client_config = TlsConnectorData::try_from(
        &TlsClientConfig::new()
            .with_server_name(ServerName::try_from(server_name).unwrap())
            .try_with_server_trust_anchors([trust_anchor])
            .unwrap(),
    )
    .unwrap();

    let (stream_client, stream_server) = tokio::io::duplex(usize::MAX);
    let (server_result, client_result) = tokio::join!(
        server.serve(ServiceInput::new(stream_server)),
        tls_connect(ServiceInput::new(stream_client), Some(client_config)),
    );
    ConnectionObservation {
        client_connected: client_result.is_ok(),
        server: match server_result {
            Ok(sni) => ServerObservation::Connected { sni },
            Err(_) => ServerObservation::Failed,
        },
    }
}

async fn connect_to_ip_server(server_name: Host) -> ConnectionObservation {
    connect_to_server(
        GeneratedServerAuthConfig::GeneratedCa {
            ca: SelfSignedCaConfig::default(),
            leaf: LeafCertRequest {
                identities: vec![
                    CertificateIdentity::Ip(std::net::Ipv4Addr::LOCALHOST.into()),
                    CertificateIdentity::Ip(std::net::Ipv6Addr::LOCALHOST.into()),
                ],
                ..Default::default()
            },
        },
        server_name,
    )
    .await
}

async fn connect_to_pinned_server(
    matching_pin: bool,
    server_verify_mode: ServerVerifyMode,
    server_name: Host,
) -> bool {
    connect_to_pinned_server_with_pins(server_verify_mode, server_name, move |cert_chain| {
        if matching_pin {
            TlsServerCertPins::new(
                TlsServerCertPinSet::try_new([
                    CertificateDer::from(vec![9, 9, 9]),
                    cert_chain[0].clone(),
                ])
                .unwrap(),
            )
        } else {
            TlsServerCertPins::new(CertificateDer::from(vec![1, 2, 3]))
        }
    })
    .await
}

async fn connect_to_pinned_server_with_pins<F>(
    server_verify_mode: ServerVerifyMode,
    server_name: Host,
    make_pins: F,
) -> bool
where
    F: FnOnce(&[CertificateDer<'static>]) -> TlsServerCertPins,
{
    let (cert_chain, private_key) =
        generate_server_auth(GeneratedServerAuthConfig::default()).expect("generated server auth");
    let trust_anchor = cert_chain[1].clone();
    let pins = make_pins(&cert_chain);
    let server = TlsAcceptorLayer::new(TlsServerConfig::new().with_single_cert(ServerAuthData {
        cert_chain,
        private_key,
        ocsp: None,
    }))
    .into_layer(EchoService::new());

    let client_config = TlsConnectorData::try_from(
        &TlsClientConfig::new()
            .with_server_name(ServerName::try_from(server_name).unwrap())
            .with_server_cert_pins(pins)
            .with_server_verify(server_verify_mode)
            .try_with_server_trust_anchors([trust_anchor])
            .unwrap(),
    )
    .expect("client config");

    let (stream_client, stream_server) = tokio::io::duplex(usize::MAX);
    let handle = tokio::spawn(async move { server.serve(ServiceInput::new(stream_server)).await });
    let connected = match tls_connect(ServiceInput::new(stream_client), Some(client_config)).await {
        Ok(stream) => {
            drop(stream);
            true
        }
        Err(_) => false,
    };
    drop(handle.await);
    connected
}

async fn connect_to_server_with_trust<F>(make_trust: F) -> bool
where
    F: FnOnce(&[CertificateDer<'static>]) -> TlsServerTrust,
{
    let (cert_chain, private_key) =
        generate_server_auth(GeneratedServerAuthConfig::default()).expect("generated server auth");
    let trust = make_trust(&cert_chain);
    let server = TlsAcceptorLayer::new(TlsServerConfig::new().with_single_cert(ServerAuthData {
        cert_chain,
        private_key,
        ocsp: None,
    }))
    .into_layer(EchoService::new());
    let client_config = TlsConnectorData::try_from(
        &TlsClientConfig::new()
            .with_server_name(Domain::from_static("localhost"))
            .with_server_trust(trust),
    )
    .expect("client config");

    let (stream_client, stream_server) = tokio::io::duplex(usize::MAX);
    let handle = tokio::spawn(async move { server.serve(ServiceInput::new(stream_server)).await });
    let connected = match tls_connect(ServiceInput::new(stream_client), Some(client_config)).await {
        Ok(stream) => {
            drop(stream);
            true
        }
        Err(_) => false,
    };
    drop(handle.await);
    connected
}

#[tokio::test]
async fn builtin_roots_reject_a_private_ca() {
    assert!(!connect_to_server_with_trust(|_| TlsServerTrust::native_roots()).await);
    assert!(!connect_to_server_with_trust(|_| TlsServerTrust::webpki_roots()).await);
}

#[tokio::test]
async fn additional_anchor_extends_native_and_webpki_roots() {
    assert!(
        connect_to_server_with_trust(|chain| {
            TlsServerTrust::native_roots()
                .try_with_additional_anchors([chain.last().unwrap().clone()])
                .unwrap()
        })
        .await
    );
    assert!(
        connect_to_server_with_trust(|chain| {
            TlsServerTrust::webpki_roots()
                .try_with_additional_anchors([chain.last().unwrap().clone()])
                .unwrap()
        })
        .await
    );
}

#[tokio::test]
async fn ipv4_server_identity_matches_ip_subject_alt_name() {
    let observed = connect_to_ip_server(Host::from(std::net::Ipv4Addr::LOCALHOST)).await;
    assert!(observed.client_connected, "{observed:?}");
    assert_eq!(observed.server, ServerObservation::Connected { sni: None });
}

#[tokio::test]
async fn ipv6_server_identity_matches_ip_subject_alt_name() {
    let observed = connect_to_ip_server(Host::from(std::net::Ipv6Addr::LOCALHOST)).await;
    assert!(observed.client_connected, "{observed:?}");
    assert_eq!(observed.server, ServerObservation::Connected { sni: None });
}

#[tokio::test]
async fn mismatched_ip_server_identity_is_rejected() {
    let observed = connect_to_ip_server(Host::from(std::net::Ipv4Addr::new(127, 0, 0, 2))).await;
    assert!(!observed.client_connected, "{observed:?}");
}

#[tokio::test]
async fn dns_server_identity_is_sent_as_sni() {
    let observed = connect_to_server(
        GeneratedServerAuthConfig::default(),
        Host::from_static("localhost"),
    )
    .await;
    assert!(observed.client_connected, "{observed:?}");
    assert_eq!(
        observed.server,
        ServerObservation::Connected {
            sni: Some(Domain::from_static("localhost"))
        }
    );
}

#[tokio::test]
async fn self_signed_leaf_verifies_when_directly_trusted() {
    let observed = connect_to_server(
        GeneratedServerAuthConfig::SelfSignedLeaf(LeafCertRequest::default()),
        Host::from_static("localhost"),
    )
    .await;
    assert!(observed.client_connected, "{observed:?}");
    assert_eq!(
        observed.server,
        ServerObservation::Connected {
            sni: Some(Domain::from_static("localhost"))
        }
    );
}

#[test]
fn issued_server_auth_keeps_its_role_after_client_issuance() {
    let ca = CertificateAuthorityData::generate(SelfSignedCaConfig::default()).unwrap();
    let request = LeafCertRequest::default();
    let (client_chain, _) = ca.issue_client_leaf(request.clone()).unwrap();
    let server = ServerAuthData::new_issued_by(&ca, request).unwrap();
    for (chain, client_auth) in [(&client_chain, true), (&server.cert_chain, false)] {
        let (_, leaf) = parse_x509_certificate(chain[0].as_ref()).unwrap();
        let eku = leaf.extended_key_usage().unwrap().unwrap().value;
        assert_eq!(eku.client_auth, client_auth);
        assert_eq!(eku.server_auth, !client_auth);
    }
}

#[tokio::test]
async fn provided_ca_issues_ip_leaf_from_target_without_sni() {
    let ca = CertificateAuthorityData::generate(SelfSignedCaConfig::default())
        .expect("generate certificate authority");
    let trust_anchor = ca.certificate_chain()[0].clone();
    let server_config = TlsServerConfig::new().with_cert_issuer(
        ServerCertIssuerData::new(ServerCertIssuerKind::ProvidedCa {
            ca,
            leaf: LeafCertConfig {
                key_kind: CertificateKeyKind::EcP384,
                ..Default::default()
            },
        })
        .with_cache_kind(CacheKind::Disabled),
    );
    let server = TlsAcceptorLayer::new(server_config).into_layer(EchoService::new());

    let client_config = TlsConnectorData::try_from(
        &TlsClientConfig::new()
            .with_server_name(ServerName::try_from(Host::LOCALHOST_IPV4).unwrap())
            .try_with_server_trust_anchors([trust_anchor])
            .unwrap(),
    )
    .expect("client config");

    let (stream_client, stream_server) = tokio::io::duplex(usize::MAX);
    let server_input = ServiceInput::new(stream_server);
    server_input
        .extensions
        .insert(ConnectorTarget::Authority(HostWithPort::new(
            Host::LOCALHOST_IPV4,
            443,
        )));
    let server_handle = tokio::spawn(async move { server.serve(server_input).await });
    let client_result = tls_connect(ServiceInput::new(stream_client), Some(client_config)).await;
    assert!(client_result.is_ok(), "client failed: {client_result:?}");
    drop(client_result);
    let server_result = server_handle.await.expect("join TLS server");
    assert!(server_result.is_ok(), "server failed: {server_result:?}");
}

async fn connect_to_issuer_without_sni(issuer: ServerCertIssuerData) -> (bool, bool) {
    let server = TlsAcceptorLayer::new(TlsServerConfig::new().with_cert_issuer(issuer))
        .into_layer(EchoService::new());
    let client_config = TlsConnectorData::try_from(
        &TlsClientConfig::new()
            // Boring verifies an IP identity without putting it in SNI.
            .with_server_name(ServerName::try_from(Host::LOCALHOST_IPV4).unwrap())
            .with_server_verify(ServerVerifyMode::Disable),
    )
    .expect("client config");

    let (stream_client, stream_server) = tokio::io::duplex(usize::MAX);
    let server_handle =
        tokio::spawn(async move { server.serve(ServiceInput::new(stream_server)).await });
    let client_result = tls_connect(ServiceInput::new(stream_client), Some(client_config)).await;
    let client_connected = client_result.is_ok();
    drop(client_result);
    let server_connected = server_handle.await.expect("join TLS server").is_ok();
    (client_connected, server_connected)
}

#[tokio::test]
async fn generated_issuer_serves_default_leaf_to_no_sni_client() {
    assert_eq!(
        connect_to_issuer_without_sni(ServerCertIssuerData::default()).await,
        (true, true),
    );
}

#[tokio::test]
async fn generated_issuer_can_strictly_reject_no_sni_client() {
    assert_eq!(
        connect_to_issuer_without_sni(ServerCertIssuerData::default().without_fallback_identity(),)
            .await,
        (false, false),
    );
}

#[tokio::test]
async fn dynamic_issuer_cache_uses_normalized_identity_across_connections() {
    let (cert_chain, private_key) =
        generate_server_auth(GeneratedServerAuthConfig::default()).expect("generated server auth");
    let calls = Arc::new(AtomicUsize::new(0));
    let server_config = TlsServerConfig::new().with_cert_issuer(
        ServerCertIssuerData::new(CountingCertIssuer {
            calls: calls.clone(),
            auth: ServerAuthData::new(cert_chain, private_key),
            normalized_identity: CertificateIdentity::Dns(Domain::from_static(
                "normalized.rama.test",
            )),
        })
        .with_cache_kind(CacheKind::MemCache {
            max_size: NonZeroU64::new(8).expect("non-zero cache size"),
            ttl: None,
        }),
    );
    let server = TlsAcceptorLayer::new(server_config).into_layer(EchoService::new());

    for server_name in ["first.rama.test", "second.rama.test"] {
        let client_config = TlsConnectorData::try_from(
            &TlsClientConfig::new()
                .with_server_name(Domain::from_static(server_name))
                .with_server_verify(ServerVerifyMode::Disable),
        )
        .expect("client config");
        let (stream_client, stream_server) = tokio::io::duplex(usize::MAX);
        let server_handle = tokio::spawn({
            let server = server.clone();
            async move { server.serve(ServiceInput::new(stream_server)).await }
        });
        let client = tls_connect(ServiceInput::new(stream_client), Some(client_config))
            .await
            .expect("connect TLS client");
        drop(client);
        let server_result = server_handle.await.expect("join TLS server");
        assert!(server_result.is_ok(), "server failed: {server_result:?}");
    }

    assert_eq!(calls.load(Ordering::Relaxed), 1);
}

async fn issued_leafs_across_connections(kind: ServerCertIssuerKind) -> Vec<Vec<u8>> {
    let server = TlsAcceptorLayer::new(
        TlsServerConfig::new().with_cert_issuer(ServerCertIssuerData::new(kind)),
    )
    .into_layer(EchoService::new());
    let mut issued_leafs = Vec::new();

    for _ in 0..2 {
        let client_config = TlsConnectorData::try_from(
            &TlsClientConfig::new()
                .with_server_name(Domain::from_static("localhost"))
                .with_server_verify(ServerVerifyMode::Disable),
        )
        .expect("client config");
        let (stream_client, stream_server) = tokio::io::duplex(usize::MAX);
        let server_handle = tokio::spawn({
            let server = server.clone();
            async move { server.serve(ServiceInput::new(stream_server)).await }
        });
        let client = tls_connect(ServiceInput::new(stream_client), Some(client_config))
            .await
            .expect("connect TLS client");
        issued_leafs.push(
            client
                .ssl_ref()
                .peer_certificate()
                .expect("server leaf certificate")
                .to_der()
                .expect("serialize server leaf certificate"),
        );
        drop(client);
        let server_result = server_handle.await.expect("join TLS server");
        assert!(server_result.is_ok(), "server failed: {server_result:?}");
    }

    issued_leafs
}

#[tokio::test]
async fn generated_and_provided_ca_reuse_cached_leafs() {
    let generated = issued_leafs_across_connections(ServerCertIssuerKind::GeneratedCa {
        ca: SelfSignedCaConfig::default(),
        leaf: LeafCertConfig::default(),
    })
    .await;
    assert_eq!(generated[0], generated[1]);

    let ca = CertificateAuthorityData::generate(SelfSignedCaConfig::default())
        .expect("generate certificate authority");
    let provided = issued_leafs_across_connections(ServerCertIssuerKind::ProvidedCa {
        ca,
        leaf: LeafCertConfig::default(),
    })
    .await;
    assert_eq!(provided[0], provided[1]);
}

#[tokio::test]
async fn matching_server_cert_pin_connects() {
    assert!(
        connect_to_pinned_server(true, ServerVerifyMode::Auto, Host::from_static("localhost"))
            .await
    );
}

#[tokio::test]
async fn mismatched_server_cert_pin_is_rejected() {
    assert!(
        !connect_to_pinned_server(
            false,
            ServerVerifyMode::Auto,
            Host::from_static("localhost")
        )
        .await
    );
}

#[tokio::test]
async fn matching_server_cert_pin_still_checks_server_name() {
    assert!(
        !connect_to_pinned_server(
            true,
            ServerVerifyMode::Auto,
            Host::from_static("wrong.example")
        )
        .await
    );
}

#[tokio::test]
async fn matching_server_cert_pin_connects_without_child_verification() {
    assert!(
        connect_to_pinned_server(
            true,
            ServerVerifyMode::Disable,
            Host::from_static("localhost")
        )
        .await
    );
}

#[tokio::test]
async fn mismatched_server_cert_pin_is_rejected_without_child_verification() {
    assert!(
        !connect_to_pinned_server(
            false,
            ServerVerifyMode::Disable,
            Host::from_static("localhost")
        )
        .await
    );
}

#[tokio::test]
async fn mismatched_ip_scoped_pin_is_rejected_without_child_verification() {
    let server_name = Host::from(std::net::Ipv4Addr::LOCALHOST);
    let pin_scope = server_name.clone();

    let connected =
        connect_to_pinned_server_with_pins(ServerVerifyMode::Disable, server_name, move |_| {
            TlsServerCertPins::new(
                TlsServerCertPinSet::new(CertificateDer::from(vec![1, 2, 3]))
                    .with_server_name(ServerName::try_from(pin_scope).unwrap()),
            )
        })
        .await;

    assert!(!connected);
}

#[tokio::test]
async fn unrelated_scoped_pin_set_delegates_to_default_verification() {
    assert!(
        connect_to_pinned_server_with_pins(
            ServerVerifyMode::Auto,
            Host::from_static("localhost"),
            |_| TlsServerCertPins::new(
                TlsServerCertPinSet::new(CertificateDer::from(vec![1, 2, 3]))
                    .with_server_name(Domain::from_static("other.example"))
            ),
        )
        .await
    );
}

#[tokio::test]
async fn matching_any_applicable_pin_set_connects() {
    assert!(
        connect_to_pinned_server_with_pins(
            ServerVerifyMode::Auto,
            Host::from_static("localhost"),
            |cert_chain| TlsServerCertPins::new(
                TlsServerCertPinSet::new(CertificateDer::from(vec![1, 2, 3]))
                    .with_server_name(Domain::from_static("localhost"))
            )
            .with_pin_set(
                TlsServerCertPinSet::new(cert_chain[0].clone())
                    .with_server_name(Domain::from_static("localhost"))
            ),
        )
        .await
    );
}

#[tokio::test]
async fn matching_scoped_pin_set_rejects_a_mismatch() {
    assert!(
        !connect_to_pinned_server_with_pins(
            ServerVerifyMode::Auto,
            Host::from_static("localhost"),
            |_| TlsServerCertPins::new(
                TlsServerCertPinSet::new(CertificateDer::from(vec![1, 2, 3]))
                    .with_server_name(Domain::from_static("localhost"))
            ),
        )
        .await
    );
}

#[tokio::test]
async fn unrelated_scoped_pin_set_is_not_a_check_when_verification_is_disabled() {
    assert!(
        connect_to_pinned_server_with_pins(
            ServerVerifyMode::Disable,
            Host::from_static("localhost"),
            |_| TlsServerCertPins::new(
                TlsServerCertPinSet::new(CertificateDer::from(vec![1, 2, 3]))
                    .with_server_name(Domain::from_static("other.example"))
            ),
        )
        .await
    );
}

#[tokio::test]
async fn matching_spki_pin_connects() {
    assert!(
        connect_to_pinned_server_with_pins(
            ServerVerifyMode::Auto,
            Host::from_static("localhost"),
            |cert_chain| TlsServerCertPins::new(
                TlsServerCertPin::spki_sha256_of(&cert_chain[0]).unwrap()
            ),
        )
        .await
    );
}

#[tokio::test]
async fn mismatched_spki_pin_is_rejected() {
    assert!(
        !connect_to_pinned_server_with_pins(
            ServerVerifyMode::Auto,
            Host::from_static("localhost"),
            |cert_chain| TlsServerCertPins::new(
                // the CA's key pin does not match the leaf's key
                TlsServerCertPin::spki_sha256_of(&cert_chain[1]).unwrap()
            ),
        )
        .await
    );
}

#[tokio::test]
async fn matching_spki_pin_connects_without_child_verification() {
    assert!(
        connect_to_pinned_server_with_pins(
            ServerVerifyMode::Disable,
            Host::from_static("localhost"),
            |cert_chain| TlsServerCertPins::new(
                TlsServerCertPin::spki_sha256_of(&cert_chain[0]).unwrap()
            ),
        )
        .await
    );
}

#[tokio::test]
#[tracing_test::traced_test]
async fn test_assumed_default_group_id_support() {
    let server = Arc::new(
        TlsAcceptorLayer::new(
            TlsServerConfig::new()
                .try_with_generated_server_auth(GeneratedServerAuthConfig::default())
                .expect("generated server auth"),
        )
        .into_layer(EchoService::new()),
    );

    for group in [
        // based on rama-boring-sys@patched: kDefaultSupportedGroupIds
        SupportedGroup::X25519MLKEM768,
        SupportedGroup::X25519,
        SupportedGroup::MLKEM1024,
        SupportedGroup::SECP256R1,
        SupportedGroup::SECP384R1,
        SupportedGroup::SECP521R1,
        SupportedGroup::X25519KYBER768DRAFT00,
        SupportedGroup::X25519KYBER512DRAFT00,
    ] {
        tracing::info!("test group: {group:?}");

        let (stream_client, stream_server) = tokio::io::duplex(usize::MAX);
        let handle = tokio::spawn({
            let server = server.clone();
            async move {
                server
                    .serve(ServiceInput::new(stream_server))
                    .await
                    .unwrap();
            }
        });

        let config = TlsConnectorData::try_from(
            &TlsClientConfig::new()
                .with_supported_groups(vec![group])
                .with_server_verify(ServerVerifyMode::Disable),
        )
        .unwrap();
        let mut stream = tls_connect(ServiceInput::new(stream_client), Some(config))
            .await
            .unwrap_or_else(|err| {
                panic!("failed to TLS connect with group {group:?}: {err}");
            });

        stream.write_all(b"Hello, Tls!").await.unwrap();
        let mut buffer = [0u8; 11];
        stream.read_exact(&mut buffer[..]).await.unwrap();
        assert_eq!(b"Hello, Tls!", &buffer[..]);

        drop(stream);
        handle.await.unwrap();
    }
}

#[tokio::test]
async fn default_acceptor_prefers_legacy_hybrid_to_classical_fallback() {
    let groups = [
        SupportedGroup::X25519KYBER768DRAFT00,
        SupportedGroup::X25519,
    ];
    let server = TlsAcceptorLayer::new(
        TlsServerConfig::new()
            .try_with_generated_server_auth(GeneratedServerAuthConfig::default())
            .unwrap(),
    )
    .with_store_client_hello(true)
    .into_layer(service_fn(
        move |stream: crate::TlsStream<ServiceInput<tokio::io::DuplexStream>>| async move {
            let tls = stream.ssl_ref();
            let hello = stream
                .extensions()
                .get_ref::<SecureTransport>()
                .and_then(SecureTransport::client_hello)
                .unwrap();
            assert_eq!(hello.ext_key_share_groups().unwrap(), groups);
            assert_eq!(
                tls.curve(),
                Some(rama_boring::ssl::SslCurve::X25519_KYBER768_DRAFT00)
            );
            assert!(!tls.used_hello_retry_request());
            Ok::<_, BoxError>(())
        },
    ));
    let config = TlsConnectorData::try_from(
        &TlsClientConfig::new()
            .with_supported_groups(groups.to_vec())
            .with_key_shares(groups.to_vec())
            .with_server_verify(ServerVerifyMode::Disable),
    )
    .unwrap();
    let (client, server_io) = tokio::io::duplex(64 * 1024);
    let (client, server) = tokio::time::timeout(std::time::Duration::from_secs(5), async {
        tokio::join!(
            tls_connect(ServiceInput::new(client), Some(config)),
            server.serve(ServiceInput::new(server_io)),
        )
    })
    .await
    .unwrap();
    client.unwrap();
    server.unwrap();
}

async fn connect_with_config<F>(
    generated_auth: GeneratedServerAuthConfig,
    server_name: Host,
    make_config: F,
) -> bool
where
    F: FnOnce(&[CertificateDer<'static>]) -> TlsClientConfig,
{
    let (cert_chain, private_key) =
        generate_server_auth(generated_auth).expect("generated server auth");
    let client_config = TlsConnectorData::try_from(
        &make_config(&cert_chain).with_server_name(ServerName::try_from(server_name).unwrap()),
    )
    .expect("client config");
    let server = TlsAcceptorLayer::new(TlsServerConfig::new().with_single_cert(ServerAuthData {
        cert_chain,
        private_key,
        ocsp: None,
    }))
    .into_layer(EchoService::new());

    let (stream_client, stream_server) = tokio::io::duplex(usize::MAX);
    let handle = tokio::spawn(async move { server.serve(ServiceInput::new(stream_server)).await });
    let connected = match tls_connect(ServiceInput::new(stream_client), Some(client_config)).await {
        Ok(stream) => {
            drop(stream);
            true
        }
        Err(_) => false,
    };
    drop(handle.await);
    connected
}

fn platform_trusting(chain: &[CertificateDer<'static>]) -> TlsServerTrust {
    TlsServerTrust::platform_verifier()
        .try_with_additional_anchors([chain.last().unwrap().clone()])
        .unwrap()
}

#[tokio::test]
async fn platform_verifier_rejects_a_private_ca() {
    assert!(!connect_to_server_with_trust(|_| TlsServerTrust::platform_verifier()).await);
}

#[tokio::test]
async fn platform_verifier_trusts_additional_anchors() {
    assert!(connect_to_server_with_trust(platform_trusting).await);
}

#[tokio::test]
async fn platform_verifier_rejects_a_mismatched_server_name() {
    assert!(
        !connect_with_config(
            GeneratedServerAuthConfig::default(),
            Host::from_static("other.example.com"),
            |chain| TlsClientConfig::new().with_server_trust(platform_trusting(chain)),
        )
        .await
    );
}

#[tokio::test]
async fn platform_verifier_matches_ip_identities() {
    let ip_auth = || GeneratedServerAuthConfig::GeneratedCa {
        ca: SelfSignedCaConfig::default(),
        leaf: LeafCertRequest {
            identities: vec![CertificateIdentity::Ip(
                std::net::Ipv4Addr::LOCALHOST.into(),
            )],
            ..Default::default()
        },
    };
    let platform = |chain: &[CertificateDer<'static>]| {
        TlsClientConfig::new().with_server_trust(platform_trusting(chain))
    };
    assert!(
        connect_with_config(
            ip_auth(),
            Host::from(std::net::Ipv4Addr::LOCALHOST),
            platform
        )
        .await
    );
    assert!(
        !connect_with_config(
            ip_auth(),
            Host::from(std::net::Ipv4Addr::new(127, 0, 0, 2)),
            platform
        )
        .await
    );
}

/// Records the first chain it sees and how often it ran.
#[derive(Debug, Clone, Default)]
struct RecordingChainPolicy {
    first: Arc<std::sync::OnceLock<(ServerCertChainKind, usize)>>,
    runs: Arc<std::sync::atomic::AtomicUsize>,
}

impl TlsServerCertChainPolicy for RecordingChainPolicy {
    fn check(&self, chain: &ServerCertChain<'_>) -> Result<(), BoxError> {
        self.runs.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        _ = self.first.set((chain.kind(), chain.certificates().len()));
        Ok(())
    }
}

fn distrusting(certificate: &CertificateDer<'_>) -> DynTlsServerCertChainPolicy {
    DynTlsServerCertChainPolicy::new(
        DistrustedServerKeys::new()
            .try_with_key_of(certificate)
            .unwrap(),
    )
}

#[tokio::test]
async fn distrusted_ca_key_rejects_chains_under_every_trust_source() {
    type MakeTrust = fn(&[CertificateDer<'static>]) -> TlsServerTrust;
    let sources: [(&str, MakeTrust); 3] = [
        ("custom", |chain| {
            TlsServerTrust::custom(
                rama_tls::client::TlsServerTrustAnchors::try_new([chain.last().unwrap().clone()])
                    .unwrap(),
            )
        }),
        ("native", |chain| {
            TlsServerTrust::native_roots()
                .try_with_additional_anchors([chain.last().unwrap().clone()])
                .unwrap()
        }),
        ("platform", platform_trusting),
    ];
    for (name, make_trust) in sources {
        let trusted = connect_with_config(
            GeneratedServerAuthConfig::default(),
            Host::from_static("localhost"),
            |chain| TlsClientConfig::new().with_server_trust(make_trust(chain)),
        )
        .await;
        assert!(trusted, "{name}: trusted without a policy");

        let distrusted = connect_with_config(
            GeneratedServerAuthConfig::default(),
            Host::from_static("localhost"),
            |chain| {
                TlsClientConfig::new()
                    .with_server_trust(make_trust(chain))
                    .with_server_cert_chain_policy(distrusting(chain.last().unwrap()))
            },
        )
        .await;
        assert!(!distrusted, "{name}: distrusted CA key accepted");
    }
}

#[tokio::test]
async fn distrusted_keys_apply_without_server_verification() {
    let insecure = |policy: Option<DynTlsServerCertChainPolicy>| {
        move |_: &[CertificateDer<'static>]| {
            let config = TlsClientConfig::new().with_server_verify(ServerVerifyMode::Disable);
            match policy {
                Some(policy) => config.with_server_cert_chain_policy(policy),
                None => config,
            }
        }
    };
    assert!(
        connect_with_config(
            GeneratedServerAuthConfig::default(),
            Host::from_static("localhost"),
            insecure(None),
        )
        .await
    );

    let (unrelated, _) = generate_server_auth(GeneratedServerAuthConfig::default()).unwrap();
    assert!(
        connect_with_config(
            GeneratedServerAuthConfig::default(),
            Host::from_static("localhost"),
            insecure(Some(distrusting(&unrelated[0]))),
        )
        .await
    );

    assert!(
        !connect_with_config(
            GeneratedServerAuthConfig::default(),
            Host::from_static("localhost"),
            |chain| {
                TlsClientConfig::new()
                    .with_server_verify(ServerVerifyMode::Disable)
                    .with_server_cert_chain_policy(distrusting(&chain[0]))
            },
        )
        .await
    );
}

#[tokio::test]
async fn chain_policy_sees_the_verified_path_or_the_presented_chain() {
    for (verify, trust, expected) in [
        (
            ServerVerifyMode::Auto,
            "custom",
            ServerCertChainKind::Verified,
        ),
        (
            ServerVerifyMode::Auto,
            "platform",
            ServerCertChainKind::Verified,
        ),
        (
            ServerVerifyMode::Disable,
            "none",
            ServerCertChainKind::Presented,
        ),
    ] {
        let recorder = RecordingChainPolicy::default();
        let policy = DynTlsServerCertChainPolicy::new(recorder.clone());
        let connected = connect_with_config(
            GeneratedServerAuthConfig::default(),
            Host::from_static("localhost"),
            |chain| {
                let config = TlsClientConfig::new()
                    .with_server_verify(verify)
                    .with_server_cert_chain_policy(policy);
                match trust {
                    "custom" => config
                        .try_with_server_trust_anchors([chain.last().unwrap().clone()])
                        .unwrap(),
                    "platform" => config.with_server_trust(platform_trusting(chain)),
                    _ => config,
                }
            },
        )
        .await;
        assert!(connected, "{trust}");
        let runs = recorder.runs.load(std::sync::atomic::Ordering::Relaxed);
        assert_eq!(runs, 1, "{trust}: policy runs");
        let (kind, len) = *recorder.first.get().unwrap();
        assert_eq!(kind, expected, "{trust}");
        // The generated chain is leaf and CA; a verified path ends at the anchor.
        assert_eq!(len, 2, "{trust}");
    }
}

// The server sends only its leaf.
// The verified path must still end at the locally trusted anchor, so a
// distrusted anchor key rejects the chain under every trust source.
async fn connect_leaf_only<F>(make_config: F) -> (bool, Option<(ServerCertChainKind, usize)>)
where
    F: FnOnce(&[CertificateDer<'static>]) -> TlsClientConfig,
{
    #[derive(Debug, Clone, Default)]
    struct Rec(Arc<std::sync::OnceLock<(ServerCertChainKind, usize)>>);
    impl TlsServerCertChainPolicy for Rec {
        fn check(&self, chain: &ServerCertChain<'_>) -> Result<(), BoxError> {
            _ = self.0.set((chain.kind(), chain.certificates().len()));
            Ok(())
        }
    }
    let (cert_chain, private_key) =
        generate_server_auth(GeneratedServerAuthConfig::default()).expect("generated server auth");
    let config = make_config(&cert_chain).with_server_name(Domain::from_static("localhost"));
    let rec = Rec::default();
    let config = if config
        .as_extensions()
        .get_ref::<DynTlsServerCertChainPolicy>()
        .is_none()
    {
        config.with_server_cert_chain_policy(rec.clone())
    } else {
        config
    };
    let client_config = TlsConnectorData::try_from(&config).expect("client config");
    let server = TlsAcceptorLayer::new(TlsServerConfig::new().with_single_cert(ServerAuthData {
        cert_chain: vec![cert_chain[0].clone()],
        private_key,
        ocsp: None,
    }))
    .into_layer(EchoService::new());
    let (stream_client, stream_server) = tokio::io::duplex(usize::MAX);
    let handle = tokio::spawn(async move { server.serve(ServiceInput::new(stream_server)).await });
    let connected = tls_connect(ServiceInput::new(stream_client), Some(client_config))
        .await
        .is_ok();
    drop(handle.await);
    (connected, rec.0.get().copied())
}

#[tokio::test]
async fn omitted_root_is_in_the_verified_path_and_distrust_applies() {
    type MakeTrust = fn(&[CertificateDer<'static>]) -> TlsServerTrust;
    let sources: [(&str, MakeTrust); 3] = [
        ("custom", |chain| {
            TlsServerTrust::custom(
                rama_tls::client::TlsServerTrustAnchors::try_new([chain.last().unwrap().clone()])
                    .unwrap(),
            )
        }),
        ("native", |chain| {
            TlsServerTrust::native_roots()
                .try_with_additional_anchors([chain.last().unwrap().clone()])
                .unwrap()
        }),
        ("platform", platform_trusting),
    ];
    for (name, make_trust) in sources {
        let (ok, seen) =
            connect_leaf_only(|chain| TlsClientConfig::new().with_server_trust(make_trust(chain)))
                .await;
        assert!(ok, "{name}: leaf-only chain under trusted anchor connects");
        assert_eq!(seen, Some((ServerCertChainKind::Verified, 2)), "{name}");
        let (ok, _) = connect_leaf_only(|chain| {
            TlsClientConfig::new()
                .with_server_trust(make_trust(chain))
                .with_server_cert_chain_policy(distrusting(chain.last().unwrap()))
        })
        .await;
        assert!(!ok, "{name}: omitted distrusted anchor accepted");
    }
}

#[tokio::test]
async fn mldsa44_client_authentication_has_independent_signature_preferences()
-> Result<(), BoxError> {
    let issuer = SelfSignedCaConfig {
        key_kind: CertificateKeyKind::MlDsa44,
        ..Default::default()
    };
    let ca = CertificateAuthorityData::generate(issuer.clone())?;
    let mut request = LeafCertRequest::default();
    request.config.key_kind = CertificateKeyKind::MlDsa44;
    let mut auth = ServerAuthData::new_generated_ca(issuer, request)?;
    let anchor = auth.cert_chain.pop().unwrap();
    let server = TlsServerConfig::new()
        .with_server_auth(auth)
        .with_supported_versions(vec![ProtocolVersion::TLSv1_3])
        .with_client_verify(ClientVerifyMode::ClientAuth(
            ca.certificate_chain().to_vec(),
        ))
        .with_signature_schemes(vec![SignatureScheme::ML_DSA_44]);
    for schemes in [
        vec![],
        vec![SignatureScheme::from(0xaaaa_u16)],
        vec![SignatureScheme::ML_DSA_44; 2],
    ] {
        TlsAcceptorData::try_from(&server.clone().with_client_signature_schemes(schemes))
            .unwrap_err();
    }
    for (kind, allowed, succeeds) in [
        (
            CertificateKeyKind::MlDsa44,
            Some(SignatureScheme::ML_DSA_44),
            true,
        ),
        (
            CertificateKeyKind::MlDsa44,
            Some(SignatureScheme::ECDSA_NISTP256_SHA256),
            false,
        ),
        (
            CertificateKeyKind::EcP256,
            Some(SignatureScheme::ML_DSA_44),
            false,
        ),
        (CertificateKeyKind::EcP256, None, true),
    ] {
        let mut request = LeafCertRequest::default();
        request.config.key_kind = kind;
        let (mut cert_chain, private_key) = ca.issue_client_leaf(request)?;
        cert_chain.truncate(1);
        let client = TlsClientConfig::new()
            .with_server_name(ServerName::try_from(Host::from_static("localhost"))?)
            .try_with_server_trust_anchors([anchor.clone()])?
            .with_client_auth(ClientAuth::Single(ClientAuthData {
                cert_chain,
                private_key,
            }))
            .with_signature_schemes(vec![SignatureScheme::ML_DSA_44])
            .with_supported_versions(vec![ProtocolVersion::TLSv1_3]);
        let mut config = server.clone();
        if let Some(scheme) = allowed {
            config = config.with_client_signature_schemes(vec![scheme]);
        }
        let acceptor = TlsAcceptorData::try_from(&config)?
            .into_static_acceptor_builder()?
            .build();
        let data = TlsConnectorData::try_from(&client)?;
        let (a, b) = tokio::io::duplex(65536);
        let (server_result, client_result) = tokio::join!(
            accept(&acceptor, a),
            SslStreamBuilder::new(data.into_ssl()?, b).connect()
        );
        if succeeds {
            let stream = server_result.map_err(|e| e.to_string())?;
            assert!(stream.ssl().peer_certificate().is_some());
            client_result.map_err(|e| e.to_string())?;
        } else {
            server_result.unwrap_err();
        }
    }
    Ok(())
}
