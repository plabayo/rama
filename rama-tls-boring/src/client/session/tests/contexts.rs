use std::net::IpAddr;

use rama_boring_tokio::{SslStream, SslStreamBuilder};
use rama_net::tls::ServerName;
use rama_tls::keylog::{RotatingFileKeyLogSink, RotationPeriod};

use super::*;
use crate::{client::BoringServerTrustCache, tests::keylog::RecordingKeyLog};

#[tokio::test]
async fn contexts_never_resume_each_others_sessions() {
    let server = Server::new(SslVersion::TLS1_3);
    let config = trusting_config().with_server_name(Domain::from_static("a.test"));
    let store = cache();
    let contexts = [(); 2].map(|()| {
        TlsConnectorContextBuilder::try_from(&config)
            .unwrap()
            .with_session_store(store.clone())
            .build()
    });
    assert!(!handshake(&server, &contexts[0]).await);
    assert!(!handshake(&server, &contexts[1]).await);
    assert!(handshake(&server, &contexts[0]).await);
    assert!(handshake(&server, &contexts[1]).await);
}

#[tokio::test]
async fn sessions_only_resume_on_their_own_context_and_server() {
    let server = Server::new(SslVersion::TLS1_3);
    let config = trusting_config().with_server_name(Domain::from_static("a.test"));
    let sessions: Arc<Mutex<Vec<TlsClientSession>>> = Arc::default();
    let remembering = || {
        let sink = sessions.clone();
        TlsConnectorContextBuilder::try_from(&config)
            .unwrap()
            .with_new_session_callback(move |_, session| sink.lock().push(session))
            .build()
    };
    let (issuing, other) = (remembering(), remembering());
    let plain = TlsConnectorContextBuilder::try_from(&config)
        .unwrap()
        .build();
    assert!(!handshake(&server, &issuing).await);
    let session = sessions.lock().pop().expect("the server issued tickets");
    let ssl_for = |context: &TlsConnectorContext, server: &'static str| {
        let mut data = context.configure().unwrap();
        data.server_name = Some(ServerName::from(Domain::from_static(server)));
        data.into_ssl().unwrap()
    };
    session.resume_on(&mut ssl_for(&issuing, "a.test")).unwrap();
    session
        .resume_on(&mut ssl_for(&issuing, "b.test"))
        .unwrap_err();
    session
        .resume_on(&mut ssl_for(&other, "a.test"))
        .unwrap_err();
    session
        .resume_on(&mut ssl_for(&plain, "a.test"))
        .unwrap_err();
    // Bound to the issuing context, then switched away from it.
    let mut switched = ssl_for(&issuing, "a.test");
    switched
        .set_ssl_context(ssl_for(&other, "a.test").ssl_context())
        .unwrap();
    session.resume_on(&mut switched).unwrap_err();
}

#[tokio::test]
async fn a_generated_client_credential_is_shared_by_the_wire_variants_of_its_policy() {
    let server = Server::new(SslVersion::TLS1_3);
    let connector = connector(&server, Some(cache()));
    for (reversed, expected) in [
        (false, FULL),
        (true, RESUMED),
        (false, RESUMED),
        (true, RESUMED),
    ] {
        let actual = connect(&connector, &server, "a.test", |extensions| {
            extensions.insert(TlsClientAuth(ClientAuth::SelfSigned));
            let mut order = vec![
                ExtensionId::SERVER_NAME,
                ExtensionId::SUPPORTED_VERSIONS,
                ExtensionId::SIGNATURE_ALGORITHMS,
                ExtensionId::KEY_SHARE,
                ExtensionId::SUPPORTED_GROUPS,
            ];
            if reversed {
                order.reverse();
            }
            extensions.insert(BoringExtensionOrder(order));
        })
        .await;
        // Both orders use the one context of this policy, and so its one certificate.
        assert_eq!(actual, expected);
    }
}

/// A pinned session resumes only while its stored chain still verifies; unpinned sessions and
/// pins without chain verification resume without that check.
#[tokio::test]
async fn a_pinned_session_resumes_only_while_its_chain_verifies() {
    // The test certificates live 90 days: a year on they have expired (and fit a 32-bit time_t).
    let later = SystemTime::now() + Duration::from_hours(365 * 24);
    let later = later.duration_since(UNIX_EPOCH).unwrap().as_secs();
    for version in VERSIONS {
        let server = Server::new(version);
        for (pinned, verify, expected_later) in [
            (false, ServerVerifyMode::Auto, Some(true)),
            (true, ServerVerifyMode::Auto, None),
            (true, ServerVerifyMode::Disable, Some(true)),
        ] {
            let mut config = trusting_config().with_server_verify(verify);
            if pinned {
                config.set_server_cert_pins(TlsServerCertPins::new(AUTH.0[0].clone()));
            }
            let store: Arc<dyn TlsClientSessionStore> = cache();
            let mut builder = TlsConnectorContextBuilder::try_from(&config).unwrap();
            builder.set_session_store(store);
            let context = builder.build();
            let mut outcomes = Vec::new();
            for judged_later in [false, false, true] {
                let mut data = context.configure().unwrap();
                data.server_name = Some(ServerName::from(Domain::from_static("a.test")));
                let mut ssl = data.into_ssl().unwrap();
                if judged_later {
                    ssl.param_mut().set_time(later.try_into().unwrap());
                }
                let (client_io, server_io) = tokio::io::duplex(1024);
                let acceptor = server.acceptor.clone();
                let accepted = tokio::spawn(async move {
                    let mut stream = accept(&acceptor, server_io).await.ok()?;
                    stream.write_all(b"x").await.ok()?;
                    Some(())
                });
                let connected = SslStreamBuilder::new(ssl, client_io).connect().await;
                outcomes.push(match connected {
                    Ok(mut stream) => {
                        stream.read_exact(&mut [0]).await.unwrap();
                        Some(stream.ssl().session_reused())
                    }
                    Err(_) => None,
                });
                drop(accepted.await);
            }
            assert_eq!(
                outcomes,
                [Some(false), Some(true), expected_later],
                "{version:?} pinned: {pinned} verify: {verify:?}"
            );
        }
    }
}

/// Counts its checks and rejects every chain once `reject` is set.
#[derive(Debug, Clone, Default)]
struct SwitchablePolicy {
    reject: Arc<std::sync::atomic::AtomicBool>,
    checks: Arc<AtomicUsize>,
}

impl rama_tls::client::TlsServerCertChainPolicy for SwitchablePolicy {
    fn check(
        &self,
        _chain: &rama_tls::client::ServerCertChain<'_>,
    ) -> Result<(), rama_core::error::BoxError> {
        self.checks.fetch_add(1, Ordering::SeqCst);
        if self.reject.load(Ordering::SeqCst) {
            Err(rama_core::error::BoxError::from_static_str("rejected"))
        } else {
            Ok(())
        }
    }
}

/// A chain policy is checked again whenever a session resumes, with and without
/// chain verification, so a policy that now rejects the chain stops resumption.
#[tokio::test]
async fn a_chain_policy_is_checked_again_on_resumption() {
    for version in VERSIONS {
        let server = Server::new(version);
        for verify in [ServerVerifyMode::Auto, ServerVerifyMode::Disable] {
            let policy = SwitchablePolicy::default();
            let config = trusting_config()
                .with_server_verify(verify)
                .with_server_cert_chain_policy(policy.clone());
            let store: Arc<dyn TlsClientSessionStore> = cache();
            let mut builder = TlsConnectorContextBuilder::try_from(&config).unwrap();
            builder.set_session_store(store);
            let context = builder.build();
            let mut outcomes = Vec::new();
            for reject in [false, false, true] {
                policy.reject.store(reject, Ordering::SeqCst);
                let mut data = context.configure().unwrap();
                data.server_name = Some(ServerName::from(Domain::from_static("a.test")));
                let ssl = data.into_ssl().unwrap();
                let (client_io, server_io) = tokio::io::duplex(1024);
                let acceptor = server.acceptor.clone();
                let accepted = tokio::spawn(async move {
                    let mut stream = accept(&acceptor, server_io).await.ok()?;
                    stream.write_all(b"x").await.ok()?;
                    Some(())
                });
                let connected = SslStreamBuilder::new(ssl, client_io).connect().await;
                outcomes.push(match connected {
                    Ok(mut stream) => {
                        stream.read_exact(&mut [0]).await.unwrap();
                        Some(stream.ssl().session_reused())
                    }
                    Err(_) => None,
                });
                drop(accepted.await);
            }
            assert_eq!(
                outcomes,
                [Some(false), Some(true), None],
                "{version:?} verify: {verify:?}"
            );
            assert_eq!(
                policy.checks.load(Ordering::SeqCst),
                3,
                "{version:?} verify: {verify:?}: one check per handshake"
            );
        }
    }
}

/// Connections that did not opt into keylogging never share the context of those that did,
/// so their secrets never reach that sink.
#[tokio::test]
async fn keylog_intent_keeps_contexts_apart() {
    let sink = Arc::new(RecordingKeyLog::default());
    let logged = trusting_config().with_keylog(KeyLogIntent::Custom(sink.clone()));
    let unlogged = trusting_config().with_keylog(KeyLogIntent::Disabled);
    let server = Server::new(SslVersion::TLS1_3);
    let mut lines = Vec::new();
    for config in [&logged, &unlogged, &logged] {
        let mut data = TlsConnectorData::try_from(config).unwrap();
        data.server_name = Some(ServerName::from(Domain::from_static("a.test")));
        let ssl = data.into_ssl().unwrap();
        let (client_io, server_io) = tokio::io::duplex(1024);
        let acceptor = server.acceptor.clone();
        let accepted = tokio::spawn(async move {
            let mut stream = accept(&acceptor, server_io).await.ok()?;
            stream.write_all(b"x").await.ok()?;
            Some(())
        });
        let mut stream = SslStreamBuilder::new(ssl, client_io)
            .connect()
            .await
            .unwrap();
        stream.read_exact(&mut [0]).await.unwrap();
        drop(accepted.await);
        lines.push(sink.lines());
    }
    assert!(lines[0] > 0, "the logged connection writes its secrets");
    assert_eq!(
        lines[1], lines[0],
        "the unlogged connection wrote to the sink"
    );
    assert!(lines[2] > lines[1]);
}

// The resumption re-check also holds under the
// platform verifier (async custom verify callback), for TLS 1.2 and 1.3.
#[tokio::test]
async fn platform_chain_policy_is_checked_again_on_resumption() {
    for version in VERSIONS {
        let server = Server::new(version);
        let policy = SwitchablePolicy::default();
        let config = TlsClientConfig::new()
            .with_server_trust(
                rama_tls::client::TlsServerTrust::platform_verifier()
                    .try_with_additional_anchors([AUTH.0.last().unwrap().clone()])
                    .unwrap(),
            )
            .with_server_cert_chain_policy(policy.clone());
        let store: Arc<dyn TlsClientSessionStore> = cache();
        let mut builder = TlsConnectorContextBuilder::try_from(&config).unwrap();
        builder.set_session_store(store);
        let context = builder.build();
        let mut outcomes = Vec::new();
        for reject in [false, false, true] {
            policy.reject.store(reject, Ordering::SeqCst);
            let mut data = context.configure().unwrap();
            data.server_name = Some(ServerName::from(Domain::from_static("a.test")));
            let ssl = data.into_ssl().unwrap();
            let (client_io, server_io) = tokio::io::duplex(1024);
            let acceptor = server.acceptor.clone();
            let accepted = tokio::spawn(async move {
                let mut stream = accept(&acceptor, server_io).await.ok()?;
                stream.write_all(b"x").await.ok()?;
                Some(())
            });
            let connected = SslStreamBuilder::new(ssl, client_io).connect().await;
            outcomes.push(match connected {
                Ok(mut stream) => {
                    stream.read_exact(&mut [0]).await.unwrap();
                    Some(stream.ssl().session_reused())
                }
                Err(_) => None,
            });
            drop(accepted.await);
        }
        assert_eq!(outcomes, [Some(false), Some(true), None], "{version:?}");
        assert_eq!(policy.checks.load(Ordering::SeqCst), 3, "{version:?}");
    }
}

#[test]
fn session_keys_classify_numeric_dns_spellings_before_comparing() {
    let config = trusting_config();
    let context = TlsConnectorContextBuilder::try_from(&config)
        .unwrap()
        .build();
    let address = context
        .session_key(&ServerName::from(IpAddr::from([192, 0, 2, 1])))
        .unwrap();
    let literal = context
        .session_key(&ServerName::from(Domain::from_static("192.0.2.1")))
        .unwrap();
    let dotted = context
        .session_key(&ServerName::from(Domain::from_static("192.0.2.1.")))
        .unwrap();
    assert_eq!(address, literal);
    assert_ne!(literal, dotted);
}

/// Connect `data` to `server` and keep the connection open.
async fn open_connection(server: &Server, mut data: TlsConnectorData) -> SslStream<DuplexStream> {
    data.server_name = Some(ServerName::from(Domain::from_static("a.test")));
    let ssl = data.into_ssl().unwrap();
    let (client_io, server_io) = tokio::io::duplex(kib(16));
    let acceptor = server.acceptor.clone();
    let accepted = tokio::spawn(async move {
        let mut stream = accept(&acceptor, server_io).await.ok()?;
        stream.write_all(b"x").await.ok()?;
        // Hold the server side until the client closes.
        stream.read_exact(&mut [0]).await.ok()
    });
    let mut stream = SslStreamBuilder::new(ssl, client_io)
        .connect()
        .await
        .unwrap();
    stream.read_exact(&mut [0]).await.unwrap();
    drop(accepted);
    stream
}

fn native_context(data: &TlsConnectorData) -> usize {
    std::ptr::from_ref(data.config.ssl_context()) as usize
}

/// Connector data for `config` as a connector owning `contexts` builds it: trust-anchored
/// policies share native contexts through that connector's cache.
fn connector_data(contexts: &BoringServerTrustCache, config: &TlsClientConfig) -> TlsConnectorData {
    let verification = contexts
        .server_verification(config.as_extensions())
        .unwrap();
    TlsConnectorData::from_client_config(config, verification.as_ref(), contexts).unwrap()
}

/// Each connection of a shared context leases its sink: the context alone, even cached,
/// is no user, and a cache hit is a user again of the very same sink.
#[tokio::test]
async fn every_connection_of_a_shared_context_leases_its_keylog_sink() {
    let server = Server::new(SslVersion::TLS1_3);
    let sink = Arc::new(RecordingKeyLog::default());
    let dyn_sink: Arc<dyn KeyLogSink> = sink.clone();
    let config = trusting_config().with_keylog(KeyLogIntent::Custom(dyn_sink.clone()));
    let contexts = BoringServerTrustCache::default();
    let data = |config: &TlsClientConfig| connector_data(&contexts, config);

    let fresh = data(&config);
    assert_eq!(
        (sink.users(), sink.acquires()),
        (1, 1),
        "a fresh context acquires"
    );
    let hit = data(&config);
    assert_eq!(native_context(&fresh), native_context(&hit), "a cache hit");
    assert_eq!(
        (sink.users(), sink.acquires()),
        (2, 2),
        "a cache hit acquires again"
    );
    drop(hit);
    assert_eq!(sink.users(), 1);

    let stream = open_connection(&server, fresh).await;
    assert!(sink.lines() > 0);
    assert_eq!(sink.users(), 1, "an open connection is still a user");
    drop(stream);
    assert_eq!(sink.users(), 0);
    assert_eq!(sink.idle_lines(), 0, "every line arrived while in use");

    drop(config);
    assert!(
        Arc::strong_count(&dyn_sink) > 2,
        "the cached context retains the idle sink"
    );

    let before = sink.lines();
    let again = data(&trusting_config().with_keylog(KeyLogIntent::Custom(dyn_sink.clone())));
    assert_eq!(sink.users(), 1, "reusing the cached context acquires");
    let stream = open_connection(&server, again).await;
    assert!(
        sink.lines() > before,
        "the reused context logs real handshake lines"
    );
    drop(stream);
    assert_eq!(sink.users(), 0);
    assert_eq!((sink.acquires(), sink.releases()), (3, 3));
    assert_eq!(sink.idle_lines(), 0);
}

/// The process-wide context cache and the connector-local session contexts lease per connection.
#[tokio::test]
async fn connector_paths_lease_per_connection() {
    let server = Server::new(SslVersion::TLS1_3);
    let sink = Arc::new(RecordingKeyLog::default());
    let config = trusting_config().with_keylog(KeyLogIntent::Custom(sink.clone()));

    for _ in 0..3 {
        let stream = open_connection(&server, TlsConnectorData::try_from(&config).unwrap()).await;
        assert_eq!(sink.users(), 1);
        drop(stream);
        assert_eq!(sink.users(), 0);
    }

    // A caller-held context is no user until it configures a connection.
    let context = TlsConnectorContextBuilder::try_from(&config)
        .unwrap()
        .with_session_store(cache())
        .build();
    assert_eq!(sink.users(), 0);
    let stream = open_connection(&server, context.configure().unwrap()).await;
    assert_eq!(sink.users(), 1);
    drop(stream);
    assert_eq!(sink.users(), 0);
    assert_eq!((sink.acquires(), sink.releases()), (4, 4));
    assert!(sink.lines() > 0);
    assert_eq!(sink.idle_lines(), 0);
}

/// A configured connection that never handshakes still releases its lease.
#[test]
fn an_unused_connection_releases_its_lease() {
    let sink = Arc::new(RecordingKeyLog::default());
    let config = trusting_config().with_keylog(KeyLogIntent::Custom(sink.clone()));
    let data = TlsConnectorData::try_from(&config).unwrap();
    assert_eq!(sink.users(), 1);
    drop(data);
    let mut data = TlsConnectorData::try_from(&config).unwrap();
    data.server_name = Some(ServerName::from(Domain::from_static("a.test")));
    drop(data.into_ssl().unwrap());
    assert_eq!(sink.users(), 0);
    assert_eq!((sink.acquires(), sink.releases()), (2, 2));
}

/// Configs each bring their own rotating sink, are used once and dropped while the shared
/// cache keeps their contexts: an open connection keeps its writer, and every writer is
/// gone once its connections are, instead of one thread lingering per config.
#[tokio::test]
async fn rotating_sinks_of_dropped_configs_stop_their_writers() {
    const CONFIGS: usize = 8;
    let server = Server::new(SslVersion::TLS1_3);
    let contexts = BoringServerTrustCache::new(NonZeroUsize::new(64).unwrap());
    let dir = rama_utils::fs::tempdir().unwrap();
    let mut sinks = Vec::new();
    for i in 0..CONFIGS {
        let rotating = RotatingFileKeyLogSink::try_open(
            dir.path().join(i.to_string()),
            RotationPeriod::HOURLY,
        )
        .unwrap()
        .with_idle_grace(Duration::from_millis(2));
        let dyn_sink: Arc<dyn KeyLogSink> = Arc::new(rotating.clone());
        let config = trusting_config().with_keylog(KeyLogIntent::Custom(dyn_sink.clone()));
        let stream = open_connection(&server, connector_data(&contexts, &config)).await;
        // Many idle graces pass; the open connection is still a user.
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert!(rotating.writer_active(), "config {i}: in use, writer kept");
        drop(stream);
        drop(config);
        assert!(
            Arc::strong_count(&dyn_sink) > 1,
            "config {i}: context cached"
        );
        sinks.push(rotating);
    }
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    while sinks.iter().any(RotatingFileKeyLogSink::writer_active) {
        assert!(
            std::time::Instant::now() < deadline,
            "writers outlive their use"
        );
        tokio::time::sleep(Duration::from_millis(2)).await;
    }
    for (i, sink) in sinks.iter().enumerate() {
        let written = std::fs::read_dir(sink.dir())
            .unwrap()
            .filter_map(Result::ok)
            .map(|entry| std::fs::read_to_string(entry.path()).unwrap_or_default())
            .collect::<String>();
        assert!(
            written.contains("CLIENT_TRAFFIC_SECRET_0"),
            "config {i}: {written:?}"
        );
    }
}
