//! python3 examples/tests/browser_profile/native_postgres.py cargo test -p rama-cli --bin rama -- --ignored export_mixed_revisions
use super::super::super::{collector, migrations};
use super::*;
use rama::{
    extensions::Extensions,
    http::{
        HeaderMap, HeaderValue, Method, Version,
        proto::h2::{PseudoHeader, PseudoHeaderOrder, ext::ReceivedHeadersPriority},
    },
    ua::profile::{
        analysis::profile::analyze_profile_evidence,
        capture::{
            completeness::ProfileCaptureCompleteness,
            http2::{H2Capture, H2CaptureLimits, H2CapturedFrame, H2CapturedSetting},
            joint::{CaptureLevel, CapturedSlot, CapturedSlotKind, JointCapture},
        },
        format::compiled::{decode_compiled_profiles, encode_compiled_profiles},
        model::identity::{ConnectionContext, ConnectionIpFamily, Transport},
    },
    utils::octets::mib,
};

fn request(
    revision: u16,
    dest: &'static str,
    transport: Option<Transport>,
    extra: bool,
) -> ProfileCapture {
    let ext = Extensions::new();
    ext.insert(
        [
            PseudoHeader::Method,
            PseudoHeader::Authority,
            PseudoHeader::Scheme,
            PseudoHeader::Path,
        ]
        .into_iter()
        .collect::<PseudoHeaderOrder>(),
    );
    if revision >= 2 {
        ext.insert(ReceivedHeadersPriority::Omitted);
    }
    let mut headers = HeaderMap::new();
    headers.insert("sec-fetch-dest", HeaderValue::from_static(dest));
    if extra {
        headers.insert("accept", HeaderValue::from_static("*/*"));
    }
    let mut capture = collector::request_capture(
        ProfileKey::new("revision-test"),
        ConnectionContext {
            transport,
            ..Default::default()
        },
        Version::HTTP_2,
        Method::GET,
        None,
        &headers,
        &ext,
    )
    .unwrap();
    capture.revision = revision;
    capture
}

fn connection(
    revision: u16,
    setting: Option<u16>,
    ip_family: Option<ConnectionIpFamily>,
) -> ProfileCapture {
    let slots = setting.map(|id| CapturedSlot {
        kind: CapturedSlotKind::Http2EarlyFrames,
        value: H2Capture {
            completeness: ProfileCaptureCompleteness::Complete,
            frames: Box::new([H2CapturedFrame::Settings {
                ack: false,
                entries: Box::new([H2CapturedSetting { id, value: 1 }]),
            }]),
        }
        .canonical(H2CaptureLimits::default())
        .unwrap(),
    });
    ProfileCapture {
        profile: ProfileKey::new("revision-test"),
        revision,
        flow: None,
        connection: ConnectionContext {
            ip_family,
            ..Default::default()
        },
        joint: JointCapture {
            level: CaptureLevel::Connection,
            completeness: ProfileCaptureCompleteness::Complete,
            slots: slots.into_iter().collect(),
        },
    }
}

#[tokio::test]
#[ignore = "requires a disposable browser_profile PostgreSQL fixture"]
async fn export_mixed_revisions() {
    // Workspace CI also runs all ignored tests without a database. Only the
    // browser fixture may supply the database for this destructive test.
    if std::env::var_os("RAMA_BROWSER_TEST_PG_NATIVE").is_none()
        && std::env::var_os("RAMA_BROWSER_TEST_PG_CONTAINER").is_none()
    {
        eprintln!("skipping export_mixed_revisions outside the disposable PostgreSQL fixture");
        return;
    }
    let url = std::env::var("RAMA_BROWSER_CAPTURE_DATABASE_URL").unwrap();
    let (mut client, driver) = tokio_postgres::connect(&url, tokio_postgres::NoTls)
        .await
        .unwrap();
    tokio::spawn(driver);
    let isolated = client.query_one("SELECT current_setting('rama.fp_test',true)='isolated' AND current_database()='rama_fp_capture'", &[]).await.unwrap();
    assert!(isolated.get::<_, bool>(0));
    migrations::apply(&mut client).await.unwrap();
    let limits = StoreLimits {
        ingestion: IngestionBatchLimits::default(),
        capture: JointCaptureLimits::default(),
        retained: [32, 32, 128, 256, 64, 2048, mib(4)],
        checkpoint_bytes: kib(16),
    };
    let tls = Some(Transport::TlsTcp);
    let v6 = Some(ConnectionIpFamily::V6);
    let rows = [
        (99, false, request(2, "image", tls, false)),
        (100, true, request(2, "image", tls, false)),
        (100, false, request(1, "image", tls, false)),
        (100, false, request(1, "script", None, false)),
        (100, false, request(1, "script", tls, true)),
        (100, false, request(2, "script", tls, false)),
        (100, false, request(2, "script", tls, true)),
        (100, false, request(2, "script", tls, true)),
        (100, false, connection(0, Some(1), None)),
        (100, false, connection(1, Some(3), None)),
        (100, false, connection(2, Some(4), None)),
        (100, false, connection(1, None, None)),
        (100, false, connection(1, Some(1), v6)),
    ];
    let id = rows[0].2.profile.canonical(kib(16)).unwrap().id;
    for (n, (day, authorized, capture)) in rows.into_iter().enumerate() {
        let attempt = IngestionAttempt {
            authorized,
            observation_day: day,
            observation: ObservationId {
                run: CaptureRunId::new(day, [n as u8; 12]).0,
                sequence: 1,
            },
        };
        assert!(
            ingest(&mut client, day, attempt, &capture, [2; 32], limits)
                .await
                .unwrap()
        );
    }
    for (days, cap) in [(1, 8192), (2, 8192), (1, 11)] {
        let analysis = ProfileAnalysisLimits {
            stored_scopes: cap,
            ..Default::default()
        };
        let (evidence, seed, counts) =
            load_profile(&mut client, false, id, 100, days, analysis, limits)
                .await
                .unwrap()
                .unwrap();
        // Two superseded requests with three scopes each, two connections with two each.
        assert_eq!(counts.superseded_scopes, if days == 1 { 10 } else { 13 });
        assert_eq!(counts.stored_scopes, 13);
        assert_eq!(counts.dropped_stored_scopes, 13_usize.saturating_sub(cap));
        let profile =
            analyze_profile_evidence(&evidence, false, seed, 100, days, analysis).unwrap();
        let compact = encode_compiled_profiles(std::slice::from_ref(&profile)).unwrap();
        let decoded = decode_compiled_profiles(&compact).unwrap();
        for p in [&profile, &decoded[0]] {
            let mut covered = BTreeSet::new();
            for s in &p.scopes {
                let revision = s.context.revision;
                let key = if let Some(FlowKey::Http {
                    fetch: Some(fetch), ..
                }) = &s.flow
                {
                    let dest = fetch.destination.as_deref().unwrap();
                    assert_eq!(revision, if dest == "image" && days == 1 { 1 } else { 2 });
                    dest
                } else if s.context.connection.ip_family == v6 {
                    assert_eq!(revision, 1);
                    "v6"
                } else if revision == 2 {
                    "h2"
                } else {
                    assert_eq!(revision, 1);
                    "cleartext"
                };
                if s.observations.domain == CanonicalDomain::Joint {
                    covered.insert(key);
                }
            }
            assert_eq!(
                covered,
                BTreeSet::from(["cleartext", "h2", "v6", "image", "script"])
            );
        }
    }
    check_connection_kinds(&mut client, limits).await;
    let tiny = ProfileAnalysisLimits {
        bytes: 64,
        ..Default::default()
    };
    let error = load_profile(&mut client, false, id, 100, 1, tiny, limits)
        .await
        .unwrap_err();
    assert!(error.find_cause::<ProfileReadLimit>().is_some());
}

fn tls(revision: u16, http1: bool, paired: bool) -> ProfileCapture {
    use rama::tls::ExtensionId;
    use rama::ua::profile::capture::tls::{
        TlsCapture, TlsCaptureLimits, TlsCaptureTransport, TlsCapturedExtension,
        TlsCapturedExtensionValue as Value,
    };
    let mut capture = connection(revision, None, None);
    let slot = |kind, ech| CapturedSlot {
        kind,
        value: TlsCapture {
            completeness: ProfileCaptureCompleteness::Complete,
            transport: TlsCaptureTransport::Tcp,
            protocol_version: 771,
            ciphers: Box::new([4865]),
            compression: Box::new([0]),
            extensions: vec![
                TlsCapturedExtension {
                    id: 16,
                    value: Value::Protocols(
                        vec![if http1 {
                            Box::from(&b"http/1.1"[..])
                        } else {
                            Box::from(&b"h2"[..])
                        }]
                        .into(),
                    ),
                },
                TlsCapturedExtension {
                    id: u16::from(ExtensionId::TRUST_ANCHORS),
                    value: if revision == 0 {
                        Value::ConnectionLength(4)
                    } else {
                        Value::Literal(Box::new([0, 2, 1, 1]))
                    },
                },
                TlsCapturedExtension {
                    id: 65037,
                    value: ech,
                },
            ]
            .into(),
        }
        .canonical(TlsCaptureLimits::default())
        .unwrap(),
    };
    let outer = Value::EchOuter {
        kdf: 1,
        aead: 1,
        enc: 32,
        payload: 144,
    };
    capture.joint.slots = if paired {
        vec![
            slot(CapturedSlotKind::TcpTls, Value::EchInner),
            slot(CapturedSlotKind::TlsOuter, outer),
        ]
        .into()
    } else {
        vec![slot(CapturedSlotKind::TcpTls, outer)].into()
    };
    capture
}

async fn check_connection_kinds(client: &mut Client, limits: StoreLimits) {
    let key = ProfileKey::new("revision-tls");
    for (n, mut capture) in [
        tls(0, false, false),
        tls(1, true, false),
        tls(1, false, true),
        tls(2, false, false),
    ]
    .into_iter()
    .enumerate()
    {
        capture.profile = key.clone();
        let attempt = IngestionAttempt {
            authorized: false,
            observation_day: 100,
            observation: ObservationId {
                run: CaptureRunId::new(100, [42; 12]).0,
                sequence: n as u64 + 1,
            },
        };
        ingest(client, 100, attempt, &capture, [2; 32], limits)
            .await
            .unwrap();
    }
    let id = key.canonical(kib(16)).unwrap().id;
    let (evidence, _, counts) = load_profile(
        client,
        false,
        id,
        100,
        1,
        ProfileAnalysisLimits::default(),
        limits,
    )
    .await
    .unwrap()
    .unwrap();
    // Length-only trust anchors must retire even when the structure changed.
    assert_eq!(counts.superseded_scopes, 2);
    let mut revisions: Vec<_> = evidence
        .scopes
        .iter()
        .filter(|s| s.window.domain == CanonicalDomain::Joint)
        .map(|s| {
            ProfileObservationScope::from_canonical(&s.scope, kib(16))
                .unwrap()
                .revision
        })
        .collect();
    revisions.sort_unstable();
    assert_eq!(revisions, [1, 1, 2]);
}

#[test]
fn h3_bootstrap_requires_a_retained_request_in_the_same_context() {
    use rama::http::proto::h3::observation::ObservedEncoderBindings;
    use rama::ua::profile::{
        capture::{
            headers::{HeaderCapture, HeaderCapturePolicy},
            http3::bootstrap::{H3BootstrapCapture, H3BootstrapLimits},
        },
        evidence::collector::ProfileEvidenceCollector,
    };
    let mut recipe = request(2, "document", Some(Transport::QuicTls), false);
    recipe.flow = Some(FlowKey::Http {
        version: Version::HTTP_3,
        method: Method::GET,
        initiator: None,
        fetch: None,
        connection: recipe.connection.clone(),
    });
    recipe.joint.slots = Box::new([CapturedSlot {
        kind: CapturedSlotKind::Headers,
        value: HeaderCapture {
            completeness: ProfileCaptureCompleteness::Complete,
            version: Version::HTTP_3,
            fields: Box::default(),
        }
        .canonical(&HeaderCapturePolicy::default())
        .unwrap(),
    }]);
    let id = recipe
        .joint
        .canonical(JointCaptureLimits::default())
        .unwrap()
        .id;
    let mut captures = ProfileEvidenceCollector::new(
        &recipe.profile,
        false,
        CaptureRunId::new(100, [1; 12]),
        [2; 32],
        100,
        ProfileAnalysisLimits::default(),
    )
    .unwrap();
    captures.observe(100, &recipe).unwrap();
    let mut ipv6 = recipe.clone();
    ipv6.connection.ip_family = Some(ConnectionIpFamily::V6);
    ipv6.flow = Some(FlowKey::Http {
        version: Version::HTTP_3,
        method: Method::POST,
        initiator: None,
        fetch: None,
        connection: ipv6.connection.clone(),
    });
    captures.observe(100, &ipv6).unwrap();
    for (ip, request, method) in [
        (None, id, Method::GET),
        (None, id, Method::POST),
        (None, ValueId([9; 32]), Method::GET),
        (Some(ConnectionIpFamily::V6), id, Method::GET),
    ] {
        let mut start = connection(1, None, ip);
        start.joint.slots = Box::new([CapturedSlot {
            kind: CapturedSlotKind::Http3Bootstrap,
            value: H3BootstrapCapture {
                request,
                method,
                fields: 4,
                bindings: ObservedEncoderBindings {
                    stream_id: 0,
                    complete: true,
                    insertions: Vec::new(),
                },
            }
            .canonical(H3BootstrapLimits::default())
            .unwrap(),
        }]);
        captures.observe(100, &start).unwrap();
    }
    let mut scopes = captures.finish().scopes.into_vec();
    let mut bootstraps = BTreeMap::new();
    for scope in scopes.iter().filter(|s| s.flow.is_none()) {
        let (_, request) = connection_capture_kind(&scope.structure, kib(16)).unwrap();
        bootstraps.insert(scope.structure.id, request.unwrap());
    }
    // A missing recipe at the same revision cannot be due to supersession.
    // Keep that connection for ordinary HTTP/3 operations.
    let mut current = scopes.clone();
    for scope in current.iter_mut().filter(|s| s.flow.is_none()) {
        let mut context = ProfileObservationScope::from_canonical(&scope.scope, kib(16)).unwrap();
        context.revision = 2;
        scope.scope = context.canonical(kib(16)).unwrap();
    }
    assert_eq!(
        remove_unbound_bootstraps(&mut current, &bootstraps, kib(16)).unwrap(),
        0
    );
    assert_eq!(
        remove_unbound_bootstraps(&mut scopes, &bootstraps, kib(16)).unwrap(),
        6
    );
    assert_eq!(scopes.len(), 6);
    for scope in scopes.iter().filter(|s| s.flow.is_none()) {
        assert_eq!(bootstraps[&scope.structure.id], (id, Method::GET));
        assert_eq!(
            ProfileObservationScope::from_canonical(&scope.scope, kib(16))
                .unwrap()
                .connection
                .ip_family,
            None
        );
    }
}
