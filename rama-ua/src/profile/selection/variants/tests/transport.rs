use super::{
    super::{FlowVersions, eligible_request_scopes},
    *,
};

const TRANSPORTS: [Transport; 4] = [
    Transport::Tcp,
    Transport::TlsTcp,
    Transport::QuicTls,
    Transport::Quic,
];

/// A WebSocket handshake in the form `version` sends it.
fn websocket(version: Version, metadata: bool, transport: Option<Transport>) -> FlowKey {
    FlowKey::Http {
        version,
        method: if version == Version::HTTP_11 {
            Method::GET
        } else {
            Method::CONNECT
        },
        initiator: Some(RequestInitiator::Ws),
        fetch: metadata.then(|| FetchContext {
            mode: Some("websocket".into()),
            site: Some("same-origin".into()),
            destination: Some("websocket".into()),
            user_activation: None,
        }),
        connection: ConnectionContext {
            transport,
            ..ConnectionContext::default()
        },
    }
}

/// The capabilities of a connection on `transport` speaking `version`.
fn run(transport: Transport, version: Version) -> CapabilitySet {
    CapabilitySet {
        h1: version == Version::HTTP_11,
        h2: version == Version::HTTP_2,
        h3: version == Version::HTTP_3,
        tls_tcp: transport == Transport::TlsTcp,
        tls_quic: transport == Transport::QuicTls,
        quic: matches!(transport, Transport::QuicTls | Transport::Quic),
    }
}

/// A profile whose request scopes, tagged `10 + index`, each hold one of `flows` with a
/// distinct variant; scope 0 is a connection scope.
fn analysis_with(flows: &[FlowKey]) -> AnalyzedProfile {
    let captured = profile("browser", h3_capabilities(), ConnectionContext::default());
    let mut analysis = AnalyzedProfile::clone(captured.captured.as_ref().unwrap());
    let mut scopes = vec![analysis.scopes[0].clone()];
    let (mut h1, mut h2, mut h3) = (vec![0], vec![0], vec![0]);
    for (index, flow) in flows.iter().enumerate() {
        let FlowKey::Http {
            version,
            connection,
            ..
        } = flow
        else {
            panic!("transport tests use HTTP flows");
        };
        let tag = 10 + u8::try_from(index).unwrap();
        let canonical = flow.canonical(MAXIMUM_IDENTITY_BYTES).unwrap();
        let mut request = scope(
            tag,
            analysis.id,
            Some(canonical.id),
            connection.clone(),
            vec![(variant(*version, tag), 4)],
        );
        request.flow = Some(flow.clone());
        match *version {
            Version::HTTP_11 => h1.push(scopes.len()),
            Version::HTTP_2 => h2.push(scopes.len()),
            _ => h3.push(scopes.len()),
        }
        scopes.push(request);
    }
    let all = Some((0..scopes.len()).collect::<Box<[usize]>>());
    analysis.components = AnalyzedProfileComponents {
        h1: Some(h1.into()),
        h2: Some(h2.into()),
        h3: Some(h3.into()),
        tls_tcp: all.clone(),
        tls_quic: all.clone(),
        quic: all,
    };
    analysis.scopes = scopes.into();
    analysis
}

/// A request variant told apart from the others by its number of cookie fields.
fn variant(version: Version, tag: u8) -> CanonicalValue {
    request_variant_with_headers(
        version,
        (0..u32::from(tag - 9))
            .map(|occurrence| HeaderOccurrence {
                name: HeaderName::from_static("cookie"),
                occurrence,
                sensitive: true,
                representation: None,
                value: HeaderValueSource::Request(RequestBinding::Cookie),
            })
            .collect(),
    )
}

/// Tags of the request scopes a request for `flow` may draw from on a `required` connection.
fn eligible(analysis: &AnalyzedProfile, flow: &FlowKey, required: CapabilitySet) -> Vec<u8> {
    let FlowKey::Http { version, .. } = flow else {
        panic!("transport tests use HTTP flows");
    };
    let canonical = flow.canonical(MAXIMUM_IDENTITY_BYTES).unwrap();
    let mut tags: Vec<_> = eligible_request_scopes(
        analysis,
        &ConnectionContext::default(),
        flow,
        canonical.id,
        *version,
        required,
    )
    .map(|(_index, scope, _distance)| scope.id.0[0])
    .collect();
    tags.sort_unstable();
    tags
}

#[test]
fn a_known_transport_serves_only_its_own_connections_and_an_unknown_one_serves_all() {
    let recorded: Vec<_> = [None]
        .into_iter()
        .chain(TRANSPORTS.into_iter().map(Some))
        .collect();
    let flows: Vec<_> = recorded
        .iter()
        .map(|transport| websocket(Version::HTTP_2, true, *transport))
        .collect();
    let analysis = analysis_with(&flows);
    let requested = websocket(Version::HTTP_2, true, None);
    for transport in TRANSPORTS {
        let expected: Vec<u8> = recorded
            .iter()
            .enumerate()
            .filter(|(_index, recorded)| recorded.is_none_or(|recorded| recorded == transport))
            .map(|(index, _recorded)| 10 + u8::try_from(index).unwrap())
            .collect();
        assert_eq!(
            eligible(&analysis, &requested, run(transport, Version::HTTP_2)),
            expected,
            "{transport:?}"
        );
    }
}

#[test]
fn only_http1_scopes_without_a_transport_are_judged_by_their_fetch_metadata() {
    let secure = run(Transport::TlsTcp, Version::HTTP_2);
    // An HTTP/2 handshake without metadata beside ones with it stays eligible over TLS.
    let analysis = analysis_with(&[
        websocket(Version::HTTP_2, false, None),
        websocket(Version::HTTP_2, true, None),
    ]);
    let requested = websocket(Version::HTTP_2, false, None);
    assert_eq!(eligible(&analysis, &requested, secure), [10, 11]);

    let secure = run(Transport::TlsTcp, Version::HTTP_11);
    let requested = websocket(Version::HTTP_11, false, None);
    let unknown = analysis_with(&[
        websocket(Version::HTTP_11, false, None),
        websocket(Version::HTTP_11, true, None),
    ]);
    assert_eq!(eligible(&unknown, &requested, secure), [11]);
    assert_eq!(
        eligible(&unknown, &requested, run(Transport::Tcp, Version::HTTP_11)),
        [10, 11]
    );
    // A recorded transport replaces the guess.
    let recorded_tls = analysis_with(&[
        websocket(Version::HTTP_11, false, Some(Transport::TlsTcp)),
        websocket(Version::HTTP_11, true, None),
    ]);
    assert_eq!(eligible(&recorded_tls, &requested, secure), [10, 11]);
    let recorded_tcp = analysis_with(&[
        websocket(Version::HTTP_11, false, Some(Transport::Tcp)),
        websocket(Version::HTTP_11, true, None),
    ]);
    assert_eq!(eligible(&recorded_tcp, &requested, secure), [11]);
}

/// Whether a request pinned to the variant of each scope in `flows` replays on a TLS connection.
fn pins_replay(version: Version, flows: &[FlowKey]) -> Vec<bool> {
    let required = run(Transport::TlsTcp, version);
    let context = ConnectionContext::default();
    let mut captured = profile("browser", required, context.clone());
    let analysis = analysis_with(flows);
    let source = Arc::make_mut(captured.captured.as_mut().unwrap());
    let mut scopes = vec![source.scopes[0].clone()];
    scopes.extend(analysis.scopes[1..].iter().cloned());
    let all = Some((0..scopes.len()).collect::<Box<[usize]>>());
    if version == Version::HTTP_11 {
        source.components.h1 = all.clone();
    } else {
        source.components.h2 = all.clone();
    }
    source.components.tls_tcp = all;
    source.scopes = scopes.into();
    let database: UserAgentDatabase = [captured].into_iter().collect();
    let flow = websocket(version, false, None);
    (0..flows.len())
        .map(|index| {
            let pin = variant(version, 10 + u8::try_from(index).unwrap()).id;
            let mut query = SelectionRequest {
                client: ProfileSelector::default(),
                required,
                flow: flow.clone(),
                pins: VariantPins::default(),
            };
            query.pins.request = Some(pin);
            let selected = match database.select(&query, ProfileSeed([5; 32]), DrawKey([5; 32])) {
                Ok(selected) => selected,
                Err(SelectionError::IncompatiblePin(refused)) if refused == pin => return false,
                Err(error) => panic!("{error}"),
            };
            let connection = selected
                .connection(&context, ProfileSeed([5; 32]), DrawKey([6; 32]))
                .unwrap();
            let drawn = selected
                .request(
                    &connection,
                    &flow,
                    &HeaderMap::new(),
                    ProfileSeed([5; 32]),
                    DrawKey([7; 32]),
                )
                .unwrap();
            assert_eq!(drawn.variant, pin);
            true
        })
        .collect()
}

#[test]
fn a_pin_to_a_handshake_without_fetch_metadata_follows_the_transport_rules() {
    // Older builds of a browser send the HTTP/2 handshake without Fetch metadata.
    assert_eq!(
        pins_replay(
            Version::HTTP_2,
            &[
                websocket(Version::HTTP_2, false, None),
                websocket(Version::HTTP_2, true, None),
            ],
        ),
        [true, true]
    );
    assert_eq!(
        pins_replay(
            Version::HTTP_11,
            &[
                websocket(Version::HTTP_11, false, None),
                websocket(Version::HTTP_11, true, None),
            ],
        ),
        [false, true]
    );
    assert_eq!(
        pins_replay(
            Version::HTTP_11,
            &[
                websocket(Version::HTTP_11, false, Some(Transport::TlsTcp)),
                websocket(Version::HTTP_11, true, None),
            ],
        ),
        [true, true]
    );
}

#[test]
fn flow_versions_skip_scopes_recorded_on_another_transport() {
    let analysis = analysis_with(&[
        websocket(Version::HTTP_11, true, Some(Transport::Tcp)),
        websocket(Version::HTTP_2, true, None),
        websocket(Version::HTTP_3, true, Some(Transport::QuicTls)),
    ]);
    let versions = FlowVersions::of(&analysis);
    let requested = websocket(Version::HTTP_2, true, None);
    let held = |transport| {
        let versions = versions.of_flow(&requested, transport).unwrap();
        (versions.h1, versions.h2, versions.h3)
    };
    assert_eq!(held(Transport::Tcp), (true, true, false));
    assert_eq!(held(Transport::TlsTcp), (false, true, false));
    assert_eq!(held(Transport::QuicTls), (false, true, true));
    assert_eq!(held(Transport::Quic), (false, true, false));
}

/// A navigation in the form `version` sends it, without Fetch metadata.
fn navigation(version: Version) -> FlowKey {
    FlowKey::Http {
        version,
        method: Method::GET,
        initiator: Some(RequestInitiator::Navigate),
        fetch: None,
        connection: ConnectionContext::default(),
    }
}

#[test]
fn flow_versions_hold_each_kind_only_under_the_versions_that_captured_it() {
    let analysis = analysis_with(&[
        websocket(Version::HTTP_11, true, None),
        navigation(Version::HTTP_2),
    ]);
    let versions = FlowVersions::of(&analysis);
    let held = |flow: &FlowKey| {
        let versions = versions.of_flow(flow, Transport::TlsTcp).unwrap();
        (versions.h1, versions.h2, versions.h3)
    };
    assert_eq!(held(&navigation(Version::HTTP_11)), (false, true, false));
    assert_eq!(
        held(&websocket(Version::HTTP_2, true, None)),
        (true, false, false)
    );
}

#[test]
fn a_tcp_offer_narrows_to_the_one_version_holding_a_flow_of_the_request_kind() {
    let tcp = CapabilitySet {
        h1: true,
        h2: true,
        tls_tcp: true,
        ..CapabilitySet::default()
    };
    let websocket_over_h1 = websocket(Version::HTTP_11, true, None);
    for (flows, requested, expected) in [
        (
            vec![websocket_over_h1.clone(), navigation(Version::HTTP_2)],
            navigation(Version::HTTP_2),
            Some(Version::HTTP_2),
        ),
        (
            vec![websocket_over_h1.clone(), navigation(Version::HTTP_2)],
            websocket_over_h1,
            Some(Version::HTTP_11),
        ),
        (
            vec![navigation(Version::HTTP_11), navigation(Version::HTTP_2)],
            navigation(Version::HTTP_2),
            None,
        ),
    ] {
        let database: UserAgentDatabase = [UserAgentProfile::from_captured(analysis_with(&flows))]
            .into_iter()
            .collect();
        let selected = database
            .select(
                &SelectionRequest {
                    client: ProfileSelector::default(),
                    required: tcp,
                    flow: requested.clone(),
                    pins: VariantPins::default(),
                },
                ProfileSeed([1; 32]),
                DrawKey([2; 32]),
            )
            .unwrap_or_else(|error| panic!("{requested:?}: {error}"));
        let narrowed = selected.for_flow_version();
        assert_eq!(
            narrowed.as_ref().map(|(version, _)| *version),
            expected,
            "{requested:?}"
        );
        if let Some((version, narrowed)) = narrowed {
            let required = narrowed.required();
            assert_eq!(
                (required.h1, required.h2),
                (version == Version::HTTP_11, version == Version::HTTP_2)
            );
            assert!(required.tls_tcp);
        }
    }
}

#[test]
fn a_selection_matches_a_flow_only_on_the_transport_of_its_connection() {
    let select = |transport| {
        let mut recorded = navigation(Version::HTTP_11);
        if let FlowKey::Http { connection, .. } = &mut recorded {
            connection.transport = Some(transport);
        }
        let database: UserAgentDatabase =
            [UserAgentProfile::from_captured(analysis_with(&[recorded]))]
                .into_iter()
                .collect();
        database.select(
            &SelectionRequest {
                client: ProfileSelector::default(),
                required: run(Transport::TlsTcp, Version::HTTP_11),
                flow: navigation(Version::HTTP_11),
                pins: VariantPins::default(),
            },
            ProfileSeed([1; 32]),
            DrawKey([2; 32]),
        )
    };
    let selected = select(Transport::TlsTcp).unwrap();
    let connection = selected
        .connection(
            &ConnectionContext::default(),
            ProfileSeed([1; 32]),
            DrawKey([2; 32]),
        )
        .unwrap();
    selected
        .request(
            &connection,
            &navigation(Version::HTTP_11),
            &HeaderMap::new(),
            ProfileSeed([1; 32]),
            DrawKey([3; 32]),
        )
        .unwrap();
    assert!(matches!(
        select(Transport::Tcp),
        Err(SelectionError::MissingFlow)
    ));
}
