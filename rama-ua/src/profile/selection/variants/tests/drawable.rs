use super::*;

const SEED: ProfileSeed = ProfileSeed([5; 32]);

const TLS_TCP: CapabilitySet = CapabilitySet {
    h1: true,
    h2: true,
    h3: false,
    tls_tcp: true,
    tls_quic: false,
    quic: false,
};

/// A request variant told apart from the others by its number of cookie fields.
fn request_capture(version: Version, tag: u8) -> CanonicalValue {
    request_variant_with_headers(
        version,
        (0..=u32::from(tag))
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

/// A navigation with Fetch metadata, as a secure page sends it.
fn secure_navigation(context: ConnectionContext, version: Version) -> FlowKey {
    FlowKey::Http {
        version,
        method: Method::GET,
        initiator: None,
        fetch: Some(FetchContext {
            mode: Some("navigate".into()),
            site: Some("none".into()),
            destination: Some("document".into()),
            user_activation: None,
        }),
        connection: context,
    }
}

/// A profile of connection scopes, each providing its capabilities in its context, and of
/// request scopes holding one flow each; request `index` holds `request_capture(_, index)`.
fn database(
    connections: &[(ConnectionContext, CapabilitySet)],
    requests: &[FlowKey],
) -> UserAgentDatabase {
    let connections: Vec<_> = (1..)
        .zip(connections)
        .map(|(tag, (context, provides))| (context.clone(), *provides, connection_variant(tag)))
        .collect();
    database_of(&connections, requests)
}

/// As [`database`], each connection scope holding the capture given for it.
fn database_of(
    connections: &[(ConnectionContext, CapabilitySet, CanonicalValue)],
    requests: &[FlowKey],
) -> UserAgentDatabase {
    let mut captured = profile("browser", h3_capabilities(), ConnectionContext::default());
    let analysis = Arc::make_mut(captured.captured.as_mut().unwrap());
    let mut scopes = Vec::new();
    let mut components: [Vec<usize>; 6] = Default::default();
    for (tag, (context, provides, capture)) in (1..).zip(connections) {
        for (slot, provided) in [
            provides.h1,
            provides.h2,
            provides.h3,
            provides.tls_tcp,
            provides.tls_quic,
            provides.quic,
        ]
        .into_iter()
        .enumerate()
        {
            if provided {
                components[slot].push(scopes.len());
            }
        }
        scopes.push(scope(
            tag,
            analysis.id,
            None,
            context.clone(),
            vec![(capture.clone(), 1)],
        ));
    }
    for (tag, flow) in (0..).zip(requests) {
        let FlowKey::Http {
            version,
            connection,
            ..
        } = flow
        else {
            panic!("requests are HTTP flows");
        };
        let canonical = flow.canonical(MAXIMUM_IDENTITY_BYTES).unwrap();
        let mut request = scope(
            100 + tag,
            analysis.id,
            Some(canonical.id),
            connection.clone(),
            vec![(request_capture(*version, tag), 4)],
        );
        request.flow = Some(flow.clone());
        let slot = match *version {
            Version::HTTP_2 => 1,
            Version::HTTP_3 => 2,
            _ => 0,
        };
        components[slot].push(scopes.len());
        scopes.push(request);
    }
    let [h1, h2, h3, tls_tcp, tls_quic, quic] = components.map(|indexes| Some(indexes.into()));
    analysis.components = AnalyzedProfileComponents {
        h1,
        h2,
        h3,
        tls_tcp,
        tls_quic,
        quic,
    };
    analysis.scopes = scopes.into();
    [captured].into_iter().collect()
}

fn select(
    database: &UserAgentDatabase,
    required: CapabilitySet,
    version: Version,
    pin: Option<ValueId>,
) -> Result<SelectedProfile, SelectionError> {
    let pins = VariantPins {
        connection: None,
        request: pin,
    };
    select_offer(database, required, version, pins, VersionOffer::Fixed)
}

fn select_offer(
    database: &UserAgentDatabase,
    required: CapabilitySet,
    version: Version,
    pins: VariantPins,
    offer: VersionOffer,
) -> Result<SelectedProfile, SelectionError> {
    database.select(
        &SelectionRequest {
            client: ProfileSelector::default(),
            required,
            flow: flow(ConnectionContext::default(), version),
            pins,
            offer,
        },
        SEED,
        DrawKey([6; 32]),
    )
}

/// The TCP HTTP versions `selected` offers.
fn offered(selected: &SelectedProfile) -> Vec<Version> {
    let required = selected.required();
    [
        (required.h1, Version::HTTP_11),
        (required.h2, Version::HTTP_2),
    ]
    .into_iter()
    .filter_map(|(offered, version)| offered.then_some(version))
    .collect()
}

/// The connection drawn for `selected` under `key` and the request then drawn on it, built
/// in the connection's context as the emulation layer builds it.
fn draw(
    selected: &SelectedProfile,
    version: Version,
    key: u8,
) -> Result<(ConnectionSelection, RequestSelection), SelectionError> {
    draw_in(selected, &ConnectionContext::default(), version, key)
}

/// As [`draw`], for a connection the caller opens in `context`.
fn draw_in(
    selected: &SelectedProfile,
    context: &ConnectionContext,
    version: Version,
    key: u8,
) -> Result<(ConnectionSelection, RequestSelection), SelectionError> {
    let connection = selected.connection(context, SEED, DrawKey([key; 32]))?;
    let request = selected.request(
        &connection,
        &flow(connection.effective.context.connection.clone(), version),
        &HeaderMap::new(),
        SEED,
        DrawKey([key; 32]),
    )?;
    Ok((connection, request))
}

fn with_token(token: bool) -> ConnectionContext {
    ConnectionContext {
        token_present: Some(token),
        ..ConnectionContext::default()
    }
}

#[test]
fn a_profile_is_selected_only_when_one_of_its_connections_draws_the_request() {
    let h3 = h3_capabilities();
    for (connection, request, selected) in [
        (false, false, true),
        (true, true, true),
        (false, true, false),
        (true, false, false),
    ] {
        let database = database(
            &[(with_token(connection), h3)],
            &[flow(with_token(request), Version::HTTP_3)],
        );
        let outcome = select(&database, h3, Version::HTTP_3, None);
        let context = format!("connection token {connection}, request token {request}");
        if selected {
            let selected = outcome.unwrap_or_else(|error| panic!("{context}: {error}"));
            draw(&selected, Version::HTTP_3, 1)
                .unwrap_or_else(|error| panic!("{context}: {error}"));
        } else {
            assert!(
                matches!(outcome, Err(SelectionError::MissingFlow)),
                "{context}"
            );
        }
    }
}

#[test]
fn the_connection_draw_keeps_to_the_connections_that_draw_the_request() {
    let h3 = h3_capabilities();
    for token in [false, true] {
        let database = database(
            &[(with_token(false), h3), (with_token(true), h3)],
            &[flow(with_token(token), Version::HTTP_3)],
        );
        let selected = select(&database, h3, Version::HTTP_3, None).unwrap();
        for key in 0..32 {
            let (connection, _request) = draw(&selected, Version::HTTP_3, key)
                .unwrap_or_else(|error| panic!("token {token} key {key}: {error}"));
            assert_eq!(
                connection.effective.context.connection.token_present,
                Some(token),
                "key {key}"
            );
        }
    }
}

#[test]
fn connections_that_all_draw_the_request_are_all_drawn() {
    let h3 = h3_capabilities();
    let database = database(
        &[(with_token(false), h3), (with_token(true), h3)],
        &[
            flow(with_token(false), Version::HTTP_3),
            flow(with_token(true), Version::HTTP_3),
        ],
    );
    let selected = select(&database, h3, Version::HTTP_3, None).unwrap();
    let mut tokens = [false; 2];
    for key in 0..64 {
        let (connection, _request) = draw(&selected, Version::HTTP_3, key).unwrap();
        let token = connection.effective.context.connection.token_present;
        tokens[usize::from(token.unwrap())] = true;
    }
    assert_eq!(tokens, [true; 2]);
}

#[test]
fn a_pinned_request_is_served_by_the_connection_that_draws_it() {
    let h3 = h3_capabilities();
    let database = database(
        &[(with_token(false), h3), (with_token(true), h3)],
        &[
            flow(with_token(false), Version::HTTP_3),
            flow(with_token(true), Version::HTTP_3),
        ],
    );
    for (tag, token) in [(0, false), (1, true)] {
        let pin = request_capture(Version::HTTP_3, tag).id;
        let selected = select(&database, h3, Version::HTTP_3, Some(pin)).unwrap();
        for key in 0..16 {
            let (connection, request) = draw(&selected, Version::HTTP_3, key).unwrap();
            assert_eq!(request.variant, pin);
            assert_eq!(
                connection.effective.context.connection.token_present,
                Some(token)
            );
        }
    }
    let unknown = request_capture(Version::HTTP_3, 9).id;
    assert!(matches!(
        select(&database, h3, Version::HTTP_3, Some(unknown)),
        Err(SelectionError::IncompatiblePin(pin)) if pin == unknown
    ));
}

#[test]
fn a_request_pin_hidden_by_fetch_metadata_elsewhere_is_served_on_its_own_connection() {
    let early = ConnectionContext {
        early_data: Some(false),
        ..ConnectionContext::default()
    };
    let only_h1 = CapabilitySet {
        h2: false,
        ..TLS_TCP
    };
    let database = database(
        &[(early.clone(), only_h1)],
        &[
            flow(early, Version::HTTP_11),
            secure_navigation(ConnectionContext::default(), Version::HTTP_11),
        ],
    );
    let pin = request_capture(Version::HTTP_11, 0).id;
    let selected = select(&database, only_h1, Version::HTTP_11, Some(pin)).unwrap();
    let (_connection, request) = draw(&selected, Version::HTTP_11, 1).unwrap();
    assert_eq!(request.variant, pin);
}

#[test]
fn a_request_pin_narrows_the_offer_to_the_version_holding_it() {
    let context = ConnectionContext::default();
    let database = database(
        &[(context.clone(), TLS_TCP)],
        &[
            flow(context.clone(), Version::HTTP_11),
            flow(context, Version::HTTP_2),
        ],
    );
    for requested in [Version::HTTP_11, Version::HTTP_2] {
        for offer in [VersionOffer::Fixed, VersionOffer::Narrowed] {
            let unpinned =
                select_offer(&database, TLS_TCP, requested, VariantPins::default(), offer).unwrap();
            assert_eq!(offered(&unpinned), [Version::HTTP_11, Version::HTTP_2]);
        }
        for (tag, held) in [(0, Version::HTTP_11), (1, Version::HTTP_2)] {
            let pin = request_capture(held, tag).id;
            let pins = VariantPins {
                connection: None,
                request: Some(pin),
            };
            let context = format!("{requested:?} pinned to {held:?}");
            // A fixed offer of both versions has no request to draw under the other one.
            assert!(
                matches!(
                    select_offer(&database, TLS_TCP, requested, pins, VersionOffer::Fixed),
                    Err(SelectionError::IncompatiblePin(unserved)) if unserved == pin
                ),
                "{context}"
            );
            let narrowed =
                select_offer(&database, TLS_TCP, requested, pins, VersionOffer::Narrowed).unwrap();
            assert_eq!(offered(&narrowed), [held], "{context}");
            let (_connection, request) = draw(&narrowed, held, 1).unwrap();
            assert_eq!(request.variant, pin, "{context}");
        }
    }
}

#[test]
fn a_negotiated_version_is_served_only_when_its_request_can_be_drawn() {
    let context = ConnectionContext::default();
    let database = database(
        &[(context.clone(), TLS_TCP)],
        &[
            flow(context.clone(), Version::HTTP_11),
            flow(context, Version::HTTP_2),
        ],
    );
    let only_h2 = CapabilitySet {
        h1: false,
        ..TLS_TCP
    };
    let unpinned = select(&database, only_h2, Version::HTTP_2, None).unwrap();
    let widened = unpinned.for_negotiated(Version::HTTP_11).unwrap();
    draw(&widened, Version::HTTP_11, 1).unwrap();

    let pin = request_capture(Version::HTTP_2, 1).id;
    let pinned = select(&database, only_h2, Version::HTTP_2, Some(pin)).unwrap();
    assert!(pinned.for_negotiated(Version::HTTP_11).is_none());
}

#[test]
fn a_request_selected_fresh_is_drawn_on_the_connection_context_opened_later() {
    let resumed = ConnectionContext {
        resumption: ResumptionContext::Resumed,
        ..ConnectionContext::default()
    };
    let only_h2 = CapabilitySet {
        h1: false,
        ..TLS_TCP
    };
    let fresh = ConnectionContext::default();
    let database = database(
        &[(fresh.clone(), only_h2), (resumed.clone(), only_h2)],
        &[
            flow(fresh.clone(), Version::HTTP_2),
            flow(resumed.clone(), Version::HTTP_2),
        ],
    );
    let selected = select(&database, only_h2, Version::HTTP_2, None).unwrap();
    for (context, tag) in [(&fresh, 0), (&resumed, 1)] {
        let (connection, request) = draw_in(&selected, context, Version::HTTP_2, 1)
            .unwrap_or_else(|error| panic!("{context:?}: {error}"));
        assert_eq!(connection.effective.context.connection, *context);
        assert_eq!(request.variant, request_capture(Version::HTTP_2, tag).id);
    }
}

#[test]
fn an_offer_of_both_versions_needs_one_connection_drawing_both() {
    let (first, second) = (with_token(false), with_token(true));
    // Each version is held, but on a connection of its own.
    let split = database(
        &[(first.clone(), TLS_TCP), (second.clone(), TLS_TCP)],
        &[
            flow(first.clone(), Version::HTTP_11),
            flow(second.clone(), Version::HTTP_2),
        ],
    );
    for (requested, token) in [(Version::HTTP_11, false), (Version::HTTP_2, true)] {
        assert!(
            matches!(
                select(&split, TLS_TCP, requested, None),
                Err(SelectionError::MissingFlow)
            ),
            "{requested:?}"
        );
        // Left to follow the profile, the offer keeps to the request's own version.
        let narrowed = select_offer(
            &split,
            TLS_TCP,
            requested,
            VariantPins::default(),
            VersionOffer::Narrowed,
        )
        .unwrap();
        assert_eq!(offered(&narrowed), [requested]);
        for key in 0..16 {
            let (connection, _request) = draw(&narrowed, requested, key).unwrap();
            assert_eq!(
                connection.effective.context.connection.token_present,
                Some(token)
            );
        }
    }
    // One connection draws both versions, the other only HTTP/2: both stay offered, on
    // the connection that serves whichever the peer picks.
    let shared = database(
        &[(first.clone(), TLS_TCP), (second.clone(), TLS_TCP)],
        &[
            flow(first.clone(), Version::HTTP_11),
            flow(first, Version::HTTP_2),
            flow(second, Version::HTTP_2),
        ],
    );
    for requested in [Version::HTTP_11, Version::HTTP_2] {
        for offer in [VersionOffer::Fixed, VersionOffer::Narrowed] {
            let selected =
                select_offer(&shared, TLS_TCP, requested, VariantPins::default(), offer).unwrap();
            assert_eq!(offered(&selected), [Version::HTTP_11, Version::HTTP_2]);
            for key in 0..16 {
                for negotiated in [Version::HTTP_11, Version::HTTP_2] {
                    let (connection, _request) = draw(&selected, negotiated, key)
                        .unwrap_or_else(|error| panic!("{requested:?} {negotiated:?}: {error}"));
                    assert_eq!(
                        connection.effective.context.connection.token_present,
                        Some(false)
                    );
                }
            }
        }
    }
}

#[test]
fn a_narrowed_offer_falls_to_the_other_version_when_the_requests_own_is_not_drawn() {
    let context = ConnectionContext::default();
    for held in [Version::HTTP_11, Version::HTTP_2] {
        let database = database(
            &[(context.clone(), TLS_TCP)],
            &[flow(context.clone(), held)],
        );
        for requested in [Version::HTTP_11, Version::HTTP_2] {
            assert!(
                matches!(
                    select(&database, TLS_TCP, requested, None),
                    Err(SelectionError::MissingFlow)
                ),
                "{requested:?} with only {held:?}"
            );
            let narrowed = select_offer(
                &database,
                TLS_TCP,
                requested,
                VariantPins::default(),
                VersionOffer::Narrowed,
            )
            .unwrap();
            assert_eq!(offered(&narrowed), [held], "{requested:?}");
            assert!(matches!(
                narrowed.flow(),
                FlowKey::Http { version, .. } if *version == held
            ));
            draw(&narrowed, held, 1).unwrap();
        }
    }
}

#[test]
fn a_pinned_connection_holds_the_offer_to_the_versions_it_draws() {
    let (first, second) = (with_token(false), with_token(true));
    let database = database(
        &[(first.clone(), TLS_TCP), (second.clone(), TLS_TCP)],
        &[
            flow(first, Version::HTTP_2),
            flow(second.clone(), Version::HTTP_11),
            flow(second, Version::HTTP_2),
        ],
    );
    // The first connection draws HTTP/2 only, the second both versions.
    for (tag, drawn) in [
        (1, vec![Version::HTTP_2]),
        (2, vec![Version::HTTP_11, Version::HTTP_2]),
    ] {
        let pin = connection_variant(tag).id;
        let pins = VariantPins {
            connection: Some(pin),
            request: None,
        };
        let fixed = select_offer(
            &database,
            TLS_TCP,
            Version::HTTP_2,
            pins,
            VersionOffer::Fixed,
        );
        assert_eq!(fixed.is_ok(), drawn.len() == 2, "connection {tag}");
        let narrowed = select_offer(
            &database,
            TLS_TCP,
            Version::HTTP_2,
            pins,
            VersionOffer::Narrowed,
        )
        .unwrap();
        assert_eq!(offered(&narrowed), drawn, "connection {tag}");
        for version in drawn {
            let (connection, _request) = draw(&narrowed, version, 1).unwrap();
            assert_eq!(connection.variant, pin);
        }
    }
}

#[test]
fn http2_is_served_only_by_a_connection_recorded_with_its_settings() {
    let without_settings = CapabilitySet {
        h2: false,
        ..TLS_TCP
    };
    let only_h2 = CapabilitySet {
        h1: false,
        ..TLS_TCP
    };
    let context = ConnectionContext::default();
    let database = database(
        &[(context.clone(), without_settings)],
        &[
            flow(context.clone(), Version::HTTP_11),
            flow(context, Version::HTTP_2),
        ],
    );
    for required in [only_h2, TLS_TCP] {
        assert!(
            select(&database, required, Version::HTTP_2, None).is_err(),
            "{required:?}"
        );
    }
    // The profile's HTTP/1.1 requests are still served, and an offer left to follow the
    // profile keeps to them.
    for requested in [Version::HTTP_11, Version::HTTP_2] {
        let narrowed = select_offer(
            &database,
            TLS_TCP,
            requested,
            VariantPins::default(),
            VersionOffer::Narrowed,
        )
        .unwrap();
        assert_eq!(offered(&narrowed), [Version::HTTP_11], "{requested:?}");
        draw(&narrowed, Version::HTTP_11, 1).unwrap();
    }
}

#[test]
fn every_selected_request_is_drawn_whatever_the_connection_and_version() {
    let contexts = [
        ConnectionContext::default(),
        ConnectionContext {
            early_data: Some(false),
            ..ConnectionContext::default()
        },
        ConnectionContext {
            resumption: ResumptionContext::Resumed,
            ..ConnectionContext::default()
        },
    ];
    let versions = [Version::HTTP_11, Version::HTTP_2];
    let held: [&[Version]; 3] = [&versions[..1], &versions[1..], &versions];
    // Every pairing of a connection context with the context and versions of its requests.
    for connection in &contexts {
        for recorded in &contexts {
            for held in held {
                let requests: Vec<_> = held
                    .iter()
                    .map(|version| flow(recorded.clone(), *version))
                    .collect();
                let database = database(&[(connection.clone(), TLS_TCP)], &requests);
                for requested in versions {
                    for offer in [VersionOffer::Fixed, VersionOffer::Narrowed] {
                        let context = format!(
                            "connection {connection:?}, requests {recorded:?} {held:?}, asked {requested:?} {offer:?}"
                        );
                        let pins = VariantPins::default();
                        let Ok(selected) = select_offer(&database, TLS_TCP, requested, pins, offer)
                        else {
                            continue;
                        };
                        let offered = offered(&selected);
                        assert!(!offered.is_empty(), "{context}");
                        for version in offered {
                            assert!(held.contains(&version), "{context}");
                            draw(&selected, version, 1)
                                .unwrap_or_else(|error| panic!("{context}: {error}"));
                        }
                    }
                }
            }
        }
    }
}

#[test]
fn a_version_reached_later_is_served_only_by_a_connection_recorded_for_it() {
    let without_settings = CapabilitySet {
        h2: false,
        ..TLS_TCP
    };
    let context = ConnectionContext::default();
    let database = database(
        &[(context.clone(), without_settings)],
        &[
            flow(context.clone(), Version::HTTP_11),
            flow(context, Version::HTTP_2),
        ],
    );
    let selected = select(&database, without_settings, Version::HTTP_11, None).unwrap();
    assert!(selected.for_negotiated(Version::HTTP_2).is_none());
}

#[test]
fn a_scope_without_a_retained_variant_serves_nothing() {
    let context = ConnectionContext::default();
    let only_h1 = CapabilitySet {
        h2: false,
        ..TLS_TCP
    };
    let requests = [flow(context.clone(), Version::HTTP_11)];
    for emptied in [0, 1] {
        let mut profiles: Vec<_> = database(&[(context.clone(), only_h1)], &requests)
            .iter()
            .cloned()
            .collect();
        let analysis = Arc::make_mut(profiles[0].captured.as_mut().unwrap());
        let mut scopes = analysis.scopes.to_vec();
        scopes[emptied].observations.variants = Box::default();
        analysis.scopes = scopes.into();
        let database: UserAgentDatabase = profiles.into_iter().collect();
        assert!(
            select(&database, only_h1, Version::HTTP_11, None).is_err(),
            "scope {emptied}"
        );
    }
}

#[test]
fn an_older_http1_request_is_held_to_both_versions_of_a_fixed_offer() {
    let context = ConnectionContext::default();
    let database = database(
        &[(context.clone(), TLS_TCP)],
        &[flow(context, Version::HTTP_10)],
    );
    select(&database, TLS_TCP, Version::HTTP_10, None).unwrap_err();
    let narrowed = select_offer(
        &database,
        TLS_TCP,
        Version::HTTP_10,
        VariantPins::default(),
        VersionOffer::Narrowed,
    )
    .unwrap();
    assert_eq!(offered(&narrowed), [Version::HTTP_11]);
    draw(&narrowed, Version::HTTP_10, 1).unwrap();
}
