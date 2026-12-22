use std::ptr;

use rama_http::{
    HeaderMap, HeaderValue, header,
    headers::{HeaderDecode as _, SecWebSocketKey},
    proto::{ext, h2::PseudoHeaderOrder},
};

use super::{
    parity::{
        embedded, embedded_database, emulate, emulate_alternative, emulate_negotiated,
        emulate_seeded,
    },
    *,
};
use crate::profile::{
    analysis::{capture::VariantValue, fingerprint::RecordedFingerprintCache},
    model::app::{AppIdentity, AppTemplate},
    model::identity::{FlowKey, ResumptionContext, Transport},
    selection::{
        capabilities::CapabilitySet,
        variants::{
            ProfileSelector, RequestSelection, SelectionRequest, VariantPins, VersionOffer,
        },
    },
};
use crate::{PlatformKind, UserAgentKind, layer::emulate::SelectedUserAgentProfile};

#[tokio::test]
async fn embedded_h3_emulation_prepares_quic_and_h3_components() {
    let database = Arc::new(UserAgentDatabase::try_embedded().unwrap());
    let connector = service_fn(|input: ConnectRequest| async move {
        let prepared = input
            .extensions()
            .get_ref::<PreparedConnectionComponents>()
            .unwrap();
        assert!(prepared.quic_parameters.is_some());
        assert!(prepared.h3_peer_settings.is_some());
        assert!(prepared.tls.is_some());
        let conn = ServiceInput::new(());
        conn.extensions().insert(TargetHttpVersion(Version::HTTP_3));
        Ok::<_, ConnectionError>(EstablishedClientConnection { input, conn })
    });
    let connector = ProfileEmulateHttpConnectModifier::new(connector);
    let inner = service_fn(move |req: Request<()>| {
        let connector = connector.clone();
        async move {
            let context = EmulationContext::of(req.extensions()).unwrap().clone();
            let captured = context.selected.profile().captured.clone().unwrap();
            assert!(captured.components.h3.is_some());
            assert!(captured.components.quic.is_some());
            let input = ConnectRequest::new("example.com:443".parse().unwrap())
                .with_application_protocol(Protocol::HTTPS);
            input
                .extensions()
                .insert(TargetHttpVersion(Version::HTTP_3));
            context.publish(input.extensions());
            connector.serve(input).await.unwrap();
            Ok::<_, Infallible>(())
        }
    });
    let service = ProfileEmulateLayer::new(database)
        .with_seed(ProfileSeed([1; 32]))
        .with_connection_key(DrawKey([2; 32]))
        .with_request_key(DrawKey([3; 32]))
        .into_layer(inner);
    // The embedded H3 captures are form submissions.
    let request = Request::builder()
        .uri("https://example.com/")
        .version(Version::HTTP_3)
        .extension(RequestInitiator::Form)
        .body(())
        .unwrap();
    service.serve(request).await.unwrap();
}

#[tokio::test]
async fn optional_emulation_connects_natively_when_preparation_fails() {
    for optional in [true, false] {
        let connector = ProfileEmulateHttpConnectModifier::new(service_fn(
            |input: ConnectRequest| async move {
                assert!(
                    input
                        .extensions()
                        .get_ref::<PreparedConnectionComponents>()
                        .is_none()
                );
                let conn = ServiceInput::new(());
                conn.extensions().insert(TargetHttpVersion(Version::HTTP_2));
                Ok::<_, ConnectionError>(EstablishedClientConnection { input, conn })
            },
        ));
        let inner = service_fn(move |req: Request<()>| {
            let connector = connector.clone();
            async move {
                let input = ConnectRequest::new("example.com:443".parse().unwrap())
                    .with_application_protocol(Protocol::HTTPS);
                EmulationContext::of(req.extensions())
                    .unwrap()
                    .clone()
                    .publish(input.extensions());
                req.extensions()
                    .clone_to_if_absent::<OptionalEmulation>(input.extensions());
                // No embedded connection was captured as a resumption.
                input.extensions().insert(ConnectionContext {
                    resumption: ResumptionContext::Resumed,
                    ..ConnectionContext::default()
                });
                Ok::<_, Infallible>(connector.serve(input).await)
            }
        });
        let connected = embedded()
            .with_is_optional(optional)
            .into_layer(inner)
            .serve(
                Request::builder()
                    .uri("https://example.com/")
                    .version(Version::HTTP_2)
                    .extension(TargetHttpVersion(Version::HTTP_2))
                    .body(())
                    .unwrap(),
            )
            .await
            .unwrap();
        if !optional {
            assert_eq!(
                connected.unwrap_err().kind(),
                ConnectionErrorKind::InvalidInput
            );
            continue;
        }
        let established = connected.unwrap();
        assert!(
            established
                .conn
                .extensions()
                .get_ref::<ProfilePreservationReport>()
                .unwrap()
                .differences
                .contains(&ProfilePreservationDifference::LoweredProfileItem {
                    item: LoweredProfileItem::UnemulatedConnection,
                })
        );
        assert!(
            established
                .conn
                .extensions()
                .get_ref::<ConnectionSelection>()
                .is_none()
        );
    }
}

fn caller_headers() -> HeaderMap {
    let mut headers = HeaderMap::new();
    headers.insert(header::HOST, HeaderValue::from_static("origin.example"));
    headers.insert(header::USER_AGENT, HeaderValue::from_static("caller/1"));
    headers.insert(header::ACCEPT, HeaderValue::from_static("*/*"));
    headers.insert(header::COOKIE, HeaderValue::from_static("a=1; b=2"));
    headers
}

/// Request draws over every captured HTTP version, as emulation makes them.
fn embedded_request_draws(seeds: u8) -> Vec<RequestSelection> {
    request_draws(&embedded_database(), seeds)
}

/// The embedded profiles with every capture rebuilt into canonical form, as
/// archives and the fingerprint database provide them.
fn canonical_profiles() -> UserAgentDatabase {
    embedded_database()
        .iter()
        .cloned()
        .map(|mut profile| {
            let analysis = Arc::make_mut(profile.captured.as_mut().unwrap());
            for scope in analysis.scopes.iter_mut() {
                for variant in scope.observations.variants.iter_mut() {
                    variant.value =
                        VariantValue::Canonical(variant.value.canonical().unwrap().into_owned());
                }
            }
            profile
        })
        .collect()
}

fn request_draws(database: &UserAgentDatabase, seeds: u8) -> Vec<RequestSelection> {
    let headers = caller_headers();
    let mut draws = Vec::new();
    for (version, required, initiator) in [
        (
            Version::HTTP_11,
            CapabilitySet {
                h1: true,
                tls_tcp: true,
                ..CapabilitySet::default()
            },
            RequestInitiator::Navigate,
        ),
        (
            Version::HTTP_2,
            CapabilitySet {
                h2: true,
                tls_tcp: true,
                ..CapabilitySet::default()
            },
            RequestInitiator::Navigate,
        ),
        (
            Version::HTTP_3,
            CapabilitySet {
                h3: true,
                tls_quic: true,
                quic: true,
                ..CapabilitySet::default()
            },
            RequestInitiator::Form,
        ),
    ] {
        let flow = FlowKey::Http {
            version,
            method: Method::GET,
            initiator: Some(initiator),
            fetch: None,
            connection: ConnectionContext::default(),
        };
        for seed in 0..seeds {
            let (seed, key) = (ProfileSeed([seed; 32]), DrawKey([seed; 32]));
            let selected = database
                .select(
                    &SelectionRequest {
                        client: ProfileSelector::default(),
                        required,
                        flow: flow.clone(),
                        pins: VariantPins::default(),
                        offer: VersionOffer::default(),
                    },
                    seed,
                    key,
                )
                .unwrap();
            let connection = selected
                .connection(&ConnectionContext::default(), seed, key)
                .unwrap();
            draws.push(
                selected
                    .request(&connection, &flow, &headers, seed, key)
                    .unwrap(),
            );
        }
    }
    draws
}

#[test]
fn compact_profiles_draw_and_replay_exactly_what_canonical_profiles_do() {
    let headers = caller_headers();
    let compact = embedded_request_draws(32);
    let canonical = request_draws(&canonical_profiles(), 32);
    assert!(compact.len() >= 96);
    assert_eq!(compact.len(), canonical.len());
    for (compact, canonical) in compact.iter().zip(&canonical) {
        assert!(matches!(
            compact.effective.capture,
            VariantValue::Compact(_)
        ));
        assert!(matches!(
            canonical.effective.capture,
            VariantValue::Canonical(_)
        ));
        assert_eq!(
            (compact.profile, compact.connection_variant, compact.variant),
            (
                canonical.profile,
                canonical.connection_variant,
                canonical.variant
            )
        );
        assert_eq!(
            format!("{:?}", compact.replay_request(&headers)),
            format!("{:?}", canonical.replay_request(&headers)),
            "{:?}",
            compact.effective.flow
        );
        // Without a cached plan, replay decodes the canonical capture itself.
        let mut decoded = canonical.clone();
        decoded.effective.plan = None;
        assert_eq!(
            format!("{:?}", compact.replay_request(&headers)),
            format!("{:?}", decoded.replay_request(&headers)),
        );
    }
}

#[test]
fn compact_profiles_record_the_request_headers_canonical_profiles_do() {
    let canonical = canonical_profiles();
    for (compact, canonical) in embedded_database().iter().zip(canonical.iter()) {
        assert_eq!(compact.ua_str(), canonical.ua_str());
        assert_eq!(
            format!("{:?}", compact.recorded_request_headers()),
            format!("{:?}", canonical.recorded_request_headers())
        );
    }
}

#[test]
fn a_variant_drawn_again_shares_its_plan_and_equal_values_share_a_buffer() {
    let first = embedded_request_draws(8);
    let again = embedded_request_draws(8);
    for (first, again) in first.iter().zip(&again) {
        let (first, first_fields) = first.effective.plan.as_ref().unwrap().resolve().unwrap();
        let (again, again_fields) = again.effective.plan.as_ref().unwrap().resolve().unwrap();
        assert!(ptr::eq(first, again));
        assert!(ptr::eq(first_fields, again_fields));
    }
    // Variants of one profile replay the same User-Agent from one interned buffer.
    let headers = caller_headers();
    let user_agent = |draw: &RequestSelection| {
        draw.replay_request(&headers).unwrap().headers.unwrap()[header::USER_AGENT].clone()
    };
    let draws = embedded_request_draws(32);
    let shared = draws.iter().enumerate().any(|(index, draw)| {
        draws[index + 1..].iter().any(|other| {
            other.profile == draw.profile
                && other.variant != draw.variant
                && user_agent(other).as_bytes().as_ptr() == user_agent(draw).as_bytes().as_ptr()
        })
    });
    assert!(
        shared,
        "two variants of a profile share the interned User-Agent"
    );
}

#[test]
fn replacing_the_capture_replays_it_instead_of_the_cached_plan() {
    let headers = caller_headers();
    let draws = embedded_request_draws(16);
    let replay = |selection: &RequestSelection| format!("{:?}", selection.replay_request(&headers));
    // Replay also uses each draw's network hints; share them so only the capture differs.
    let with_hints_of = |selection: &RequestSelection, hints: &RequestSelection| {
        let mut selection = selection.clone();
        selection.effective.network_hints = hints.effective.network_hints.clone();
        selection
    };
    let (first, other) = draws
        .iter()
        .enumerate()
        .find_map(|(index, first)| {
            draws[index + 1..]
                .iter()
                .find(|other| {
                    format!("{:?}", other.effective.flow) == format!("{:?}", first.effective.flow)
                        && replay(other) != replay(&with_hints_of(first, other))
                })
                .map(|other| (with_hints_of(first, other), other))
        })
        .unwrap();
    assert!(first.effective.plan.is_some());
    let mut swapped = first;
    swapped
        .effective
        .set_capture(other.effective.capture().clone());
    assert!(swapped.effective.plan.is_none());
    assert_eq!(replay(&swapped), replay(other));
}

#[test]
fn replay_into_a_full_header_map_errors_instead_of_panicking() {
    let selection = embedded_request_draws(1).remove(0);
    let mut headers = HeaderMap::new();
    // Distinct caller fields up to the map's capacity leave no room for the capture's fields.
    for index in 0.. {
        let name = HeaderName::from_bytes(format!("x-caller-{index}").as_bytes()).unwrap();
        if headers
            .try_append(name, HeaderValue::from_static("1"))
            .is_err()
        {
            break;
        }
    }
    selection.replay_request(&headers).unwrap_err();
}

/// Requests a Chrome on macOS sends while browsing a page through a MITM proxy.
const BROWSING: [(&str, &str, &str, &str, Option<&str>); 6] = [
    ("GET", "navigate", "none", "document", Some("?1")),
    ("GET", "navigate", "same-origin", "document", Some("?1")),
    ("GET", "no-cors", "same-origin", "style", None),
    ("GET", "no-cors", "cross-site", "image", None),
    ("GET", "no-cors", "same-origin", "script", None),
    ("POST", "cors", "same-origin", "empty", None),
];

#[tokio::test]
async fn embedded_browsing_emulates_every_request_of_a_page() {
    let selector = ProfileSelector {
        client: Some(UserAgentKind::Chromium.as_str().into()),
        platform: Some(PlatformKind::MacOS),
        ..ProfileSelector::default()
    };
    for (method, mode, site, destination, user_activation) in BROWSING {
        for seed in 0..4 {
            let mut request = Request::builder()
                .method(method)
                .uri("https://h2.fp.ramaproxy.org/report")
                .version(Version::HTTP_2)
                .extension(TargetHttpVersion(Version::HTTP_2))
                .header("sec-fetch-mode", mode)
                .header("sec-fetch-site", site)
                .header("sec-fetch-dest", destination)
                .body(())
                .unwrap();
            if let Some(value) = user_activation {
                request
                    .headers_mut()
                    .insert("sec-fetch-user", HeaderValue::from_static(value));
            }
            let emitted = emulate_seeded(
                embedded().with_selector(selector.clone()),
                request,
                [seed; 32],
            )
            .await
            .unwrap_or_else(|error| panic!("{method} {mode} {site} {destination}: {error}"));
            let selected = emitted
                .extensions()
                .get_ref::<SelectedUserAgentProfile>()
                .unwrap();
            assert_eq!(selected.ua_kind, Some(UserAgentKind::Chromium));
            assert_eq!(selected.platform, Some(PlatformKind::MacOS));
            let report = emitted
                .extensions()
                .get_ref::<ProfilePreservationReport>()
                .unwrap();
            assert!(
                !report
                    .differences
                    .contains(&ProfilePreservationDifference::LoweredProfileItem {
                        item: LoweredProfileItem::NearestFlow,
                    }),
                "{method} {mode} {site} {destination} seed {seed}: {report:?}"
            );
            let headers = emitted.headers();
            assert_eq!(headers["sec-fetch-mode"], mode);
            assert_eq!(headers["sec-fetch-site"], site);
            assert_eq!(headers["sec-fetch-dest"], destination);
            assert_eq!(
                headers
                    .get("sec-fetch-user")
                    .map(|value| value.to_str().unwrap()),
                user_activation,
                "{method} {mode} {site} {destination}"
            );
        }
    }
}

#[tokio::test]
async fn embedded_request_without_context_replays_a_navigation() {
    for version in [Version::HTTP_2, Version::HTTP_3] {
        for seed in 0..=u8::MAX {
            let emitted = emulate_seeded(
                embedded(),
                Request::builder()
                    .uri("https://example.com/")
                    .version(version)
                    .extension(TargetHttpVersion(version))
                    .body(())
                    .unwrap(),
                [seed; 32],
            )
            .await
            .unwrap_or_else(|error| panic!("{version:?} seed {seed}: {error}"));
            // Some navigations were captured without Fetch metadata.
            for (name, navigation) in [
                ("sec-fetch-mode", "navigate"),
                ("sec-fetch-dest", "document"),
            ] {
                assert!(
                    emitted
                        .headers()
                        .get(name)
                        .is_none_or(|value| value == navigation),
                    "{version:?} seed {seed}: {name} {:?}",
                    emitted.headers().get(name)
                );
            }
        }
    }
}

/// Every embedded User-Agent, each naming one profile.
fn embedded_user_agents() -> Vec<String> {
    embedded_database()
        .iter()
        .map(|profile| profile.ua_str().unwrap().to_owned())
        .collect()
}

/// The embedded profile of `user_agent`.
fn embedded_profile(user_agent: &str) -> crate::profile::model::ua::UserAgentProfile {
    embedded_database()
        .iter()
        .find(|profile| profile.ua_str() == Some(user_agent))
        .cloned()
        .unwrap()
}

/// Whether the profile of `user_agent` was recorded with `version` and the TLS it runs over.
fn records(user_agent: &str, version: Version) -> bool {
    let profile = embedded_profile(user_agent);
    let components = &profile.captured.as_ref().unwrap().components;
    match version {
        Version::HTTP_3 => components.h3.is_some() && components.tls_quic.is_some(),
        Version::HTTP_2 => components.h2.is_some() && components.tls_tcp.is_some(),
        _ => components.h1.is_some() && components.tls_tcp.is_some(),
    }
}

/// Selection can reject an HTTPS navigation before the handshake.
fn refuses(user_agent: &str, version: Version, error: &(dyn std::error::Error + 'static)) -> bool {
    let profile = embedded_profile(user_agent);
    let analysis = profile.captured.as_ref().unwrap();
    if matches!(
        error.downcast_ref::<SelectionError>(),
        Some(SelectionError::MissingFlow)
    ) {
        // A plaintext navigation does not cover HTTPS. Selection checks the
        // flow before capabilities, so a TCP-only capture can fail here first.
        return !secure_flow_captured(&profile, version, RequestInitiator::Navigate);
    }
    let error = error.to_string();
    let components = &analysis.components;
    let (protocol, transport) = match version {
        Version::HTTP_3 => (&components.h3, &components.tls_quic),
        Version::HTTP_2 => (&components.h2, &components.tls_tcp),
        _ => (&components.h1, &components.tls_tcp),
    };
    let holds = |scopes: &Option<Box<[usize]>>, index| {
        scopes
            .as_deref()
            .is_some_and(|scopes| scopes.contains(&index))
    };
    let connection_recorded = analysis.scopes.iter().enumerate().any(|(index, scope)| {
        scope.flow.is_none() && holds(protocol, index) && holds(transport, index)
    });
    error.contains(&format!(
        "incompatible with negotiated protocol {version:?}"
    )) || (transport.is_none() && error.contains("no profile has the required capabilities"))
        || (!connection_recorded && error.contains("no connection variant"))
}

/// Whether the profile of `user_agent` serves a request of `initiator` that the caller
/// targets at `version`; a target is never served by another profile.
async fn holds(user_agent: &str, initiator: RequestInitiator, version: Version) -> bool {
    let request = untargeted(user_agent, initiator);
    request.extensions().insert(TargetHttpVersion(version));
    match selected_target(embedded_database(), request).await {
        Ok((target, selected)) => {
            assert_eq!(target, Some(version), "{user_agent} {initiator:?}");
            assert_eq!(selected.as_deref(), Some(user_agent));
            true
        }
        Err(error) => {
            // A profile recorded without TLS or without that version cannot serve the request;
            // one that has both is only refused for lacking the flow, or a connection
            // recorded with that version's state.
            let error = error.to_string();
            assert!(
                !records(user_agent, version)
                    || error.contains("flow")
                    || error.contains("no connection variant"),
                "{user_agent} {initiator:?} {version:?}: {error}"
            );
            false
        }
    }
}

#[tokio::test]
async fn an_untargeted_request_offers_the_tcp_versions_its_profile_holds() {
    for user_agent in embedded_user_agents() {
        for initiator in [RequestInitiator::Navigate, RequestInitiator::Ws] {
            let h1 = holds(&user_agent, initiator, Version::HTTP_11).await;
            let h2 = holds(&user_agent, initiator, Version::HTTP_2).await;
            let selected =
                selected_target(embedded_database(), untargeted(&user_agent, initiator)).await;
            let context = format!("{user_agent} {initiator:?} h1 {h1} h2 {h2}");
            let (target, selected) = match (h1, h2, selected) {
                (false, false, Err(_)) => continue,
                (_, _, selected) => selected.unwrap_or_else(|error| panic!("{context}: {error}")),
            };
            // Both versions let ALPN pick; one alone is the only version offered.
            let expected = match (h1, h2) {
                (true, false) => Some(Version::HTTP_11),
                (false, true) => Some(Version::HTTP_2),
                _ => None,
            };
            assert_eq!(target, expected, "{context}");
            assert_eq!(selected.as_deref(), Some(user_agent.as_str()), "{context}");
        }
    }
}

#[tokio::test]
async fn a_caller_alpn_offer_selects_only_a_profile_serving_the_request_under_each_version() {
    let mut served = 0;
    let mut refused = 0;
    for user_agent in embedded_user_agents() {
        for initiator in [RequestInitiator::Navigate, RequestInitiator::Ws] {
            let h1 = holds(&user_agent, initiator, Version::HTTP_11).await;
            let h2 = holds(&user_agent, initiator, Version::HTTP_2).await;
            let request = untargeted(&user_agent, initiator);
            request.extensions().insert(TlsAlpn::http_auto());
            let context = format!("{user_agent} {initiator:?} h1 {h1} h2 {h2}");
            match selected_target(embedded_database(), request).await {
                // The offer is sent as the caller gave it, never narrowed.
                Ok((target, selected)) => {
                    assert!(h1 && h2, "{context}");
                    assert_eq!(target, None, "{context}");
                    assert_eq!(selected.as_deref(), Some(user_agent.as_str()), "{context}");
                    served += 1;
                }
                Err(error) => {
                    assert!(!(h1 && h2), "{context}: {error}");
                    refused += 1;
                }
            }
        }
    }
    assert!(
        served > 0 && refused > 0,
        "{served} served, {refused} refused"
    );
}

/// The selection key stays literal even when the published and wire products change.
fn assert_selected_product(emitted: &Request<()>, original: &str) {
    let profile = EmulationContext::of(emitted.extensions())
        .unwrap()
        .selected
        .profile();
    assert_eq!(profile.ua_str(), Some(original));
    let selected = emitted
        .extensions()
        .get_ref::<SelectedUserAgentProfile>()
        .unwrap();
    let wire = emitted.headers()[header::USER_AGENT].to_str().unwrap();
    assert_eq!(selected.user_agent_header.as_deref(), Some(wire));
    if profile.key.app_templates.is_empty() {
        assert_eq!(wire, original);
    } else {
        assert!(wire.starts_with(header::identity()));
        assert!(
            profile
                .key
                .app_templates
                .iter()
                .any(|template| template.render(None).unwrap().1 == wire)
        );
    }
}

#[tokio::test]
async fn a_negotiated_version_serves_a_navigation_only_where_its_profile_holds_one() {
    for user_agent in embedded_user_agents() {
        for version in [Version::HTTP_11, Version::HTTP_2] {
            let held = holds(&user_agent, RequestInitiator::Navigate, version).await;
            let emitted =
                emulate_negotiated(embedded(), untargeted_navigation(&user_agent), version).await;
            let context = format!("{user_agent} {version:?}");
            if !held {
                // Refused during selection or negotiation, before sending a request.
                let error = emitted.unwrap_err();
                assert!(
                    refuses(&user_agent, version, error.as_ref()),
                    "{context}: {error}"
                );
                continue;
            }
            let emitted = emitted.unwrap_or_else(|error| panic!("{context}: {error}"));
            assert_selected_product(&emitted, &user_agent);
            // Some navigations were captured without Fetch metadata.
            assert!(
                emitted
                    .headers()
                    .get("sec-fetch-mode")
                    .is_none_or(|mode| mode == "navigate"),
                "{context}"
            );
        }
    }
}

#[tokio::test]
async fn an_alternative_serves_a_navigation_only_where_its_profile_holds_one() {
    for user_agent in embedded_user_agents() {
        for version in [Version::HTTP_11, Version::HTTP_2, Version::HTTP_3] {
            let held = holds(&user_agent, RequestInitiator::Navigate, version).await;
            let emitted =
                emulate_alternative(embedded(), untargeted_navigation(&user_agent), version).await;
            let context = format!("{user_agent} {version:?}");
            if !held {
                let error = emitted.unwrap_err();
                assert!(
                    refuses(&user_agent, version, error.as_ref()),
                    "{context}: {error}"
                );
                continue;
            }
            let emitted = emitted.unwrap_or_else(|error| panic!("{context}: {error}"));
            assert_eq!(emitted.version(), version, "{context}");
            assert_selected_product(&emitted, &user_agent);
            match version {
                Version::HTTP_2 => {
                    assert!(
                        emitted.extensions().contains::<PseudoHeaderOrder>(),
                        "{context}"
                    );
                }
                Version::HTTP_3 => {
                    let prepared = emitted
                        .extensions()
                        .get_ref::<PreparedConnectionComponents>()
                        .unwrap();
                    assert!(
                        prepared.quic_first_flight.is_some() || prepared.quic_parameters.is_some(),
                        "{context}"
                    );
                }
                _ => {}
            }
        }
    }
}

#[tokio::test]
async fn a_caller_alpn_keeps_an_alternative_from_switching_the_profile_version() {
    for user_agent in embedded_user_agents() {
        if !holds(&user_agent, RequestInitiator::Navigate, Version::HTTP_3).await {
            continue;
        }
        let request = untargeted_navigation(&user_agent);
        request.extensions().insert(TlsAlpn::http_auto());
        let error = emulate_alternative(embedded(), request, Version::HTTP_3)
            .await
            .unwrap_err();
        // A QUIC capture need not also have both TCP versions. In that
        // case the explicit H1+H2 offer must fail before dialing.
        let profile = embedded_profile(&user_agent);
        // H1 over plaintext contributes a capability but cannot serve an HTTPS
        // navigation. Selection checks the flows for the offer before dialing.
        if matches!(
            error.downcast_ref::<SelectionError>(),
            Some(SelectionError::MissingFlow)
        ) {
            assert!(
                [Version::HTTP_11, Version::HTTP_2]
                    .into_iter()
                    .any(|version| !secure_flow_captured(
                        &profile,
                        version,
                        RequestInitiator::Navigate
                    )),
                "{user_agent}: {error}"
            );
            continue;
        }
        let capabilities = profile.capabilities();
        if capabilities.h1 && capabilities.h2 {
            assert!(
                error.to_string().contains("HTTP/3"),
                "{user_agent}: {error}"
            );
        } else {
            assert!(
                matches!(error.downcast_ref::<SelectionError>(),
                    Some(SelectionError::MissingCapabilities(required)) if required.h1 && required.h2),
                "{user_agent}: {error}"
            );
        }
    }
}

#[tokio::test]
async fn a_websocket_target_is_served_only_by_a_handshake_captured_in_its_form() {
    for user_agent in embedded_user_agents() {
        let profile = embedded_profile(&user_agent);
        let components = &profile.captured.as_ref().unwrap().components;
        for (version, component) in [
            (Version::HTTP_2, &components.h2),
            (Version::HTTP_3, &components.h3),
        ] {
            if component.is_none() {
                continue;
            }
            // Without its own handshake the target stays strict rather than replaying
            // another kind of flow.
            assert_eq!(
                holds(&user_agent, RequestInitiator::Ws, version).await,
                secure_flow_captured(&profile, version, RequestInitiator::Ws),
                "{user_agent} {version:?}"
            );
        }
    }
}

fn untargeted_navigation(user_agent: &str) -> Request<()> {
    untargeted(user_agent, RequestInitiator::Navigate)
}

/// The target selection sets on an untargeted request and the User-Agent it selects.
async fn selected_target(
    database: Arc<UserAgentDatabase>,
    request: Request<()>,
) -> Result<(Option<Version>, Option<String>), BoxError> {
    let service = ProfileEmulateLayer::new(database)
        .with_seed(ProfileSeed([1; 32]))
        .with_connection_key(DrawKey([2; 32]))
        .with_request_key(DrawKey([3; 32]))
        .into_layer(service_fn(|request: Request<()>| async move {
            Ok::<_, Infallible>(request)
        }));
    let request = service.serve(request).await?;
    let target = request
        .extensions()
        .get_ref::<TargetHttpVersion>()
        .map(|target| target.0);
    let selected = EmulationContext::of(request.extensions())
        .and_then(|context| context.selected.profile().ua_str().map(str::to_owned));
    Ok((target, selected))
}

/// An untargeted request of `initiator` naming `user_agent`; a WebSocket is the upgrade
/// request an auto WebSocket client sends.
fn untargeted(user_agent: &str, initiator: RequestInitiator) -> Request<()> {
    let request = if initiator == RequestInitiator::Ws {
        Request::builder()
            .uri("wss://example.com/")
            .header("upgrade", "websocket")
            .header("connection", "upgrade")
            .extension(ext::Protocol::from_static("websocket"))
            .extension(initiator)
            .body(())
            .unwrap()
    } else {
        Request::builder()
            .uri("https://example.com/")
            .extension(initiator)
            .body(())
            .unwrap()
    };
    request
        .extensions()
        .insert(UserAgent::new(user_agent.to_owned()));
    request
}

/// Untagged legacy captures remain eligible on either transport.
fn secure_flow_captured(
    profile: &crate::profile::model::ua::UserAgentProfile,
    version: Version,
    initiator: RequestInitiator,
) -> bool {
    let transport = if version == Version::HTTP_3 {
        Transport::QuicTls
    } else {
        Transport::TlsTcp
    };
    profile
        .captured
        .as_ref()
        .unwrap()
        .scopes
        .iter()
        .any(|scope| {
            matches!(
                &scope.flow,
                Some(FlowKey::Http {
                    version: captured,
                    initiator: Some(observed),
                    ..
                }) if *captured == version && *observed == initiator
                    && scope.context.connection.transport.is_none_or(|t| t == transport)
            )
        })
}

/// The browser family the layer selects for an untargeted navigation.
async fn selected_family(
    layer: ProfileEmulateLayer,
    request: Request<()>,
) -> Result<Option<UserAgentKind>, BoxError> {
    let service = layer
        .with_seed(ProfileSeed([1; 32]))
        .with_connection_key(DrawKey([2; 32]))
        .with_request_key(DrawKey([3; 32]))
        .into_layer(service_fn(|request: Request<()>| async move {
            Ok::<_, Infallible>(request)
        }));
    let request = service.serve(request).await?;
    Ok(request
        .extensions()
        .get_ref::<SelectedUserAgentProfile>()
        .and_then(|selected| selected.ua_kind))
}

const UNKNOWN_FIREFOX: &str =
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:999.0) Gecko/20100101 Firefox/999.0";

fn untargeted_navigation_request() -> Request<()> {
    Request::builder()
        .uri("https://example.com/")
        .extension(RequestInitiator::Navigate)
        .body(())
        .unwrap()
}

#[tokio::test]
async fn embedded_platform_and_client_selectors_replay_captured_headers() {
    use PlatformKind::{Android, IOS, MacOS, Windows};
    use UserAgentKind::{Alamofire, Chromium, Cronet, Dalvik, OkHttp, Safari, UrlSession};

    for (label, platform, client) in [
        ("macos", MacOS, None),
        ("macos safari", MacOS, Some(Safari)),
        ("windows chrome", Windows, Some(Chromium)),
        ("android", Android, None),
        ("android dalvik", Android, Some(Dalvik)),
        ("android okhttp", Android, Some(OkHttp)),
        ("cronet android", Android, Some(Cronet)),
        ("ios", IOS, None),
        ("ios urlsession", IOS, Some(UrlSession)),
        ("ios alamofire", IOS, Some(Alamofire)),
    ] {
        let request = super::parity::navigate(Version::HTTP_11);
        request.extensions().insert(UserAgent::new(label));
        let emitted = emulate_seeded(embedded(), request, [1; 32])
            .await
            .unwrap_or_else(|err| panic!("{label}: {err}"));
        let selected = emitted
            .extensions()
            .get_ref::<SelectedUserAgentProfile>()
            .unwrap();
        assert_eq!(selected.platform, Some(platform), "{label}");
        if let Some(client) = client {
            assert_eq!(selected.ua_kind, Some(client), "{label}");
        }
        let header = emitted.headers()[header::USER_AGENT].to_str().unwrap();
        assert_ne!(header, label);
        assert_eq!(Some(header), selected.user_agent_header.as_deref());
    }
}

#[tokio::test]
async fn embedded_mobile_apps_replay_plaintext_http() {
    for (selector, client) in [
        ("android dalvik", UserAgentKind::Dalvik),
        ("android okhttp", UserAgentKind::OkHttp),
        ("android cronet", UserAgentKind::Cronet),
        ("ios urlsession", UserAgentKind::UrlSession),
        ("ios alamofire", UserAgentKind::Alamofire),
    ] {
        let request = Request::builder()
            .uri("http://example.com/")
            .version(Version::HTTP_11)
            .extension(TargetHttpVersion(Version::HTTP_11))
            .extension(UserAgent::new(selector))
            .body(())
            .unwrap();
        let emitted = emulate_seeded(embedded(), request, [1; 32])
            .await
            .unwrap_or_else(|err| panic!("{selector}: {err}"));
        let selected = emitted
            .extensions()
            .get_ref::<SelectedUserAgentProfile>()
            .unwrap();
        assert_eq!(selected.ua_kind, Some(client), "{selector}");
        assert!(
            emitted.extensions().contains::<RequestSelection>(),
            "{selector}"
        );
        assert_eq!(
            emitted.headers()[header::USER_AGENT].to_str().unwrap(),
            selected.user_agent_header.as_deref().unwrap()
        );
    }
}

#[tokio::test]
async fn an_unknown_detected_user_agent_selects_its_browser_family_when_untargeted() {
    let mut request = untargeted_navigation_request();
    request
        .headers_mut()
        .insert("user-agent", UNKNOWN_FIREFOX.parse().unwrap());
    let kind = selected_family(embedded().with_try_auto_detect_user_agent(true), request)
        .await
        .unwrap();
    assert_eq!(kind, Some(UserAgentKind::Firefox));
}

#[tokio::test]
async fn a_configured_unknown_user_agent_is_relaxed_only_by_the_fallback_policy() {
    let configured = || {
        let request = untargeted_navigation_request();
        request
            .extensions()
            .insert(UserAgent::new(UNKNOWN_FIREFOX.to_owned()));
        request
    };
    // The default `Abort` policy keeps a configured User-Agent strict.
    selected_family(
        embedded().with_try_auto_detect_user_agent(true),
        configured(),
    )
    .await
    .unwrap_err();
    let kind = selected_family(
        embedded().with_select_fallback(ProfileSelectFallback::SameClient),
        configured(),
    )
    .await
    .unwrap();
    assert_eq!(kind, Some(UserAgentKind::Firefox));
}

/// Whether every Extended CONNECT handshake `profile` captured over HTTP/2 carried a key, and
/// it captured at least one.
fn keys_every_extended_connect(profile: &crate::profile::model::ua::UserAgentProfile) -> bool {
    let recorded = profile.recorded_request_headers();
    let mut handshakes = recorded.iter().filter(|recorded| {
        recorded.version == Version::HTTP_2 && recorded.initiator == Some(RequestInitiator::Ws)
    });
    handshakes.clone().next().is_some()
        && handshakes.all(|recorded| recorded.headers.contains_key(header::SEC_WEBSOCKET_KEY))
}

/// A WebSocket handshake of `user_agent` in the form of `version`, without a key.
fn websocket_handshake(user_agent: &str, version: Version) -> Request<()> {
    let request = untargeted(user_agent, RequestInitiator::Ws);
    request.extensions().insert(TargetHttpVersion(version));
    if version == Version::HTTP_2 {
        let (mut parts, body) = request.into_parts();
        parts.method = Method::CONNECT;
        parts.version = version;
        parts.headers.remove(header::UPGRADE);
        parts.headers.remove(header::CONNECTION);
        return Request::from_parts(parts, body);
    }
    request
}

#[tokio::test]
async fn an_extended_connect_fills_the_captured_websocket_key_slot() {
    for profile in embedded_database().iter() {
        if !keys_every_extended_connect(profile) {
            continue;
        }
        let user_agent = profile.ua_str().unwrap();
        let recorded = profile.recorded_request_headers();
        let emitted = emulate(embedded(), websocket_handshake(user_agent, Version::HTTP_2))
            .await
            .unwrap_or_else(|error| panic!("{user_agent}: {error}"));
        assert!(
            SecWebSocketKey::decode(
                &mut emitted.headers().get_all(header::SEC_WEBSOCKET_KEY).iter()
            )
            .is_ok(),
            "{user_agent}: a WebSocket key in the key format"
        );
        let names = emitted.headers().keys().cloned().collect::<Vec<_>>();
        // At its captured position: the emitted list is a recorded one less unsupplied fields.
        assert!(
            recorded
                .iter()
                .filter(|recorded| recorded.version == Version::HTTP_2
                    && recorded.initiator == Some(RequestInitiator::Ws))
                .any(|recorded| recorded
                    .headers
                    .keys()
                    .filter(|name| names.contains(name))
                    .eq(names.iter())),
            "{user_agent}: {names:?}"
        );
        // Each handshake draws a fresh key.
        let again = emulate(embedded(), websocket_handshake(user_agent, Version::HTTP_2))
            .await
            .unwrap();
        assert_ne!(
            again.headers().get(header::SEC_WEBSOCKET_KEY),
            emitted.headers().get(header::SEC_WEBSOCKET_KEY),
            "{user_agent}"
        );
        // An HTTP/1.1 upgrade without its client's key gets none invented.
        if holds(user_agent, RequestInitiator::Ws, Version::HTTP_11).await {
            let emitted = emulate(
                embedded(),
                websocket_handshake(user_agent, Version::HTTP_11),
            )
            .await
            .unwrap_or_else(|error| panic!("{user_agent}: {error}"));
            assert!(
                !emitted.headers().contains_key(header::SEC_WEBSOCKET_KEY),
                "{user_agent}"
            );
        }
    }
}

#[tokio::test]
async fn app_identity_precedence_and_seeded_alternatives() {
    let mut profile = embedded_database()
        .iter()
        .find(|p| {
            p.ua_kind == Some(UserAgentKind::Cronet)
                && p.captured.as_ref().unwrap().scopes.iter().any(|s| {
                    matches!(&s.flow, Some(FlowKey::Http { connection, method, .. })
                        if connection.transport == Some(Transport::Tcp)
                            && method == rama_http::Method::GET)
                })
        })
        .cloned()
        .unwrap();
    let ua = profile.ua_str().unwrap().to_owned();
    let request = || {
        Request::builder()
            .uri("http://example.com/")
            .version(Version::HTTP_11)
            .extension(TargetHttpVersion(Version::HTTP_11))
            .extension(UserAgent::new(ua.clone()))
            .body(())
            .unwrap()
    };
    let service = AppIdentity::try_new("Maps", "2").unwrap();
    let layer =
        |profile| ProfileEmulateLayer::new(Arc::new(UserAgentDatabase::from_iter([profile])));
    profile.key.app_templates.clear();
    let literal = emulate_seeded(
        layer(profile.clone()).with_app_identity(service.clone()),
        request(),
        [1; 32],
    )
    .await
    .unwrap();
    assert_eq!(literal.headers()[header::USER_AGENT], ua);
    for text in ["{name}/{version} (A)", "{name}/{version} (B)"] {
        profile
            .key
            .app_templates
            .push(AppTemplate::try_from(Box::<str>::from(text)).unwrap());
    }
    let default = emulate_seeded(layer(profile.clone()), request(), [1; 32])
        .await
        .unwrap();
    assert!(
        default.headers()[header::USER_AGENT]
            .to_str()
            .unwrap()
            .starts_with(header::identity())
    );
    let layer = layer(profile).with_app_identity(service);
    let mut choices = std::collections::BTreeSet::new();
    for seed in 0..16 {
        let emitted = emulate_seeded(layer.clone(), request(), [seed; 32])
            .await
            .unwrap();
        let product = emitted.headers()[header::USER_AGENT].to_str().unwrap();
        assert!(matches!(product, "Maps/2 (A)" | "Maps/2 (B)"));
        choices.insert(product.to_owned());
        let custom = request();
        custom
            .extensions()
            .insert(AppIdentity::try_new("Weather", "5").unwrap());
        let emitted = emulate_seeded(layer.clone(), custom, [seed; 32])
            .await
            .unwrap();
        assert_eq!(
            emitted.headers()[header::USER_AGENT],
            product.replace("Maps/2", "Weather/5")
        );
    }
    assert_eq!(choices.len(), 2);
}

#[test]
fn default_product_lookup_requires_an_unambiguous_capture() {
    let database = embedded_database();
    let mut profiles = database.iter().filter(|p| p.ua_str().is_some());
    let mut first = profiles.next().unwrap().clone();
    let mut other = profiles
        .find(|p| p.ua_str() != first.ua_str())
        .unwrap()
        .clone();
    let template = AppTemplate::try_from(Box::<str>::from("test {name}/{version}")).unwrap();
    let header = template.header(None).unwrap();
    let wire = header.to_str().unwrap();
    first.key.app_templates = [template.clone()].into_iter().collect();
    other.key.app_templates = [template].into_iter().collect();
    let db = UserAgentDatabase::from_iter([first.clone()]);
    let cache = RecordedFingerprintCache::new(&db);
    assert!(std::ptr::eq(
        cache.get(&db, wire).unwrap(),
        cache.get(&db, first.ua_str().unwrap()).unwrap()
    ));
    let db = UserAgentDatabase::from_iter([first, other]);
    assert!(RecordedFingerprintCache::new(&db).get(&db, wire).is_none());
}
