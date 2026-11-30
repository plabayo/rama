use std::{
    collections::BTreeSet,
    convert::Infallible,
    sync::{Arc, OnceLock},
};

#[cfg(feature = "tls")]
use rama_core::extensions::{Extensions, Ingress};
use rama_core::{Layer, Service, extensions::ExtensionsRef, service::service_fn};
use rama_http::{
    Body, Request, Response, Version,
    body::util::BodyExt,
    inspect::capture::{CaptureHttpLayer, CaptureStore, ConnectionId},
    proto::{
        h2::PseudoHeader,
        h3::observation::{
            FieldRepresentation, H3ObservationSnapshot, ObservationCompleteness,
            ObservedControlFrame, ObservedFieldRepresentation, ObservedSetting, ObservedUniStream,
        },
    },
};
use rama_net::Protocol;
use rama_quic_proto::{
    Version as QuicVersion,
    capture::{CaptureCompleteness, FirstFlight, ObservedFrame, RawParameter},
    profile::PaddingPlacement,
    transport_parameters::TransportParameterId,
};
#[cfg(feature = "tls")]
use rama_tls::{
    CipherSuite, CompressionAlgorithm, ExtensionId, ProtocolVersion, SecureTransport,
    client::{ClientHello, ClientHelloExtension, ECHClientHello},
    inspect::TlsObservation,
    server::publish_server_client_hellos,
};

use super::*;
#[cfg(feature = "tls")]
use crate::profile::selection::{
    DrawKey,
    variants::{ConnectionSelection, PreparedConnectionProfile},
};
use crate::{
    inspect::{
        ProfileExport,
        tests::{recorded_transports, store},
    },
    profile::{
        analysis::profile::ProfileAnalysisLimits, format::canonical::CanonicalDomain,
        model::identity::Transport, selection::database::UserAgentDatabase,
    },
};

fn literal() -> ObservedFieldRepresentation {
    ObservedFieldRepresentation {
        representation: FieldRepresentation::LiteralName,
        index: None,
        name_huffman: false,
        value_huffman: true,
        never_index: false,
    }
}

fn observed() -> QuicObservation {
    QuicObservation {
        connection_id: b"connection-canary".to_vec(),
        attempt_id: b"attempt-canary".to_vec(),
        retry_parent: None,
        first_flight: Some(FirstFlight {
            datagram_sizes: vec![1200],
            trailing_bytes: vec![0],
            version: QuicVersion::V1,
            dcid_len: 8,
            scid_len: 0,
            token_len: 0,
            first_packet_number: 0,
            packet_number_len: 1,

            packet_number_lengths: vec![1],
            frames: vec![vec![ObservedFrame::Crypto {
                offset: 0,
                len: 100,
            }]],
            padding: PaddingPlacement::Frames,
            coalesced: false,
            parameters: vec![TransportParameterId::from(1)],
            chosen_version: None,
            available_versions: vec![],
            packet_numbers: vec![0],
            complete: true,
        }),
        transport_parameters: vec![RawParameter {
            id: TransportParameterId::from(1),
            value: vec![1],
        }],
        client_hello_message: b"hello-canary".to_vec(),
        completeness: CaptureCompleteness {
            datagrams: true,
            frames: true,
            client_hello: true,
            transport_parameters: true,
            original_attempt: true,
        },
    }
}

fn h3() -> H3RequestObservation {
    let connection = Arc::new(H3ObservationSnapshot {
        revision: 2,
        streams: vec![ObservedUniStream {
            sequence: 1,
            stream_id: 2,
            stream_type: 0,
            grease: false,
        }],
        control: vec![ObservedControlFrame {
            sequence: 2,
            frame_type: 4,
            length: 3,
            element_id: None,
            value: Box::default(),
        }],
        local_settings: vec![ObservedSetting {
            id: 1,
            value: 4096,
            grease: false,
        }],
        settings_received: true,
        settings: Some(vec![ObservedSetting {
            id: 1,
            value: 4096,
            grease: false,
        }]),
        completeness: ObservationCompleteness {
            settings: true,
            snapshot: true,
            local_settings: true,
            streams: true,
            control: true,
            qpack: true,
            ..ObservationCompleteness::default()
        },
        ..H3ObservationSnapshot::default()
    });
    H3RequestObservation {
        stream_id: 0,
        first_request: Arc::new(OnceLock::from(connection.clone())),
        connection,
        fields: vec![literal(); 7],
        fields_complete: true,
        priority: None,
    }
}

fn parts() -> Parts {
    let parts = parts_without_quic();
    parts.extensions.insert(observed());
    parts
}

/// An HTTP/3 request whose QUIC observation, if any, the caller supplies.
fn parts_without_quic() -> Parts {
    Request::builder()
        .version(Version::HTTP_3)
        .uri("https://example.test/")
        .header("user-agent", "synthetic/1")
        .header("accept", "text/html")
        .header("cookie", "cookie-canary")
        .extension(h3())
        .extension(
            [
                PseudoHeader::Method,
                PseudoHeader::Scheme,
                PseudoHeader::Authority,
                PseudoHeader::Path,
            ]
            .into_iter()
            .collect::<PseudoHeaderOrder>(),
        )
        .body(())
        .unwrap()
        .into_parts()
        .0
}

#[test]
fn bounded_h3_facts_preserve_wire_choices_without_raw_connection_secrets() {
    let parts = parts();
    let metadata = CaptureMetadata::default();
    capture(&parts, &metadata);
    let facts = metadata
        .connection
        .get_ref::<H3ProfileConnection>()
        .unwrap()
        .facts()
        .unwrap();
    assert_eq!(facts.slots.len(), 4);
    assert!(!facts.token_present);
    #[cfg(feature = "tls")]
    assert!(facts.client_hello_complete);
    let request = metadata
        .exchange
        .get_ref::<H3ProfileRequest>()
        .unwrap()
        .0
        .as_ref()
        .unwrap();
    assert_eq!(request.len(), 2);
    for slot in facts.slots.iter().chain(request.iter()) {
        for secret in [
            b"connection-canary".as_slice(),
            b"attempt-canary",
            b"hello-canary",
            b"cookie-canary",
        ] {
            assert!(
                !slot
                    .value
                    .bytes
                    .windows(secret.len())
                    .any(|bytes| bytes == secret)
            );
        }
    }
    let pseudo = PseudoHeaderCapture::from_canonical(
        &request[1].value,
        JointCaptureLimits::default().value_bytes,
    )
    .unwrap();
    assert!(
        pseudo
            .fields
            .iter()
            .all(|field| field.representation.unwrap().value_huffman)
    );
    let later = CaptureMetadata {
        connection: metadata.connection.clone(),
        ..CaptureMetadata::default()
    };
    let next = parts;
    next.extensions.insert(H3RequestObservation {
        fields: vec![],
        ..h3()
    });
    capture(&next, &later);
    assert!(std::ptr::eq(
        metadata
            .connection
            .get_ref::<H3ProfileConnection>()
            .unwrap(),
        later.connection.get_ref::<H3ProfileConnection>().unwrap()
    ));
    later
        .exchange
        .get_ref::<H3ProfileRequest>()
        .unwrap()
        .0
        .as_ref()
        .unwrap_err();
}

#[test]
fn incomplete_h3_capture_cannot_become_complete_during_export() {
    for case in 0..4 {
        let parts = parts();
        match case {
            0 => {
                let mut quic = observed();
                quic.completeness.original_attempt = false;
                parts.extensions.insert(quic);
            }
            1 => {
                let mut request = h3();
                let mut snapshot = (*request.connection).clone();
                snapshot.completeness.settings = false;
                request.connection = Arc::new(snapshot);
                request.first_request = Arc::new(OnceLock::from(request.connection.clone()));
                parts.extensions.insert(request);
            }
            2 => {
                let mut request = h3();
                request.fields_complete = false;
                parts.extensions.insert(request);
            }
            _ => {
                let mut request = h3();
                request.fields.pop();
                parts.extensions.insert(request);
            }
        }
        let metadata = CaptureMetadata::default();
        capture(&parts, &metadata);
        if case < 2 {
            metadata
                .connection
                .get_ref::<H3ProfileConnection>()
                .unwrap()
                .facts()
                .unwrap_err();
        } else {
            metadata
                .exchange
                .get_ref::<H3ProfileRequest>()
                .unwrap()
                .0
                .as_ref()
                .unwrap_err();
        }
    }
    let parts = parts();
    let mut request = h3();
    let mut snapshot = (*request.connection).clone();
    snapshot.settings_received = false;
    snapshot.settings = None;
    snapshot.control.clear();
    request.connection = Arc::new(snapshot);
    request.first_request = Arc::new(OnceLock::from(request.connection.clone()));
    parts.extensions.insert(request);
    let metadata = CaptureMetadata::default();
    capture(&parts, &metadata);
    metadata
        .connection
        .get_ref::<H3ProfileConnection>()
        .unwrap()
        .facts()
        .unwrap_err();
}

#[tokio::test]
async fn h3_selected_export_counts_one_connection_and_each_request() {
    let store = store(UserAgentDatabase::default());
    let connection = store
        .begin_connection_if_enabled(None, Protocol::HTTPS, None)
        .unwrap();
    let service =
        CaptureHttpLayer::new(Some(store.clone())).layer(service_fn(async |_: Request| {
            Ok::<_, Infallible>(Response::new(Body::empty()))
        }));
    for _ in 0..2 {
        let request = Request::from_parts(parts(), Body::empty());
        request.extensions().insert(ConnectionId(connection));
        service
            .serve(request)
            .await
            .unwrap()
            .into_body()
            .collect()
            .await
            .unwrap();
    }
    let details = store.details(2).await.unwrap();
    let current_day = u32::try_from(details.summary.started_at.as_second() / 86_400).unwrap();
    let mut export = ProfileExport::new(&store, &[1, 2].into(), &BTreeSet::new());
    let entry = export
        .next_evidence(current_day, 14, [9; 32], ProfileAnalysisLimits::default())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        recorded_transports(&entry),
        (vec![None], vec![Some(Transport::QuicTls)])
    );
    let analysis = entry
        .analyze(false, current_day, 14, ProfileAnalysisLimits::default())
        .unwrap()
        .analysis;
    let mut connections = 0;
    let mut requests = 0;
    for scope in &analysis.scopes {
        if scope.observations.domain != CanonicalDomain::Joint {
            continue;
        }
        if scope.flow.is_some() {
            requests += scope.observations.counts.total;
        } else {
            connections += scope.observations.counts.total;
        }
    }
    assert_eq!(connections, 1);
    assert_eq!(requests, 2);
    assert!(
        export
            .next_evidence(current_day, 14, [9; 32], ProfileAnalysisLimits::default())
            .await
            .unwrap()
            .is_none()
    );
}

/// Joint observations of the selected captures: (connection, request) counts.
async fn exported_counts(store: &CaptureStore, export: &mut ProfileExport) -> (u64, u64) {
    let details = store.details(1).await.unwrap();
    let current_day = u32::try_from(details.summary.started_at.as_second() / 86_400).unwrap();
    let Some(entry) = export
        .next_evidence(current_day, 14, [9; 32], ProfileAnalysisLimits::default())
        .await
        .unwrap()
    else {
        return (0, 0);
    };
    let analysis = entry
        .analyze(false, current_day, 14, ProfileAnalysisLimits::default())
        .unwrap()
        .analysis;
    let mut counts = (0, 0);
    for scope in &analysis.scopes {
        if scope.observations.domain != CanonicalDomain::Joint {
            continue;
        }
        if scope.flow.is_some() {
            counts.1 += scope.observations.counts.total;
        } else {
            counts.0 += scope.observations.counts.total;
        }
    }
    counts
}

#[tokio::test]
async fn incomplete_h3_evidence_skips_only_that_exchange() {
    let store = store(UserAgentDatabase::default());
    let service =
        CaptureHttpLayer::new(Some(store.clone())).layer(service_fn(async |_: Request| {
            Ok::<_, Infallible>(Response::new(Body::empty()))
        }));
    // An HTTP/3 connection without its QUIC observation, then a complete HTTP/1.1 one.
    let incomplete = Request::from_parts(parts_without_quic(), Body::empty());
    let http1 = Request::builder()
        .uri("http://example.test/")
        .header("user-agent", "synthetic/1")
        .header("accept", "text/html")
        .body(Body::empty())
        .unwrap();
    for request in [incomplete, http1] {
        let connection = store
            .begin_connection_if_enabled(None, Protocol::HTTPS, None)
            .unwrap();
        request.extensions().insert(ConnectionId(connection));
        service
            .serve(request)
            .await
            .unwrap()
            .into_body()
            .collect()
            .await
            .unwrap();
    }
    let mut export = ProfileExport::new(&store, &[1, 2].into(), &BTreeSet::new());
    assert_eq!(exported_counts(&store, &mut export).await, (0, 1));
    assert_eq!(export.skipped_http3_exchanges(), 1);
}

/// The connection facts a QUIC MITM relay publishes: its peeked attempt, without
/// identifiers or raw handshake bytes, and the ClientHello beside it.
#[cfg(feature = "tls")]
#[tokio::test]
async fn h3_relay_publication_exports_quic_tls_and_h3_slots() {
    let store = store(UserAgentDatabase::default());
    let service =
        CaptureHttpLayer::new(Some(store.clone())).layer(service_fn(async |_: Request| {
            Ok::<_, Infallible>(Response::new(Body::empty()))
        }));
    let connection = store
        .begin_connection_if_enabled(None, Protocol::HTTPS, None)
        .unwrap();
    let published = Extensions::new();
    published.insert(QuicObservation {
        connection_id: Vec::new(),
        attempt_id: Vec::new(),
        client_hello_message: Vec::new(),
        ..observed()
    });
    published.insert(SecureTransport::with_client_hello(ClientHello::new(
        ProtocolVersion::TLSv1_2,
        vec![CipherSuite::from(0x1301)],
        vec![CompressionAlgorithm::from(0)],
        Vec::new(),
    )));
    let request = Request::from_parts(parts_without_quic(), Body::empty());
    request.extensions().insert(Ingress(published));
    request.extensions().insert(ConnectionId(connection));
    service
        .serve(request)
        .await
        .unwrap()
        .into_body()
        .collect()
        .await
        .unwrap();
    let details = store.details(1).await.unwrap();
    let current_day = u32::try_from(details.summary.started_at.as_second() / 86_400).unwrap();
    let mut export = ProfileExport::new(&store, &[1].into(), &BTreeSet::new());
    let analysis = export
        .next_evidence(current_day, 14, [9; 32], ProfileAnalysisLimits::default())
        .await
        .unwrap()
        .unwrap()
        .analyze(false, current_day, 14, ProfileAnalysisLimits::default())
        .unwrap()
        .analysis;
    assert!(analysis.components.quic.is_some());
    assert!(analysis.components.tls_quic.is_some());
    assert!(analysis.components.h3.is_some());
    assert!(analysis.components.tls_tcp.is_none());
    assert_eq!(export.skipped_http3_exchanges(), 0);
}

#[test]
fn first_request_survives_pending_native_publication_without_another_observe() {
    let parts = parts();
    let mut request = h3();
    let ready = request.connection.clone();
    let pending = Arc::new(OnceLock::new());
    request.first_request = pending.clone();
    let mut before = (*ready).clone();
    before.settings_received = false;
    before.settings = None;
    before.control.clear();
    request.connection = Arc::new(before);
    parts.extensions.insert(request);
    let metadata = CaptureMetadata::default();
    let native_handle_count = Arc::strong_count(&pending);
    capture(&parts, &metadata);
    assert_eq!(Arc::strong_count(&pending), native_handle_count + 1);
    let captured = metadata
        .connection
        .get_ref::<H3ProfileConnection>()
        .unwrap();
    assert!(matches!(
        captured.facts(),
        Err(ProfileDataError::Incomplete(_))
    ));
    let original_slot_bytes = match &*captured.0.lock() {
        ConnectionState::Pending(pending) => pending.slots[0].value.bytes.as_ptr(),
        _ => panic!("pending export must not cache a temporary error"),
    };

    pending.set(ready).unwrap();
    let facts = captured.facts().unwrap();
    assert_eq!(facts.slots.len(), 4);
    assert_eq!(Arc::strong_count(&pending), native_handle_count);
    assert_eq!(
        facts.slots[0].value.bytes.as_ptr(),
        original_slot_bytes,
        "canonical buffers must move into ready facts without deep cloning"
    );
    assert!(Arc::ptr_eq(&facts, &captured.facts().unwrap()));
}

mod bootstrap;

#[cfg(feature = "tls")]
#[tokio::test]
async fn accepted_quic_parameters_export_into_the_effective_replay_tuple() {
    let store = store(UserAgentDatabase::default());
    let connection_id = store
        .begin_connection_if_enabled(None, Protocol::HTTPS, None)
        .unwrap();
    let service =
        CaptureHttpLayer::new(Some(store.clone())).layer(service_fn(async |_: Request| {
            Ok::<_, Infallible>(Response::new(Body::empty()))
        }));
    let parts = parts();
    parts
        .extensions
        .insert(SecureTransport::with_client_hello(parameter_hello(
            vec![1, 1, 1],
            false,
        )));
    publish_server_client_hellos(
        &parts.extensions,
        Some(true),
        Some(parameter_hello(vec![1, 1, 1, 4, 1, 2], true)),
    );
    parts.extensions.insert(ConnectionId(connection_id));
    service
        .serve(Request::from_parts(parts, Body::empty()))
        .await
        .unwrap()
        .into_body()
        .collect()
        .await
        .unwrap();
    let details = store.details(1).await.unwrap();
    let day = u32::try_from(details.summary.started_at.as_second() / 86_400).unwrap();
    let mut export = ProfileExport::new(&store, &[1].into(), &BTreeSet::new());
    let analysis = export
        .next_evidence(day, 14, [9; 32], ProfileAnalysisLimits::default())
        .await
        .unwrap()
        .unwrap()
        .analyze(false, day, 14, ProfileAnalysisLimits::default())
        .unwrap()
        .analysis;
    let scope = analysis
        .scopes
        .iter()
        .find(|scope| {
            scope.context.flow.is_none() && scope.observations.domain == CanonicalDomain::Joint
        })
        .unwrap();
    let selection = ConnectionSelection {
        profile: analysis.id,
        variant: scope.observations.variants[0].value.id(),
        draw: DrawKey([1; 32]),
        analysis_revision: analysis.classifier_revision,
        effective: PreparedConnectionProfile {
            scope: scope.id,
            capture: scope.observations.variants[0]
                .value
                .canonical()
                .unwrap()
                .into_owned(),
            context: scope.context.clone(),
            h3_settings_evidence: None,
        },
        ech_ready: true,
    };
    let mut prepared = selection.prepare_components().unwrap();
    prepared.use_ech_outer_for_replay(true).unwrap();
    assert!(
        prepared
            .quic_parameters
            .unwrap()
            .fields
            .iter()
            .map(|field| field.id)
            .eq([1, 4])
    );
    assert!(
        prepared
            .quic_outer_parameters
            .unwrap()
            .fields
            .iter()
            .map(|field| field.id)
            .eq([1])
    );
}

#[cfg(feature = "tls")]
fn parameter_hello(parameters: Vec<u8>, inner: bool) -> ClientHello {
    ClientHello::new(
        ProtocolVersion::TLSv1_2,
        vec![CipherSuite::from(4865)],
        vec![CompressionAlgorithm::from(0)],
        vec![
            ClientHelloExtension::Opaque {
                id: ExtensionId::QUIC_TRANSPORT_PARAMETERS,
                data: parameters,
            },
            ClientHelloExtension::EncryptedClientHello(if inner {
                ECHClientHello::Inner
            } else {
                serde_json::from_value(serde_json::json!({ "Outer": {
                    "cipher_suite": { "kdf_id": 1, "aead_id": 1 },
                    "config_id": 0, "enc": vec![0; 32], "payload": vec![0; 16]
                }}))
                .unwrap()
            }),
        ],
    )
}

#[cfg(feature = "tls")]
#[test]
fn quic_collection_reuses_the_retained_tls_snapshot_across_publication() {
    let parts = parts();
    parts
        .extensions
        .insert(SecureTransport::with_client_hello(parameter_hello(
            vec![1, 1, 1],
            false,
        )));
    let metadata = CaptureMetadata::default();
    TlsObservation::capture(&parts.extensions, &metadata.connection);
    publish_server_client_hellos(
        &parts.extensions,
        Some(true),
        Some(parameter_hello(vec![1, 1, 1, 4, 1, 2], true)),
    );
    capture(&parts, &metadata);
    let facts = metadata
        .connection
        .get_ref::<H3ProfileConnection>()
        .unwrap()
        .facts()
        .unwrap();
    let parameters = facts
        .slots
        .iter()
        .find(|slot| slot.kind == CapturedSlotKind::QuicParameters)
        .unwrap();
    let parameters =
        OrderedProtocolCapture::from_canonical(&parameters.value, OrderCaptureLimits::default())
            .unwrap();
    assert!(parameters.fields.iter().map(|field| field.id).eq([1]));
    assert!(
        facts
            .slots
            .iter()
            .all(|slot| slot.kind != CapturedSlotKind::QuicOuterParameters)
    );
}
