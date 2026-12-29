use super::{
    compact::{CompiledCapture, CompiledHeaders},
    wire::{
        LegacyConnectionContext, LegacyFlowKey, LegacyWireSet, ValueRole, WireCapture, WireProfile,
        WireScope, WireValue, for_each_value,
    },
    *,
};
#[cfg(feature = "tls")]
use crate::profile::capture::joint::{JointCapture, JointCaptureLimits, joint_slot_values};
use crate::profile::{
    analysis::{
        capture::{CaptureOrderPath, VariantValue},
        profile::ProfileAnalysisLimits,
    },
    capture::completeness::ProfileCaptureCompleteness,
    format::canonical::{CanonicalDomain, ValueId},
    model::identity::{ConnectionContext, FlowKey, Transport},
    replay::{connection::H3SettingsReplayEvidence, request::CompactCapture},
};

const EMBEDDED: &[u8] = include_bytes!("../embed_profiles.bin");

fn compiled(profiles: &[AnalyzedProfile]) -> WireSet {
    let profiles: Vec<_> = profiles.iter().map(retained).collect();
    compile_set(&profiles).unwrap()
}

fn legacy_context(context: &ConnectionContext) -> LegacyConnectionContext {
    assert_eq!(context.transport, None);
    LegacyConnectionContext {
        resumption: context.resumption,
        early_data: context.early_data,
        token_present: context.token_present,
        ip_family: context.ip_family,
    }
}

/// `set` framed in the layout of format versions 4 and 5, which store no transports.
fn legacy_frame(version: u8, set: &WireSet) -> Vec<u8> {
    let set: WireSet = postcard::from_bytes(&postcard::to_allocvec(set).unwrap()).unwrap();
    let legacy = LegacyWireSet {
        classifier_revision: set.classifier_revision,
        fields: set.fields,
        headers: set.headers,
        profiles: set
            .profiles
            .into_iter()
            .map(|profile| WireProfile {
                format_version: profile.format_version,
                classifier_revision: profile.classifier_revision,
                key: profile.key.into(),
                current_day: profile.current_day,
                horizon: profile.horizon,
                components: profile.components,
                scopes: profile
                    .scopes
                    .into_iter()
                    .map(|scope| WireScope {
                        authorized: scope.authorized,
                        connection: legacy_context(&scope.connection),
                        revision: scope.revision,
                        flow: scope.flow.map(|flow| match flow {
                            FlowKey::Http {
                                version,
                                method,
                                initiator,
                                fetch,
                                connection,
                            } => LegacyFlowKey::Http {
                                version,
                                method,
                                initiator,
                                fetch,
                                connection: legacy_context(&connection),
                            },
                            FlowKey::Other {
                                protocol,
                                operation,
                            } => LegacyFlowKey::Other {
                                protocol,
                                operation,
                            },
                        }),
                        structure: scope.structure,
                        observations: scope.observations,
                    })
                    .collect(),
            })
            .collect(),
    };
    let encoded = postcard::to_allocvec(&legacy).unwrap();
    let mut output = MAGIC.to_vec();
    output.push(version);
    output.extend(zstd::bulk::compress(&encoded, 1).unwrap());
    output
}

/// The profiles with every request scope's transport recorded as `transport`.
fn with_transport(
    profiles: &[AnalyzedProfile],
    transport: Option<Transport>,
) -> Vec<AnalyzedProfile> {
    let limit = ProfileAnalysisLimits::default().metadata_bytes;
    let mut profiles = profiles.to_vec();
    for profile in &mut profiles {
        if transport.is_none() {
            // Formats 4 and 5 predate both recorded transports and app templates.
            // A literal key changes the profile ID and every dependent scope ID.
            profile.key.app_templates.clear();
            profile.id = profile.key.canonical(limit).unwrap().id;
        }
        for scope in &mut profile.scopes {
            scope.context.profile = profile.id;
            if let Some(FlowKey::Http { connection, .. }) = &mut scope.flow {
                connection.transport = transport;
                scope.context.connection.transport = transport;
                scope.context.flow =
                    Some(scope.flow.as_ref().unwrap().canonical(limit).unwrap().id);
            }
            scope.id = scope.context.canonical(limit).unwrap().id;
            scope.observations.scope = scope.id;
        }
        profile.scopes.sort_unstable_by_key(|scope| scope.id);
    }
    profiles
}

#[test]
fn legacy_layouts_load_with_unknown_transports_and_recorded_ones_round_trip() {
    let embedded = decode_compiled_profiles(EMBEDDED).unwrap();
    let profiles = with_transport(&embedded[..2], None);
    let profiles = &profiles[..];
    let current = encode_compiled_profiles(profiles).unwrap();
    let expected = postcard::to_allocvec(&decode_compiled_profiles(&current).unwrap()).unwrap();
    let ech = slot_features(profiles).unwrap().1;
    let legacy = legacy_frame(
        if ech {
            u8::from(FormatVersion::LegacyEch)
        } else {
            u8::from(FormatVersion::Legacy)
        },
        &compiled(profiles),
    );
    let loaded = decode_compiled_profiles(&legacy).unwrap();
    assert_eq!(postcard::to_allocvec(&loaded).unwrap(), expected);
    assert!(
        loaded
            .iter()
            .flat_map(|profile| profile.scopes.iter())
            .all(|scope| {
                scope.context.connection.transport.is_none()
                    && !matches!(
                        &scope.flow,
                        Some(FlowKey::Http { connection, .. }) if connection.transport.is_some()
                    )
            })
    );
    // Re-encoding a legacy set writes the current layout.
    assert_eq!(encode_compiled_profiles(&loaded).unwrap(), current);

    let recorded = with_transport(&embedded[..2], Some(Transport::TlsTcp));
    let encoded = encode_compiled_profiles(&recorded).unwrap();
    assert_eq!(
        encoded[MAGIC.len()],
        if ech {
            u8::from(FormatVersion::TemplatesEch)
        } else {
            u8::from(FormatVersion::Templates)
        }
    );
    let loaded = decode_compiled_profiles(&encoded).unwrap();
    let transports: Vec<_> = loaded
        .iter()
        .flat_map(|profile| profile.scopes.iter())
        .filter(|scope| scope.flow.is_some())
        .map(|scope| scope.context.connection.transport)
        .collect();
    assert!(!transports.is_empty());
    assert!(
        transports
            .iter()
            .all(|transport| *transport == Some(Transport::TlsTcp))
    );
}

#[test]
fn embedded_set_round_trips_exactly() {
    let profiles = decode_compiled_profiles(EMBEDDED).unwrap();
    assert!(!profiles.is_empty());
    let encoded = encode_compiled_profiles(&profiles).unwrap();
    assert!(is_compiled_profile_set(&encoded));
    // Deterministic output: a set in the written layout re-encodes to the same bytes.
    if matches!(
        FormatVersion::try_from(EMBEDDED[MAGIC.len()]).unwrap(),
        FormatVersion::Templates | FormatVersion::TemplatesEch
    ) {
        assert_eq!(encoded, EMBEDDED);
    }
    assert_eq!(
        encode_compiled_profiles(&decode_compiled_profiles(&encoded).unwrap()).unwrap(),
        encoded
    );
    assert_eq!(
        try_load_compiled_profiles(EMBEDDED).unwrap().len(),
        profiles.len()
    );
}

#[test]
fn loaded_ids_are_the_digests_of_what_they_name() {
    let limit = ProfileAnalysisLimits::default().metadata_bytes;
    for profile in decode_compiled_profiles(EMBEDDED).unwrap() {
        assert_eq!(profile.key.canonical(limit).unwrap().id, profile.id);
        for scope in profile.scopes.iter() {
            assert_eq!(scope.context.canonical(limit).unwrap().id, scope.id);
            assert_eq!(scope.observations.scope, scope.id);
            assert_eq!(scope.context.profile, profile.id);
            assert_eq!(
                scope.context.flow,
                scope
                    .flow
                    .as_ref()
                    .map(|flow| flow.canonical(limit).unwrap().id)
            );
            assert_eq!(scope.context.structure, scope.structure.id);
            for value in scope
                .observations
                .variants
                .iter()
                .filter_map(|variant| variant.value.as_canonical())
                .chain([&scope.structure])
            {
                let domain = value.domain_tag(value.bytes.len()).unwrap();
                value.verify(domain, value.bytes.len()).unwrap();
            }
        }
    }
}

#[test]
fn compact_captures_rebuild_their_canonical_bytes_and_share_a_field_table() {
    let profiles = decode_compiled_profiles(EMBEDDED).unwrap();
    let mut compact = 0;
    for profile in &profiles {
        let mut first: Option<&CompactCapture> = None;
        for scope in profile.scopes.iter() {
            let compactable = (scope.flow.is_some()
                && scope.observations.domain == CanonicalDomain::Joint)
                || scope.observations.domain == CanonicalDomain::Headers;
            for variant in scope.observations.variants.iter() {
                let VariantValue::Compact(capture) = &variant.value else {
                    assert!(!compactable, "request and header captures load compact");
                    continue;
                };
                // `canonical` checks the rebuilt bytes hash to the stored id.
                let rebuilt = capture.canonical().unwrap();
                assert_eq!(rebuilt.id, variant.value.id());
                let first = *first.get_or_insert(capture);
                assert!(first.shares_fields_with(capture));
                compact += 1;
            }
        }
    }
    assert!(compact > 0);
}

#[test]
fn exports_whose_ids_do_not_follow_their_bytes_are_refused() {
    let mut profiles = decode_compiled_profiles(EMBEDDED).unwrap();
    profiles.truncate(1);
    encode_compiled_profiles(&profiles).unwrap();
    let mut scope_id = profiles.clone();
    scope_id[0].scopes[0].id = ValueId([0xee; 32]);
    let error = encode_compiled_profiles(&scope_id).unwrap_err();
    assert!(error.to_string().contains("round trip"), "{error}");
    let mut structure = profiles;
    structure[0].scopes[0].structure.id = ValueId([0xee; 32]);
    let error = encode_compiled_profiles(&structure).unwrap_err();
    assert!(error.to_string().contains("round trip"), "{error}");
}

#[test]
fn foreign_stale_empty_and_corrupt_sets_are_refused() {
    decode_compiled_profiles(b"not a profile set").unwrap_err();
    decode_compiled_profiles(&EMBEDDED[MAGIC.len()..]).unwrap_err();
    let profiles = decode_compiled_profiles(EMBEDDED).unwrap();
    // A well-formed set from another classifier revision is refused by that check alone.
    let mut set = compiled(&profiles[..1]);
    let current = frame(&set).unwrap();
    assert_eq!(decode_compiled_profiles(&current).unwrap().len(), 1);
    let mut previous = current;
    previous[MAGIC.len()] = u8::from(FormatVersion::Legacy) - 1;
    assert!(is_compiled_profile_set(&previous));
    let error = decode_compiled_profiles(&previous).unwrap_err();
    assert!(error.to_string().contains("format version"), "{error}");
    set.classifier_revision = PROFILE_CLASSIFIER_REVISION - 1;
    let error = decode_compiled_profiles(&frame(&set).unwrap()).unwrap_err();
    assert!(error.to_string().contains("classifier revision"), "{error}");
    set.classifier_revision = PROFILE_CLASSIFIER_REVISION;
    set.profiles.clear();
    let error = decode_compiled_profiles(&frame(&set).unwrap()).unwrap_err();
    assert!(error.to_string().contains("profiles"), "{error}");
    encode_compiled_profiles(&[]).unwrap_err();
    let mut corrupt = EMBEDDED.to_vec();
    let last = corrupt.len() - 1;
    corrupt[last] ^= 1;
    decode_compiled_profiles(&corrupt).unwrap_err();
    decode_compiled_profiles(&EMBEDDED[..EMBEDDED.len() / 2]).unwrap_err();
}

#[test]
fn baseline_sets_refuse_paired_ech_slots() {
    let profiles = decode_compiled_profiles(EMBEDDED).unwrap();
    assert!(slot_features(&profiles).unwrap().1);
    let encoded = encode_compiled_profiles(&profiles).unwrap();
    assert_eq!(encoded[MAGIC.len()], u8::from(FormatVersion::TemplatesEch));
    let mut baseline = encoded.clone();
    baseline[MAGIC.len()] = u8::from(FormatVersion::Templates);
    let error = decode_compiled_profiles(&baseline).unwrap_err();
    assert!(error.to_string().contains("paired ECH"), "{error}");
    let legacy = legacy_frame(
        u8::from(FormatVersion::LegacyEch),
        &compiled(&with_transport(&profiles, None)),
    );
    decode_compiled_profiles(&legacy).unwrap();
    let mut baseline = legacy;
    baseline[MAGIC.len()] = u8::from(FormatVersion::Legacy);
    let error = decode_compiled_profiles(&baseline).unwrap_err();
    assert!(error.to_string().contains("paired ECH"), "{error}");

    let mut combined = profiles;
    combined.extend(
        decode_compiled_profiles(include_bytes!(
            "../../../../tests/transport_profiles/profiles.bin"
        ))
        .unwrap(),
    );
    let joint = encode_compiled_profiles(&combined).unwrap();
    assert_eq!(joint[MAGIC.len()], u8::from(FormatVersion::TransportSlots));
    let decoded = decode_compiled_profiles(&joint).unwrap();
    assert_eq!(slot_features(&decoded).unwrap(), (true, true, false));

    let mut unknown = encoded;
    unknown[MAGIC.len()] = u8::from(FormatVersion::TransportTraces) + 1;
    let error = format!("{:?}", decode_compiled_profiles(&unknown).unwrap_err());
    for supported in [
        u8::from(FormatVersion::Legacy),
        u8::from(FormatVersion::LegacyEch),
        u8::from(FormatVersion::Transport),
        u8::from(FormatVersion::TransportEch),
        u8::from(FormatVersion::Templates),
        u8::from(FormatVersion::TemplatesEch),
        u8::from(FormatVersion::TransportSlots),
        u8::from(FormatVersion::TransportTraces),
    ] {
        assert!(
            error.contains(&format!("\"supported\": {supported}")),
            "{error}"
        );
    }
}

#[test]
fn sets_without_a_content_size_are_refused() {
    let profiles = decode_compiled_profiles(EMBEDDED).unwrap();
    let mut unsized_frame = MAGIC.to_vec();
    unsized_frame.push(u8::from(FormatVersion::Templates));
    let mut encoder = zstd::Encoder::new(&mut unsized_frame, 1).unwrap();
    encoder
        .write_all(&postcard::to_allocvec(&compiled(&profiles[..1])).unwrap())
        .unwrap();
    encoder.finish().unwrap();
    let error = decode_compiled_profiles(&unsized_frame).unwrap_err();
    assert!(error.to_string().contains("content size"), "{error}");
}

#[test]
fn compact_and_repeated_values_shrink_the_stored_set() {
    let profiles = decode_compiled_profiles(EMBEDDED).unwrap();
    // Canonical captures serialize in full, as archives store them.
    let plain = postcard::to_allocvec(&profiles).unwrap();
    let stored = postcard::to_allocvec(&compiled(&profiles)).unwrap();
    assert!(
        stored.len() * 2 < plain.len(),
        "{} of {}",
        stored.len(),
        plain.len()
    );
}

#[test]
fn references_to_unknown_values_or_slots_are_refused() {
    let profiles = decode_compiled_profiles(EMBEDDED).unwrap();
    let refused = |edit: &dyn Fn(&mut WireSet)| {
        let mut set = compiled(&profiles[..1]);
        edit(&mut set);
        let error = decode_compiled_profiles(&frame(&set).unwrap()).unwrap_err();
        assert!(error.to_string().contains("value reference"), "{error}");
    };
    refused(&|set| set.profiles[0].scopes[0].structure = WireValue::Stored(u32::MAX));
    // The first stored value is a scope structure, never a joint capture.
    refused(&|set| set.profiles[0].scopes[0].structure = WireValue::Slot { joint: 0, slot: 0 });
    refused(&|set| {
        let mut stored = 0;
        let mut joint = None;
        for_each_value(set, |role, value| {
            if let WireValue::Bytes(_) = value {
                if role == ValueRole::Joint && joint.is_none() {
                    joint = Some(stored);
                }
                stored += 1;
            }
            Ok(())
        })
        .unwrap();
        set.profiles[0].scopes[0].structure = WireValue::Slot {
            joint: joint.unwrap(),
            slot: u32::MAX,
        };
    });
}

#[test]
fn compact_plans_beyond_the_header_limits_are_refused_at_load() {
    let profiles = decode_compiled_profiles(EMBEDDED).unwrap();
    let edited = |edit: &dyn Fn(&mut CompiledHeaders)| {
        let mut set = compiled(&profiles[..1]);
        let index = set.profiles[0]
            .scopes
            .iter()
            .flat_map(|scope| scope.observations.variants.iter())
            .find_map(|variant| match &variant.value {
                WireCapture::Compact {
                    capture:
                        CompiledCapture::Request {
                            headers: Some(index),
                            ..
                        },
                    ..
                } => Some(*index),
                _ => None,
            })
            .unwrap();
        edit(&mut set.headers[index as usize]);
        decode_compiled_profiles(&frame(&set).unwrap())
    };
    let error = edited(&|headers| {
        let first = headers.fields[0];
        headers.fields = vec![first; 32_768].into();
    })
    .unwrap_err();
    assert!(
        error.to_string().contains("compact header fields"),
        "{error}"
    );
    edited(&|headers| headers.completeness = ProfileCaptureCompleteness::Incomplete.tag())
        .unwrap_err();
    edited(&|_headers| {}).unwrap();
}

#[cfg(feature = "tls")]
fn shares_buffer(inner: &[u8], outer: &[u8]) -> bool {
    let range = outer.as_ptr_range();
    range.contains(&inner.as_ptr()) && inner.len() <= outer.len()
}

// Validating the embedded TLS slots needs TLS support; the split itself does not.
#[cfg(feature = "tls")]
#[test]
fn trusted_slot_split_matches_validated_joint_decoding() {
    let profiles = decode_compiled_profiles(EMBEDDED).unwrap();
    let mut joints = 0;
    for value in profiles
        .iter()
        .flat_map(|profile| profile.scopes.iter())
        .filter(|scope| scope.observations.domain == CanonicalDomain::Joint)
        .flat_map(|scope| scope.observations.variants.iter())
        .filter_map(|variant| variant.value.as_canonical())
    {
        let split = joint_slot_values(value).unwrap();
        let validated = JointCapture::from_canonical(value, JointCaptureLimits::default()).unwrap();
        assert_eq!(split.len(), validated.slots.len());
        for (split, slot) in split.iter().zip(validated.slots.iter()) {
            assert_eq!(split.id, slot.value.id);
            assert_eq!(split.bytes, slot.value.bytes);
            assert!(shares_buffer(&split.bytes, &value.bytes));
        }
        joints += 1;
    }
    assert!(joints > 100, "{joints}");
}

#[test]
fn compiled_http3_settings_keep_the_samples_their_replay_evidence_needs() {
    let mut derived = 0;
    for profile in decode_compiled_profiles(EMBEDDED).unwrap() {
        for scope in profile.scopes.iter() {
            let observations = &scope.observations;
            let ruled = observations.orders.iter().any(|order| {
                order.path == CaptureOrderPath::Http3Settings && order.evidence.derived.is_some()
            });
            if observations.domain != CanonicalDomain::Order || !ruled {
                continue;
            }
            for variant in observations.variants.iter() {
                let selected = variant.value.canonical().unwrap();
                if H3SettingsReplayEvidence::from_analysis(observations, &selected)
                    .unwrap()
                    .is_some()
                {
                    derived += 1;
                }
            }
        }
    }
    assert!(derived > 0);
}
