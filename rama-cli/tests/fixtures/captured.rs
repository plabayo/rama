//! A single-profile archive built from synthetic connection and request evidence.
use rama::{
    http::{HeaderMap, HeaderValue, Method, Version},
    ua::profile::{
        capture::{
            CAPTURE_REVISION,
            completeness::ProfileCaptureCompleteness,
            headers::HeaderCapturePolicy,
            joint::{
                CaptureLevel, CapturedSlot, CapturedSlotKind, JointCapture, JointCaptureLimits,
            },
            observation::ProfileCapture,
        },
        evidence::{
            ProfileEvidence, ProfileScopeEvidence,
            ingestion::ObservationId,
            window::{ProfileWindowLimits, RetainedBucketWindow},
        },
        format::archive::{ProfileArchiveEntry, ProfileArchiveLimits, ProfileArchiveWriter},
        model::{
            identity::{ConnectionContext, FlowKey, ProfileKey, Transport},
            runtime_hints::RequestInitiator,
        },
    },
};

pub(crate) fn captured_archive(
    profile: &ProfileKey,
    slots: Box<[CapturedSlot]>,
    version: Version,
    initiator: Option<RequestInitiator>,
    method: Method,
) -> Vec<u8> {
    let mut headers = HeaderMap::new();
    if version == Version::HTTP_11 {
        headers.insert("host", HeaderValue::from_static("capture.invalid"));
    }
    headers.insert("accept", HeaderValue::from_static("application/pr10-test"));
    headers.insert(
        "user-agent",
        HeaderValue::from_str(profile.user_agent.as_deref().unwrap()).unwrap(),
    );
    headers.insert("accept-language", HeaderValue::from_static("en-GB"));
    let policy = HeaderCapturePolicy::default();
    // A QUIC connection recorded without its TLS offer is named as such.
    let context = ConnectionContext {
        transport: (version == Version::HTTP_3).then_some(Transport::Quic),
        ..ConnectionContext::default()
    };
    let request = ProfileCapture {
        revision: CAPTURE_REVISION,
        profile: profile.clone(),
        flow: Some(FlowKey::Http {
            version,
            method,
            initiator,
            fetch: None,
            connection: context.clone(),
        }),
        connection: context.clone(),
        joint: JointCapture {
            completeness: ProfileCaptureCompleteness::Complete,
            level: CaptureLevel::Request,
            slots: vec![CapturedSlot {
                kind: CapturedSlotKind::Headers,
                value: policy
                    .capture(
                        ProfileCaptureCompleteness::Complete,
                        version,
                        &headers,
                        None,
                    )
                    .unwrap()
                    .canonical(&policy)
                    .unwrap(),
            }]
            .into(),
        },
    };
    let connection = ProfileCapture {
        revision: CAPTURE_REVISION,
        profile: profile.clone(),
        flow: None,
        connection: context,
        joint: JointCapture {
            completeness: ProfileCaptureCompleteness::Complete,
            level: CaptureLevel::Connection,
            slots,
        },
    };
    let mut scopes = Vec::new();
    for capture in [connection, request] {
        let prepared = capture
            .prepare(false, JointCaptureLimits::default())
            .unwrap();
        for input in prepared.buckets {
            let mut window = RetainedBucketWindow::new(
                input.value.validated_domain(65536).unwrap(),
                input.scope.id,
                [3; 32],
                ProfileWindowLimits::default(),
            )
            .unwrap();
            window
                .observe(
                    100,
                    100,
                    ObservationId {
                        run: [1; 16],
                        sequence: 1,
                    },
                    &input.value,
                )
                .unwrap();
            scopes.push(ProfileScopeEvidence {
                scope: input.scope,
                flow: prepared.flow.clone(),
                structure: input.structure,
                window: window.snapshot(),
            });
        }
    }
    scopes.sort_unstable_by_key(|scope| scope.scope.id);
    ProfileArchiveWriter::new(Vec::new(), false, 100, 14, ProfileArchiveLimits::default())
        .unwrap()
        .write_profile(ProfileArchiveEntry {
            evidence: ProfileEvidence {
                format_version: 1,
                profile: profile.canonical(65536).unwrap(),
                scopes: scopes.into(),
            },
            sampler_seed: [3; 32],
        })
        .unwrap()
        .finish()
        .unwrap()
}
