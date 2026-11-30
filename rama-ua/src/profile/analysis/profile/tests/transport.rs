use rama_http::{Method, Version};

use crate::profile::{
    analysis::profile::{ProfileAnalysisLimits, normalize_profile_evidence, normalized_scope_id},
    capture::{
        CAPTURE_REVISION,
        completeness::ProfileCaptureCompleteness,
        headers::{HeaderCapture, HeaderCapturePolicy},
        joint::{CaptureLevel, CapturedSlot, CapturedSlotKind, JointCapture},
        observation::ProfileCapture,
    },
    evidence::{ProfileEvidence, collector::ProfileEvidenceCollector, transaction::CaptureRunId},
    format::canonical::CanonicalDomain,
    model::{
        identity::{ConnectionContext, FlowKey, ProfileKey, Transport},
        runtime_hints::RequestInitiator,
        scope::ProfileObservationScope,
    },
};

fn request(version: Version, transport: Option<Transport>) -> ProfileCapture {
    let connection = ConnectionContext {
        transport,
        ..ConnectionContext::default()
    };
    let headers = HeaderCapture {
        completeness: ProfileCaptureCompleteness::Complete,
        version,
        fields: Box::default(),
    }
    .canonical(&HeaderCapturePolicy::default())
    .unwrap();
    ProfileCapture {
        revision: CAPTURE_REVISION,
        profile: ProfileKey::new("browser"),
        flow: Some(FlowKey::Http {
            version,
            method: Method::GET,
            initiator: Some(RequestInitiator::Navigate),
            fetch: None,
            connection: connection.clone(),
        }),
        connection,
        joint: JointCapture {
            completeness: ProfileCaptureCompleteness::Complete,
            level: CaptureLevel::Request,
            slots: Box::new([CapturedSlot {
                kind: CapturedSlotKind::Headers,
                value: headers,
            }]),
        },
    }
}

/// Evidence of `captures`, each observed `count` times on one day.
fn evidence(captures: &[(Version, Option<Transport>, u64)]) -> ProfileEvidence {
    let limits = ProfileAnalysisLimits::default();
    let mut collector = ProfileEvidenceCollector::new(
        &ProfileKey::new("browser"),
        false,
        CaptureRunId::new(100, [1; 12]),
        [2; 32],
        100,
        limits,
    )
    .unwrap();
    for &(version, transport, count) in captures {
        for _ in 0..count {
            collector
                .observe(100, &request(version, transport))
                .unwrap();
        }
    }
    collector.finish()
}

/// (HTTP version, transport, observed total) of each joint request scope.
fn scopes(evidence: &ProfileEvidence) -> Vec<(Version, Option<Transport>, u64)> {
    let limit = ProfileAnalysisLimits::default().metadata_bytes;
    let mut scopes = Vec::new();
    for scope in &evidence.scopes {
        if scope.window.domain != CanonicalDomain::Joint {
            continue;
        }
        let context = ProfileObservationScope::from_canonical(&scope.scope, limit).unwrap();
        let flow = scope.flow.as_ref().unwrap();
        let Ok(FlowKey::Http {
            version,
            connection,
            ..
        }) = FlowKey::from_canonical(flow, limit)
        else {
            panic!("request scopes hold HTTP flows");
        };
        assert_eq!(context.flow, Some(flow.id));
        assert_eq!(context.connection, connection);
        let total = scope
            .window
            .buckets
            .iter()
            .map(|day| day.bucket.counts.total)
            .sum();
        scopes.push((version, connection.transport, total));
    }
    scopes.sort_unstable_by_key(|(version, transport, _total)| (*version, transport.is_some()));
    scopes
}

#[test]
fn captures_without_a_transport_merge_with_recorded_ones_of_the_same_flow() {
    let input = evidence(&[
        (Version::HTTP_2, None, 2),
        (Version::HTTP_2, Some(Transport::TlsTcp), 3),
        (Version::HTTP_3, None, 1),
        (Version::HTTP_11, None, 4),
        (Version::HTTP_11, Some(Transport::Tcp), 5),
    ]);
    assert_eq!(scopes(&input).len(), 5);
    let limits = ProfileAnalysisLimits::default();
    let normalized = normalize_profile_evidence(&input, false, [2; 32], limits).unwrap();
    // HTTP/1.1 may be cleartext or TLS, so its transport stays unknown.
    assert_eq!(
        scopes(&normalized.evidence),
        [
            (Version::HTTP_11, None, 4),
            (Version::HTTP_11, Some(Transport::Tcp), 5),
            (Version::HTTP_2, Some(Transport::TlsTcp), 5),
            (Version::HTTP_3, Some(Transport::QuicTls), 1),
        ]
    );
    let again = normalize_profile_evidence(&normalized.evidence, false, [2; 32], limits).unwrap();
    let ids = |evidence: &ProfileEvidence| {
        evidence
            .scopes
            .iter()
            .map(|scope| scope.scope.id)
            .collect::<Vec<_>>()
    };
    assert_eq!(ids(&again.evidence), ids(&normalized.evidence));
    let normalized_ids = ids(&normalized.evidence);
    let stored: Vec<_> = input
        .scopes
        .iter()
        .map(|scope| {
            normalized_scope_id(
                &scope.scope,
                scope.flow.as_ref(),
                &scope.structure,
                limits.metadata_bytes,
            )
            .unwrap()
        })
        .collect();
    assert!(stored.iter().all(|id| normalized_ids.contains(id)));
    let mut distinct = stored;
    distinct.sort_unstable();
    distinct.dedup();
    assert_eq!(distinct.len(), normalized_ids.len());
}
