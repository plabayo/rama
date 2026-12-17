//! Captured profiles for tests, analysed from explicit observations.

use rama_http::{HeaderMap, Method, Version};
#[cfg(all(feature = "tls", feature = "inspect"))]
use rama_tls::client::ClientHello;

#[cfg(all(feature = "tls", feature = "inspect"))]
use crate::profile::capture::tls::{TlsCapture, TlsCaptureLimits, TlsCaptureTransport};
use crate::profile::{
    analysis::profile::{ProfileAnalysisLimits, analyze_profile_evidence},
    capture::{
        CAPTURE_REVISION,
        completeness::ProfileCaptureCompleteness,
        headers::HeaderCapturePolicy,
        joint::{CaptureLevel, CapturedSlot, CapturedSlotKind, JointCapture},
        observation::ProfileCapture,
    },
    evidence::{collector::ProfileEvidenceCollector, transaction::CaptureRunId},
    model::{
        identity::{ConnectionContext, FetchContext, FlowKey, ProfileKey},
        runtime_hints::RequestInitiator,
        ua::UserAgentProfile,
    },
};

const DAY: u32 = 1;
const SEED: [u8; 32] = [0; 32];

/// One recorded request: its flow and the headers captured for it.
pub(crate) struct RequestFixture {
    pub(crate) version: Version,
    pub(crate) method: Method,
    pub(crate) initiator: RequestInitiator,
    pub(crate) headers: HeaderMap,
}

impl RequestFixture {
    pub(crate) fn navigate(version: Version, headers: HeaderMap) -> Self {
        Self {
            version,
            method: Method::GET,
            initiator: RequestInitiator::Navigate,
            headers,
        }
    }
}

/// The effective ClientHello of a TCP connection as a connection slot.
#[cfg(all(feature = "tls", feature = "inspect"))]
pub(crate) fn tcp_tls_slot(hello: &ClientHello) -> CapturedSlot {
    let limits = TlsCaptureLimits::default();
    CapturedSlot {
        kind: CapturedSlotKind::TcpTls,
        value: TlsCapture::capture(
            ProfileCaptureCompleteness::Complete,
            TlsCaptureTransport::Tcp,
            hello,
            limits,
        )
        .unwrap()
        .canonical(limits)
        .unwrap(),
    }
}

/// Analyse one observation per connection tuple and per request.
pub(crate) fn captured_profile(
    key: &ProfileKey,
    connections: Vec<Vec<CapturedSlot>>,
    requests: Vec<RequestFixture>,
) -> UserAgentProfile {
    let limits = ProfileAnalysisLimits::default();
    let mut collector = ProfileEvidenceCollector::new(
        key,
        false,
        CaptureRunId::new(DAY, [0; 12]),
        SEED,
        DAY,
        limits,
    )
    .unwrap();
    let capture = |flow, level, slots: Vec<CapturedSlot>| ProfileCapture {
        revision: CAPTURE_REVISION,
        profile: key.clone(),
        flow,
        connection: ConnectionContext::default(),
        joint: JointCapture {
            completeness: ProfileCaptureCompleteness::Complete,
            level,
            slots: slots.into(),
        },
    };
    for mut slots in connections {
        slots.sort_unstable_by_key(|slot| slot.kind);
        collector
            .observe(DAY, &capture(None, CaptureLevel::Connection, slots))
            .unwrap();
    }
    let policy = HeaderCapturePolicy::default();
    for request in requests {
        let headers = policy
            .capture(
                ProfileCaptureCompleteness::Complete,
                request.version,
                &request.headers,
                None,
            )
            .unwrap()
            .canonical(&policy)
            .unwrap();
        let flow = FlowKey::Http {
            version: request.version,
            method: request.method,
            initiator: Some(request.initiator),
            fetch: FetchContext::from_headers(&request.headers, limits.metadata_bytes).unwrap(),
            connection: ConnectionContext::default(),
        };
        let slots = vec![CapturedSlot {
            kind: CapturedSlotKind::Headers,
            value: headers,
        }];
        collector
            .observe(DAY, &capture(Some(flow), CaptureLevel::Request, slots))
            .unwrap();
    }
    UserAgentProfile::from_captured(
        analyze_profile_evidence(&collector.finish(), false, SEED, DAY, 1, limits).unwrap(),
    )
}
