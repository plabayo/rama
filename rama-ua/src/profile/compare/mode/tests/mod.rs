use super::*;
#[cfg(feature = "tls")]
use crate::profile::capture::{
    joint::{CaptureLevel, CapturedSlot, JointCapture},
    tls::{TlsCapture, TlsCaptureLimits, TlsCaptureTransport, TlsCapturedExtension},
};
use crate::profile::{
    capture::{
        completeness::ProfileCaptureCompleteness,
        http2::{H2Capture, H2CapturedFrame, H2CapturedSetting},
        http3::bootstrap::H3BootstrapCapture,
    },
    compare::{CaptureComparisonLimits, compare_retained_captures},
    format::canonical::ValueId,
};
use rama_http::{Method, proto::h3::observation::ObservedEncoderBindings};

fn h2(ack: Option<usize>, window: u32, setting: u32) -> CanonicalValue {
    let mut frames = vec![
        H2CapturedFrame::Settings {
            ack: false,
            entries: vec![H2CapturedSetting {
                id: 1,
                value: setting,
            }]
            .into(),
        },
        H2CapturedFrame::WindowUpdate {
            stream: 0,
            increment: 100,
        },
        H2CapturedFrame::WindowUpdate {
            stream: 3,
            increment: window,
        },
    ];
    if let Some(index) = ack {
        frames.insert(
            index,
            H2CapturedFrame::Settings {
                ack: true,
                entries: Box::default(),
            },
        );
    }
    H2Capture {
        completeness: ProfileCaptureCompleteness::Complete,
        frames: frames.into(),
    }
    .canonical(H2CaptureLimits::default())
    .unwrap()
}

fn matches(reference: &[CanonicalValue], actual: &CanonicalValue, mode: ComparisonMode) -> bool {
    compare_retained_captures(reference, actual, mode, CaptureComparisonLimits::default())
        .unwrap()
        .matched
}

#[test]
fn replay_excludes_peer_ack_position_and_presence_but_literal_does_not() {
    let reference = h2(Some(3), 500, 4096);
    for actual in [h2(Some(1), 500, 4096), h2(None, 500, 4096)] {
        assert!(!matches(
            std::slice::from_ref(&reference),
            &actual,
            ComparisonMode::Literal
        ));
        let report = compare_retained_captures(
            std::slice::from_ref(&reference),
            &actual,
            ComparisonMode::Replay,
            CaptureComparisonLimits::default(),
        )
        .unwrap();
        assert!(report.matched);
        assert_eq!(report.reference, reference.id);
        assert_eq!(report.observed, actual.id);
        assert_eq!(report.mode, ComparisonMode::Replay);
        assert!(report.differences.is_empty());
    }
}

#[test]
fn replay_preserves_non_ack_settings_window_values_order_and_correlation() {
    let reference = [h2(Some(3), 500, 4096), h2(None, 700, 8192)];
    for (window, setting) in [(500, 8192), (501, 4096), (500, 4097)] {
        for ack in [None, Some(1)] {
            assert!(!matches(
                &reference,
                &h2(ack, window, setting),
                ComparisonMode::Replay
            ));
        }
    }
    let mut reordered =
        H2Capture::from_canonical(&h2(None, 500, 4096), H2CaptureLimits::default()).unwrap();
    reordered.frames.swap(1, 2);
    assert!(!matches(
        &reference,
        &reordered.canonical(H2CaptureLimits::default()).unwrap(),
        ComparisonMode::Replay
    ));
}

#[test]
fn replay_validates_identity_and_resource_budgets_before_matching() {
    let reference = h2(Some(3), 500, 4096);
    let mut invalid = reference.clone();
    invalid.id.0[0] ^= 1;
    for mode in [ComparisonMode::Literal, ComparisonMode::Replay] {
        compare_retained_captures(
            std::slice::from_ref(&reference),
            &invalid,
            mode,
            CaptureComparisonLimits::default(),
        )
        .unwrap_err();
        for limits in [
            CaptureComparisonLimits {
                work: 0,
                ..Default::default()
            },
            CaptureComparisonLimits {
                bytes: reference.bytes.len() - 1,
                ..Default::default()
            },
        ] {
            compare_retained_captures(std::slice::from_ref(&reference), &reference, mode, limits)
                .unwrap_err();
        }
    }
}

#[cfg(feature = "tls")]
fn joint(cipher: u16, window: u32, ack: Option<usize>) -> CanonicalValue {
    JointCapture {
        completeness: ProfileCaptureCompleteness::Complete,
        level: CaptureLevel::Connection,
        slots: vec![
            CapturedSlot {
                kind: CapturedSlotKind::TcpTls,
                value: TlsCapture {
                    completeness: ProfileCaptureCompleteness::Complete,
                    transport: TlsCaptureTransport::Tcp,
                    protocol_version: u16::from(rama_tls::ProtocolVersion::TLSv1_2),
                    ciphers: vec![cipher].into(),
                    compression: vec![0].into(),
                    extensions: Box::default(),
                }
                .canonical(TlsCaptureLimits::default())
                .unwrap(),
            },
            CapturedSlot {
                kind: CapturedSlotKind::Http2EarlyFrames,
                value: h2(ack, window, 4096),
            },
        ]
        .into(),
    }
    .canonical(JointCaptureLimits::default())
    .unwrap()
}

#[cfg(feature = "tls")]
#[test]
fn replay_projects_inside_joint_without_combining_other_connection_variants() {
    let reference = [joint(0x1301, 500, Some(3)), joint(0x1302, 700, None)];
    assert!(matches(
        &reference,
        &joint(0x1301, 500, Some(1)),
        ComparisonMode::Replay
    ));
    assert!(!matches(
        &reference,
        &joint(0x1301, 700, Some(1)),
        ComparisonMode::Replay
    ));
    assert!(!matches(
        &reference,
        &joint(0x1303, 500, None),
        ComparisonMode::Replay
    ));
}

mod qpack;

#[test]
fn replay_rebinds_bootstrap_stream_without_changing_the_request_recipe() {
    let mut capture = H3BootstrapCapture {
        request: ValueId([1; 32]),
        method: Method::GET,
        fields: 4,
        bindings: ObservedEncoderBindings {
            stream_id: 4,
            complete: true,
            insertions: Vec::new(),
        },
    };
    let original = capture.canonical(H3BootstrapLimits::default()).unwrap();
    capture.bindings.stream_id = 0;
    let rebound = capture.canonical(H3BootstrapLimits::default()).unwrap();
    assert!(!matches(
        std::slice::from_ref(&original),
        &rebound,
        ComparisonMode::Literal
    ));
    assert!(matches(
        std::slice::from_ref(&original),
        &rebound,
        ComparisonMode::NativeReplay
    ));
    assert!(matches(
        std::slice::from_ref(&original),
        &original,
        ComparisonMode::Replay
    ));
    assert!(!matches(
        std::slice::from_ref(&original),
        &rebound,
        ComparisonMode::Replay
    ));
    for mutation in 0..4 {
        let mut changed = capture.clone();
        match mutation {
            0 => changed.request = ValueId([2; 32]),
            1 => changed.method = Method::POST,
            2 => changed.fields += 1,
            _ => changed.bindings.stream_id = 4,
        }
        assert!(!matches(
            std::slice::from_ref(&original),
            &changed.canonical(H3BootstrapLimits::default()).unwrap(),
            ComparisonMode::NativeReplay
        ));
    }
    assert_eq!(capture.bindings.stream_id, 0);
    assert_eq!(
        H3BootstrapCapture::from_canonical(&original, H3BootstrapLimits::default())
            .unwrap()
            .bindings
            .stream_id,
        4
    );
}

#[cfg(feature = "tls")]
#[test]
fn single_version_tcp_replay_requires_the_exact_narrowed_offer() {
    fn hello(protocols: &[&[u8]]) -> CanonicalValue {
        TlsCapture {
            completeness: ProfileCaptureCompleteness::Complete,
            transport: TlsCaptureTransport::Tcp,
            protocol_version: 771,
            ciphers: Box::new([4865]),
            compression: Box::new([0]),
            extensions: Box::new([TlsCapturedExtension {
                id: 16,
                value: TlsCapturedExtensionValue::Protocols(
                    protocols.iter().map(|p| Box::from(*p)).collect(),
                ),
            }]),
        }
        .canonical(TlsCaptureLimits::default())
        .unwrap()
    }

    let both = hello(&[b"h2", b"http/1.1"]);
    let h1 = hello(&[b"http/1.1"]);
    let policy = CaptureComparisonPolicy {
        mode: ComparisonMode::NativeReplay,
        tcp_alpn: Some(b"http/1.1"),
        legacy_h2: false,
    };
    let check = |observed| {
        compare_retained_captures(
            std::slice::from_ref(&both),
            observed,
            policy,
            CaptureComparisonLimits::default(),
        )
        .unwrap()
        .matched
    };
    assert!(check(&h1));
    assert!(!check(&both));
    assert!(!check(&hello(&[b"h2"])));
    assert!(!matches(
        std::slice::from_ref(&both),
        &h1,
        ComparisonMode::Literal
    ));
    assert!(matches(
        std::slice::from_ref(&both),
        &both,
        ComparisonMode::NativeReplay
    ));
}

#[test]
fn native_replay_preserves_h3_stream_identity_and_control_order() {
    use crate::profile::capture::{
        http3::H3ClientSequenceCapture,
        joint::{CaptureLevel, CapturedSlot, JointCapture},
        order::{OrderNamespace, OrderedProtocolCapture},
    };
    let stream = |stream_id, stream_type| H3CapturedEvent::Stream {
        stream_id,
        stream_type,
    };
    let control = |frame_type| H3CapturedEvent::Control {
        frame_type,
        length: 0,
        element_id: None,
        value: Box::default(),
    };
    let sequence = |events: Vec<H3CapturedEvent>| {
        H3ClientSequenceCapture {
            completeness: ProfileCaptureCompleteness::Complete,
            local_settings: OrderedProtocolCapture {
                completeness: ProfileCaptureCompleteness::Complete,
                namespace: OrderNamespace::Http3Setting,
                fields: Box::default(),
            },
            events: events.into(),
            encoder_instructions: Box::default(),
        }
        .canonical(H3SequenceCaptureLimits::default())
        .unwrap()
    };
    let joint = |value| {
        JointCapture {
            completeness: ProfileCaptureCompleteness::Complete,
            level: CaptureLevel::Connection,
            slots: vec![CapturedSlot {
                kind: CapturedSlotKind::Http3Sequence,
                value,
            }]
            .into(),
        }
        .canonical(JointCaptureLimits::default())
        .unwrap()
    };
    let original = sequence(vec![
        stream(2, 0),
        control(4),
        control(0x21),
        stream(6, 2),
        stream(10, 3),
        control(0x40),
    ]);
    let reordered = vec![
        stream(10, 3),
        stream(2, 0),
        control(4),
        control(0x21),
        control(0x40),
        stream(6, 2),
    ];
    let observed = sequence(reordered.clone());
    for (a, b) in [
        (original.clone(), observed.clone()),
        (joint(original.clone()), joint(observed)),
    ] {
        let reference = &[a];
        assert!(matches(reference, &b, ComparisonMode::NativeReplay));
        for mode in [ComparisonMode::Literal, ComparisonMode::Replay] {
            assert!(!matches(reference, &b, mode));
        }
    }
    for mutation in 0..3 {
        let mut changed = reordered.clone();
        match mutation {
            0 => changed.swap(3, 4),
            1 => changed[0] = stream(14, 3),
            _ => changed[0] = stream(10, 0x21),
        }
        let value = sequence(changed);
        assert!(!matches(
            std::slice::from_ref(&original),
            &value,
            ComparisonMode::NativeReplay
        ));
        assert!(!matches(
            &[joint(original.clone())],
            &joint(value),
            ComparisonMode::NativeReplay
        ));
    }
}
