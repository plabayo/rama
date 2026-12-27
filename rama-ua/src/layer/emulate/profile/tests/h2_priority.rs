use super::*;
use crate::profile::capture::pseudo_headers::PseudoHeaderCapture;
use rama_http::proto::h2::{
    PseudoHeader,
    ext::{HeadersDependency, HeadersPriority, ObservedDependency, ReceivedHeadersPriority},
    frame::{StreamDependency, StreamId},
};

// Sequential loopback capture, Chrome 159.0.8154.112 on macOS.
// (Sec-Fetch-Mode, Sec-Fetch-Dest, five bytes after the HEADERS frame header).
const CHROME: [(&str, &str, [u8; 5]); 4] = [
    ("navigate", "document", [0x80, 0, 0, 0, 0xff]),
    ("no-cors", "script", [0x80, 0, 0, 0, 0xdb]),
    ("cors", "empty", [0x80, 0, 0, 0, 0xdb]),
    ("no-cors", "image", [0x80, 0, 0, 0, 0x92]),
];

fn captured_request(mode: &str, dest: &str) -> Request<()> {
    let mut req = h2_request();
    req.headers_mut()
        .insert("sec-fetch-mode", HeaderValue::from_str(mode).unwrap());
    req.headers_mut()
        .insert("sec-fetch-dest", HeaderValue::from_str(dest).unwrap());
    req
}

fn captured_profile_context(
    script_parent: ObservedDependency,
    image_parent: ObservedDependency,
    after_opt_out: bool,
) -> EmulationContext {
    let mut profile = database().iter().next().unwrap().clone();
    let analyzed = Arc::make_mut(profile.captured.as_mut().unwrap());
    let mut scopes = vec![analyzed.scopes[0].clone()];
    let limits = JointCaptureLimits::default();
    for (index, (mode, dest, prefix)) in CHROME.into_iter().enumerate() {
        let req = captured_request(mode, dest);
        let flow = request_flow(&req, Version::HTTP_2, ConnectionContext::default()).unwrap();
        let dep = StreamDependency::load(&prefix).unwrap();
        let mut pseudo = PseudoHeaderCapture::capture(
            ProfileCaptureCompleteness::Complete,
            Version::HTTP_2,
            &[
                PseudoHeader::Method,
                PseudoHeader::Authority,
                PseudoHeader::Scheme,
                PseudoHeader::Path,
            ]
            .into_iter()
            .collect(),
            None,
            limits.value_bytes,
        )
        .unwrap();
        pseudo.h2_priority = Some(ReceivedHeadersPriority::Signaled {
            weight: dep.weight,
            exclusive: dep.is_exclusive,
            dependency: if dest == "image" {
                image_parent
            } else if dest == "script" {
                script_parent
            } else {
                ObservedDependency::Unresolved
            },
            after_opt_out: after_opt_out && dest == "image",
        });
        let value = request_variant(vec![profile_header("user-agent", "captured-browser")]);
        let mut joint = JointCapture::from_canonical(&value, limits).unwrap();
        let mut slots = joint.slots.into_vec();
        slots.push(CapturedSlot {
            kind: CapturedSlotKind::PseudoHeaders,
            value: pseudo.canonical(limits.value_bytes).unwrap(),
        });
        joint.slots = slots.into();
        let mut scope = scope_with(
            index as u8 + 2,
            analyzed.id,
            Some(flow.canonical(MAXIMUM_FETCH_CONTEXT_BYTES).unwrap().id),
            joint.canonical(limits).unwrap(),
        );
        scope.flow = Some(flow);
        scopes.push(scope);
    }
    analyzed.components.h2 = Some((0..scopes.len()).collect());
    analyzed.scopes = scopes.into();
    emulation_context_from(&[profile].into_iter().collect())
}

#[test]
fn captured_chrome_flows_select_their_own_headers_priority() {
    let context = captured_profile_context(
        ObservedDependency::Unresolved,
        ObservedDependency::Unresolved,
        false,
    );
    for (mode, dest, prefix) in CHROME {
        let mut req = captured_request(mode, dest);
        replay_request(None, &context, &mut req).unwrap();
        let priority = req.extensions().get_ref::<HeadersPriority>().unwrap();
        assert_eq!(priority.dependency, HeadersDependency::Root);
        assert!(priority.send_when_locally_disabled);
        assert!(!priority.send_when_peer_disabled);
        let mut emitted = Vec::new();
        StreamDependency::new(StreamId::ZERO, priority.weight, priority.exclusive)
            .encode(&mut emitted);
        assert_eq!(emitted, prefix);
    }
    let mut same_class = captured_request("no-cors", "script");
    same_class
        .headers_mut()
        .insert("sec-fetch-site", HeaderValue::from_static("cross-site"));
    replay_request(None, &context, &mut same_class).unwrap();
    assert_eq!(
        same_class
            .extensions()
            .get_ref::<HeadersPriority>()
            .unwrap()
            .weight,
        219
    );

    let mut unknown = captured_request("no-cors", "video");
    replay_request(None, &context, &mut unknown).unwrap();
    assert!(!unknown.extensions().contains::<HeadersPriority>());
    let mut legacy = h2_request();
    replay_request(None, &emulation_context(), &mut legacy).unwrap();
    assert!(!legacy.extensions().contains::<HeadersPriority>());

    let caller = HeadersPriority::new(0, false, HeadersDependency::Root);
    let mut req = captured_request("navigate", "document");
    req.extensions().insert(caller);
    replay_request(None, &context, &mut req).unwrap();
    assert_eq!(req.extensions().get_ref::<HeadersPriority>(), Some(&caller));
}

#[test]
fn overlapping_image_teaches_the_profile_how_to_link_sequential_requests() {
    use ObservedDependency::*;
    for (script, image, expected) in [
        (Unresolved, ByWeight, HeadersDependency::ByWeight),
        (Root, Unresolved, HeadersDependency::Root),
        (Unresolved, Other, HeadersDependency::Root),
        (ByWeight, Root, HeadersDependency::Root),
        (Root, ByWeight, HeadersDependency::Root),
        (Other, ByWeight, HeadersDependency::Root),
    ] {
        let context = captured_profile_context(script, image, true);
        for (mode, dest, _) in CHROME {
            let mut req = captured_request(mode, dest);
            replay_request(None, &context, &mut req).unwrap();
            let priority = req.extensions().get_ref::<HeadersPriority>().unwrap();
            assert_eq!(priority.dependency, expected);
            assert!(priority.send_when_peer_disabled);
        }
    }
}
