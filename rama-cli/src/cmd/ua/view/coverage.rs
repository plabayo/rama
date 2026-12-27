//! Coverage of priority observations in the retained HTTP/2 replay tuples.
use rama::{
    http::{
        Version,
        proto::h2::ext::{ObservedDependency, ReceivedHeadersPriority},
    },
    ua::profile::{
        analysis::profile::AnalyzedProfile,
        capture::{
            H2_HEADERS_PRIORITY_REVISION,
            joint::{CapturedSlotKind, JointCapture, JointCaptureLimits},
            pseudo_headers::PseudoHeaderCapture,
        },
        format::canonical::{CanonicalDomain, CanonicalValue},
        model::identity::FlowKey,
    },
};
use std::collections::BTreeMap;

fn observed(value: &CanonicalValue) -> Option<ReceivedHeadersPriority> {
    let limits = JointCaptureLimits::default();
    let joint = JointCapture::from_canonical(value, limits).ok()?;
    let slot = joint
        .slots
        .iter()
        .find(|slot| slot.kind == CapturedSlotKind::PseudoHeaders)?;
    PseudoHeaderCapture::from_canonical(&slot.value, limits.value_bytes)
        .ok()?
        .h2_priority
}

/// Count distinct flows, not shapes or samples. Every retained alternative
/// must carry a signal or a recorded omission for its flow to be covered.
pub(in crate::cmd::ua) fn h2_priority_coverage(
    profile: &AnalyzedProfile,
) -> (usize, usize, ObservedDependency) {
    let mut rule = ObservedDependency::default();
    let mut flows = BTreeMap::new();
    for scope in &profile.scopes {
        if scope.observations.domain != CanonicalDomain::Joint
            || !matches!(
                &scope.flow,
                Some(FlowKey::Http {
                    version: Version::HTTP_2,
                    ..
                })
            )
        {
            continue;
        }
        let Some(id) = scope.context.flow else {
            continue;
        };
        let covered = flows.entry(id).or_insert(true);
        *covered &= scope.context.revision >= H2_HEADERS_PRIORITY_REVISION
            && !scope.observations.variants.is_empty();
        for variant in &scope.observations.variants {
            match variant
                .value
                .canonical()
                .ok()
                .and_then(|value| observed(&value))
            {
                Some(ReceivedHeadersPriority::Signaled { dependency, .. }) => {
                    rule = rule.merge(dependency)
                }
                Some(ReceivedHeadersPriority::Omitted) => (),
                // An omission only after a SETTINGS opt-out says nothing about normal requests.
                Some(ReceivedHeadersPriority::OmittedAfterOptOut) | None => *covered = false,
            }
        }
    }
    (
        flows.values().filter(|&&covered| covered).count(),
        flows.len(),
        rule,
    )
}
