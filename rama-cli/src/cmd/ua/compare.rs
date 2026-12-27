//! Conservative, offline comparison of retained complete capture tuples.

use clap::Args;
use rama::{
    error::{BoxError, BoxErrorExt as _},
    ua::profile::{
        analysis::{
            order::OrderAnalysisConfig,
            profile::{AnalyzedProfile, AnalyzedProfileScope},
        },
        capture::H2_HEADERS_PRIORITY_REVISION,
        compare::{
            CaptureComparisonLimits, RetainedCaptureComparison, compare_retained_captures,
            mode::ComparisonMode,
        },
        format::{
            archive::{ProfileArchiveLimits, load_profile_archive_snapshot},
            canonical::{CanonicalDomain, ValueId},
            compiled::{decode_compiled_profiles, is_compiled_profile_set},
            compressed::{decompress_profile_archive, is_compressed_profile_archive},
        },
    },
    utils::octets::mib,
};
use serde::Serialize;
use std::{
    borrow::Cow,
    fs::File,
    io::{self, Read as _, Write as _},
    path::{Path, PathBuf},
};

#[derive(Debug, Args)]
pub(super) struct CompareCommand {
    /// Counted reference archive, exported by `rama ua export`.
    reference: PathBuf,
    /// Counted observations from the replay.
    observed: PathBuf,
    /// Require complete retained tuple membership. Generated variants are not accepted.
    #[arg(long, required_unless_present_any = ["replay", "native_replay"], conflicts_with_all = ["replay", "native_replay"])]
    literal: bool,
    /// Compare replay policy, excluding H2 SETTINGS ACKs and connection-local
    /// QPACK dynamic reference indexes. Bootstrap stream IDs remain exact.
    #[arg(long, conflicts_with = "native_replay")]
    replay: bool,
    /// Compare native replay with its single-version TCP offer and stream-zero HTTP/3 bootstrap.
    /// Check HTTP/3 event order within each stream independently.
    #[arg(long)]
    native_replay: bool,
    /// Read the authorized partition in both archives.
    #[arg(long)]
    authorized: bool,
    /// Compare only exercised contexts and report unexercised reference contexts.
    #[arg(long)]
    allow_partial_coverage: bool,
}

impl CompareCommand {
    fn mode(&self) -> Result<ComparisonMode, BoxError> {
        match (self.literal, self.replay, self.native_replay) {
            (true, false, false) => Ok(ComparisonMode::Literal),
            (false, true, false) => Ok(ComparisonMode::Replay),
            (false, false, true) => Ok(ComparisonMode::NativeReplay),
            _ => Err(BoxError::from_static_str(
                "select exactly one of --literal, --replay, or --native-replay",
            )),
        }
    }
}

/// An archive (reanalyzed on load) or a compiled set, such as the embedded profiles.
fn read(path: &Path, authorized: bool) -> Result<Box<[AnalyzedProfile]>, BoxError> {
    let limits = ProfileArchiveLimits::default();
    let mut bytes = Vec::new();
    File::open(path)?
        .take(limits.bytes as u64 + 1)
        .read_to_end(&mut bytes)?;
    if is_compiled_profile_set(&bytes) {
        return Ok(decode_compiled_profiles(&bytes)?.into());
    }
    if is_compressed_profile_archive(&bytes) {
        bytes = decompress_profile_archive(&bytes, limits.bytes)?;
    }
    Ok(load_profile_archive_snapshot(&bytes, authorized, limits)?
        .into_iter()
        .map(|entry| entry.analysis)
        .collect())
}

#[derive(Debug, Serialize)]
struct Comparison {
    profile: ValueId,
    scope: ValueId,
    comparison: RetainedCaptureComparison,
}

#[derive(Debug, Serialize)]
struct Report {
    mode: ComparisonMode,
    exclusions: &'static [&'static str],
    matched: bool,
    reference_coverage_complete: bool,
    partial_coverage_allowed: bool,
    /// HTTP/2 request tuples compared without legacy priority evidence.
    h2_priority_unavailable: usize,
    comparisons: Vec<Comparison>,
    missing_reference_scopes: Vec<ValueId>,
    /// Count of reference scopes the replay did not exercise; the list above is capped.
    unexercised_reference_scopes: usize,
    unrecognized_observed_scopes: Vec<ValueId>,
    limitations: &'static str,
}

fn equivalent_context(a: &AnalyzedProfileScope, b: &AnalyzedProfileScope) -> bool {
    a.context.profile == b.context.profile
        && a.context.flow == b.context.flow
        && a.context.authorized == b.context.authorized
        && a.context.connection == b.context.connection
        && a.observations.domain == b.observations.domain
}

pub(super) fn run(command: &CompareCommand) -> Result<(), BoxError> {
    let mode = command.mode()?;
    let reference = read(&command.reference, command.authorized)?;
    let observed = read(&command.observed, command.authorized)?;
    let report =
        compare_with_coverage(&reference, &observed, command.allow_partial_coverage, mode)?;
    let encoded = serde_json::to_vec_pretty(&report)?;
    if encoded.len() > mib(8) {
        return Err(BoxError::from_static_str("comparison report byte limit"));
    }
    let mut output = io::stdout().lock();
    output.write_all(&encoded)?;
    output.write_all(b"\n")?;
    if report.matched {
        Ok(())
    } else {
        Err(BoxError::from_static_str(
            "retained capture comparison differs; see JSON report",
        ))
    }
}

fn compare_with_coverage(
    reference: &[AnalyzedProfile],
    observed: &[AnalyzedProfile],
    allow_partial_coverage: bool,
    mode: ComparisonMode,
) -> Result<Report, BoxError> {
    const MAX_COMPARISONS: usize = 256;
    if reference.is_empty() || observed.is_empty() {
        return Err(BoxError::from_static_str(
            "comparison requires nonempty archives",
        ));
    }
    let exercised = |profile: &AnalyzedProfile, scope: &AnalyzedProfileScope| {
        observed
            .iter()
            .filter(|p| p.id == profile.id)
            .flat_map(|p| p.scopes.iter())
            .any(|candidate| equivalent_context(scope, candidate))
    };
    // Partial coverage bounds only the reference scopes a replay can exercise,
    // so one large captured profile stays comparable.
    if reference
        .iter()
        .map(|p| {
            p.scopes
                .iter()
                .filter(|scope| !allow_partial_coverage || exercised(p, scope))
                .count()
        })
        .sum::<usize>()
        > MAX_COMPARISONS
        || observed.iter().map(|p| p.scopes.len()).sum::<usize>() > MAX_COMPARISONS
    {
        return Err(BoxError::from_static_str("comparison scope limit"));
    }
    // Standalone component matches cannot establish joint correlations.
    let has_joint = |profile: &AnalyzedProfile, scope: &AnalyzedProfileScope| {
        profile.scopes.iter().any(|joint| {
            joint.observations.domain == CanonicalDomain::Joint
                && joint.context.profile == scope.context.profile
                && joint.context.flow == scope.context.flow
                && joint.context.connection == scope.context.connection
                && joint.context.authorized == scope.context.authorized
        })
    };
    // Partial coverage leaves unexercised reference scopes out of the comparison.
    let reference_scopes = reference.iter().flat_map(|profile| {
        profile
            .scopes
            .iter()
            .filter(move |scope| !allow_partial_coverage || exercised(profile, scope))
            .map(move |scope| (profile, scope))
    });
    let observed_scopes = observed
        .iter()
        .flat_map(|profile| profile.scopes.iter().map(move |s| (profile, s)));
    if !reference_scopes
        .chain(observed_scopes)
        .all(|(profile, scope)| has_joint(profile, scope))
    {
        return Err(BoxError::from_static_str(
            "comparison requires complete joint capture evidence",
        ));
    }
    let mut report = Report {
        mode,
        exclusions: mode.exclusions(),
        matched: true,
        reference_coverage_complete: true,
        partial_coverage_allowed: allow_partial_coverage,
        h2_priority_unavailable: 0,
        comparisons: Vec::new(),
        missing_reference_scopes: Vec::new(),
        unexercised_reference_scopes: 0,
        unrecognized_observed_scopes: Vec::new(),
        limitations: concat!(
            "Complete retained tuples and context coverage under the reported exclusions. ",
            "No wire-equivalence, generator or distribution claim. ",
            "Bound values do not retain original secrets or destinations.",
        ),
    };
    let mut budget = CaptureComparisonLimits::default().work;
    for profile in observed {
        let policy = reference
            .iter()
            .find(|candidate| candidate.id == profile.id)
            .map_or_else(|| mode.into(), |source| mode.for_reference(source));
        if profile.scopes.is_empty() {
            return Err(BoxError::from_static_str("empty observed profile"));
        }
        for scope in &profile.scopes {
            if scope.observations.variants.is_empty() {
                return Err(BoxError::from_static_str("empty observed scope"));
            }
            let references = reference
                .iter()
                .filter(|p| p.id == profile.id)
                .flat_map(|p| p.scopes.iter())
                .filter(|candidate| equivalent_context(candidate, scope))
                .collect::<Vec<_>>();
            if references.is_empty() {
                if report.unrecognized_observed_scopes.len() == MAX_COMPARISONS {
                    return Err(BoxError::from_static_str("comparison scope limit"));
                }
                report.unrecognized_observed_scopes.push(scope.id);
                report.matched = false;
                continue;
            }
            let groups = references
                .iter()
                .map(|candidate| {
                    candidate
                        .observations
                        .variants
                        .iter()
                        .map(|v| v.value.canonical().map(Cow::into_owned))
                        .collect::<Result<Vec<_>, _>>()
                        .map(|values| (*candidate, values))
                })
                .collect::<Result<Vec<_>, _>>()?;
            for variant in &scope.observations.variants {
                if report.comparisons.len() == MAX_COMPARISONS {
                    return Err(BoxError::from_static_str("comparison variant limit"));
                }
                let observed = variant.value.canonical()?;
                let mut result = None;
                // A short replay cannot show the shuffle its reference scope merged.
                for (reference, candidates) in &groups {
                    let read = reference
                        .observations
                        .read_extension_order(&observed, OrderAnalysisConfig::default())?;
                    let comparison = compare_retained_captures(
                        candidates,
                        &read,
                        policy.for_scope(reference),
                        CaptureComparisonLimits {
                            work: budget,
                            ..Default::default()
                        },
                    )?;
                    budget = budget
                        .checked_sub(comparison.work_units)
                        .ok_or_else(|| BoxError::from_static_str("comparison work limit"))?;
                    let matched = comparison.matched;
                    if matched || result.is_none() {
                        result = Some((comparison, reference.context.revision));
                    }
                    if matched {
                        break;
                    }
                }
                let (comparison, revision) =
                    result.ok_or_else(|| BoxError::from_static_str("comparison reference"))?;
                if mode != ComparisonMode::Literal
                    && revision < H2_HEADERS_PRIORITY_REVISION
                    && scope.observations.domain == CanonicalDomain::Joint
                    && matches!(
                        &scope.flow,
                        Some(rama::ua::profile::model::identity::FlowKey::Http {
                            version: rama::http::Version::HTTP_2,
                            ..
                        })
                    )
                {
                    report.h2_priority_unavailable += 1;
                }
                report.matched &= comparison.matched;
                report.comparisons.push(Comparison {
                    profile: profile.id,
                    scope: scope.id,
                    comparison,
                });
            }
        }
    }
    // Require every reference context/domain to be exercised. Variants remain
    // alternatives; a single replay need not exercise every retained variant.
    for profile in reference {
        if profile.scopes.is_empty() {
            return Err(BoxError::from_static_str("empty reference profile"));
        }
        for scope in &profile.scopes {
            if scope.observations.variants.is_empty() {
                return Err(BoxError::from_static_str("empty reference scope"));
            }
            if !exercised(profile, scope) {
                report.reference_coverage_complete = false;
                report.unexercised_reference_scopes += 1;
                if report.missing_reference_scopes.len() == MAX_COMPARISONS {
                    // Partial coverage reports the first scopes and the total count.
                    if allow_partial_coverage {
                        continue;
                    }
                    return Err(BoxError::from_static_str("comparison scope limit"));
                }
                report.missing_reference_scopes.push(scope.id);
                if !allow_partial_coverage {
                    report.matched = false;
                }
            }
        }
    }
    if report.comparisons.is_empty() {
        report.matched = false;
    }
    Ok(report)
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::*;
    use crate::{Cli, CliCommands, cmd::ua::UaSubcommand};
    use clap::Parser as _;
    use rama::ua::profile::{
        capture::{
            CAPTURE_REVISION,
            completeness::ProfileCaptureCompleteness,
            http2::{H2Capture, H2CaptureLimits, H2CapturedFrame, H2CapturedSetting},
            joint::{
                CaptureLevel, CapturedSlot, CapturedSlotKind, JointCapture, JointCaptureLimits,
            },
            observation::ProfileCapture,
            order::{OrderCaptureLimits, OrderNamespace, OrderedProtocolCapture},
            tls::{
                TlsCapture, TlsCaptureLimits, TlsCaptureTransport, TlsCapturedExtension,
                TlsCapturedExtensionValue,
            },
        },
        evidence::{
            ProfileEvidence, ProfileScopeEvidence,
            ingestion::ObservationId,
            window::{ProfileWindowLimits, RetainedBucketWindow},
        },
        format::archive::{ProfileArchiveEntry, ProfileArchiveWriter},
        model::identity::{ConnectionContext, ProfileKey},
    };
    #[test]
    fn cli_requires_one_explicit_comparison_mode() {
        for (flag, mode) in [
            ("--literal", ComparisonMode::Literal),
            ("--replay", ComparisonMode::Replay),
            ("--native-replay", ComparisonMode::NativeReplay),
        ] {
            let cli = Cli::try_parse_from([
                "rama",
                "ua",
                "compare",
                flag,
                "reference.json",
                "observed.json",
            ])
            .unwrap();
            let Some(CliCommands::Ua(command)) = cli.cmds else {
                panic!("expected UA command")
            };
            let UaSubcommand::Compare(command) = command.command else {
                panic!("expected comparison")
            };
            assert_eq!(command.mode().unwrap(), mode);
        }
        Cli::try_parse_from(["rama", "ua", "compare", "reference.json", "observed.json"])
            .unwrap_err();
        Cli::try_parse_from([
            "rama",
            "ua",
            "compare",
            "--literal",
            "--replay",
            "reference.json",
            "observed.json",
        ])
        .unwrap_err();
    }

    fn compare(
        reference: &[AnalyzedProfile],
        observed: &[AnalyzedProfile],
    ) -> Result<Report, BoxError> {
        compare_with_coverage(reference, observed, false, ComparisonMode::Literal)
    }
    #[test]
    fn replay_mode_uses_the_same_coverage_gate_and_reports_its_exclusions() {
        let archive = |ack| {
            let mut frames = vec![H2CapturedFrame::Settings {
                ack: false,
                entries: vec![H2CapturedSetting { id: 1, value: 4096 }].into(),
            }];
            if ack {
                frames.push(H2CapturedFrame::Settings {
                    ack: true,
                    entries: Box::default(),
                });
            }
            let joint = JointCapture {
                completeness: ProfileCaptureCompleteness::Complete,
                level: CaptureLevel::Connection,
                slots: vec![CapturedSlot {
                    kind: CapturedSlotKind::Http2EarlyFrames,
                    value: H2Capture {
                        completeness: ProfileCaptureCompleteness::Complete,
                        frames: frames.into(),
                    }
                    .canonical(H2CaptureLimits::default())
                    .unwrap(),
                }]
                .into(),
            };
            analyzed(&archive_joints(vec![joint], &ConnectionContext::default()))
        };
        let reference = archive(true);
        let observed = archive(false);
        assert!(
            !compare_with_coverage(&reference, &observed, false, ComparisonMode::Literal)
                .unwrap()
                .matched
        );
        let report =
            compare_with_coverage(&reference, &observed, false, ComparisonMode::Replay).unwrap();
        assert!(report.matched);
        assert!(report.reference_coverage_complete);
        assert!(!report.exclusions.is_empty());
    }

    #[test]
    fn replay_uses_the_revision_of_each_reference_request() {
        use rama::{
            http::{
                Method, Version,
                proto::h2::{
                    PseudoHeader,
                    ext::{ObservedDependency, ReceivedHeadersPriority},
                },
            },
            ua::profile::{
                analysis::profile::{ProfileAnalysisLimits, analyze_profile_evidence},
                capture::pseudo_headers::PseudoHeaderCapture,
                evidence::{collector::ProfileEvidenceCollector, transaction::CaptureRunId},
                format::compiled::encode_compiled_profiles,
                model::identity::FlowKey,
            },
        };
        let profile = |first, second| {
            let limits = ProfileAnalysisLimits::default();
            let key = ProfileKey::new("mixed");
            let mut captures = ProfileEvidenceCollector::new(
                &key,
                false,
                CaptureRunId::new(100, [1; 12]),
                [2; 32],
                100,
                limits,
            )
            .unwrap();
            for (method, priority) in [(Method::GET, first), (Method::POST, second)] {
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
                    1024,
                )
                .unwrap();
                pseudo.h2_priority = priority;
                captures
                    .observe(
                        100,
                        &ProfileCapture {
                            revision: if priority.is_some() { 2 } else { 1 },
                            profile: key.clone(),
                            flow: Some(FlowKey::Http {
                                version: Version::HTTP_2,
                                method,
                                initiator: None,
                                fetch: None,
                                connection: ConnectionContext::default(),
                            }),
                            connection: ConnectionContext::default(),
                            joint: JointCapture {
                                completeness: ProfileCaptureCompleteness::Complete,
                                level: CaptureLevel::Request,
                                slots: Box::new([CapturedSlot {
                                    kind: CapturedSlotKind::PseudoHeaders,
                                    value: pseudo.canonical(1024).unwrap(),
                                }]),
                            },
                        },
                    )
                    .unwrap();
            }
            vec![
                analyze_profile_evidence(&captures.finish(), false, [2; 32], 100, 1, limits)
                    .unwrap(),
            ]
        };
        let sent = Some(ReceivedHeadersPriority::Signaled {
            weight: 15,
            exclusive: false,
            dependency: ObservedDependency::Unresolved,
            after_opt_out: false,
        });
        let omitted = Some(ReceivedHeadersPriority::Omitted);
        let overlapping = Some(ReceivedHeadersPriority::Signaled {
            weight: 15,
            exclusive: false,
            dependency: ObservedDependency::ByWeight,
            after_opt_out: false,
        });
        let reference = profile(None, overlapping);
        let observed = profile(omitted, sent);
        let compact =
            decode_compiled_profiles(&encode_compiled_profiles(&reference).unwrap()).unwrap();
        use crate::cmd::ua::view::coverage::h2_priority_coverage;
        assert_eq!(
            h2_priority_coverage(&observed[0]),
            (2, 2, ObservedDependency::Unresolved)
        );
        for expected in [&reference, &compact] {
            assert_eq!(
                h2_priority_coverage(&expected[0]),
                (1, 2, ObservedDependency::ByWeight)
            );
            for mode in [ComparisonMode::Replay, ComparisonMode::NativeReplay] {
                let compare = |a: &[AnalyzedProfile], b: &[AnalyzedProfile]| {
                    compare_with_coverage(a, b, false, mode).unwrap()
                };
                let result = compare(expected, &observed);
                assert!(result.matched && result.reference_coverage_complete);
                assert_eq!(result.h2_priority_unavailable, 1);
                assert!(!compare(expected, &profile(omitted, omitted)).matched);
                assert!(!compare(&observed, expected).matched);
            }
            assert!(!compare(expected, &observed).unwrap().matched);
        }
    }

    fn archive(value: u64) -> Vec<u8> {
        archive_for_connection(value, &ConnectionContext::default())
    }
    fn archive_for_connection(value: u64, connection: &ConnectionContext) -> Vec<u8> {
        let settings = OrderedProtocolCapture::capture(
            ProfileCaptureCompleteness::Complete,
            OrderNamespace::Http3Setting,
            [(33, value.to_be_bytes())],
            OrderCaptureLimits::default(),
        )
        .unwrap()
        .canonical(OrderCaptureLimits::default())
        .unwrap();
        archive_joints(
            vec![JointCapture {
                completeness: ProfileCaptureCompleteness::Complete,
                level: CaptureLevel::Connection,
                slots: vec![CapturedSlot {
                    kind: CapturedSlotKind::Http3Settings,
                    value: settings,
                }]
                .into(),
            }],
            connection,
        )
    }

    /// Every joint observed once, in order, as connections of one profile.
    fn archive_joints(joints: Vec<JointCapture>, connection: &ConnectionContext) -> Vec<u8> {
        let profile = ProfileKey::new("comparison-test");
        let mut scopes = BTreeMap::new();
        for (sequence, joint) in joints.into_iter().enumerate() {
            let capture = ProfileCapture {
                revision: CAPTURE_REVISION,
                profile: profile.clone(),
                flow: None,
                connection: connection.clone(),
                joint,
            };
            let prepared = capture
                .prepare(false, JointCaptureLimits::default())
                .unwrap();
            for input in prepared.buckets {
                let (_, _, window) = scopes.entry(input.scope.id).or_insert_with(|| {
                    let window = RetainedBucketWindow::new(
                        input.value.validated_domain(65536).unwrap(),
                        input.scope.id,
                        [3; 32],
                        ProfileWindowLimits::default(),
                    )
                    .unwrap();
                    (input.scope.clone(), input.structure.clone(), window)
                });
                window
                    .observe(
                        100,
                        100,
                        ObservationId {
                            run: [1; 16],
                            sequence: sequence as u64 + 1,
                        },
                        &input.value,
                    )
                    .unwrap();
            }
        }
        let scopes: Vec<_> = scopes
            .into_values()
            .map(|(scope, structure, window)| ProfileScopeEvidence {
                scope,
                flow: None,
                structure,
                window: window.snapshot(),
            })
            .collect();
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
    fn analyzed(archive: &[u8]) -> Box<[AnalyzedProfile]> {
        load_profile_archive_snapshot(archive, false, ProfileArchiveLimits::default())
            .unwrap()
            .into_iter()
            .map(|entry| entry.analysis)
            .collect()
    }
    fn loaded(value: u64) -> Box<[AnalyzedProfile]> {
        analyzed(&archive(value))
    }
    #[test]
    fn compare_archives_requires_values_and_all_contexts() {
        let reference = loaded(17);
        let mut observed = loaded(17);
        assert!(compare(&reference, &observed).unwrap().matched);
        assert!(!compare(&reference, &loaded(18)).unwrap().matched);
        observed[0].scopes = observed[0]
            .scopes
            .iter()
            .filter(|scope| scope.observations.domain == CanonicalDomain::Joint)
            .cloned()
            .collect();
        let report = compare(&reference, &observed).unwrap();
        assert!(!report.matched);
        assert_eq!(report.missing_reference_scopes.len(), 1);
        let partial =
            compare_with_coverage(&reference, &observed, true, ComparisonMode::Literal).unwrap();
        assert!(partial.matched);
        assert!(!partial.reference_coverage_complete);
        assert_eq!(partial.missing_reference_scopes.len(), 1);
        assert_eq!(partial.unexercised_reference_scopes, 1);
        observed[0].scopes[0].context.connection.token_present = Some(true);
        assert!(!compare(&reference, &observed).unwrap().matched);
        compare(&[], &observed).unwrap_err();
        compare(&reference, &[]).unwrap_err();
        observed[0].scopes = Box::default();
        compare(&reference, &observed).unwrap_err();
    }
    #[test]
    fn compare_archives_requires_matching_connection_context() {
        let reference = loaded(17);
        let mut observed = loaded(17);
        assert!(compare(&reference, &observed).unwrap().matched);
        for scope in &mut observed[0].scopes {
            scope.context.connection.token_present = Some(true);
        }
        let report = compare(&reference, &observed).unwrap();
        assert!(!report.matched);
        assert!(!report.unrecognized_observed_scopes.is_empty());
        assert!(!report.missing_reference_scopes.is_empty());
    }

    #[test]
    fn compare_archives_rejects_unknown_context_beside_matching_captures() {
        let reference = loaded(17);
        let mut observed = loaded(17);
        let unknown = analyzed(&archive_for_connection(
            17,
            &ConnectionContext {
                token_present: Some(true),
                ..Default::default()
            },
        ));
        let unknown_scopes: Vec<_> = unknown[0].scopes.iter().map(|scope| scope.id).collect();
        observed[0].scopes = observed[0]
            .scopes
            .iter()
            .chain(unknown[0].scopes.iter())
            .cloned()
            .collect();
        for allow_partial_coverage in [false, true] {
            let report = compare_with_coverage(
                &reference,
                &observed,
                allow_partial_coverage,
                ComparisonMode::Literal,
            )
            .unwrap();
            assert!(!report.comparisons.is_empty());
            assert!(
                report
                    .comparisons
                    .iter()
                    .all(|item| item.comparison.matched)
            );
            assert!(report.missing_reference_scopes.is_empty());
            assert!(report.reference_coverage_complete);
            assert_eq!(report.unrecognized_observed_scopes, unknown_scopes);
            assert!(
                !report.matched,
                "unknown contexts must fail even beside matching covered contexts"
            );
        }
    }

    #[test]
    fn compare_archives_requires_joint_evidence() {
        let reference = loaded(17);
        let mut observed = loaded(17);
        observed[0].scopes = observed[0]
            .scopes
            .iter()
            .filter(|scope| scope.observations.domain != CanonicalDomain::Joint)
            .cloned()
            .collect();
        compare(&reference, &observed).unwrap_err();
    }

    #[test]
    fn compare_archives_bounds_scope_work() {
        let reference = loaded(17);
        let mut observed = loaded(17);
        let joint = observed[0]
            .scopes
            .iter()
            .find(|scope| scope.observations.domain == CanonicalDomain::Joint)
            .unwrap()
            .clone();
        observed[0].scopes = vec![joint; 257].into();
        compare(&reference, &observed).unwrap_err();
    }
    #[test]
    fn compare_archive_loading_ignores_forged_derived_analysis() {
        let mut document: serde_json::Value = serde_json::from_slice(&archive(18)).unwrap();
        document["profiles"][0]["analysis"] = serde_json::to_value(&loaded(17)[0]).unwrap();
        let observed: Box<[_]> = load_profile_archive_snapshot(
            &serde_json::to_vec(&document).unwrap(),
            false,
            ProfileArchiveLimits::default(),
        )
        .unwrap()
        .into_iter()
        .map(|entry| entry.analysis)
        .collect();
        assert!(!compare(&loaded(17), &observed).unwrap().matched);
    }

    const FLOATING: [u16; 5] = [1000, 2000, 3000, 4000, 5000];

    fn tls_joint(cipher: u16, order: &[u16]) -> JointCapture {
        JointCapture {
            completeness: ProfileCaptureCompleteness::Complete,
            level: CaptureLevel::Connection,
            slots: vec![CapturedSlot {
                kind: CapturedSlotKind::TcpTls,
                value: TlsCapture {
                    completeness: ProfileCaptureCompleteness::Complete,
                    transport: TlsCaptureTransport::Tcp,
                    protocol_version: 0x0303,
                    ciphers: vec![cipher].into(),
                    compression: vec![0].into(),
                    extensions: order
                        .iter()
                        .map(|&id| TlsCapturedExtension {
                            id,
                            value: TlsCapturedExtensionValue::Literal(Box::default()),
                        })
                        .collect(),
                }
                .canonical(TlsCaptureLimits::default())
                .unwrap(),
            }]
            .into(),
        }
    }

    fn permutations(items: &[u16]) -> Vec<Vec<u16>> {
        if items.len() <= 1 {
            return vec![items.to_vec()];
        }
        let mut all = Vec::new();
        for index in 0..items.len() {
            let mut rest = items.to_vec();
            let first = rest.remove(index);
            for mut tail in permutations(&rest) {
                tail.insert(0, first);
                all.push(tail);
            }
        }
        all
    }

    /// One client shuffling its extensions (cipher 0x1301) and one keeping a fixed reversed order (0x1302).
    fn tls_archive(shuffled: bool, fixed: &[&[u16]]) -> Box<[AnalyzedProfile]> {
        let mut joints = Vec::new();
        if shuffled {
            joints.extend(
                permutations(&FLOATING)
                    .iter()
                    .map(|order| tls_joint(0x1301, order)),
            );
        }
        joints.extend(fixed.iter().map(|order| tls_joint(0x1302, order)));
        analyzed(&archive_joints(joints, &ConnectionContext::default()))
    }

    #[test]
    fn each_reference_scope_reads_observations_in_its_own_extension_order() {
        let reversed: Vec<u16> = FLOATING.iter().rev().copied().collect();
        let fixed: &[&[u16]] = &[&reversed, &reversed];
        let mixed = tls_archive(true, fixed);
        assert!(
            mixed[0]
                .scopes
                .iter()
                .any(|scope| scope.observations.shuffles_tls_extensions())
        );
        for mode in [ComparisonMode::Literal, ComparisonMode::Replay] {
            let matched = |observed: &[AnalyzedProfile]| {
                compare_with_coverage(&mixed, observed, false, mode)
                    .unwrap()
                    .matched
            };
            assert!(matched(&mixed), "{mode:?}");
            assert!(matched(&tls_archive(false, fixed)), "{mode:?}");
            // A shuffled reference reads a replay that drew another order as its variant.
            let replay = analyzed(&archive_joints(
                vec![tls_joint(0x1301, &[3000, 1000, 5000, 2000, 4000])],
                &ConnectionContext::default(),
            ));
            assert!(matched(&replay), "{mode:?}");
            // A fixed-order scope still rejects another order beside a shuffled scope.
            assert!(!matched(&tls_archive(false, &[&FLOATING])), "{mode:?}");
        }
    }
}
