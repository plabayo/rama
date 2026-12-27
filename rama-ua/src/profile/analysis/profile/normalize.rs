//! Merge stored scopes that share today's structural normalization.

use std::collections::{BTreeMap, BTreeSet};

use rama_http::Version;
use serde::Serialize;

use crate::profile::{
    analysis::profile::{
        ProfileAnalysisLimits,
        read_form::{ReadLimits, bootstrap_requests, read_window, reserved_slots},
    },
    capture::joint::normalize_stored_structure,
    evidence::{ProfileEvidence, ProfileScopeEvidence, window::RetainedBucketWindow},
    format::canonical::{CanonicalValue, ProfileDataError, ValueId},
    model::{
        identity::{FlowKey, Transport},
        scope::ProfileObservationScope,
    },
};

/// Evidence with one scope per normalized structure, plus what was left out.
#[derive(Debug, Clone, Serialize)]
pub struct NormalizedProfileEvidence {
    pub evidence: ProfileEvidence,
    /// Stored scopes in the input.
    pub stored_scopes: usize,
    /// Normalized scopes left out because the scope limit was reached.
    pub dropped_scopes: usize,
    /// Stored scopes that belonged to the dropped normalized scopes.
    pub dropped_stored_scopes: usize,
    /// Work spent normalizing, charged against `ProfileAnalysisLimits::maximum_work`.
    pub work_units: usize,
}

struct MergedScope {
    scope: CanonicalValue,
    flow: Option<CanonicalValue>,
    structure: CanonicalValue,
    window: RetainedBucketWindow,
}

/// Group stored scopes by today's normalization and merge their retained days.
///
/// Older stores split one client shape into many scopes when header values changed per
/// request. Input order decides which normalized scopes are kept once `limits.scopes`
/// is reached, so callers list the scopes to keep first. Ownership is checked
/// for every stored scope, including the dropped ones.
pub fn normalize_profile_evidence(
    input: &ProfileEvidence,
    authorized: bool,
    seed: [u8; 32],
    limits: ProfileAnalysisLimits,
) -> Result<NormalizedProfileEvidence, ProfileDataError> {
    if input.format_version != 1 {
        return Err(ProfileDataError::Unsupported("profile evidence format"));
    }
    if input.scopes.len() > limits.stored_scopes {
        return Err(ProfileDataError::LimitExceeded(
            "profile analysis stored scopes",
        ));
    }
    let read_limits = ReadLimits::for_analysis(&limits);
    let preserved = bootstrap_requests(input, read_limits)?;
    let slots = reserved_slots(input, read_limits, &preserved)?;
    let mut merged: Vec<MergedScope> = Vec::new();
    let mut index = BTreeMap::<ValueId, usize>::new();
    let mut dropped = BTreeMap::<ValueId, usize>::new();
    let mut seen = BTreeSet::new();
    let mut remaining_work = limits.maximum_work;
    let mut charge = |units: usize| -> Result<(), ProfileDataError> {
        remaining_work = remaining_work
            .checked_sub(units)
            .ok_or(ProfileDataError::LimitExceeded("profile analysis work"))?;
        Ok(())
    };
    for evidence in &input.scopes {
        if !seen.insert(evidence.scope.id) {
            return Err(ProfileDataError::Invalid("duplicate profile scope"));
        }
        charge(evidence.scope.bytes.len() + evidence.structure.bytes.len())?;
        let mut normalized = owned_context(input, evidence, authorized, limits.metadata_bytes)?;
        let flow = fill_transport(
            &mut normalized,
            evidence.flow.as_ref(),
            limits.metadata_bytes,
        )?;
        let structure = normalize_stored_structure(&evidence.structure, limits.metadata_bytes)?;
        normalized.structure = structure.id;
        let scope = normalized.canonical(limits.metadata_bytes)?;
        if let Some(count) = dropped.get_mut(&scope.id) {
            *count += 1;
            continue;
        }
        let position = index.get(&scope.id).copied();
        if position.is_none() && merged.len() >= limits.scopes {
            dropped.insert(scope.id, 1);
            continue;
        }
        for day in &evidence.window.buckets {
            for value in &day.bucket.values {
                charge(value.bytes.len())?;
            }
        }
        let read = read_window(&evidence.window, read_limits, &preserved, &slots)?;
        let mut window = RetainedBucketWindow::from_snapshot(
            &read,
            evidence.window.domain,
            evidence.scope.id,
            seed,
            limits.window,
        )?;
        if scope.id != evidence.scope.id {
            window = window.rescoped(scope.id)?;
        }
        if let Some(position) = position {
            let entry = &mut merged[position];
            entry.window = entry.window.merge_scope(&window)?;
        } else {
            index.insert(scope.id, merged.len());
            merged.push(MergedScope {
                scope,
                flow,
                structure,
                window,
            });
        }
    }
    // Input order only ranks which scopes fit; archives require ascending scope IDs.
    merged.sort_unstable_by_key(|entry| entry.scope.id);
    Ok(NormalizedProfileEvidence {
        evidence: ProfileEvidence {
            format_version: input.format_version,
            profile: input.profile.clone(),
            scopes: merged
                .into_iter()
                .map(|entry| ProfileScopeEvidence {
                    scope: entry.scope,
                    flow: entry.flow,
                    structure: entry.structure,
                    window: entry.window.snapshot(),
                })
                .collect(),
        },
        stored_scopes: input.scopes.len(),
        dropped_scopes: dropped.len(),
        dropped_stored_scopes: dropped.values().sum(),
        work_units: limits.maximum_work - remaining_work,
    })
}

/// Normalized identity of one stored scope.
pub fn normalized_scope_id(
    scope: &CanonicalValue,
    flow: Option<&CanonicalValue>,
    structure: &CanonicalValue,
    maximum_bytes: usize,
) -> Result<ValueId, ProfileDataError> {
    let mut context = ProfileObservationScope::from_canonical(scope, maximum_bytes)?;
    if context.structure != structure.id || context.flow != flow.map(|flow| flow.id) {
        return Err(ProfileDataError::Invalid("profile evidence ownership"));
    }
    fill_transport(&mut context, flow, maximum_bytes)?;
    context.structure = normalize_stored_structure(structure, maximum_bytes)?.id;
    Ok(context.canonical(maximum_bytes)?.id)
}

/// The scope's flow; a capture without a recorded transport gets it from its HTTP version.
fn fill_transport(
    context: &mut ProfileObservationScope,
    flow: Option<&CanonicalValue>,
    maximum_bytes: usize,
) -> Result<Option<CanonicalValue>, ProfileDataError> {
    let Some(flow) = flow else {
        return Ok(None);
    };
    if context.connection.transport.is_some() {
        return Ok(Some(flow.clone()));
    }
    let key = FlowKey::from_canonical(flow, maximum_bytes)?;
    let Some((filled, transport)) = with_transport(key, maximum_bytes)? else {
        return Ok(Some(flow.clone()));
    };
    context.connection.transport = Some(transport);
    context.flow = Some(filled.id);
    Ok(Some(filled))
}

/// Identity used when selecting a capture revision before loading its buckets.
/// Legacy HTTP/2 and HTTP/3 requests acquire the same transport as in analysis.
pub fn normalized_flow_id(
    flow: &CanonicalValue,
    maximum_bytes: usize,
) -> Result<ValueId, ProfileDataError> {
    let key = FlowKey::from_canonical(flow, maximum_bytes)?;
    if matches!(&key, FlowKey::Http { connection, .. } if connection.transport.is_some()) {
        return Ok(flow.id);
    }
    Ok(with_transport(key, maximum_bytes)?.map_or(flow.id, |(filled, _)| filled.id))
}

fn with_transport(
    mut key: FlowKey,
    maximum_bytes: usize,
) -> Result<Option<(CanonicalValue, Transport)>, ProfileDataError> {
    let FlowKey::Http {
        version,
        connection,
        ..
    } = &mut key
    else {
        return Ok(None);
    };
    let transport = match *version {
        Version::HTTP_2 => Transport::TlsTcp,
        Version::HTTP_3 => Transport::QuicTls,
        _ => return Ok(None),
    };
    if connection.transport.is_some() {
        return Err(ProfileDataError::Invalid("flow connection context"));
    }
    connection.transport = Some(transport);
    Ok(Some((key.canonical(maximum_bytes)?, transport)))
}

fn owned_context(
    input: &ProfileEvidence,
    evidence: &ProfileScopeEvidence,
    authorized: bool,
    maximum_bytes: usize,
) -> Result<ProfileObservationScope, ProfileDataError> {
    let context = ProfileObservationScope::from_canonical(&evidence.scope, maximum_bytes)?;
    if context.authorized != authorized
        || context.profile != input.profile.id
        || context.structure != evidence.structure.id
        || context.flow != evidence.flow.as_ref().map(|flow| flow.id)
    {
        return Err(ProfileDataError::Invalid("profile evidence ownership"));
    }
    Ok(context)
}
