//! Bounded, read-only profile snapshots for the common Rust analyzer.

use rama::{
    error::CauseExt as _,
    futures::TryStreamExt as _,
    http::{Method, Version},
    telemetry::tracing,
    ua::profile::{
        analysis::profile::{
            ProfileAnalysisLimits, normalize_profile_evidence, normalized_flow_id,
            normalized_scope_id,
        },
        capture::joint::connection_capture_kind,
        evidence::{
            ProfileEvidence, ProfileScopeEvidence,
            window::{DayBucketSnapshot, RetainedBucketsSnapshot},
        },
        model::identity::{FlowKey, ProfileKey},
    },
};
use tokio_postgres::{IsolationLevel, types::ToSql};

use super::*;

/// Bucket loads in flight on the export transaction at once.
const PIPELINED_BUCKET_LOADS: usize = 64;

/// A bounded profile can be skipped without losing other profiles.
#[derive(Debug)]
pub(in super::super) struct ProfileReadLimit {
    pub reason: &'static str,
}

impl fmt::Display for ProfileReadLimit {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "profile exceeds {}", self.reason)
    }
}

impl std::error::Error for ProfileReadLimit {}

/// Scopes left out of one exported profile; every flow keeps its best-ranked scope
/// per layer, then scopes seen in the most runs and days are kept.
#[derive(Debug, Clone, Copy, Default)]
pub(in super::super) struct ScopeTruncation {
    /// Stored scopes with retained days in the export window.
    pub stored_scopes: usize,
    /// Stored scopes not exported because their normalized scope did not fit.
    pub dropped_stored_scopes: usize,
    /// Normalized scopes those dropped stored scopes belong to.
    pub dropped_scopes: usize,
    /// Stored scopes not exported when a newer revision covers the same flow or connection kind.
    pub superseded_scopes: usize,
    /// HTTP/3 bootstrap scopes left without their exact request recipe.
    pub unbound_bootstraps: usize,
}

impl ScopeTruncation {
    pub(in super::super) fn is_truncated(&self) -> bool {
        self.dropped_stored_scopes > 0
    }
}

fn canonical(id: Vec<u8>, bytes: Option<Vec<u8>>) -> Result<CanonicalValue, BoxError> {
    Ok(CanonicalValue {
        id: identity(id)?,
        bytes: bytes
            .ok_or_else(|| bounded("export metadata bytes"))?
            .into(),
    })
}

/// Run `count` loads in pipelined chunks. Each chunk's bytes are charged before the next
/// chunk starts, so beyond the budget at most one chunk of loads holds retained bytes.
async fn load_in_chunks<T, F, Fut>(
    count: usize,
    remaining: &mut usize,
    mut load: F,
) -> Result<Vec<T>, BoxError>
where
    F: FnMut(usize, usize) -> Fut,
    Fut: Future<Output = Result<(T, usize), BoxError>>,
{
    let mut loaded = Vec::with_capacity(count);
    for start in (0..count).step_by(PIPELINED_BUCKET_LOADS) {
        let end = count.min(start + PIPELINED_BUCKET_LOADS);
        let budget = *remaining;
        let chunk: Vec<_> = (start..end).map(|index| load(index, budget)).collect();
        for (value, bytes) in future::try_join_all(chunk).await? {
            *remaining = remaining
                .checked_sub(bytes)
                .ok_or_else(|| bounded("stored batch bytes"))?;
            loaded.push(value);
        }
    }
    Ok(loaded)
}

/// One bucket and the retained bytes it used out of `budget`.
async fn load_budgeted_bucket(
    transaction: &Transaction<'_>,
    authorized: bool,
    day: u32,
    input: &StoredScope<'_>,
    seed: [u8; 32],
    limits: StoreLimits,
    budget: usize,
) -> Result<(StoredObservationBucket, usize), BoxError> {
    let mut left = budget;
    let input = StoredScope {
        scope: input.scope,
        structure: input.structure,
        domain: input.domain,
    };
    let stored =
        load_retained_bucket(transaction, authorized, day, input, seed, limits, &mut left).await?;
    Ok((stored, budget - left))
}

/// Only aliases cross the wire. The first structure of a connection kind
/// names its group for this query only and never becomes a stored identity.
#[derive(Default)]
struct RevisionKeys {
    stored: Vec<Vec<u8>>,
    normalized: Vec<Vec<u8>>,
    bootstraps: BTreeMap<ValueId, (ValueId, Method)>,
}

/// Stream the distinct keys so superseded shapes cannot fill an unbounded
/// result vector. Charge them before decoding or admitting any aliases.
async fn revision_keys(
    keys: tokio_postgres::RowStream,
    maximum: usize,
    work: &mut usize,
) -> Result<RevisionKeys, BoxError> {
    let mut keys = std::pin::pin!(keys);
    let mut groups = BTreeMap::new();
    let mut result = RevisionKeys::default();
    while let Some(row) = keys.try_next().await? {
        let value = canonical(row.try_get(1)?, row.try_get(2)?)?;
        *work = work
            .checked_sub(value.bytes.len() + 64)
            .ok_or_else(|| bounded("export revision work"))?;
        let group = if row.try_get::<_, bool>(0)? {
            let (kind, initial) = connection_capture_kind(&value, maximum)?;
            if let Some(request) = initial {
                result.bootstraps.insert(value.id, request);
            }
            *groups.entry(kind).or_insert(value.id)
        } else {
            normalized_flow_id(&value, maximum)?
        };
        if group != value.id {
            result.stored.push(value.id.0.to_vec());
            result.normalized.push(group.0.to_vec());
        }
    }
    Ok(result)
}

/// An H3 connection can name only the exact request recipe in its context.
/// Its structure includes the recipe id, so all values in a scope agree.
fn remove_unbound_bootstraps(
    scopes: &mut Vec<ProfileScopeEvidence>,
    bootstraps: &BTreeMap<ValueId, (ValueId, Method)>,
    maximum: usize,
) -> Result<usize, BoxError> {
    let mut newest = BTreeMap::new();
    let mut recipes = BTreeSet::new();
    for scope in scopes
        .iter()
        .filter(|s| s.window.domain == CanonicalDomain::Joint)
    {
        let Some(flow) = &scope.flow else { continue };
        if let FlowKey::Http {
            version: Version::HTTP_3,
            method,
            mut connection,
            ..
        } = FlowKey::from_canonical(flow, maximum)?
        {
            let revision = ProfileObservationScope::from_canonical(&scope.scope, maximum)?.revision;
            connection.transport = None;
            let latest = newest.entry(connection.clone()).or_insert(revision);
            *latest = (*latest).max(revision);
            for day in &scope.window.buckets {
                for value in &day.bucket.values {
                    recipes.insert((connection.clone(), value.id, method.clone()));
                }
            }
        }
    }
    let mut unbound = BTreeSet::new();
    for scope in scopes.iter() {
        if let Some((request, method)) = bootstraps.get(&scope.structure.id) {
            let context = ProfileObservationScope::from_canonical(&scope.scope, maximum)?;
            // Only a newer request can have retired an older recipe. A current
            // connection whose recipe aged out can still serve ordinary traffic.
            if newest
                .get(&context.connection)
                .is_some_and(|&revision| revision > context.revision)
                && !recipes.contains(&(context.connection, *request, method.clone()))
            {
                unbound.insert(scope.scope.id);
            }
        }
    }
    scopes.retain(|scope| !unbound.contains(&scope.scope.id));
    Ok(unbound.len())
}

/// One profile with buckets in the export window, in export order.
pub(in super::super) struct ListedProfile {
    /// Canonical profile identity.
    pub id: ValueId,
    /// The recorded User-Agent, or the client name when none was recorded.
    pub label: Box<str>,
}

/// At most `maximum` profiles with buckets in the export window, in export order.
///
/// Buckets of the retired domains 22 to 24 may remain stored; no export query reads them.
pub(in super::super) async fn profile_ids(
    client: &Client,
    authorized: bool,
    current_day: u32,
    horizon: u32,
    analysis_limits: ProfileAnalysisLimits,
    maximum: usize,
) -> Result<Vec<ListedProfile>, BoxError> {
    let first = analysis_limits
        .window
        .retention
        .first_day(current_day, horizon)?;
    client
        .query(
            "SELECT p.id, CASE WHEN octet_length(p.canonical)::bigint <= $5 THEN p.canonical END
         FROM fp_v2.profiles p WHERE p.authorized=$1
         AND EXISTS (SELECT 1 FROM fp_v2.buckets b WHERE b.authorized=p.authorized
          AND b.profile_id=p.id AND b.day BETWEEN $2 AND $3)
         ORDER BY p.id LIMIT $4",
            &[
                &authorized,
                &i64::from(first),
                &i64::from(current_day),
                &integer(maximum)?,
                &integer(analysis_limits.metadata_bytes)?,
            ],
        )
        .await?
        .into_iter()
        .map(|row| {
            listed_profile(
                row.try_get(0)?,
                row.try_get(1)?,
                analysis_limits.metadata_bytes,
            )
        })
        .collect()
}

/// Label of a listed profile whose canonical identity exceeds the metadata bound.
const OVER_BOUND_LABEL: &str = "(profile identity over the metadata bound)";

/// A profile over the metadata bound stays listed so its load skips and reports it.
fn listed_profile(
    id: Vec<u8>,
    bytes: Option<Vec<u8>>,
    metadata_bytes: usize,
) -> Result<ListedProfile, BoxError> {
    if bytes.is_none() {
        return Ok(ListedProfile {
            id: identity(id)?,
            label: OVER_BOUND_LABEL.into(),
        });
    }
    let profile = canonical(id, bytes)?;
    let key = ProfileKey::from_canonical(&profile, metadata_bytes)?;
    Ok(ListedProfile {
        id: profile.id,
        label: key.user_agent.unwrap_or(key.client),
    })
}

/// One profile's evidence; `None` once it has no bucket left in the export window.
pub(in super::super) async fn load_profile(
    client: &mut Client,
    authorized: bool,
    id: ValueId,
    current_day: u32,
    horizon: u32,
    analysis_limits: ProfileAnalysisLimits,
    store_limits: StoreLimits,
) -> Result<Option<(ProfileEvidence, [u8; 32], ScopeTruncation)>, BoxError> {
    let first = analysis_limits
        .window
        .retention
        .first_day(current_day, horizon)?;
    let transaction = client
        .build_transaction()
        .read_only(true)
        .isolation_level(IsolationLevel::RepeatableRead)
        .start()
        .await?;
    let maximum = integer(analysis_limits.metadata_bytes)?;
    let row = transaction
        .query_opt(
            "SELECT p.id, CASE WHEN octet_length(p.canonical)::bigint <= $5 THEN p.canonical END
         FROM fp_v2.profiles p WHERE p.authorized=$1 AND p.id=$2
         AND EXISTS (SELECT 1 FROM fp_v2.buckets b WHERE b.authorized=p.authorized
          AND b.profile_id=p.id AND b.day BETWEEN $3 AND $4)",
            &[
                &authorized,
                &&id.0[..],
                &i64::from(first),
                &i64::from(current_day),
                &maximum,
            ],
        )
        .await?;
    let Some(row) = row else {
        transaction.commit().await?;
        return Ok(None);
    };
    let result: Result<_, BoxError> = async {
        let profile = canonical(row.try_get(0)?, row.try_get(1)?)?;
        // Independent lookups share one round trip.
        let (first_sql, current_sql) = (i64::from(first), i64::from(current_day));
        let (quota, keys) = future::try_join(
            transaction.query_one(
                "SELECT watermark,sampler_seed,buckets,runs,interned_values FROM fp_v2.quotas WHERE authorized=$1",
                &[&authorized],
            ),
            transaction.query_raw(
                include_str!("revision_keys.sql"),
                [&authorized as &(dyn ToSql + Sync), &&profile.id.0[..], &first_sql, &current_sql, &maximum],
            ),
        ).await?;
        let mut work = analysis_limits.maximum_work;
        let RevisionKeys { stored, normalized, bootstraps } =
            revision_keys(keys, analysis_limits.metadata_bytes, &mut work).await?;
        if u32::try_from(quota.try_get::<_, i64>(0)?)? > current_day {
            return Err(invalid("export clock predates store watermark"));
        }
        let seed = stored_sampler_seed(
            quota.try_get(1)?,
            quota.try_get(2)?,
            quota.try_get(3)?,
            quota.try_get(4)?,
        )?
        .ok_or_else(|| invalid("export sampler seed missing"))?;
        let rows = transaction.query(
            include_str!("export.sql"),
            &[&authorized, &&profile.id.0[..], &first_sql, &current_sql, &maximum,
              &integer(analysis_limits.stored_scopes)?, &stored, &normalized],
        ).await?;
        let counts = rows.first().ok_or_else(|| invalid("export profile without buckets"))?;
        let stored_scopes = usize::try_from(counts.try_get::<_, i64>(9)?)?;
        let mut truncation = ScopeTruncation {
            stored_scopes,
            superseded_scopes: usize::try_from(counts.try_get::<_, i64>(10)?)?,
            dropped_stored_scopes: stored_scopes.checked_sub(rows.len())
                .ok_or_else(|| invalid("export retained scope count"))?,
            ..ScopeTruncation::default()
        };
        let mut remaining = analysis_limits
            .bytes
            .checked_sub(profile.bytes.len())
            .ok_or_else(|| bounded("export bytes"))?;
        let mut planned = Vec::new();
        let mut seen = BTreeSet::new();
        let mut kept = BTreeSet::new();
        let mut dropped = BTreeSet::new();
        for row in rows {
            let scope = canonical(row.try_get(0)?, row.try_get(1)?)?;
            let revision =
                ProfileObservationScope::from_canonical(&scope, analysis_limits.metadata_bytes)?
                    .revision;
            if i32::from(revision) != row.try_get::<_, i32>(8)? {
                return Err(invalid("export scope revision"));
            }
            if !seen.insert(scope.id) {
                return Err(invalid("export duplicate scope"));
            }
            let domain = CanonicalDomain::try_from(u16::try_from(row.try_get::<_, i32>(2)?)?)?;
            let structure = canonical(row.try_get(3)?, row.try_get(4)?)?;
            let flow = match row.try_get::<_, Option<Vec<u8>>>(5)? {
                Some(id) => Some(canonical(id, row.try_get(6)?)?),
                None => None,
            };
            work = work
                .checked_sub(
                    scope.bytes.len()
                        + structure.bytes.len()
                        + flow.as_ref().map_or(0, |flow| flow.bytes.len()),
                )
                .ok_or_else(|| bounded("export normalization work"))?;
            let normalized = normalized_scope_id(
                &scope,
                flow.as_ref(),
                &structure,
                analysis_limits.metadata_bytes,
            )?;
            if !kept.contains(&normalized) {
                if kept.len() >= analysis_limits.scopes {
                    truncation.dropped_stored_scopes += 1;
                    dropped.insert(normalized);
                    continue;
                }
                kept.insert(normalized);
            }
            for size in [
                scope.bytes.len(),
                structure.bytes.len(),
                flow.as_ref().map_or(0, |flow| flow.bytes.len()),
            ] {
                remaining = remaining
                    .checked_sub(size)
                    .ok_or_else(|| bounded("export bytes"))?;
            }
            let days = row
                .try_get::<_, Vec<i64>>(7)?
                .into_iter()
                .map(u32::try_from)
                .collect::<Result<Vec<_>, _>>()?;
            if days.len() > analysis_limits.window.retention.days as usize {
                return Err(bounded("export days"));
            }
            planned.push((scope, structure, domain, flow, days));
        }
        truncation.dropped_scopes = dropped.len();
        // Each bucket load is several dependent queries; issuing a profile's loads
        // together pipelines them on this one transaction instead of paying a
        // round trip per query. Every load is checked against the budget left
        // before the batch, the batch total right after.
        let mut jobs = Vec::new();
        for (scope, structure, domain, _, days) in &planned {
            for &day in days {
                let input = StoredScope {
                    scope,
                    structure,
                    domain: *domain,
                };
                jobs.push((day, input));
            }
        }
        let transaction = &transaction;
        let jobs = &jobs;
        let mut loaded = load_in_chunks(jobs.len(), &mut remaining, |index, budget| {
            let (day, input) = &jobs[index];
            load_budgeted_bucket(
                transaction,
                authorized,
                *day,
                input,
                seed,
                store_limits,
                budget,
            )
        })
        .await?
        .into_iter();
        let mut scopes = Vec::with_capacity(planned.len());
        for (scope, structure, domain, flow, days) in planned {
            let mut buckets = Vec::with_capacity(days.len());
            for day in days {
                let stored = loaded
                    .next()
                    .ok_or_else(|| invalid("export bucket load missing"))?;
                buckets.push(DayBucketSnapshot {
                    day,
                    bucket: stored.bucket,
                });
            }
            let window = RetainedBucketsSnapshot {
                format_version: 1,
                domain,
                scope: scope.id,
                last_day: current_day,
                buckets: buckets.into(),
            };
            scopes.push(ProfileScopeEvidence {
                scope,
                flow,
                structure,
                window,
            });
        }
        if !bootstraps.is_empty() {
            let removed = remove_unbound_bootstraps(&mut scopes, &bootstraps, analysis_limits.metadata_bytes)?;
            truncation.unbound_bootstraps = removed;
            truncation.stored_scopes -= removed;
        }
        let normalized = normalize_profile_evidence(
            &ProfileEvidence {
                format_version: 1,
                profile,
                scopes: scopes.into(),
            },
            authorized,
            seed,
            analysis_limits,
        )?;
        Ok((normalized.evidence, seed, truncation))
    }
    .await;
    let (evidence, seed, truncation) = result.map_err(|error| {
        if let Some(ProfileDataError::LimitExceeded(reason)) =
            error.find_cause::<ProfileDataError>()
        {
            BoxError::from(ProfileReadLimit { reason })
        } else {
            error
        }
    })?;
    transaction.commit().await?;
    if truncation.is_truncated() {
        tracing::warn!(
            profile = ?evidence.profile.id,
            stored_scopes = truncation.stored_scopes,
            dropped_stored_scopes = truncation.dropped_stored_scopes,
            dropped_scopes = truncation.dropped_scopes,
            "profile export dropped scopes over its bound; prioritized flow coverage, then runs and days"
        );
    }
    Ok(Some((evidence, seed, truncation)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    async fn run(
        count: usize,
        remaining: &mut usize,
        started: &AtomicUsize,
    ) -> Result<Vec<usize>, BoxError> {
        load_in_chunks(count, remaining, |index, budget| {
            started.fetch_add(1, Ordering::Relaxed);
            async move {
                if budget == 0 {
                    return Err(bounded("stored bucket bytes"));
                }
                Ok((index, 1))
            }
        })
        .await
    }

    #[test]
    fn a_profile_over_the_metadata_bound_stays_listed_for_its_load_to_skip() {
        let listed = listed_profile(vec![7; 32], None, 16).unwrap();
        assert_eq!(listed.id, ValueId([7; 32]));
        assert_eq!(&*listed.label, OVER_BOUND_LABEL);

        let profile = ProfileKey::new("library").canonical(kib(16)).unwrap();
        let listed =
            listed_profile(profile.id.0.to_vec(), Some(profile.bytes.to_vec()), kib(16)).unwrap();
        assert_eq!(listed.id, profile.id);
        assert_eq!(&*listed.label, "library");
    }

    #[tokio::test]
    async fn chunks_are_charged_before_the_next_chunk_starts() {
        let started = AtomicUsize::new(0);
        let mut remaining = 3 * PIPELINED_BUCKET_LOADS;
        let loaded = run(2 * PIPELINED_BUCKET_LOADS + 1, &mut remaining, &started)
            .await
            .unwrap();
        assert_eq!(
            loaded,
            (0..2 * PIPELINED_BUCKET_LOADS + 1).collect::<Vec<_>>()
        );
        assert_eq!(remaining, PIPELINED_BUCKET_LOADS - 1);

        // A budget exhausted by the second chunk never starts the third.
        let started = AtomicUsize::new(0);
        let mut remaining = PIPELINED_BUCKET_LOADS + 1;
        run(3 * PIPELINED_BUCKET_LOADS, &mut remaining, &started)
            .await
            .unwrap_err();
        assert_eq!(started.load(Ordering::Relaxed), 2 * PIPELINED_BUCKET_LOADS);
    }
}

#[cfg(test)]
#[path = "revision_tests.rs"]
mod revision_tests;
