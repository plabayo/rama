//! Select a healthy backend for a new transport flow and track its lifetime.
//!
//! The application supplies discovery and scheduling. The pool owns readiness,
//! selection and drain state. Share one [BackendPool] between the controller
//! and listeners, typically in an [Arc].
//!
//! 1. Publish an ordered snapshot with [BackendPool::reconcile]. Keep draining
//!    members in the snapshot. Give a replacement process a fresh [BackendId]
//!    even when it binds the same address. On restart supply a fresh snapshot.
//! 2. Run [BackendPool::probe_service] periodically for each enabled capability.
//!    A TCP connect alone rarely proves application readiness. Each key has
//!    its own readiness and round-robin cursor. Use [TransportProtocol] for
//!    TCP/UDP or an application enum for separate HTTP, HTTPS and H3 listeners.
//!    Keys come from trusted listener or routing context. Opaque TLS traffic
//!    does not expose an HTTP path to a transport proxy.
//! 3. Call [BackendPool::select] once per new flow. If it returns `None`, reject
//!    the flow. Keep the [Assignment] alive through forwarding, including the
//!    connect phase. Pass [Assignment::scope] to [super::IoForwardService].
//!    Dropping the assignment on any exit path releases the lease.
//! 4. Once a replacement is ready, [drain](BackendPool::drain) the old member.
//!    New flows skip it. Existing ones continue until they finish or the caller
//!    invokes [Drain::force]. Wait for [Drain::wait] before removing the member.
//!    Removing it early aborts its scope. Keep a healthy alternative throughout.
//!
//! For QUIC, many connections can share a single endpoint lease. Stop accepting
//! new handshakes and let the endpoint report completion before dropping that
//! lease. A quiet UDP socket or an expired Initial pin cannot establish this.
//!
//! # Example
//!
//! ```
//! use rama_core::{matcher::match_fn, service::service_fn};
//! use rama_net::{proxy::backend::*, transport::TransportProtocol::Tcp};
//! use std::{convert::Infallible, num::NonZeroUsize, time::Duration};
//!
//! # async fn example() -> Result<(), tokio::time::error::Elapsed> {
//! let one = NonZeroUsize::MIN;
//! let pool = BackendPool::new(one, ProbePolicy {
//!     timeout: Duration::from_secs(2), successes: one, failures: one,
//! });
//! let id = BackendId { backend: 42, incarnation: 1 };
//! pool.reconcile(1, vec![Backend {
//!     id, target: "west", capabilities: vec![Tcp],
//! }]);
//!
//! // A real service can query the target's private readiness endpoint.
//! let check = service_fn(|_target: &'static str| async { Ok::<_, Infallible>(true) });
//! pool.probe_service(id, Tcp, &check).await;
//! let west = match_fn(|m: &Backend<&str>| m.target == "west");
//! let flow = pool.select_where(Tcp, &west).unwrap();
//! let drain = pool.drain(id).unwrap();
//! assert!(pool.select(Tcp).is_none());
//! drop(flow);
//! drain.wait(Duration::from_secs(5)).await?;
//! # Ok(())
//! # }
//! ```

use crate::transport::TransportProtocol;
use indexmap::IndexMap;
use parking_lot::Mutex;
use rama_core::{
    Service,
    graceful::{Cause, Scope, WeakScope},
    matcher::Matcher,
};
use std::{
    num::NonZeroUsize,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};
use tokio::{
    sync::Semaphore,
    time::{Instant, timeout},
};

mod fixed;
mod picker;
#[doc(inline)]
pub use picker::{ClientIpHashPicker, LeastConnectionsPicker};

mod policy;

#[doc(inline)]
pub use policy::BalancePolicy;

/// Stable application identity plus a generation unique to that backend.
/// Never reuse a pair, even when reusing the same address.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct BackendId {
    pub backend: u64,
    pub incarnation: u64,
}

/// Application-defined target and its distinct capability keys. Adding a
/// key requires fresh successful probes before admission. Keep targets
/// cheap to clone (e.g. addresses or an Arc) for selection on the hot path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Backend<T, K = TransportProtocol> {
    pub id: BackendId,
    pub target: T,
    /// Small ordered set of services offered by this incarnation. Removing
    /// a key stops admission for that service without revoking existing leases.
    pub capabilities: Vec<K>,
}

/// Choose a healthy backend instead of using round robin.
///
/// [BackendPool::select_with] supplies eligible members in inventory order
/// together with their current assignment counts. The iterator borrows the
/// inventory under its lock. Keep selection synchronous and do not call the
/// pool from a picker. Return `None` to decline the flow.
///
/// Use [LeastConnectionsPicker] to spread active flows or [ClientIpHashPicker]
/// to keep new connections from the same client on one backend.
///
/// Counts represent leases. For a multiplexed transport, one lease can
/// represent many connections or requests.
pub trait BackendPicker<T, K = TransportProtocol>: Send + Sync {
    fn pick<'a>(
        &self,
        capability: K,
        candidates: impl Iterator<Item = (&'a Backend<T, K>, usize)>,
    ) -> Option<BackendId>
    where
        T: 'a,
        K: 'a;
}

macro_rules! delegate_picker {
    ($wrapper:ident) => {
        impl<T, K, P: BackendPicker<T, K>> BackendPicker<T, K> for $wrapper<P> {
            #[inline(always)]
            fn pick<'a>(
                &self,
                capability: K,
                candidates: impl Iterator<Item = (&'a Backend<T, K>, usize)>,
            ) -> Option<BackendId>
            where
                T: 'a,
                K: 'a,
            {
                (**self).pick(capability, candidates)
            }
        }
    };
}

delegate_picker!(Box);
delegate_picker!(Arc);

/// Probe success must represent application readiness, not just reachability.
#[derive(Debug, Clone, Copy)]
pub struct ProbePolicy {
    pub timeout: Duration,
    pub successes: NonZeroUsize,
    pub failures: NonZeroUsize,
}

impl Default for ProbePolicy {
    fn default() -> Self {
        Self {
            timeout: Duration::from_secs(3),
            successes: NonZeroUsize::MIN,
            failures: NonZeroUsize::MIN,
        }
    }
}

#[derive(Default, Debug)]
struct Health {
    ready: bool,
    streak: usize,
    // Starting a probe supersedes other probes, but only applying a
    // result makes earlier assignments stale.
    sequence: u64,
    applied: u64,
}

#[derive(Debug)]
enum Lifecycle {
    Active,
    Draining { since: Instant },
}

/// Per-incarnation counts across capabilities, with eligibility for the queried capability.
#[derive(Clone, Debug)]
pub struct BackendMetrics<T> {
    pub id: BackendId,
    pub target: T,
    pub ready: bool,
    pub active: usize,
    pub assignments: usize,
    pub failures: usize,
}

#[derive(Default, Debug)]
struct Counts {
    active: AtomicUsize,
    failures: AtomicUsize,
    assignments: AtomicUsize,
}

#[derive(Debug)]
struct Member<T, K> {
    backend: Backend<T, K>,
    health: Vec<Health>,
    // Keep sequence numbers unique even if a capability is removed and
    // later reintroduced on the same backend incarnation.
    last_event: u64,
    scope: WeakScope,
    counts: Arc<Counts>,
    lifecycle: Lifecycle,
}

impl<T: Clone, K: Eq> Member<T, K> {
    #[inline]
    fn index(&self, key: &K) -> Option<usize> {
        self.backend.capabilities.iter().position(|k| k == key)
    }

    #[inline]
    fn eligible(&self, key: &K) -> bool {
        matches!(self.lifecycle, Lifecycle::Active)
            && self.index(key).is_some_and(|i| self.health[i].ready)
            && !self.scope.is_cancelled()
    }

    fn assign(&self, key: &K) -> Option<Assignment<T>> {
        let index = self.index(key)?;
        let scope = self.scope.try_hold().ok()?;
        let target = self.backend.target.clone();
        self.counts.active.fetch_add(1, Ordering::Relaxed);
        self.counts.assignments.fetch_add(1, Ordering::Relaxed);
        Some(Assignment {
            id: self.backend.id,
            target,
            scope,
            counts: self.counts.clone(),
            health: (index, self.health[index].sequence),
        })
    }
}

#[derive(Debug)]
struct State<T, K> {
    revision: Option<u64>,
    members: IndexMap<BackendId, Member<T, K>, ahash::RandomState>,
    cursors: Vec<(K, usize)>,
    misses: u64,
    transitions: u64,
}

/// Share in an Arc. No inventory lock is held during probes or forwarding.
/// Discovery and probe scheduling belong to the caller. Supply a readiness
/// closure to [probe](Self::probe), for example one driving a Rama HTTP client.
/// In a listener service, [select](Self::select) once per accepted connection.
/// Use [select_where](Self::select_where) for a narrower set of eligible targets.
/// Use [select_with](Self::select_with) to replace round robin with a [BackendPicker].
/// A failed selection never queues or retries the request.
#[derive(Debug)]
pub struct BackendPool<T, K = TransportProtocol> {
    state: Mutex<State<T, K>>,
    probes: Semaphore,
    policy: ProbePolicy,
}

impl<T: Clone + Eq, K: Copy + Eq> BackendPool<T, K> {
    /// Limit simultaneous probes across all protocols and members.
    pub fn new(concurrency: NonZeroUsize, policy: ProbePolicy) -> Self {
        Self {
            state: Mutex::new(State {
                revision: None,
                members: IndexMap::default(),
                cursors: Vec::new(),
                misses: 0,
                transitions: 0,
            }),
            probes: Semaphore::new(concurrency.get()),
            policy,
        }
    }

    /// Reject stale revisions, duplicate identities or keys and in-place address changes.
    /// A drain is sticky. Roll back with a fresh incarnation after drain.
    pub fn reconcile(&self, revision: u64, inventory: Vec<Backend<T, K>>) -> bool {
        // Validate the snapshot before taking the lock. The ordered map keeps
        // admission deterministic even when old entries are swap-removed.
        let mut incoming =
            IndexMap::with_capacity_and_hasher(inventory.len(), ahash::RandomState::new());
        // Capabilities are a small, bounded set per snapshot. Linear lookup
        // avoids hashing on admission and no storage is allocated by select.
        let mut cursors = Vec::new();
        for backend in inventory {
            for (i, &key) in backend.capabilities.iter().enumerate() {
                if backend.capabilities[..i].contains(&key) {
                    return false;
                }
                if !cursors.iter().any(|&(k, _)| k == key) {
                    cursors.push((key, 0));
                }
            }
            if incoming.insert(backend.id, backend).is_some() {
                return false;
            }
        }

        let mut s = self.state.lock();
        if s.revision.is_some_and(|r| r >= revision)
            || incoming.iter().any(|(id, b)| {
                s.members
                    .get(id)
                    .is_some_and(|m| m.backend.target != b.target)
            })
        {
            return false;
        }
        for (key, cursor) in &mut cursors {
            if let Some((_, previous)) = s.cursors.iter().find(|(k, _)| k == key) {
                *cursor = *previous;
            }
        }
        s.cursors = cursors;
        let mut old = std::mem::take(&mut s.members);
        s.members = incoming
            .into_iter()
            .map(|(id, backend)| {
                let m = if let Some(mut m) = old.swap_remove(&id) {
                    if backend.capabilities != m.backend.capabilities {
                        m.health = backend
                            .capabilities
                            .iter()
                            .map(|key| {
                                m.index(key)
                                    .map(|i| std::mem::take(&mut m.health[i]))
                                    .unwrap_or_default()
                            })
                            .collect();
                    }
                    m.backend = backend;
                    m
                } else {
                    Member {
                        last_event: 0,
                        health: backend
                            .capabilities
                            .iter()
                            .map(|_| Health::default())
                            .collect(),
                        backend,
                        scope: Scope::new().into_weak_scope(),
                        counts: Arc::default(),
                        lifecycle: Lifecycle::Active,
                    }
                };
                (id, m)
            })
            .collect();
        s.revision = Some(revision);
        drop(s);
        for m in old.into_values() {
            m.scope.abort(Cause::Reason("backend removed"));
        }
        true
    }

    /// Run a reusable Rama [Service] against a clone of the current target.
    /// `Ok(true)` records success. A negative response, service error or timeout
    /// records a failure. Log errors in the service if diagnostics are needed.
    /// This uses the same thresholds and cancellation rules as [Self::probe].
    pub async fn probe_service(
        &self,
        id: BackendId,
        key: K,
        check: &impl Service<T, Output = bool>,
    ) -> Option<bool> {
        self.probe(id, key, |target| async move {
            matches!(check.serve(target).await, Ok(true))
        })
        .await
    }

    /// Run one application readiness check outside the inventory lock.
    ///
    /// The callback receives a cloned target and can borrow local state. It runs
    /// at most once and must return a cancellable future. Use [Self::probe_service]
    /// for a reusable service stack. No task is spawned and no retry is queued.
    /// `Some(ready)` reports admission after applying the streak thresholds,
    /// which can differ from the latest check's result.
    /// Returns `None` for saturation, cancellation,
    /// disabled or missing targets, and superseded results. Draining or removing
    /// the backend interrupts a pending check and frees its permit.
    /// Drop the future to cancel. Overlapping probes use latest-started wins.
    pub async fn probe<F: Future<Output = bool>>(
        &self,
        id: BackendId,
        key: K,
        check: impl FnOnce(T) -> F,
    ) -> Option<bool> {
        let _permit = self.probes.try_acquire().ok()?;
        let (revision, i, sequence, target, scope) = {
            let mut s = self.state.lock();
            let revision = s.revision;
            let m = s.members.get_mut(&id)?;
            if !matches!(m.lifecycle, Lifecycle::Active) {
                return None;
            }
            let i = m.index(&key)?;
            m.last_event += 1;
            m.health[i].sequence = m.last_event;
            (
                revision,
                i,
                m.health[i].sequence,
                m.backend.target.clone(),
                m.scope.clone(),
            )
        };
        let ok = tokio::select! {
            biased;
            _ = scope.cancelled() => return None,
            result = timeout(self.policy.timeout, check(target)) => result.unwrap_or(false),
        };
        let mut s = self.state.lock();
        if s.revision != revision {
            return None;
        }
        let m = s.members.get_mut(&id)?;
        let h = &mut m.health[i];
        if !matches!(m.lifecycle, Lifecycle::Active) || h.sequence != sequence {
            return None;
        }

        h.applied = sequence;
        if h.ready == ok {
            h.streak = 0;
        } else {
            h.streak += 1;
            if h.streak
                >= if ok {
                    self.policy.successes
                } else {
                    self.policy.failures
                }
                .get()
            {
                h.ready = ok;
                h.streak = 0;
                s.transitions += 1;
                return Some(ok);
            }
        }
        Some(h.ready)
    }

    /// Immediately withdraw a failed assignment until the next successful
    /// readiness check. Ignore late reports from a removed incarnation or
    /// a check that started after this assignment and already completed.
    /// A check that was already running when we assigned the flow may
    /// reflect an older observation even when its result arrived later.
    pub fn report_failure(&self, flow: &Assignment<T>, key: K) -> bool {
        let mut state = self.state.lock();
        let Some(member) = state.members.get_mut(&flow.id) else {
            return false;
        };
        if !Arc::ptr_eq(&member.counts, &flow.counts) || !member.eligible(&key) {
            return false;
        }
        let Some(index) = member.index(&key) else {
            return false;
        };
        let health = &mut member.health[index];
        let (assigned_index, observed) = flow.health;
        if assigned_index != index || health.applied > observed {
            return false;
        }

        // An older probe can still report success after this connection failed.
        member.last_event += 1;
        health.sequence = member.last_event;
        health.applied = member.last_event;
        health.ready = false;
        health.streak = 0;
        state.transitions += 1;
        true
    }

    /// Round robin within the eligible set. None means reject this flow.
    pub fn select(&self, key: K) -> Option<Assignment<T>> {
        self.select_where(key, &true)
    }

    /// Round robin among healthy targets matching a caller constraint, such as a
    /// tenant or zone. Supply a [Matcher] or wrap a predicate with
    /// [match_fn](rama_core::matcher::match_fn). No match metadata is collected.
    /// The matcher runs under the inventory lock and must be
    /// quick, synchronous and never call back into this pool.
    pub fn select_where(
        &self,
        key: K,
        matcher: &impl Matcher<Backend<T, K>>,
    ) -> Option<Assignment<T>> {
        let mut s = self.state.lock();
        let State {
            cursors, members, ..
        } = &mut *s;
        if let Some((_, cursor)) = cursors.iter_mut().find(|(k, _)| *k == key) {
            let n = members.len();
            if *cursor >= n {
                *cursor = 0;
            }
            for _ in 0..n {
                let m = &members[*cursor];
                *cursor += 1;
                if *cursor == n {
                    *cursor = 0;
                }
                if m.eligible(&key)
                    && matcher.matches(None, &m.backend)
                    && let Some(flow) = m.assign(&key)
                {
                    return Some(flow);
                }
            }
        }
        s.misses += 1;
        None
    }

    /// Apply a custom [BackendPicker] without advancing any round-robin cursor.
    /// The pool checks the returned identity again before granting the lease.
    /// An unknown, stale or ineligible choice counts as a miss with no retry.
    pub fn select_with(&self, key: K, picker: &impl BackendPicker<T, K>) -> Option<Assignment<T>> {
        let mut s = self.state.lock();
        let candidates = s
            .members
            .values()
            .filter(|m| m.eligible(&key))
            .map(|m| (&m.backend, m.counts.active.load(Ordering::Relaxed)));
        let flow = picker
            .pick(key, candidates)
            .and_then(|id| s.members.get(&id))
            .filter(|m| m.eligible(&key))
            .and_then(|member| member.assign(&key));
        if flow.is_none() {
            s.misses += 1;
        }
        flow
    }

    /// Close admission immediately. Repeated calls preserve the original start time.
    pub fn drain(&self, id: BackendId) -> Option<Drain> {
        let mut s = self.state.lock();
        let m = s.members.get_mut(&id)?;
        let since = match m.lifecycle {
            Lifecycle::Active => {
                let since = Instant::now();
                m.lifecycle = Lifecycle::Draining { since };
                m.scope.cancel(Cause::Reason("backend draining"));
                since
            }
            Lifecycle::Draining { since } => since,
        };
        Some(Drain {
            scope: m.scope.clone(),
            since,
        })
    }

    /// Failed selections and health transitions since creation.
    pub fn counters(&self) -> (u64, u64) {
        let s = self.state.lock();
        (s.misses, s.transitions)
    }

    /// Count eligible backends without taking a lease or moving a picker.
    pub fn healthy_count(&self, key: K) -> usize {
        self.state
            .lock()
            .members
            .values()
            .filter(|m| m.eligible(&key))
            .count()
    }

    /// Take a point-in-time inventory for reporting. No callbacks run under the lock.
    pub fn metrics(&self, key: K) -> Vec<BackendMetrics<T>> {
        let state = self.state.lock();
        state
            .members
            .values()
            .filter(|m| m.index(&key).is_some())
            .map(|m| BackendMetrics {
                id: m.backend.id,
                target: m.backend.target.clone(),
                ready: m.eligible(&key),
                active: m.counts.active.load(Ordering::Relaxed),
                assignments: m.counts.assignments.load(Ordering::Relaxed),
                failures: m.counts.failures.load(Ordering::Relaxed),
            })
            .collect()
    }

    /// Current leases for this incarnation, including leases being drained.
    pub fn active(&self, id: BackendId) -> Option<usize> {
        let s = self.state.lock();
        let m = s.members.get(&id)?;
        Some(m.counts.active.load(Ordering::Relaxed))
    }
}

/// Keep alive until stream completion or explicit backend retirement for QUIC.
#[derive(Debug)]
#[must_use]
pub struct Assignment<T> {
    health: (usize, u64),
    pub id: BackendId,
    pub target: T,
    scope: Scope,
    counts: Arc<Counts>,
}

impl<T> Assignment<T> {
    /// Count a failed exchange without changing backend health. Call once per failure.
    pub fn record_failure(&self) {
        self.counts.failures.fetch_add(1, Ordering::Relaxed);
    }

    /// Pass this to services that should stop on forced shutdown.
    #[inline(always)]
    pub fn scope(&self) -> WeakScope {
        self.scope.clone_weak()
    }

    /// Non-blocking revocation check for multiplexed transports.
    #[inline(always)]
    pub fn is_forced(&self) -> bool {
        self.scope.is_aborted()
    }

    pub async fn forced(&self) {
        self.scope.aborted().await;
    }
}

impl<T> Drop for Assignment<T> {
    fn drop(&mut self) {
        self.counts.active.fetch_sub(1, Ordering::Relaxed);
    }
}

/// A stopped backend. Waiting observes all outstanding assignments.
#[derive(Clone, Debug)]
pub struct Drain {
    scope: WeakScope,
    since: Instant,
}

impl Drain {
    /// Elapsed drain time on success. A timeout does not revoke assignments.
    pub async fn wait(&self, limit: Duration) -> Result<Duration, tokio::time::error::Elapsed> {
        timeout(limit, self.scope.drained()).await?;
        Ok(self.since.elapsed())
    }

    /// Signal every forwarding task waiting on Assignment::forced.
    pub fn force(&self) {
        self.scope.abort(Cause::Reason("forced backend drain"));
    }
}

#[cfg(test)]
mod tests;
