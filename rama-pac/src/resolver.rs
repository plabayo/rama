//! Evaluate `FindProxyForURL` for a request uri.

use std::fmt;
#[cfg(feature = "js-disk-cache")]
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Weak};
use std::time::{Duration, Instant};

use parking_lot::Mutex as SyncMutex;
use rama_core::error::{BoxError, BoxErrorExt, ErrorContext, ErrorExt, extra::OpaqueError};
use rama_core::graceful::{Scope, WeakScope};
use rama_core::telemetry::tracing;
use rama_core::{Service, service::BoxService};
use rama_js::{JsErrorKind, JsRuntime, JsRuntimeBuilder, JsStr, JsWorker};
use rama_net::uri::Uri;
use rama_utils::macros::generate_set_and_with;
use rama_utils::str::arcstr::ArcStr;
use tokio::sync::Mutex;

use crate::env::PacBudgetHandle;
use crate::{PacDirectives, PacEnv, PacScript};

/// The classic entry point; `FindProxyForURLEx` wins when a script
/// defines it, mirroring what WinHTTP does.
const ENTRY_POINT: &str = "FindProxyForURL";
const ENTRY_POINT_EX: &str = "FindProxyForURLEx";

/// How much of the request uri a PAC script gets to see.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum PacUrlSanitize {
    /// Strip the path and query of `https` uris, as browsers do: a proxy
    /// decision needs the origin, not the page someone visited.
    #[default]
    HttpsOnly,
    /// Strip the path and query of every uri.
    All,
    /// Pass the uri through, path and query included.
    None,
}

/// Evaluates a PAC script to decide how a request should be proxied.
///
/// A fixed script is shared across lookups. A dynamic provider is consulted
/// on every lookup, so new script bytes take effect immediately.
pub struct PacResolver {
    source: ScriptSource,
    script_uri: Uri,
    /// re-registered per worker, so each runtime gets its own budget state
    runtime: JsRuntimeBuilder,
    env: PacEnv,
    worker: WorkerConfig,
    sanitize: PacUrlSanitize,
    state: Mutex<ResolverState>,
    /// bumped per worker build, so a caller that waited for the state
    /// lock can tell a fresh worker is already installed
    generation: AtomicUsize,
    /// how long an unresolved load or call keeps counting against the budget
    wedge_cooldown: Duration,
}

enum ScriptSource {
    Fixed(PacScript),
    Provider(BoxService<Uri, PacScript, OpaqueError>),
}

/// What the resolver remembers between lookups.
#[derive(Default)]
struct ResolverState {
    script: Option<ScriptState>,
    /// recent worker threads and failed attempts, newest last
    spawns: Vec<SpawnCharge>,
}

struct SpawnCharge {
    at: Instant,
    generation: usize,
    /// Held strongly by the worker thread itself, including after every
    /// caller and handle has gone away.
    lifetime: Weak<()>,
    /// Jobs accepted by this worker and not yet returned on its thread.
    activity: Arc<WorkerActivityState>,
    /// A cancelled load has no caller left to classify its worker, so it
    /// remains charged for the cooldown or until that thread exits.
    pending: bool,
    /// Environmental failures remain conservatively charged even when no
    /// worker thread survived long enough to hold the lifetime guard.
    sticky: bool,
    /// A request that abandoned this worker is temporarily prevented from
    /// consuming another one. Other hosts remain free to use the replacement.
    culprit: Option<(ArcStr, Instant)>,
}

impl ResolverState {
    /// Forget cleanly exited workers and attempts that have aged out, then
    /// report workers still charged in this window.
    fn recent_spawns(&mut self, window: Duration) -> usize {
        self.recent_spawns_at(Instant::now(), window)
    }

    fn recent_spawns_at(&mut self, now: Instant, window: Duration) -> usize {
        let cutoff = now.checked_sub(window);
        self.spawns.retain(|charge| {
            let recent_attempt = cutoff.is_none_or(|cutoff| charge.at > cutoff);
            if charge.pending || charge.sticky {
                recent_attempt && (charge.sticky || charge.lifetime.strong_count() != 0)
            } else {
                charge.lifetime.strong_count() != 0
            }
        });
        self.spawns
            .iter()
            .filter(|charge| {
                charge.sticky
                    || charge.pending
                    || charge
                        .activity
                        .started()
                        .is_some_and(|started| cutoff.is_none_or(|cutoff| started > cutoff))
            })
            .count()
    }

    fn charge_spawn(&mut self, generation: usize) -> (Arc<()>, Arc<WorkerActivityState>) {
        self.charge_spawn_at(generation, Instant::now())
    }

    fn charge_spawn_at(
        &mut self,
        generation: usize,
        now: Instant,
    ) -> (Arc<()>, Arc<WorkerActivityState>) {
        let lifetime = Arc::new(());
        let activity = Arc::new(WorkerActivityState::default());
        self.spawns.push(SpawnCharge {
            at: now,
            generation,
            lifetime: Arc::downgrade(&lifetime),
            activity: activity.clone(),
            pending: true,
            sticky: false,
            culprit: None,
        });
        (lifetime, activity)
    }

    fn finish_spawn(&mut self, generation: usize) {
        if let Some(charge) = self
            .spawns
            .iter_mut()
            .find(|charge| charge.generation == generation)
        {
            charge.pending = false;
        }
    }

    fn refund_spawn(&mut self, generation: usize) {
        self.spawns.retain(|charge| charge.generation != generation);
    }

    fn keep_spawn_charge(&mut self, generation: usize) {
        if let Some(charge) = self
            .spawns
            .iter_mut()
            .find(|charge| charge.generation == generation)
        {
            charge.sticky = true;
        }
    }

    fn mark_culprit(&mut self, generation: usize, host: &str) {
        self.mark_culprit_at(generation, host, Instant::now());
    }

    fn mark_culprit_at(&mut self, generation: usize, host: &str, now: Instant) {
        if let Some(charge) = self
            .spawns
            .iter_mut()
            .find(|charge| charge.generation == generation)
        {
            charge.culprit = Some((ArcStr::from(host), now));
        }
    }

    fn has_live_culprit(&self, host: &str, max_age: Duration) -> bool {
        self.has_live_culprit_at(host, Instant::now(), max_age)
    }

    fn has_live_culprit_at(&self, host: &str, now: Instant, max_age: Duration) -> bool {
        let cutoff = now.checked_sub(max_age);
        self.spawns.iter().any(|charge| {
            charge.lifetime.strong_count() != 0
                && charge.culprit.as_ref().is_some_and(|(culprit, marked_at)| {
                    culprit.as_str() == host && cutoff.is_none_or(|cutoff| *marked_at > cutoff)
                })
        })
    }
}

/// What happened the last time a script was loaded.
enum ScriptState {
    Loaded(LoadedScript),
    /// This exact script cannot be loaded — it does not parse, throws at
    /// load, or defines no entry point — so re-loading it would spawn a
    /// worker and re-parse it for nothing. Keyed by the script itself, so
    /// a changed script always gets a fresh attempt. A worker that died or
    /// never answered is never remembered here: that is a verdict about a
    /// worker, not about the script's bytes.
    Rejected {
        script: PacScript,
        error: ArcStr,
    },
}

#[derive(Debug, Clone, Default)]
struct WorkerConfig {
    timeout: Option<Duration>,
    queue_capacity: Option<usize>,
    // Weak: a resolver kept around never holds a drain open, only its running worker does.
    scope: Option<WeakScope>,
}

struct LoadedScript {
    script: PacScript,
    worker: JsWorker,
    entry_point: &'static str,
    generation: usize,
    /// what this worker's runtime may spend, armed per evaluation
    budget: PacBudgetHandle,
    activity: Arc<WorkerActivityState>,
}

/// What a lookup needs to call into a loaded worker, held past the state
/// lock so no evaluation runs while it is taken. Its activity is reserved
/// before releasing that lock, so a changed script cannot build another
/// worker in the gap before this call reaches the worker queue.
struct CallTarget {
    entry_point: &'static str,
    budget: PacBudgetHandle,
    activity: WorkerActivity,
}

impl CallTarget {
    fn of(loaded: &LoadedScript) -> Self {
        Self {
            entry_point: loaded.entry_point,
            budget: loaded.budget.clone(),
            activity: WorkerActivity::new(loaded.activity.clone()),
        }
    }
}

#[derive(Default)]
struct WorkerActivityState {
    inner: SyncMutex<WorkerActivityStatus>,
}

#[derive(Default)]
struct WorkerActivityStatus {
    count: usize,
    started: Option<Instant>,
}

impl WorkerActivityState {
    fn started(&self) -> Option<Instant> {
        self.inner.lock().started
    }
}

/// Counts a queued or running call until its worker thread returns it. If the
/// caller is cancelled after enqueueing, the queued closure still owns this.
struct WorkerActivity(Arc<WorkerActivityState>);

impl WorkerActivity {
    fn new(activity: Arc<WorkerActivityState>) -> Self {
        Self::new_at(activity, Instant::now())
    }

    fn new_at(activity: Arc<WorkerActivityState>, now: Instant) -> Self {
        let mut status = activity.inner.lock();
        // A newer queued call starts its own risk window even while an older
        // one is still running on this worker.
        status.started = Some(now);
        status.count += 1;
        drop(status);
        Self(activity)
    }
}

impl Drop for WorkerActivity {
    fn drop(&mut self) {
        let mut status = self.0.inner.lock();
        status.count -= 1;
        if status.count == 0 {
            status.started = None;
        }
    }
}

impl ScriptState {
    fn script(&self) -> &PacScript {
        match self {
            Self::Loaded(loaded) => &loaded.script,
            Self::Rejected { script, .. } => script,
        }
    }

    /// Which worker build this state holds, if it holds one at all.
    fn generation(&self) -> Option<usize> {
        match self {
            Self::Loaded(loaded) => Some(loaded.generation),
            Self::Rejected { .. } => None,
        }
    }
}

impl fmt::Debug for PacResolver {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PacResolver")
            .field("script_uri", &self.script_uri)
            .field("sanitize", &self.sanitize)
            .finish_non_exhaustive()
    }
}

impl PacResolver {
    /// Create a [`PacResolverBuilder`].
    #[must_use]
    pub fn builder() -> PacResolverBuilder {
        PacResolverBuilder::default()
    }

    /// Load `script`, remembering only a verdict its own bytes earned, so
    /// the next lookup does not build a worker to hear the same one again.
    async fn load(
        &self,
        state: &mut ResolverState,
        script: PacScript,
    ) -> Result<ScriptState, BoxError> {
        self.check_spawn_budget(state)?;
        let generation = self.generation.fetch_add(1, Ordering::Relaxed);
        // charged before the await, so cancellation cannot orphan an
        // unaccounted thread; the thread itself owns the lifetime guard
        let (lifetime, activity) = state.charge_spawn(generation);
        match LoadedScript::spawn(
            &self.runtime,
            &self.env,
            &self.worker,
            script.clone(),
            generation,
            lifetime,
            activity,
        )
        .await
        {
            Ok(loaded) => {
                state.finish_spawn(generation);
                Ok(ScriptState::Loaded(loaded))
            }
            // only the script itself is cached as rejected: an
            // environmental failure (no thread available, ...) must stay
            // retryable, so it propagates without being remembered
            Err(LoadError::Script(error)) => {
                // the worker answered with a verdict and exits cleanly when
                // its last handle below is dropped
                state.refund_spawn(generation);
                let error = ArcStr::from(error.to_string());
                tracing::debug!("pac script rejected, not retrying until it changes: {error}");
                Ok(ScriptState::Rejected { script, error })
            }
            // a load that failed leaves its charge standing: the worker was
            // built and then lost, so its thread may be stuck
            Err(LoadError::Environment(error)) => {
                state.keep_spawn_charge(generation);
                Err(error)
            }
        }
    }

    /// Refuse to build another worker while too many recent ones may leak.
    ///
    /// A worker wedged in native code cannot be interrupted, so its thread
    /// lives on: those are what must be bounded. Queued and running calls stay
    /// charged until their worker thread returns them, even if their caller is
    /// cancelled or another script generation replaces them. Clean script
    /// verdicts and completed calls refund themselves. The window slides, so
    /// a lost worker never writes the script off permanently.
    fn check_spawn_budget(&self, state: &mut ResolverState) -> Result<(), BoxError> {
        let spawns = state.recent_spawns(self.wedge_cooldown);
        if spawns < Self::MAX_WORKER_SPAWNS_PER_WINDOW {
            return Ok(());
        }

        tracing::warn!(
            "pac script cost {spawns} js workers within {:?}, building no more until that clears",
            self.wedge_cooldown,
        );
        Err(spawn_budget_error(spawns))
    }

    /// Evaluate the entry point, arming this evaluation's budgets on the
    /// worker thread first: nothing else stops a script from looping over
    /// `dnsResolve` and turning one request into a burst of queries.
    async fn call_entry_point(
        worker: &JsWorker,
        target: CallTarget,
        args: (JsStr, JsStr),
    ) -> Result<rama_js::JsValue, rama_js::JsError> {
        let CallTarget {
            entry_point,
            budget,
            activity,
        } = target;
        // armed inside the job, so it is this evaluation's budget that this
        // worker's own host functions spend
        worker
            .run(move |runtime| {
                let _activity = activity;
                evaluate(runtime, &budget, entry_point, args)
            })
            .await
    }

    /// The proxies to try for `uri`, in the order the script named them.
    ///
    /// The script is fetched from the provider, compiled once, and evaluated
    /// per call; it is recompiled only when the provider serves different
    /// bytes. What the script may spend while answering is bounded — see
    /// the [crate docs][crate].
    pub async fn find_proxy(&self, uri: &Uri) -> Result<PacDirectives, BoxError> {
        let provided;
        let script = match &self.source {
            ScriptSource::Fixed(script) => script,
            ScriptSource::Provider(provider) => {
                provided = provider
                    .serve(self.script_uri.clone())
                    .await
                    .context("obtain pac script")?;
                &provided
            }
        };
        let args = self.sanitize.apply(uri)?;

        let (target_worker, target, generation) = {
            let mut state = self.state.lock().await;
            if state.has_live_culprit(&args.1, self.wedge_cooldown) {
                return Err(abandoned_host_error(&args.1));
            }
            // a byte-identical script keeps its compiled worker, and a
            // byte-identical rejected script is not retried at all
            if state
                .script
                .as_ref()
                .is_none_or(|state| state.script() != script)
            {
                let loaded = self.load(&mut state, script.clone()).await?;
                state.script = Some(loaded);
            }
            match state.script.as_ref() {
                Some(ScriptState::Loaded(loaded)) => (
                    loaded.worker.clone(),
                    CallTarget::of(loaded),
                    loaded.generation,
                ),
                Some(ScriptState::Rejected { error, .. }) => {
                    return Err(BoxError::from_static_str("pac script was rejected")
                        .context_str_field("reason", error.to_string()));
                }
                None => return Err(BoxError::from_static_str("pac script failed to load")),
            }
        };

        // Move both strings into the job. Rebuild them from the immutable
        // request only on the rare worker failure paths.
        let result = Self::call_entry_point(&target_worker, target, args).await;

        let value = match result {
            Ok(value) => value,
            // this lookup's own work wedged the worker: retrying it would
            // only wedge the replacement too, so install one for the next
            // caller and let this request fail
            Err(err) if err.kind() == JsErrorKind::Timeout && target_worker.is_abandoned() => {
                tracing::warn!("pac js worker wedged by this lookup, replacing it: {err}");
                let (_, host) = self.sanitize.apply(uri)?;
                let mut state = self.state.lock().await;
                state.mark_culprit(generation, &host);
                if state.script.as_ref().and_then(ScriptState::generation) == Some(generation) {
                    state.script = None;
                    match self.load(&mut state, script.clone()).await {
                        Ok(loaded) => state.script = Some(loaded),
                        Err(err) => tracing::debug!("pac worker not replaced yet: {err}"),
                    }
                }
                return Err(err).context("call pac entry point");
            }
            Err(err) if was_already_unusable(&err) => {
                // the worker is gone or stuck (poisoned by the execution
                // limit, a panicking host fn, or native work no limit can
                // interrupt), or the script deleted its own entry point:
                // either way this runtime cannot serve, so rebuild and retry
                tracing::debug!("pac worker unusable for this lookup, respawning: {err}");
                let (url, host) = self.sanitize.apply(uri)?;
                let (worker, target) = {
                    let mut state = self.state.lock().await;
                    if state.has_live_culprit(&host, self.wedge_cooldown) {
                        return Err(abandoned_host_error(&host));
                    }
                    // another caller may have installed a fresh worker
                    // while this one waited for the state lock
                    if state.script.as_ref().and_then(ScriptState::generation) == Some(generation) {
                        tracing::warn!("pac js worker lost, building a new one: {err}");
                        // a dead worker is of no use to the next lookup either
                        state.script = None;
                    }
                    if state.script.is_none() {
                        let loaded = self.load(&mut state, script.clone()).await?;
                        state.script = Some(loaded);
                    }
                    match state.script.as_ref() {
                        Some(ScriptState::Loaded(loaded)) => {
                            (loaded.worker.clone(), CallTarget::of(loaded))
                        }
                        Some(ScriptState::Rejected { error, .. }) => {
                            return Err(BoxError::from_static_str(
                                "pac script was rejected on respawn",
                            )
                            .context_str_field("reason", error.to_string()));
                        }
                        None => {
                            return Err(BoxError::from_static_str("pac script failed to load"));
                        }
                    }
                };
                Self::call_entry_point(&worker, target, (url, host))
                    .await
                    .context("call pac entry point after respawn")?
            }
            Err(err) => return Err(err).context("call pac entry point"),
        };

        parse_verdict(&value)
    }
}

/// Says what actually happened: workers were lost, which is no verdict on
/// the script parsing or defining an entry point.
/// Whether the worker was already unusable when this lookup reached it, so
/// a fresh one is worth building and the call worth retrying.
///
/// A wedge caused by this very lookup is handled apart: the same input on a
/// new worker would wedge that one too.
fn was_already_unusable(err: &rama_js::JsError) -> bool {
    matches!(
        err.kind(),
        // gone, or the script overwrote its own entry point — the bytes
        // still define it, so a fresh runtime has it back
        JsErrorKind::Setup | JsErrorKind::NotFound
    )
}

fn spawn_budget_error(spawns: usize) -> BoxError {
    BoxError::from_static_str(
        "pac script lost its js worker repeatedly; cooling down before building another one",
    )
    .context_field("spawns", spawns)
}

fn abandoned_host_error(host: &str) -> BoxError {
    BoxError::from_static_str(
        "pac request host still owns an abandoned js worker; refusing to consume another one",
    )
    .context_str_field("host", host)
}

/// Distinguishes a script rama will never load from a failure that may
/// well succeed next time.
enum LoadError {
    Script(BoxError),
    Environment(BoxError),
}

impl LoadError {
    /// Only a verdict about the script itself may be remembered: a worker
    /// that timed out or went away says nothing about the script and must
    /// stay retryable — but the attempt still cost a worker.
    fn classify(kind: JsErrorKind, error: BoxError) -> Self {
        match kind {
            JsErrorKind::Setup | JsErrorKind::Timeout => Self::Environment(error),
            _ => Self::Script(error),
        }
    }
}

impl LoadedScript {
    async fn spawn(
        runtime: &JsRuntimeBuilder,
        env: &PacEnv,
        config: &WorkerConfig,
        script: PacScript,
        generation: usize,
        lifetime: Arc<()>,
        activity: Arc<WorkerActivityState>,
    ) -> Result<Self, LoadError> {
        // The worker holds the scope while it runs: a closed scope starts no worker.
        let scope =
            match &config.scope {
                Some(scope) => Some(scope.try_hold().map_err(|closed| {
                    LoadError::Environment(closed.context("spawn pac worker"))
                })?),
                None => None,
            };
        let mut builder = JsWorker::builder()
            .maybe_with_timeout(config.timeout)
            .maybe_with_scope(scope);
        if let Some(capacity) = config.queue_capacity {
            builder.set_queue_capacity(capacity);
        }
        let thread_guard: Arc<dyn Send + Sync + 'static> = lifetime;
        builder.set_thread_guard(thread_guard);
        let bound = env
            .clone()
            .register_bound(runtime.clone())
            .map_err(LoadError::Environment)?;
        let (worker, budget) = bound
            .spawn_with(builder)
            .map_err(|err| LoadError::Environment(err.context("spawn pac worker")))?;
        let source = script.clone();
        let guest = use_guest_predicates(runtime);
        let load_budget = budget.clone();
        let extensions = env.ipv6_extensions();
        // Install and probe on the same worker turn. Preserve the error
        // boundary: only a verdict from the script can be cached.
        let entry_point = worker
            .run(move |runtime| {
                install_script(runtime, &load_budget, guest, &source)?;
                Ok(probe_entry_point(runtime, extensions))
            })
            .await
            .map_err(|err| LoadError::classify(err.kind(), err.context("execute pac script")))?
            .map_err(|err| LoadError::Environment(err.context("probe pac entry point")))?
            .ok_or_else(|| {
                LoadError::Script(BoxError::from_static_str(
                    "pac script defines no FindProxyForURL(Ex) function",
                ))
            })?;

        Ok(Self {
            script,
            worker,
            entry_point,
            generation,
            budget,
            activity,
        })
    }
}

fn use_guest_predicates(runtime: &JsRuntimeBuilder) -> bool {
    // Winch runs the native predicates faster. Never bypass custom
    // argument limits, regardless of the choice of backend.
    #[cfg(not(target_os = "ios"))]
    if runtime.backend() == rama_js::JsBackend::Native {
        return false;
    }
    runtime.snapshot_limits() == rama_js::JsSnapshotLimits::default()
}

fn install_script(
    runtime: &mut JsRuntime,
    budget: &PacBudgetHandle,
    guest: bool,
    script: &PacScript,
) -> Result<(), rama_js::JsError> {
    // Separate classic Scripts preserve directives, declarations and
    // line numbers in the original PAC. Budget the top level too.
    if guest {
        runtime.exec(include_str!("env/predicates.js"))?;
    }
    budget.arm();
    runtime.exec(script.as_str())
}

fn probe_entry_point(
    runtime: &mut JsRuntime,
    extensions: bool,
) -> Result<Option<&'static str>, rama_js::JsError> {
    if extensions && runtime.has_global_fn(ENTRY_POINT_EX)? {
        return Ok(Some(ENTRY_POINT_EX));
    }
    Ok(runtime.has_global_fn(ENTRY_POINT)?.then_some(ENTRY_POINT))
}

fn evaluate(
    runtime: &mut JsRuntime,
    budget: &PacBudgetHandle,
    entry_point: &'static str,
    (url, host): (JsStr, JsStr),
) -> Result<rama_js::JsValue, rama_js::JsError> {
    budget.arm();
    runtime.call(entry_point, [url, host])
}

fn parse_verdict(value: &rama_js::JsValue) -> Result<PacDirectives, BoxError> {
    value
        .as_str()
        .context("pac entry point did not return a string")?
        .parse()
        .context("parse pac result")
}

impl PacUrlSanitize {
    /// The `(url, host)` pair to hand the script.
    fn apply(self, uri: &Uri) -> Result<(JsStr, JsStr), BoxError> {
        let strip = match self {
            Self::All => true,
            Self::None => false,
            Self::HttpsOnly => uri.scheme().is_some_and(rama_net::Protocol::is_secure),
        };

        if strip {
            // Build only the canonical origin. This avoids copying the
            // credentials, path, query and fragment just to discard them.
            // HostWithOptPort preserves IPv6 brackets in the URL only.
            let mut authority = uri
                .host_with_opt_port()
                .context("request uri has no host")?
                .canonicalize();
            let url = if let Some(scheme) = uri.scheme().cloned() {
                let scheme = scheme.canonicalize();
                if let Some(default) = scheme.default_port()
                    && authority.port_u16() == Some(default)
                {
                    authority.port = rama_net::address::OptPort::Unset;
                }
                format!("{scheme}://{authority}/")
            } else {
                format!("//{authority}/")
            };
            return Ok((url.into(), authority.host.to_str().into()));
        }

        // Preserve the path and query exactly as supplied while giving the
        // script the browser-style canonical scheme and host presentation.
        let mut url = uri.clone().without_user_info().without_fragment();
        if let Some(scheme) = url.scheme().cloned() {
            url.set_scheme(scheme.canonicalize());
        }
        let host = url
            .host()
            .context("request uri has no host")?
            .canonicalize();
        url.set_host(host);

        let host = url.host().context("request uri has no host")?.to_str();
        Ok((url.to_string().into(), host.into()))
    }
}

/// Builds a [`PacResolver`].
#[derive(Clone)]
pub struct PacResolverBuilder {
    env: PacEnv,
    runtime: JsRuntimeBuilder,
    sanitize: PacUrlSanitize,
    execution_time_limit: Option<Duration>,
    timeout: Option<Duration>,
    wedge_cooldown: Duration,
    queue_capacity: Option<usize>,
    scope: Option<Scope>,
    #[cfg(feature = "js-disk-cache")]
    javascript_disk_cache: Option<JavascriptDiskCache>,
}

#[cfg(feature = "js-disk-cache")]
#[derive(Debug, Clone)]
struct JavascriptDiskCache {
    root: PathBuf,
    directory: PathBuf,
}

impl fmt::Debug for PacResolverBuilder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PacResolverBuilder")
            .field("env", &self.env)
            .field("sanitize", &self.sanitize)
            .field("execution_time_limit", &self.execution_time_limit)
            .field("timeout", &self.timeout)
            .finish_non_exhaustive()
    }
}

impl Default for PacResolverBuilder {
    fn default() -> Self {
        Self {
            env: PacEnv::default(),
            runtime: JsRuntime::builder().without_loop_iteration_limit(),
            sanitize: PacUrlSanitize::default(),
            execution_time_limit: Some(PacResolver::DEFAULT_EXECUTION_TIME_LIMIT),
            timeout: None,
            wedge_cooldown: PacResolver::DEFAULT_WEDGE_COOLDOWN,
            queue_capacity: None,
            scope: None,
            #[cfg(feature = "js-disk-cache")]
            javascript_disk_cache: None,
        }
    }
}

impl PacResolver {
    /// Wall-clock limit one `FindProxyForURL` call gets by default.
    pub const DEFAULT_EXECUTION_TIME_LIMIT: Duration = Duration::from_secs(10);

    /// How many js workers may remain at risk within a
    /// [cooldown window][PacResolverBuilder::set_wedge_cooldown] before the
    /// resolver stops building them.
    ///
    /// A script can wedge its worker in native code no javascript limit can
    /// interrupt, which leaks that worker's thread. Loads and calls remain
    /// charged until the worker thread proves they returned; completed work
    /// costs nothing. Charges age out of the window on their own, so a script
    /// is never written off permanently.
    pub const MAX_WORKER_SPAWNS_PER_WINDOW: usize = 3;

    /// How long an unresolved worker charge counts against
    /// [`MAX_WORKER_SPAWNS_PER_WINDOW`][Self::MAX_WORKER_SPAWNS_PER_WINDOW]
    /// by default.
    pub const DEFAULT_WEDGE_COOLDOWN: Duration = Duration::from_secs(30);

    /// The lookup timeout derived from `limit` when none was configured:
    /// strictly greater than the execution time limit, so a bounded
    /// runaway is still reported as such, with room for queue time.
    #[must_use]
    pub const fn default_timeout_for(limit: Duration) -> Duration {
        limit.saturating_mul(2)
    }
}

impl PacResolverBuilder {
    generate_set_and_with! {
        /// Select the JavaScript execution backend, independently of Cargo features.
        pub fn backend(mut self, backend: rama_js::JsBackend) -> Self {
            self.runtime.set_backend(backend);
            self
        }
    }

    generate_set_and_with! {
        #[cfg(feature = "js-disk-cache")]
        #[cfg_attr(docsrs, doc(cfg(feature = "js-disk-cache")))]
        /// Configure the process-global JavaScript engine's persistent compilation
        /// cache. Initialization remains lazy and happens when this builder first
        /// creates a resolver.
        ///
        /// If the cache directory is unavailable, resolver construction logs the
        /// setup error at debug level and continues with the in-memory engine.
        pub fn javascript_disk_cache(
            mut self,
            root: impl AsRef<Path>,
            directory: impl AsRef<Path>,
        ) -> Self {
            self.javascript_disk_cache = Some(JavascriptDiskCache {
                root: root.as_ref().to_owned(),
                directory: directory.as_ref().to_owned(),
            });
            self
        }
    }

    generate_set_and_with! {
        /// Configure the javascript environment the script runs in.
        pub fn env(mut self, env: PacEnv) -> Self {
            self.env = env;
            self
        }
    }

    generate_set_and_with! {
        /// Start from this runtime blueprint instead of the default one,
        /// e.g. to register extra globals or tighten the js limits.
        ///
        /// The resolver owns the execution time limit, so one set here is
        /// overridden.
        pub fn runtime(mut self, runtime: JsRuntimeBuilder) -> Self {
            self.runtime = runtime;
            self
        }
    }

    generate_set_and_with! {
        /// How much of the request uri the script sees
        /// (defaults to [`PacUrlSanitize::HttpsOnly`]).
        pub fn sanitize(mut self, sanitize: PacUrlSanitize) -> Self {
            self.sanitize = sanitize;
            self
        }
    }

    generate_set_and_with! {
        /// Wall-clock limit for one script call (defaults to
        /// [`PacResolver::DEFAULT_EXECUTION_TIME_LIMIT`]).
        ///
        /// Exceeding it poisons the runtime; the resolver rebuilds the
        /// worker on the next lookup.
        /// `None` removes the limit — and with it the derived lookup
        /// [timeout][Self::set_timeout] — at the risk of a script wedging
        /// its worker forever.
        pub fn execution_time_limit(mut self, execution_time_limit: Option<Duration>) -> Self {
            self.execution_time_limit = execution_time_limit;
            self
        }
    }

    generate_set_and_with! {
        /// Fail a lookup that did not complete within this duration,
        /// queue time included.
        ///
        /// `None` derives it from the
        /// [execution time limit][Self::set_execution_time_limit] — see
        /// [`PacResolver::default_timeout_for`] — because a script can
        /// wedge its worker in native code that limit cannot interrupt,
        /// and no caller may wait on that forever. Callers only wait
        /// indefinitely when the execution time limit is removed too.
        pub fn timeout(mut self, timeout: Option<Duration>) -> Self {
            self.timeout = timeout;
            self
        }
    }

    generate_set_and_with! {
        /// How long an unresolved worker charge counts against
        /// [`PacResolver::MAX_WORKER_SPAWNS_PER_WINDOW`]
        /// (defaults to [`PacResolver::DEFAULT_WEDGE_COOLDOWN`]).
        ///
        /// Lookups fail once the window is full, so keep it long enough that
        /// a wedging script cannot leak a thread per lookup and short enough
        /// that a fixed script is picked up promptly.
        pub fn wedge_cooldown(mut self, wedge_cooldown: Duration) -> Self {
            self.wedge_cooldown = wedge_cooldown;
            self
        }
    }

    generate_set_and_with! {
        /// Capacity of the worker's job queue.
        pub fn queue_capacity(mut self, queue_capacity: Option<usize>) -> Self {
            self.queue_capacity = queue_capacity;
            self
        }
    }

    generate_set_and_with! {
        /// Run the worker in a [`Scope`]: once it is cancelled, the worker finishes its
        /// accepted jobs and exits, and the scope's drain waits for that.
        pub fn scope(mut self, scope: Option<Scope>) -> Self {
            self.scope = scope;
            self
        }
    }

    /// Build a resolver serving the script the provider returns for
    /// `script_uri`.
    pub fn build<P>(self, provider: P, script_uri: Uri) -> Result<PacResolver, BoxError>
    where
        P: Service<Uri, Output = PacScript, Error: std::error::Error + Send + Sync + 'static>,
    {
        let provider = rama_core::layer::MapErr::into_opaque_error(provider).boxed();
        self.build_source(ScriptSource::Provider(provider), script_uri)
    }

    fn prepare(&self) -> Result<(), BoxError> {
        #[cfg(feature = "js-disk-cache")]
        if let Some(cache) = self.javascript_disk_cache.as_ref()
            && let Err(error) = self
                .runtime
                .warm_up_with_disk_cache(&cache.root, &cache.directory)
        {
            tracing::debug!(
                ?error,
                cache.directory = %cache.root.join(&cache.directory).display(),
                "pac javascript disk cache unavailable; continuing without it",
            );
        }
        self.runtime
            .warm_up()
            .map_err(|err| err.context("initialize pac javascript engine"))?;

        // blocking dns time counts against the execution limit, so a
        // script doing a couple of lookups can exhaust it during a dns
        // outage and poison its worker on every request
        if let Some(limit) = self.execution_time_limit
            && limit <= self.env.dns_timeout().saturating_mul(2)
        {
            tracing::debug!(
                "pac execution time limit ({limit:?}) leaves little room for dns lookups ({:?} each)",
                self.env.dns_timeout(),
            );
        }

        Ok(())
    }

    fn build_source(self, source: ScriptSource, script_uri: Uri) -> Result<PacResolver, BoxError> {
        self.prepare()?;
        // a wedged worker never answers, so a lookup gets a deadline of
        // its own unless the operator asked for none at all
        let timeout = self.timeout.or_else(|| {
            self.execution_time_limit
                .map(PacResolver::default_timeout_for)
        });

        let runtime = self
            .runtime
            .maybe_with_execution_time_limit(self.execution_time_limit);
        // the env is kept rather than pre-registered: registering per worker
        // build is what gives each runtime its own budget state
        let env = self.env;

        Ok(PacResolver {
            source,
            script_uri,
            runtime,
            env,
            worker: WorkerConfig {
                timeout,
                queue_capacity: self.queue_capacity,
                scope: self.scope.map(Scope::into_weak_scope),
            },
            sanitize: self.sanitize,
            state: Mutex::new(ResolverState::default()),
            generation: AtomicUsize::new(0),
            wedge_cooldown: self.wedge_cooldown,
        })
    }

    /// Build a resolver serving a fixed script.
    pub fn build_static(self, script: impl Into<PacScript>) -> Result<PacResolver, BoxError> {
        self.build_source(
            ScriptSource::Fixed(script.into()),
            Uri::from_static("pac:static"),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitized_origin_contract_matches_full_uri_canonicalization() {
        for raw in [
            "https://User:pass@EXAMPLE.Com:443/a/../b?q=secret#frag",
            "https://example.net:8443/path?key=value",
            "https://example.net:/",
            "http://127.0.0.1:80/status",
            "https://[::1]:443/a#b",
            "https://[2001:db8::1]:8443/",
            "wss://Foo.Example.:443/socket",
            "custom://Example.net:8080/a/b",
            "https://%65xample.com:443/a",
            "https://x!foo.Example:0/a?secret",
            "https://[::ffff:192.0.2.1]:8443/path",
        ] {
            let uri: Uri = raw.parse().unwrap();
            for uri in [uri.clone().without_scheme(), uri] {
                let mut expected = uri
                    .clone()
                    .without_user_info()
                    .without_fragment()
                    .without_query();
                expected.path_mut().clear().ensure_trailing_slash();
                let expected = expected.canonicalize();
                let (url, host) = PacUrlSanitize::All.apply(&uri).unwrap();
                assert_eq!(url.as_str(), expected.to_string(), "{raw}");
                assert_eq!(host.as_str(), expected.host().unwrap().to_str(), "{raw}");
            }
        }
        let missing: Uri = "/no-authority".parse().unwrap();
        PacUrlSanitize::All.apply(&missing).unwrap_err();
    }

    #[test]
    fn an_old_worker_is_charged_from_its_current_activity() {
        let window = Duration::from_secs(30);
        let spawned_at = Instant::now();
        let activity_at = spawned_at + window.saturating_mul(2);
        let checked_at = activity_at + window / 2;
        let expired_at = activity_at + window.saturating_mul(2);

        let mut state = ResolverState::default();
        let (lifetime, activity) = state.charge_spawn_at(0, spawned_at);
        state.finish_spawn(0);

        assert_eq!(
            state.recent_spawns_at(activity_at, window),
            0,
            "an old idle worker must not spend the current window",
        );

        let call = WorkerActivity::new_at(activity, activity_at);
        assert_eq!(
            state.recent_spawns_at(checked_at, window),
            1,
            "an unresolved call must be charged from when it was accepted",
        );
        assert_eq!(
            state.recent_spawns_at(expired_at, window),
            0,
            "an unresolved call must age out after the configured window",
        );

        drop(call);
        drop(lifetime);
    }

    #[test]
    fn an_unresolved_spawn_ages_out_without_waiting_for_real_time() {
        let window = Duration::from_secs(30);
        let spawned_at = Instant::now();
        let inside_window = spawned_at + window / 2;
        let outside_window = spawned_at + window.saturating_mul(2);

        let mut state = ResolverState::default();
        let (_lifetime, _activity) = state.charge_spawn_at(0, spawned_at);

        assert_eq!(state.recent_spawns_at(inside_window, window), 1);
        assert_eq!(state.recent_spawns_at(outside_window, window), 0);
        assert!(state.spawns.is_empty(), "the expired charge must be pruned");
    }

    #[test]
    fn an_environmental_failure_stays_charged_only_for_the_window() {
        let window = Duration::from_secs(30);
        let spawned_at = Instant::now();
        let inside_window = spawned_at + window / 2;
        let outside_window = spawned_at + window.saturating_mul(2);

        let mut state = ResolverState::default();
        let (lifetime, _activity) = state.charge_spawn_at(0, spawned_at);
        state.keep_spawn_charge(0);
        drop(lifetime);

        assert_eq!(
            state.recent_spawns_at(inside_window, window),
            1,
            "an environmental failure is charged even after its thread exits",
        );
        assert_eq!(state.recent_spawns_at(outside_window, window), 0);
        assert!(state.spawns.is_empty(), "the expired charge must be pruned");
    }

    #[test]
    fn an_abandoned_worker_blocks_only_its_culprit_for_a_bounded_window() {
        let window = Duration::from_secs(30);
        let marked_at = Instant::now();
        let mut state = ResolverState::default();
        let (lifetime, _activity) = state.charge_spawn(7);
        state.finish_spawn(7);
        state.mark_culprit_at(7, "bad.example", marked_at);

        assert!(state.has_live_culprit_at("bad.example", marked_at + window / 2, window,));
        assert!(!state.has_live_culprit_at("good.example", marked_at + window / 2, window,));
        assert!(
            !state
                .has_live_culprit_at("bad.example", marked_at + window.saturating_mul(2), window,),
            "a live abandoned worker must not block one host forever",
        );

        drop(lifetime);
        assert!(
            !state.has_live_culprit_at("bad.example", marked_at + window / 2, window),
            "a host must become retryable as soon as its abandoned worker exits",
        );
    }
}
