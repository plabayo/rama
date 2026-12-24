use std::fmt;
use std::sync::Arc;
use std::sync::atomic::{AtomicU8, Ordering};
use std::task::{Context, Poll, Wake, Waker};
use std::time::Duration;

use parking_lot::Mutex;
use rama_core::graceful::{Cancelled, Scope};
use rama_core::telemetry::tracing;
use rama_utils::macros::generate_set_and_with;

use crate::error::{JsError, JsErrorKind};
use crate::runtime::{JsRuntime, JsRuntimeBuilder};
use crate::value::JsValue;

const WORKER_STACK_SIZE: usize = rama_utils::octets::mib(4);

// Only the dedicated worker waits here. The queue retains the waker
// when empty. An unpark between poll_recv and park leaves a token, and
// a stale token or spurious wake just causes another poll. Never run
// user code between a pending poll and parking.
struct WorkerWake(std::thread::Thread);

impl Wake for WorkerWake {
    fn wake(self: Arc<Self>) {
        self.wake_by_ref();
    }

    fn wake_by_ref(self: &Arc<Self>) {
        self.0.unpark();
    }
}

fn receive(
    inbox: &mut tokio::sync::mpsc::Receiver<Job>,
    wake: &Waker,
    mut stop: Option<&mut Cancelled>,
) -> Option<Job> {
    let mut cx = Context::from_waker(wake);
    loop {
        // Check shutdown first even under sustained load. Both the
        // scope and the channel wake this same dedicated thread.
        if let Some(stop) = stop.as_deref_mut()
            && std::pin::Pin::new(stop).poll(&mut cx).is_ready()
        {
            return None;
        }
        match inbox.poll_recv(&mut cx) {
            Poll::Ready(job) => return job,
            Poll::Pending => std::thread::park(),
        }
    }
}

type Job = Box<dyn FnOnce(&mut JsRuntime) + Send>;

struct JobCompletion<'a>(&'a JobState);

impl Drop for JobCompletion<'_> {
    fn drop(&mut self) {
        self.0.status.store(JOB_COMPLETED, Ordering::Release);
    }
}

struct JobState {
    status: AtomicU8,
}

impl JobState {
    fn queued() -> Self {
        Self {
            status: AtomicU8::new(JOB_QUEUED),
        }
    }

    fn execute(&self, run: impl FnOnce()) {
        if self
            .status
            .compare_exchange(JOB_QUEUED, JOB_RUNNING, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            // A caller whose timeout elapsed while this job was still queued
            // cancels it. In particular, no abandoned caller can leave a
            // delayed state mutation behind.
            debug_assert_eq!(self.status.load(Ordering::Acquire), JOB_CANCELLED);
            return;
        }

        let _completion = JobCompletion(self);
        run();
    }

    fn cancel_if_queued(&self) -> bool {
        self.status
            .compare_exchange(
                JOB_QUEUED,
                JOB_CANCELLED,
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .is_ok()
    }

    fn is_running(&self) -> bool {
        self.status.load(Ordering::Acquire) == JOB_RUNNING
    }
}

struct CancelQueuedJob<'a>(&'a JobState);

impl Drop for CancelQueuedJob<'_> {
    fn drop(&mut self) {
        // Jobs never transition back to queued. Avoid writing to the
        // worker's cache line on the usual completed reply path.
        if self.0.status.load(Ordering::Acquire) == JOB_QUEUED {
            self.0.cancel_if_queued();
        }
    }
}

const JOB_QUEUED: u8 = 0;
const JOB_RUNNING: u8 = 1;
const JOB_COMPLETED: u8 = 2;
const JOB_CANCELLED: u8 = 3;

/// A [`JsRuntime`] owned by a dedicated OS thread: the
/// compile-once, call-many execution model.
///
/// State (globals, function definitions, ...) persists for the lifetime
/// of the worker: execute a script once, then [`call`][Self::call] into
/// its functions per request. This is the model browsers and proxies use
/// for long-lived configuration scripts; spawn a fresh worker instead
/// when a script must not observe earlier executions.
///
/// The handle is cheap to clone; all handles share the same runtime and
/// jobs run strictly in order. The thread exits once the last handle is
/// dropped.
///
/// A job that exceeds the worker's [`timeout`][JsWorkerBuilder::with_timeout]
/// releases its caller with a [`JsErrorKind::Timeout`]. A job still waiting
/// in the queue is cancelled and never runs. A job already running cannot be
/// interrupted when it is inside an arbitrary Rust host callback; until that
/// exact job finishes the worker is [abandoned][Self::is_abandoned], and
/// later jobs fail fast with [`JsErrorKind::Setup`] instead of queueing behind
/// work that may never end. If it never returns, the worker is retired and
/// its thread remains occupied, so spawn a replacement. Without a timeout
/// configured, such a job blocks its caller and the queue indefinitely.
///
/// A panicking host function kills the worker: the pending and all later
/// jobs fail fast with a [`JsErrorKind::Setup`] error (fail-loud, rather
/// than continuing on a runtime in unknown state).
#[derive(Clone)]
pub struct JsWorker {
    inner: Arc<WorkerInner>,
}

struct WorkerInner {
    jobs: tokio::sync::mpsc::Sender<Job>,
    handoff: Option<Arc<tokio::sync::Semaphore>>,
    timeout: Option<Duration>,
    // The exact running job that exceeded its timeout. Tracking the job,
    // rather than a shared progress counter, makes timeout/completion races
    // and concurrent queued timeouts unambiguous.
    stuck: Mutex<Option<Arc<JobState>>>,
}

impl fmt::Debug for JsWorker {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("JsWorker")
            .field("timeout", &self.inner.timeout)
            .field("abandoned", &self.is_abandoned())
            .finish_non_exhaustive()
    }
}

/// Builder to configure and [`spawn`][Self::spawn] a [`JsWorker`].
pub struct JsWorkerBuilder {
    queue_capacity: usize,
    timeout: Option<Duration>,
    scope: Option<Scope>,
    thread_guard: Option<Arc<dyn Send + Sync + 'static>>,
}

impl Default for JsWorkerBuilder {
    fn default() -> Self {
        Self {
            queue_capacity: JsWorker::DEFAULT_QUEUE_CAPACITY,
            timeout: None,
            scope: None,
            thread_guard: None,
        }
    }
}

impl fmt::Debug for JsWorkerBuilder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("JsWorkerBuilder")
            .field("queue_capacity", &self.queue_capacity)
            .field("timeout", &self.timeout)
            .field("scope", &self.scope)
            .field("thread_guard", &self.thread_guard.is_some())
            .finish()
    }
}

impl JsWorkerBuilder {
    generate_set_and_with! {
        /// Capacity of the worker's job queue
        /// (defaults to [`JsWorker::DEFAULT_QUEUE_CAPACITY`]).
        ///
        /// The queue is bounded so a stalled worker exerts backpressure on
        /// its callers instead of accumulating jobs without limit: once
        /// full, callers wait (async) for a slot.
        pub fn queue_capacity(mut self, capacity: usize) -> Self {
            self.queue_capacity = capacity;
            self
        }
    }

    generate_set_and_with! {
        /// Fail jobs with [`JsErrorKind::Timeout`] when their result did
        /// not arrive within the given duration, queue time included
        /// (defaults to `None`: callers wait indefinitely).
        ///
        /// A queued timed-out job is cancelled before execution. A job that
        /// already entered the runtime keeps running, bounded by the
        /// runtime's [limits][JsRuntimeBuilder]. Give the runtime an
        /// [execution time limit][JsRuntimeBuilder::set_execution_time_limit]
        /// to bound the job itself (at the cost of the worker when it
        /// fires). Requires a tokio runtime with timers enabled.
        pub fn timeout(mut self, timeout: Option<Duration>) -> Self {
            self.timeout = timeout;
            self
        }
    }

    generate_set_and_with! {
        /// Run the worker in a [`Scope`] (see [`rama_core::graceful`]).
        ///
        /// Once the scope is cancelled, the worker finishes the jobs already
        /// accepted into its queue and exits; the scope's drain in turn waits
        /// for that, as the worker thread holds the scope until it exits.
        /// Spawning a scoped worker requires an ambient tokio runtime.
        pub fn scope(mut self, scope: Option<Scope>) -> Self {
            self.scope = scope;
            self
        }
    }

    generate_set_and_with! {
        /// Keep an opaque value alive for exactly the lifetime of the worker
        /// thread (defaults to `None`).
        ///
        /// The value moves into the thread before its runtime is built and is
        /// dropped when the thread exits, including after a panic. This lets a
        /// caller observe thread lifetime through a corresponding weak handle
        /// without coupling the worker to a particular accounting policy.
        pub fn thread_guard(
            mut self,
            guard: Option<Arc<dyn Send + Sync + 'static>>,
        ) -> Self {
            self.thread_guard = guard;
            self
        }
    }

    /// Spawn a worker thread owning a fresh [`JsRuntime`]
    /// built from the given builder.
    pub fn spawn(self, runtime: JsRuntimeBuilder) -> Result<JsWorker, JsError> {
        let capacity = self
            .queue_capacity
            .clamp(1, tokio::sync::Semaphore::MAX_PERMITS);
        let (jobs, inbox) = tokio::sync::mpsc::channel::<Job>(capacity);
        // A zero-capacity queue can only accept work when the worker
        // is ready to receive it. The single channel slot carries that job.
        let handoff = (self.queue_capacity == 0).then(|| Arc::new(tokio::sync::Semaphore::new(0)));
        let receiver_ready = handoff.clone();
        let (ready, built) = std::sync::mpsc::sync_channel(1);
        let ctrl = if let Some(scope) = &self.scope {
            let handle = tokio::runtime::Handle::try_current().map_err(|_e| {
                JsError::new(
                    JsErrorKind::Setup,
                    "a scoped js worker requires an ambient tokio runtime",
                )
            })?;
            Some((handle, scope.cancelled()))
        } else {
            None
        };
        let scope = self.scope;
        let thread_guard = self.thread_guard;
        std::thread::Builder::new()
            .name("rama-js-worker".to_owned())
            .stack_size(WORKER_STACK_SIZE)
            .spawn(move || {
                let _scope = scope;
                let _thread_guard = thread_guard;

                let mut runtime = match runtime.build() {
                    Ok(runtime) => {
                        let _sent = ready.send(Ok(()));
                        runtime
                    }
                    Err(err) => {
                        let _sent = ready.send(Err(err));
                        return;
                    }
                };
                // Locals drop in reverse order. Disconnect queued callers before
                // tearing down a poisoned runtime so they can retry immediately.
                let mut inbox = inbox;
                let mut ctrl = ctrl;
                let wake = Waker::from(Arc::new(WorkerWake(std::thread::current())));
                loop {
                    if let Some(slots) = &receiver_ready {
                        slots.add_permits(1);
                    }
                    let next = match &mut ctrl {
                        Some((handle, stop)) => {
                            // A scope can arm a Tokio deadline. Enter only
                            // while waiting so DNS and user callbacks always
                            // run outside the runtime context.
                            let _entered = handle.enter();
                            receive(&mut inbox, &wake, Some(stop))
                        }
                        None => receive(&mut inbox, &wake, None),
                    };
                    let Some(job) = next else { break };
                    job(&mut runtime);
                    if runtime.is_poisoned() {
                        return;
                    }
                }
                // Refuse new jobs before draining the accepted backlog.
                inbox.close();
                while let Ok(job) = inbox.try_recv() {
                    job(&mut runtime);
                    if runtime.is_poisoned() {
                        return;
                    }
                }
            })
            .map_err(|err| {
                JsError::new(
                    JsErrorKind::Setup,
                    format!("failed to spawn js worker thread: {err}"),
                )
            })?;

        built.recv().map_err(|_e| worker_gone())??;
        Ok(JsWorker {
            inner: Arc::new(WorkerInner {
                jobs,
                handoff,
                timeout: self.timeout,
                stuck: Mutex::new(None),
            }),
        })
    }
}

impl JsWorker {
    /// Default capacity of the worker's job queue.
    pub const DEFAULT_QUEUE_CAPACITY: usize = 128;

    /// Create a [`JsWorkerBuilder`] to configure a new worker.
    #[must_use]
    pub fn builder() -> JsWorkerBuilder {
        JsWorkerBuilder::default()
    }

    /// Spawn a worker thread owning a fresh [`JsRuntime`] built from
    /// the given builder, with the default worker configuration.
    pub fn spawn(builder: JsRuntimeBuilder) -> Result<Self, JsError> {
        JsWorkerBuilder::default().spawn(builder)
    }

    /// Whether the worker is stuck on a job that overran its timeout.
    ///
    /// Abandoned workers refuse further jobs. The state clears by itself if
    /// the overrunning job does eventually finish; a job that never returns
    /// retires the worker for good, so spawn a replacement.
    #[must_use]
    pub fn is_abandoned(&self) -> bool {
        let mut stuck = self.inner.stuck.lock();
        if stuck.as_ref().is_some_and(|job| job.is_running()) {
            true
        } else {
            *stuck = None;
            false
        }
    }

    /// Execute the given closure with exclusive access
    /// to the worker's runtime.
    ///
    /// Dropping this future cancels the job while it is still queued. Once the
    /// job is running it is allowed to finish, since arbitrary Rust host code
    /// cannot be interrupted safely.
    pub async fn run<T, F>(&self, f: F) -> Result<T, JsError>
    where
        F: FnOnce(&mut JsRuntime) -> Result<T, JsError> + Send + 'static,
        T: Send + 'static,
    {
        let (reply, output) = tokio::sync::oneshot::channel();
        let Some(limit) = self.inner.timeout else {
            // With no timeout there is no abandonment to track. Claim
            // the job at the receiver liveness check. A caller dropped
            // before this point has closed the channel, so skip its work.
            self.submit(Box::new(move |runtime| {
                if !reply.is_closed() {
                    let _sent = reply.send(f(runtime));
                }
            }))
            .await?;
            return output.await.map_err(|_e| worker_gone())?;
        };
        if self.is_abandoned() {
            return Err(abandoned());
        }

        // A timeout must distinguish queued, running and completed jobs
        // even after the response channel closes.
        let state = Arc::new(JobState::queued());
        let _cancel_queued = CancelQueuedJob(&state);
        let wait = async {
            let job = state.clone();
            self.submit(Box::new(move |runtime| {
                job.execute(|| {
                    let _sent = reply.send(f(runtime));
                });
            }))
            .await?;
            output.await.map_err(|_e| worker_gone())?
        };
        match tokio::time::timeout(limit, wait).await {
            Ok(result) => result,
            Err(_elapsed) => {
                let message = if state.cancel_if_queued() {
                    tracing::warn!(
                        "js worker job exceeded its {limit:?} timeout before it began: \
                             cancelling the queued job"
                    );
                    "js worker job timed out before it began and was cancelled"
                } else if state.is_running() {
                    let mut stuck = self.inner.stuck.lock();
                    if state.is_running() {
                        *stuck = Some(state.clone());
                    }
                    tracing::warn!(
                        "js worker job exceeded its {limit:?} timeout while running: abandoning \
                             the worker until that job completes, its host callback cannot be interrupted"
                    );
                    "js worker job timed out; the worker is abandoned until that job completes"
                } else {
                    // Completion and the tokio timeout may become ready in
                    // the same poll. The timeout still wins this call, but
                    // a completed job must not retire the worker.
                    "js worker job timed out as it completed"
                };
                Err(JsError::new(JsErrorKind::Timeout, message))
            }
        }
    }

    async fn submit(&self, job: Job) -> Result<(), JsError> {
        let jobs = &self.inner.jobs;
        if let Some(slots) = &self.inner.handoff {
            tokio::select! {
                slot = slots.acquire() => slot.map_err(|_closed| worker_gone())?.forget(),
                () = jobs.closed() => return Err(worker_gone()),
            }
        }
        // Keep the uncontended path synchronous. This also makes
        // claiming a rendezvous slot and submitting its job atomic
        // with respect to cancellation of this future.
        match jobs.try_send(job) {
            Ok(()) => {}
            Err(tokio::sync::mpsc::error::TrySendError::Full(job)) => {
                jobs.send(job).await.map_err(|_closed| worker_gone())?
            }
            Err(tokio::sync::mpsc::error::TrySendError::Closed(_)) => return Err(worker_gone()),
        }
        Ok(())
    }

    /// Evaluate a script on the worker's runtime,
    /// returning the value of its final expression.
    pub async fn eval<S>(&self, src: S) -> Result<JsValue, JsError>
    where
        S: AsRef<str> + Send + 'static,
    {
        self.run(move |runtime| runtime.eval(src)).await
    }

    /// Execute a script on the worker's runtime,
    /// discarding its final expression value.
    pub async fn exec<S>(&self, src: S) -> Result<(), JsError>
    where
        S: AsRef<str> + Send + 'static,
    {
        self.run(move |runtime| runtime.exec(src)).await
    }

    /// Call a global function (defined by a previously executed
    /// script, or registered as a host function) with the given arguments.
    pub async fn call<N, I, V>(&self, name: N, args: I) -> Result<JsValue, JsError>
    where
        N: AsRef<str> + Send + 'static,
        I: IntoIterator<Item = V>,
        V: Into<JsValue>,
    {
        let args: Vec<JsValue> = args.into_iter().map(Into::into).collect();
        self.run(move |runtime| runtime.call(name, args)).await
    }
}

fn worker_gone() -> JsError {
    JsError::new(JsErrorKind::Setup, "js worker is gone")
}

fn abandoned() -> JsError {
    JsError::new(
        JsErrorKind::Setup,
        "js worker is stuck on a job that exceeded its timeout",
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::sync::{atomic::AtomicUsize, mpsc};
    use tokio::{sync::oneshot, time::timeout};

    #[tokio::test]
    async fn poisoned_worker_closes_queue_before_runtime_teardown() {
        struct Teardown {
            started: Option<oneshot::Sender<()>>,
            release: Mutex<mpsc::Receiver<()>>,
        }

        impl Drop for Teardown {
            fn drop(&mut self) {
                let _sent = self.started.take().unwrap().send(());
                let _released = self.release.lock().recv_timeout(Duration::from_secs(10));
            }
        }

        let (started, wait) = oneshot::channel();
        let (release, rx) = mpsc::channel();
        let teardown = Teardown {
            started: Some(started),
            release: Mutex::new(rx),
        };
        let worker = JsWorker::spawn(
            JsRuntime::builder()
                .without_loop_iteration_limit()
                .with_execution_time_limit(Duration::from_millis(50))
                .with_fn("keep_alive", move || {
                    let _guard = &teardown;
                    true
                }),
        )
        .unwrap();

        let error = worker.eval("while (true) {}").await.unwrap_err();
        assert_eq!(error.kind(), JsErrorKind::LimitExceeded);
        timeout(Duration::from_secs(10), wait)
            .await
            .unwrap()
            .unwrap();
        let closed = worker.inner.jobs.is_closed();
        release.send(()).unwrap();
        assert!(closed);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn dropping_a_queued_run_future_cancels_its_job() {
        for timeout in [None, Some(Duration::from_secs(30))] {
            check_queued_cancellation(timeout).await;
        }
    }

    async fn check_queued_cancellation(timeout: Option<Duration>) {
        let worker = JsWorker::builder()
            .maybe_with_timeout(timeout)
            .with_queue_capacity(1)
            .spawn(crate::JsRuntime::builder())
            .unwrap();
        let (started_tx, started_rx) = oneshot::channel();
        let (release_tx, release_rx) = mpsc::channel();

        let blocking_worker = worker.clone();
        let blocking = tokio::spawn(async move {
            blocking_worker
                .run(move |_runtime| {
                    let _sent = started_tx.send(());
                    release_rx.recv().map_err(|_error| {
                        JsError::new(JsErrorKind::Setup, "test release sender was dropped")
                    })
                })
                .await
        });
        started_rx.await.unwrap();

        let ran = Arc::new(AtomicUsize::new(0));
        let queued_worker = worker.clone();
        let queued_ran = ran.clone();
        let queued = tokio::spawn(async move {
            queued_worker
                .run(move |_runtime| {
                    queued_ran.fetch_add(1, Ordering::Relaxed);
                    Ok(())
                })
                .await
        });
        tokio::time::timeout(Duration::from_secs(30), async {
            while worker.inner.jobs.capacity() != 0 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();

        queued.abort();
        assert!(queued.await.unwrap_err().is_cancelled());
        release_tx.send(()).unwrap();
        blocking.await.unwrap().unwrap();
        worker.run(|_runtime| Ok(())).await.unwrap();

        assert_eq!(ran.load(Ordering::Relaxed), 0);
    }
}
