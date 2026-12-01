//! Bucket-rotating keylog sink.
//!
//! Configurable rotation period (in hours or minutes) and optional
//! retention. Each line is written into a file named
//! `<prefix>.<bucket-suffix>` where the suffix encodes the start of
//! the bucket the line belongs to. Hour-grained periods produce
//! `YYYY-MM-DD-HH`; minute-grained periods produce `YYYY-MM-DD-HH-MM`.
//!
//! Rotation only happens on bucket transitions, between lines —
//! every `write_all` ends on a clean line boundary by construction.
//! If `retention` is set, the writer also deletes sibling files whose
//! parsed bucket is older than `now - retention` on each rotation.
//! The actively-open file is never swept.

use std::{
    fmt,
    fs::File,
    io::Write,
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    thread::{self, JoinHandle},
    time::Duration,
};

use flume::{RecvTimeoutError, TrySendError};
use jiff::{Timestamp, tz::TimeZone};
use parking_lot::{Condvar, Mutex};
use rama_core::error::{BoxError, BoxErrorExt as _, ErrorContext};
use rama_core::telemetry::tracing;
use rama_utils::fs::{CreatedFilePermissions, OpenOptions};

use super::sink::KeyLogSink;

/// Default filename prefix.
pub const DEFAULT_PREFIX: &str = "sslkeylog";

/// Bound on the writer queue. Keylog is debug plumbing — if the disk
/// can't keep up we drop lines (a few sessions won't decrypt) rather
/// than let an unbounded queue grow RAM without limit. ~16k lines at
/// ~150 B each caps the backlog around a few MB.
const WRITE_QUEUE_CAPACITY: usize = 16 * 1024;

// Long enough that per-connection use never restarts the writer.
const DEFAULT_IDLE_GRACE: Duration = Duration::from_secs(5);

/// Bucket size for [`RotatingFileKeyLogSink`].
///
/// Constructors reject zero — there's no meaningful "rotate every
/// 0 minutes" config and a zero bucket size would diverge.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RotationPeriod {
    /// One bucket spans this many UTC minutes. Filenames embed
    /// minutes (`YYYY-MM-DD-HH-MM`).
    Minutes(u32),
    /// One bucket spans this many UTC hours. Filenames embed only
    /// the hour (`YYYY-MM-DD-HH`).
    Hours(u32),
}

impl RotationPeriod {
    /// One-hour rotation.
    pub const HOURLY: Self = Self::Hours(1);
    /// One-minute rotation.
    pub const MINUTELY: Self = Self::Minutes(1);

    fn validate(self) -> Result<Self, BoxError> {
        let n = match self {
            Self::Minutes(n) | Self::Hours(n) => n,
        };
        if n == 0 {
            return Err(BoxError::from_static_str("RotationPeriod must be non-zero"));
        }
        Ok(self)
    }

    fn bucket_size_seconds(self) -> i64 {
        match self {
            Self::Minutes(n) => i64::from(n) * 60,
            Self::Hours(n) => i64::from(n) * 3600,
        }
    }

    fn strftime_pattern(self) -> &'static str {
        match self {
            Self::Minutes(_) => "%Y-%m-%d-%H-%M",
            Self::Hours(_) => "%Y-%m-%d-%H",
        }
    }

    fn bucket_from_timestamp(self, ts: Timestamp) -> i64 {
        ts.as_second().div_euclid(self.bucket_size_seconds())
    }

    fn current_bucket(self) -> i64 {
        self.bucket_from_timestamp(Timestamp::now())
    }

    fn bucket_to_suffix(self, bucket: i64) -> String {
        // For any realistic wall-clock value `from_second` is safe
        // (jiff covers years -9999..=9999). If the math ever blows
        // past that range we still need *some* distinct filename;
        // fall back to the raw bucket integer so the writer keeps
        // making progress rather than panicking.
        match Timestamp::from_second(bucket * self.bucket_size_seconds()) {
            Ok(ts) => ts
                .to_zoned_datetime(TimeZone::UTC)
                .strftime(self.strftime_pattern())
                .to_string(),
            Err(_) => format!("bucket-{bucket}"),
        }
    }

    fn parse_bucket_suffix(self, suffix: &str) -> Option<i64> {
        let parsed = jiff::fmt::strtime::parse(self.strftime_pattern(), suffix).ok()?;
        let civil = parsed.to_datetime().ok()?;
        let ts = civil.to_zoned_datetime(TimeZone::UTC).ok()?.timestamp();
        Some(self.bucket_from_timestamp(ts))
    }
}

/// Sink that rotates between bucket-named files.
///
/// Disk I/O happens on a single background writer thread, so callers
/// never block. Rotation is performed by the writer between lines.
/// The writer starts on first use and exits after an idle grace without
/// users or lines; a line arriving while idle is queued and restarts it.
/// Clones share the queue, the writer and the use count.
#[derive(Clone)]
pub struct RotatingFileKeyLogSink {
    tx: flume::Sender<Msg>,
    core: Arc<Core>,
}

enum Msg {
    Line(Box<str>),
    /// Runs the idle check a grace expiry runs, answering whether the writer parked.
    #[cfg(test)]
    IdleCheck(flume::Sender<bool>),
}

/// State shared by every clone and by the writer thread.
struct Core {
    rx: flume::Receiver<Msg>,
    writer: Mutex<WriterState>,
    parked: Condvar,
    /// Lines dropped because the bounded queue was full (disk too slow).
    dropped: AtomicU64,
    idle_grace_ms: AtomicU64,
    dir: PathBuf,
    prefix: Box<str>,
    period: RotationPeriod,
    retention_buckets: Option<i64>,
}

#[derive(Default)]
struct WriterState {
    users: usize,
    /// Bumped by every acquire and release, so a writer parks only after a full grace without either.
    activity: u64,
    running: bool,
    starts: u64,
    exits: u64,
    handle: Option<JoinHandle<()>>,
}

impl RotatingFileKeyLogSink {
    /// Open with [`DEFAULT_PREFIX`] and no retention sweep.
    pub fn try_open(dir: impl Into<PathBuf>, period: RotationPeriod) -> Result<Self, BoxError> {
        Self::try_open_with(dir, DEFAULT_PREFIX, period, None)
    }

    /// Full constructor.
    ///
    /// `retention = None` keeps rotated files forever. `Some(d)`
    /// sweeps any sibling file whose bucket is older than `now - d`
    /// on every rotation. Sweep granularity is one bucket — retention
    /// is rounded down to whole buckets before comparing.
    pub fn try_open_with(
        dir: impl Into<PathBuf>,
        prefix: &str,
        period: RotationPeriod,
        retention: Option<Duration>,
    ) -> Result<Self, BoxError> {
        let period = period.validate()?;
        let dir: PathBuf = dir.into();
        std::fs::create_dir_all(&dir)
            .context("create dir for rotating keylog")
            .with_context_debug_field("dir", || dir.clone())?;
        rama_utils::fs::safe_path_in_sync(&dir, format!("{prefix}.probe"))
            .context("validate rotating keylog prefix")
            .with_context_debug_field("dir", || dir.clone())
            .context_str_field("prefix", prefix)?;

        let retention_buckets = retention.map(|d| {
            let secs = i64::try_from(d.as_secs()).unwrap_or(i64::MAX);
            secs.div_euclid(period.bucket_size_seconds()).max(1)
        });
        Ok(Self::with_capacity(
            dir,
            prefix,
            period,
            retention_buckets,
            WRITE_QUEUE_CAPACITY,
        ))
    }

    fn with_capacity(
        dir: PathBuf,
        prefix: &str,
        period: RotationPeriod,
        retention_buckets: Option<i64>,
        capacity: usize,
    ) -> Self {
        let (tx, rx) = flume::bounded::<Msg>(capacity);
        Self {
            tx,
            core: Arc::new(Core {
                rx,
                writer: Mutex::new(WriterState::default()),
                parked: Condvar::new(),
                dropped: AtomicU64::new(0),
                idle_grace_ms: AtomicU64::new(duration_to_millis(DEFAULT_IDLE_GRACE)),
                dir,
                prefix: prefix.into(),
                period,
                retention_buckets,
            }),
        }
    }

    /// How long the writer thread lingers without users or lines before
    /// draining and exiting; an acquire or a line restarts it. Defaults to
    /// five seconds; shared by clones.
    #[must_use]
    pub fn with_idle_grace(self, grace: Duration) -> Self {
        self.set_idle_grace(grace);
        self
    }

    /// How long the writer thread lingers without users or lines before
    /// draining and exiting; an acquire or a line restarts it. Defaults to
    /// five seconds; shared by clones.
    pub fn set_idle_grace(&self, grace: Duration) -> &Self {
        self.core
            .idle_grace_ms
            .store(duration_to_millis(grace), Ordering::Relaxed);
        self
    }

    /// Directory the sink writes into.
    #[must_use]
    pub fn dir(&self) -> &Path {
        &self.core.dir
    }

    /// Filename prefix.
    #[must_use]
    pub fn prefix(&self) -> &str {
        &self.core.prefix
    }

    /// Rotation period.
    #[must_use]
    pub fn period(&self) -> RotationPeriod {
        self.core.period
    }

    /// Cumulative number of lines dropped because the writer queue was
    /// full (disk too slow to keep up).
    #[must_use]
    pub fn dropped(&self) -> u64 {
        self.core.dropped.load(Ordering::Relaxed)
    }

    /// Whether the background writer thread is running; it stops once the
    /// sink has had no users or lines for the idle grace.
    #[must_use]
    pub fn writer_active(&self) -> bool {
        self.core.writer.lock().running
    }
}

impl fmt::Debug for RotatingFileKeyLogSink {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RotatingFileKeyLogSink")
            .field("dir", &self.core.dir)
            .field("prefix", &self.core.prefix)
            .field("period", &self.core.period)
            .field("dropped", &self.dropped())
            .finish_non_exhaustive()
    }
}

impl KeyLogSink for RotatingFileKeyLogSink {
    fn write_line(&self, line: &str) {
        // Non-blocking: this runs on the TLS handshake callback, which
        // must never block on disk I/O. If the bounded queue is full we
        // drop the line and count it (rate-limited warn) — a full queue
        // means the disk can't keep up, and dropping is preferable to
        // unbounded RAM growth or stalling the handshake.
        match self.tx.try_send(Msg::Line(line.into())) {
            Ok(()) => {}
            Err(TrySendError::Full(_)) => {
                let n = self.core.dropped.fetch_add(1, Ordering::Relaxed) + 1;
                if n.is_power_of_two() {
                    tracing::warn!(
                        dropped_total = n,
                        "RotatingFileKeyLogSink: write queue full; dropping keylog line(s) (disk too slow?)",
                    );
                }
            }
            Err(TrySendError::Disconnected(_)) => {
                tracing::error!(
                    "RotatingFileKeyLogSink[tx]: writer queue gone; dropping keylog line",
                );
                return;
            }
        }
        // Checked under the lock the writer parks under, so a queued line always has a writer.
        Core::ensure_writer(&self.core, &mut self.core.writer.lock());
    }

    fn acquire(&self) {
        let mut state = self.core.writer.lock();
        state.users = state.users.saturating_add(1);
        state.activity = state.activity.wrapping_add(1);
        Core::ensure_writer(&self.core, &mut state);
    }

    fn release(&self) {
        let mut state = self.core.writer.lock();
        state.users = state.users.saturating_sub(1);
        state.activity = state.activity.wrapping_add(1);
    }
}

impl Core {
    fn ensure_writer(core: &Arc<Self>, state: &mut WriterState) {
        if state.running {
            return;
        }
        let writer = Arc::clone(core);
        let seen = state.activity;
        match thread::Builder::new()
            .name("rama-tls-keylog".to_owned())
            .spawn(move || writer.run(seen))
        {
            Ok(handle) => {
                state.running = true;
                state.starts += 1;
                state.handle = Some(handle);
            }
            Err(err) => {
                // Queued lines stay queued for the next acquire or line.
                tracing::error!(
                    error = %err,
                    "RotatingFileKeyLogSink: spawn writer thread failed",
                );
            }
        }
    }

    fn idle_grace(&self) -> Duration {
        Duration::from_millis(self.idle_grace_ms.load(Ordering::Relaxed).max(1))
    }

    /// `seen` is the activity at spawn, so use racing the start counts as fresh.
    fn run(&self, mut seen: u64) {
        tracing::trace!(
            dir = ?self.dir,
            prefix = %self.prefix,
            period = ?self.period,
            retention_buckets = ?self.retention_buckets,
            "RotatingFileKeyLogSink[rx]: writer thread up",
        );
        let mut current: Option<(i64, File, PathBuf)> = None;
        loop {
            match self.rx.recv_timeout(self.idle_grace()) {
                Ok(Msg::Line(line)) => self.write_bucketed(&mut current, &line),
                #[cfg(test)]
                Ok(Msg::IdleCheck(reply)) => {
                    let parked = self.park_if_idle(&mut seen);
                    let _answered = reply.send(parked);
                    if parked {
                        return;
                    }
                }
                Err(RecvTimeoutError::Timeout) => {
                    if self.park_if_idle(&mut seen) {
                        return;
                    }
                }
                Err(RecvTimeoutError::Disconnected) => {
                    // Every sink handle is gone and the queue is drained.
                    let mut state = self.writer.lock();
                    state.running = false;
                    state.exits += 1;
                    self.parked.notify_all();
                    return;
                }
            }
        }
    }

    /// Park when nothing used or fed the sink since the previous check.
    fn park_if_idle(&self, seen: &mut u64) -> bool {
        let mut state = self.writer.lock();
        if state.users == 0 && state.activity == *seen && self.rx.is_empty() {
            state.running = false;
            state.exits += 1;
            self.parked.notify_all();
            tracing::trace!(dir = ?self.dir, "RotatingFileKeyLogSink[rx]: writer parked");
            return true;
        }
        *seen = state.activity;
        false
    }

    fn write_bucketed(&self, current: &mut Option<(i64, File, PathBuf)>, line: &str) {
        let (dir, prefix, period) = (self.dir.as_path(), &*self.prefix, self.period);
        let bucket = period.current_bucket();
        let need_rotate = current.as_ref().is_none_or(|(b, _, _)| *b != bucket);

        if need_rotate {
            // Drop previous file before opening the new one so any
            // OS-level buffered bytes flush via `File`'s Drop impl.
            *current = None;
            let new_path = match make_path(dir, prefix, period, bucket) {
                Ok(path) => path,
                Err(err) => {
                    tracing::error!(
                        ?dir,
                        %prefix,
                        error = %err,
                        "RotatingFileKeyLogSink[rx]: unsafe bucket path; dropping line",
                    );
                    return;
                }
            };
            match OpenOptions::new()
                .append(true)
                .create(true)
                .created_file_permissions(CreatedFilePermissions::OwnerReadWrite)
                .open_sync(&new_path)
            {
                Ok(file) => {
                    if let Some(retain) = self.retention_buckets {
                        let oldest_kept = bucket - retain + 1;
                        sweep_older_than(dir, prefix, period, oldest_kept, &new_path);
                    }
                    *current = Some((bucket, file, new_path));
                }
                Err(err) => {
                    tracing::error!(
                        path = ?new_path,
                        error = %err,
                        "RotatingFileKeyLogSink[rx]: open new bucket failed; dropping line",
                    );
                    return;
                }
            }
        }

        if let Some((_, file, path)) = current.as_mut()
            && let Err(err) = file.write_all(line.as_bytes())
        {
            tracing::error!(
                path = ?path,
                error = %err,
                "RotatingFileKeyLogSink[rx]: write_all failed: {err:?}",
            );
        }
    }
}

fn duration_to_millis(duration: Duration) -> u64 {
    u64::try_from(duration.as_millis()).unwrap_or(u64::MAX)
}

fn make_path(
    dir: &Path,
    prefix: &str,
    period: RotationPeriod,
    bucket: i64,
) -> std::io::Result<PathBuf> {
    rama_utils::fs::safe_path_in_sync(dir, format!("{prefix}.{}", period.bucket_to_suffix(bucket)))
}

fn sweep_older_than(
    dir: &Path,
    prefix: &str,
    period: RotationPeriod,
    oldest_kept_bucket: i64,
    active_path: &Path,
) {
    let entries = match std::fs::read_dir(dir) {
        Ok(e) => e,
        Err(err) => {
            tracing::debug!(?dir, %err, "RotatingFileKeyLogSink: sweep read_dir failed");
            return;
        }
    };
    let needle = format!("{prefix}.");
    for entry in entries.flatten() {
        let path = entry.path();
        if path == active_path {
            continue;
        }
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        let Some(suffix) = name.strip_prefix(&needle) else {
            continue;
        };
        let Some(bucket) = period.parse_bucket_suffix(suffix) else {
            continue;
        };
        if bucket < oldest_kept_bucket
            && let Err(err) = std::fs::remove_file(&path)
        {
            tracing::debug!(?path, %err, "RotatingFileKeyLogSink: sweep remove failed");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(unix)]
    use std::os::unix::fs::PermissionsExt as _;
    use std::time::Instant;

    // Grace expiry is driven by `idle_check` in these tests, never by the clock.
    const NEVER: Duration = Duration::from_secs(24 * 3600);

    impl RotatingFileKeyLogSink {
        /// Run one grace-expiry idle check on the writer; true when it parked.
        fn idle_check(&self) -> bool {
            if !self.writer_active() {
                return true;
            }
            let (reply, answer) = flume::bounded(1);
            self.tx.send(Msg::IdleCheck(reply)).expect("queue open");
            answer
                .recv_timeout(Duration::from_secs(5))
                .expect("writer answers its idle check")
        }

        fn writer_counts(&self) -> (u64, u64) {
            let state = self.core.writer.lock();
            (state.starts, state.exits)
        }

        fn users(&self) -> usize {
            self.core.writer.lock().users
        }

        /// Join the most recently started writer thread.
        fn join_writer(&self) {
            let handle = self.core.writer.lock().handle.take();
            handle
                .expect("a writer was started")
                .join()
                .expect("writer did not panic");
        }

        /// Wait on the park signal itself, not on elapsed time.
        fn wait_parked(&self, timeout: Duration) -> bool {
            let deadline = Instant::now() + timeout;
            let mut state = self.core.writer.lock();
            while state.running {
                if self
                    .core
                    .parked
                    .wait_until(&mut state, deadline)
                    .timed_out()
                {
                    return !state.running;
                }
            }
            true
        }
    }

    fn open(dir: &Path, grace: Duration) -> RotatingFileKeyLogSink {
        RotatingFileKeyLogSink::try_open(dir, RotationPeriod::HOURLY)
            .expect("open")
            .with_idle_grace(grace)
    }

    fn active_file(dir: &Path) -> PathBuf {
        let period = RotationPeriod::HOURLY;
        make_path(dir, DEFAULT_PREFIX, period, period.current_bucket()).expect("valid path")
    }

    fn wait_for_content(path: &Path, expected: &str) {
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            let content = std::fs::read_to_string(path).unwrap_or_default();
            if content == expected {
                return;
            }
            assert!(
                Instant::now() < deadline,
                "expected {expected:?}, file holds {content:?}",
            );
            std::thread::sleep(Duration::from_millis(2));
        }
    }

    #[test]
    fn opening_starts_no_writer() {
        let dir = rama_utils::fs::tempdir().expect("tempdir");
        let sink = open(dir.path(), NEVER);
        assert!(!sink.writer_active());
        assert_eq!(sink.writer_counts(), (0, 0));
    }

    #[test]
    fn lines_written_while_in_use_reach_the_file() {
        let dir = rama_utils::fs::tempdir().expect("tempdir");
        let sink = open(dir.path(), NEVER);
        sink.acquire();
        assert!(sink.writer_active());
        sink.write_line("A\n");
        sink.write_line("B\n");
        wait_for_content(&active_file(dir.path()), "A\nB\n");
        assert!(!sink.idle_check(), "a user keeps the writer");
        sink.release();
    }

    #[test]
    fn last_release_parks_the_writer_and_its_thread_exits() {
        let dir = rama_utils::fs::tempdir().expect("tempdir");
        let sink = open(dir.path(), NEVER);
        sink.acquire();
        sink.acquire();
        sink.write_line("A\n");
        sink.release();
        assert!(!sink.idle_check(), "one user remains");
        assert!(!sink.idle_check(), "one user remains");
        sink.release();
        // The first check sees the release as fresh activity, the second a full idle grace.
        assert!(!sink.idle_check());
        assert!(sink.idle_check());
        sink.join_writer();
        assert!(!sink.writer_active());
        assert_eq!(sink.writer_counts(), (1, 1));
        wait_for_content(&active_file(dir.path()), "A\n");
    }

    #[test]
    fn writer_exits_on_its_own_after_the_idle_grace() {
        let dir = rama_utils::fs::tempdir().expect("tempdir");
        let sink = open(dir.path(), Duration::from_millis(2));
        sink.acquire();
        sink.write_line("A\n");
        sink.release();
        assert!(sink.wait_parked(Duration::from_secs(5)));
        sink.join_writer();
        assert_eq!(sink.writer_counts(), (1, 1));
        wait_for_content(&active_file(dir.path()), "A\n");
    }

    #[test]
    fn acquire_after_park_resumes_and_keeps_line_order() {
        let dir = rama_utils::fs::tempdir().expect("tempdir");
        let sink = open(dir.path(), NEVER);
        sink.acquire();
        sink.write_line("A\n");
        sink.write_line("B\n");
        sink.release();
        while !sink.idle_check() {}
        sink.join_writer();

        sink.acquire();
        assert!(sink.writer_active());
        sink.write_line("C\n");
        sink.write_line("D\n");
        wait_for_content(&active_file(dir.path()), "A\nB\nC\nD\n");
        assert_eq!(sink.writer_counts(), (2, 1));
        sink.release();
    }

    #[test]
    fn line_while_idle_restarts_the_writer_and_is_written() {
        let dir = rama_utils::fs::tempdir().expect("tempdir");
        let sink = open(dir.path(), NEVER);
        sink.acquire();
        sink.release();
        while !sink.idle_check() {}
        sink.join_writer();

        sink.write_line("LATE\n");
        assert!(sink.writer_active());
        wait_for_content(&active_file(dir.path()), "LATE\n");
        assert!(sink.idle_check(), "a line alone does not make a user");
        assert_eq!(sink.writer_counts(), (2, 2));
    }

    #[test]
    fn tight_per_connection_loop_within_the_grace_keeps_one_writer() {
        let dir = rama_utils::fs::tempdir().expect("tempdir");
        let sink = open(dir.path(), NEVER);
        for _ in 0..200 {
            sink.acquire();
            sink.write_line("L\n");
            sink.release();
            assert!(
                !sink.idle_check(),
                "use within the last grace keeps the writer"
            );
        }
        assert_eq!(sink.writer_counts(), (1, 0));
        assert!(sink.idle_check());
        assert_eq!(sink.writer_counts(), (1, 1));
        wait_for_content(&active_file(dir.path()), &"L\n".repeat(200));
    }

    #[test]
    fn repeated_cycles_join_every_writer_they_start() {
        let dir = rama_utils::fs::tempdir().expect("tempdir");
        let sink = open(dir.path(), NEVER);
        for cycle in 1..=20 {
            sink.acquire();
            sink.write_line("L\n");
            sink.release();
            while !sink.idle_check() {}
            sink.join_writer();
            assert_eq!(sink.writer_counts(), (cycle, cycle));
        }
        wait_for_content(&active_file(dir.path()), &"L\n".repeat(20));
    }

    #[test]
    fn use_count_stays_balanced_across_threads_and_clones() {
        let dir = rama_utils::fs::tempdir().expect("tempdir");
        let sink = open(dir.path(), NEVER);
        std::thread::scope(|scope| {
            for _ in 0..8 {
                let clone = sink.clone();
                scope.spawn(move || {
                    for _ in 0..250 {
                        clone.acquire();
                        clone.release();
                    }
                });
            }
        });
        assert_eq!(sink.users(), 0);
        assert_eq!(sink.writer_counts(), (1, 0), "no double writer");
        assert!(!sink.idle_check());
        assert!(sink.idle_check());
    }

    #[test]
    fn lines_racing_the_last_release_are_never_lost() {
        let dir = rama_utils::fs::tempdir().expect("tempdir");
        // A grace short enough that parks race the writes below.
        let sink = open(dir.path(), Duration::from_millis(1));
        const THREADS: usize = 8;
        const LINES: usize = 200;
        std::thread::scope(|scope| {
            for t in 0..THREADS {
                let clone = sink.clone();
                scope.spawn(move || {
                    for i in 0..LINES {
                        let line = format!("T{t} L{i}\n");
                        if i % 3 == 0 {
                            // No user at all: the line itself must find a writer.
                            clone.write_line(&line);
                        } else {
                            clone.acquire();
                            clone.release();
                            clone.write_line(&line);
                        }
                        if i % 50 == 0 {
                            std::thread::sleep(Duration::from_millis(2));
                        }
                    }
                });
            }
        });
        assert_eq!(sink.dropped(), 0);
        let path = active_file(dir.path());
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            let content = std::fs::read_to_string(&path).unwrap_or_default();
            if content.lines().count() == THREADS * LINES {
                for t in 0..THREADS {
                    let prefix = format!("T{t} ");
                    let order: Vec<usize> = content
                        .lines()
                        .filter_map(|line| line.strip_prefix(&prefix))
                        .map(|rest| rest[1..].parse().expect("line index"))
                        .collect();
                    assert_eq!(order, (0..LINES).collect::<Vec<_>>(), "thread {t} order");
                }
                break;
            }
            assert!(
                Instant::now() < deadline,
                "lines lost: {}",
                content.lines().count()
            );
            std::thread::sleep(Duration::from_millis(2));
        }
        assert!(sink.wait_parked(Duration::from_secs(5)));
        let (starts, exits) = sink.writer_counts();
        assert_eq!(starts, exits, "every started writer exited");
    }

    #[test]
    fn dropping_every_handle_drains_and_ends_the_writer() {
        let dir = rama_utils::fs::tempdir().expect("tempdir");
        let sink = open(dir.path(), NEVER);
        sink.acquire();
        sink.write_line("A\n");
        let handle = sink.core.writer.lock().handle.take().expect("writer");
        // Unbalanced on purpose: a user still exists, yet dropping the sink ends the writer.
        drop(sink);
        handle.join().expect("writer did not panic");
        wait_for_content(&active_file(dir.path()), "A\n");
    }

    #[test]
    fn period_zero_is_rejected() {
        RotationPeriod::Hours(0).validate().unwrap_err();
        RotationPeriod::Minutes(0).validate().unwrap_err();
        RotationPeriod::Hours(1).validate().unwrap();
        RotationPeriod::Minutes(15).validate().unwrap();
    }

    #[test]
    fn hourly_bucket_round_trip() {
        // 2026-05-19T12:07:00Z → bucket = epoch / 3600 → 488 664.
        let ts = Timestamp::from_second(1_779_192_420).unwrap();
        let p = RotationPeriod::HOURLY;
        let bucket = p.bucket_from_timestamp(ts);
        let suffix = p.bucket_to_suffix(bucket);
        assert_eq!(suffix, "2026-05-19-12");
        assert_eq!(p.parse_bucket_suffix(&suffix).unwrap(), bucket);
    }

    #[test]
    fn minutely_bucket_round_trip_carries_minute() {
        // 2026-05-19T12:07:00Z; with 5-minute bucket, start = 12:05.
        let ts = Timestamp::from_second(1_779_192_420).unwrap();
        let p = RotationPeriod::Minutes(5);
        let bucket = p.bucket_from_timestamp(ts);
        let suffix = p.bucket_to_suffix(bucket);
        assert_eq!(suffix, "2026-05-19-12-05");
        assert_eq!(p.parse_bucket_suffix(&suffix).unwrap(), bucket);
    }

    #[test]
    fn parse_bucket_suffix_rejects_garbage() {
        let p = RotationPeriod::HOURLY;
        assert!(p.parse_bucket_suffix("not-a-date").is_none());
        assert!(p.parse_bucket_suffix("2026-13-99-25").is_none());
        assert!(p.parse_bucket_suffix("").is_none());
        // Wrong granularity: a minute-shaped suffix won't parse as hour.
        assert!(p.parse_bucket_suffix("2026-05-19-12-05").is_none());
    }

    #[test]
    fn bounded_queue_drops_when_full_without_blocking() {
        // A stalled writer: marked running, so no thread drains the 2-slot queue.
        let sink = RotatingFileKeyLogSink::with_capacity(
            PathBuf::from("/nonexistent"),
            DEFAULT_PREFIX,
            RotationPeriod::HOURLY,
            None,
            2,
        );
        sink.core.writer.lock().running = true;
        for _ in 0..5 {
            sink.write_line("CLIENT_RANDOM a b\n");
        }
        assert_eq!(sink.dropped(), 3, "3 lines dropped after the queue filled");
        assert_eq!(sink.writer_counts(), (0, 0));
    }

    #[test]
    fn writes_land_in_current_bucket_file() {
        let dir = rama_utils::fs::tempdir().expect("tempdir");
        let period = RotationPeriod::HOURLY;
        let sink = RotatingFileKeyLogSink::try_open(dir.path(), period).expect("open");
        sink.write_line("CLIENT_RANDOM a b\n");
        sink.write_line("CLIENT_RANDOM c d\n");
        drop(sink);

        let expected_path = make_path(dir.path(), DEFAULT_PREFIX, period, period.current_bucket())
            .expect("valid keylog path");
        let deadline = std::time::Instant::now() + Duration::from_secs(2);
        loop {
            if let Ok(content) = std::fs::read_to_string(&expected_path)
                && content == "CLIENT_RANDOM a b\nCLIENT_RANDOM c d\n"
            {
                break;
            }
            assert!(std::time::Instant::now() < deadline, "writer never drained");
            std::thread::sleep(Duration::from_millis(10));
        }
        #[cfg(unix)]
        {
            let mode = std::fs::metadata(&expected_path)
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o077, 0);
        }
    }

    #[test]
    fn rejects_prefix_that_escapes_log_dir() {
        let dir = rama_utils::fs::tempdir().expect("tempdir");
        let err = RotatingFileKeyLogSink::try_open_with(
            dir.path(),
            "../sslkeylog",
            RotationPeriod::HOURLY,
            None,
        )
        .expect_err("prefix traversal should be rejected");
        assert!(
            err.to_string().contains("validate rotating keylog prefix"),
            "unexpected error: {err:?}",
        );
    }

    #[test]
    fn sweep_removes_files_older_than_window_keeps_recent() {
        let dir = rama_utils::fs::tempdir().expect("tempdir");
        let period = RotationPeriod::HOURLY;
        let now = period.current_bucket();
        let touch = |bucket: i64| {
            let path = make_path(dir.path(), DEFAULT_PREFIX, period, bucket).expect("valid path");
            std::fs::write(&path, b"stub\n").unwrap();
            path
        };
        // Retention = 8 hours → keep buckets in [now-7 .. now], sweep older.
        let retention_buckets = 8;
        let stale = touch(now - 9);
        let edge = touch(now - 8);
        let kept_recent = touch(now - 3);
        let unrelated = dir.path().join("not-our-prefix.2026-01-01-00");
        std::fs::write(&unrelated, b"keep\n").unwrap();
        let foreign_suffix = dir.path().join(format!("{DEFAULT_PREFIX}.unparseable"));
        std::fs::write(&foreign_suffix, b"keep\n").unwrap();

        let active = make_path(dir.path(), DEFAULT_PREFIX, period, now).expect("valid path");
        sweep_older_than(
            dir.path(),
            DEFAULT_PREFIX,
            period,
            now - retention_buckets + 1,
            &active,
        );

        assert!(!stale.exists(), "stale (bucket - 9) should have been swept");
        assert!(!edge.exists(), "edge (bucket - 8) should have been swept");
        assert!(kept_recent.exists(), "recent (bucket - 3) must remain");
        assert!(unrelated.exists(), "unrelated prefix must not be touched");
        assert!(
            foreign_suffix.exists(),
            "unparseable suffix must not be touched",
        );
    }

    #[test]
    fn sweep_never_deletes_active_file_even_if_old() {
        // Synthetic: active path is for an old bucket. Sweep must
        // still leave it alone — invariant prevents self-deletion if
        // the system clock jumps backward.
        let dir = rama_utils::fs::tempdir().expect("tempdir");
        let period = RotationPeriod::HOURLY;
        let active = make_path(dir.path(), DEFAULT_PREFIX, period, 0).expect("valid path"); // 1970-01-01-00
        std::fs::write(&active, b"active\n").unwrap();
        sweep_older_than(dir.path(), DEFAULT_PREFIX, period, i64::MAX, &active);
        assert!(active.exists());
    }

    #[test]
    fn retention_none_means_no_sweep_at_end_to_end_open() {
        // Pre-create a very old file; opening without retention must
        // leave it alone even after a write (which triggers rotation).
        let dir = rama_utils::fs::tempdir().expect("tempdir");
        let period = RotationPeriod::HOURLY;
        let ancient = make_path(dir.path(), DEFAULT_PREFIX, period, 0).expect("valid path");
        std::fs::write(&ancient, b"ancient\n").unwrap();

        let sink = RotatingFileKeyLogSink::try_open_with(dir.path(), DEFAULT_PREFIX, period, None)
            .expect("open");
        sink.write_line("now\n");
        drop(sink);

        // Give the writer thread a moment to land its line.
        let deadline = std::time::Instant::now() + Duration::from_secs(2);
        let active = make_path(dir.path(), DEFAULT_PREFIX, period, period.current_bucket())
            .expect("valid path");
        loop {
            if std::fs::read_to_string(&active)
                .map(|s| s.contains("now"))
                .unwrap_or(false)
            {
                break;
            }
            assert!(std::time::Instant::now() < deadline);
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(ancient.exists(), "no retention → no sweep");
    }
}
