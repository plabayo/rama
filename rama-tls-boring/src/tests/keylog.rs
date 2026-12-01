//! Keylog sink that records how the TLS layers use it.

use std::sync::atomic::{AtomicIsize, AtomicUsize, Ordering};

use rama_tls::keylog::KeyLogSink;

#[derive(Debug, Default)]
pub(crate) struct RecordingKeyLog {
    lines: AtomicUsize,
    idle_lines: AtomicUsize,
    users: AtomicIsize,
    acquires: AtomicUsize,
    releases: AtomicUsize,
}

impl RecordingKeyLog {
    pub(crate) fn lines(&self) -> usize {
        self.lines.load(Ordering::SeqCst)
    }

    /// Lines that arrived while the sink had no user.
    pub(crate) fn idle_lines(&self) -> usize {
        self.idle_lines.load(Ordering::SeqCst)
    }

    pub(crate) fn users(&self) -> isize {
        self.users.load(Ordering::SeqCst)
    }

    pub(crate) fn acquires(&self) -> usize {
        self.acquires.load(Ordering::SeqCst)
    }

    pub(crate) fn releases(&self) -> usize {
        self.releases.load(Ordering::SeqCst)
    }
}

impl KeyLogSink for RecordingKeyLog {
    fn write_line(&self, _line: &str) {
        if self.users.load(Ordering::SeqCst) <= 0 {
            self.idle_lines.fetch_add(1, Ordering::SeqCst);
        }
        self.lines.fetch_add(1, Ordering::SeqCst);
    }

    fn acquire(&self) {
        self.users.fetch_add(1, Ordering::SeqCst);
        self.acquires.fetch_add(1, Ordering::SeqCst);
    }

    fn release(&self) {
        self.users.fetch_sub(1, Ordering::SeqCst);
        self.releases.fetch_add(1, Ordering::SeqCst);
    }
}
