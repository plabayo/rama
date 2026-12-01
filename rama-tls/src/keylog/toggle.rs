//! Toggle wrapper for any [`KeyLogSink`].

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use super::sink::KeyLogSink;

/// Wraps any [`KeyLogSink`] in an atomic on/off switch. When off,
/// `write_line` is a single relaxed-cost atomic load that drops the
/// argument. When on, it forwards to the inner sink. Use tracking always
/// forwards: the switch is independent of whether the sink is in use.
#[derive(Debug)]
pub struct ToggleableKeyLogSink<S> {
    inner: S,
    enabled: Arc<AtomicBool>,
}

impl<S> ToggleableKeyLogSink<S> {
    /// Build the wrapper. Initial state is **off** — TLS keylog is a
    /// developer-only feature, never enabled implicitly.
    pub fn new(inner: S) -> Self {
        Self {
            inner,
            enabled: Arc::new(AtomicBool::new(false)),
        }
    }

    /// Cheap handle for flipping the switch from elsewhere.
    pub fn toggle(&self) -> KeyLogToggle {
        KeyLogToggle {
            enabled: Arc::clone(&self.enabled),
        }
    }

    /// Returns the current state.
    #[must_use]
    pub fn is_enabled(&self) -> bool {
        self.enabled.load(Ordering::Relaxed)
    }

    /// Sets the state directly (callers that hold the wrapper).
    /// Prefer [`Self::toggle`] from external components.
    pub fn set_enabled(&self, on: bool) {
        self.enabled.store(on, Ordering::Relaxed);
    }

    /// Borrow the wrapped sink (useful for tests / introspection).
    #[must_use]
    pub fn inner(&self) -> &S {
        &self.inner
    }
}

impl<S: KeyLogSink> KeyLogSink for ToggleableKeyLogSink<S> {
    #[inline]
    fn write_line(&self, line: &str) {
        if self.enabled.load(Ordering::Relaxed) {
            self.inner.write_line(line);
        }
    }

    #[inline]
    fn acquire(&self) {
        self.inner.acquire();
    }

    #[inline]
    fn release(&self) {
        self.inner.release();
    }
}

/// Cheap external handle for toggling a [`ToggleableKeyLogSink`].
/// Holds only the shared `AtomicBool`; does not retain the inner
/// sink, so it can be stashed in any state container without
/// pinning the sink's lifetime.
#[derive(Debug, Clone)]
pub struct KeyLogToggle {
    enabled: Arc<AtomicBool>,
}

impl KeyLogToggle {
    /// Flip on.
    pub fn enable(&self) {
        self.enabled.store(true, Ordering::Relaxed);
    }

    /// Flip off.
    pub fn disable(&self) {
        self.enabled.store(false, Ordering::Relaxed);
    }

    /// Set explicitly.
    pub fn set(&self, on: bool) {
        self.enabled.store(on, Ordering::Relaxed);
    }

    /// Read the current state.
    #[must_use]
    pub fn is_enabled(&self) -> bool {
        self.enabled.load(Ordering::Relaxed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keylog::test_sink::{CountingKeyLogSink, Event};

    #[test]
    fn defaults_off_and_drops_lines() {
        let wrap = ToggleableKeyLogSink::new(CountingKeyLogSink::default());
        assert!(!wrap.is_enabled());
        wrap.write_line("a\n");
        wrap.write_line("b\n");
        assert!(wrap.inner().lines().is_empty());
    }

    #[test]
    fn enable_then_forwards() {
        let wrap = ToggleableKeyLogSink::new(CountingKeyLogSink::default());
        wrap.set_enabled(true);
        wrap.write_line("x\n");
        wrap.set_enabled(false);
        wrap.write_line("dropped\n");
        assert_eq!(wrap.inner().lines(), [Box::from("x\n")]);
    }

    #[test]
    fn toggle_handle_flips_state() {
        let wrap = ToggleableKeyLogSink::new(CountingKeyLogSink::default());
        let toggle = wrap.toggle();
        assert!(!toggle.is_enabled());
        toggle.enable();
        assert!(wrap.is_enabled());
        wrap.write_line("on\n");
        toggle.disable();
        wrap.write_line("off\n");
        assert_eq!(wrap.inner().lines(), [Box::from("on\n")]);
    }

    #[test]
    fn toggle_handle_set_is_idempotent() {
        let wrap = ToggleableKeyLogSink::new(CountingKeyLogSink::default());
        let toggle = wrap.toggle();
        toggle.set(true);
        toggle.set(true);
        assert!(toggle.is_enabled());
        toggle.set(false);
        toggle.set(false);
        assert!(!toggle.is_enabled());
    }

    #[test]
    fn use_tracking_forwards_whatever_the_switch_state() {
        let wrap = ToggleableKeyLogSink::new(CountingKeyLogSink::default());
        wrap.acquire();
        wrap.set_enabled(true);
        wrap.acquire();
        wrap.write_line("on\n");
        wrap.release();
        wrap.set_enabled(false);
        wrap.release();
        assert_eq!(
            wrap.inner().events(),
            [
                Event::Acquire,
                Event::Acquire,
                Event::Line("on\n".into()),
                Event::Release,
                Event::Release,
            ]
        );
    }

    #[test]
    fn use_tracking_stays_balanced_across_threads() {
        let wrap = Arc::new(ToggleableKeyLogSink::new(CountingKeyLogSink::default()));
        let toggle = wrap.toggle();
        std::thread::scope(|scope| {
            for i in 0..8 {
                let wrap = &wrap;
                let toggle = &toggle;
                scope.spawn(move || {
                    for j in 0..250 {
                        wrap.acquire();
                        toggle.set((i + j) % 2 == 0);
                        wrap.release();
                    }
                });
            }
        });
        assert_eq!(wrap.inner().users(), 0);
        assert_eq!(wrap.inner().acquires(), 2000);
        assert_eq!(wrap.inner().releases(), 2000);
    }
}
