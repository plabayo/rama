use std::sync::Arc;

/// Consumer of NSS keylog lines, each `\n`-terminated, written verbatim without
/// blocking the caller. TLS layers bracket every user of a context feeding it
/// with [`Self::acquire`] and [`Self::release`].
pub trait KeyLogSink: Send + Sync + std::fmt::Debug {
    /// Submit one keylog line (`\n`-terminated).
    fn write_line(&self, line: &str);

    /// A user of a TLS context feeding this sink came into existence; the sink
    /// must be fully usable until the matching [`Self::release`].
    fn acquire(&self);

    /// One user is gone; calls balance [`Self::acquire`]. Once none remain the
    /// sink is only retained and may park its resources; must not block. Each
    /// sink documents lines arriving while idle.
    fn release(&self);
}

impl<T: KeyLogSink + ?Sized> KeyLogSink for Arc<T> {
    #[inline]
    fn write_line(&self, line: &str) {
        (**self).write_line(line);
    }

    #[inline]
    fn acquire(&self) {
        (**self).acquire();
    }

    #[inline]
    fn release(&self) {
        (**self).release();
    }
}

/// Sink that drops every line. Useful as a placeholder default and for
/// the off-state of [`ToggleableKeyLogSink`] without changing types.
/// It owns nothing, so use tracking is a no-op.
///
/// [`ToggleableKeyLogSink`]: super::ToggleableKeyLogSink
#[derive(Debug, Default, Clone, Copy)]
pub struct NoopKeyLogSink;

impl KeyLogSink for NoopKeyLogSink {
    #[inline]
    fn write_line(&self, _line: &str) {}

    #[inline]
    fn acquire(&self) {}

    #[inline]
    fn release(&self) {}
}

#[cfg(test)]
mod tests {
    use std::thread;

    use super::*;
    use crate::keylog::test_sink::{CountingKeyLogSink, Event};

    #[test]
    fn noop_sink_accepts_lines_and_use_tracking() {
        let s = NoopKeyLogSink;
        s.acquire();
        s.write_line("CLIENT_RANDOM aaa bbb\n");
        s.release();
        s.release();
    }

    #[test]
    fn arc_blanket_forwards_to_inner() {
        let inner = Arc::new(CountingKeyLogSink::default());
        let sink: Arc<dyn KeyLogSink> = inner.clone();
        sink.acquire();
        sink.write_line("LINE_A\n");
        sink.write_line("LINE_B\n");
        sink.release();
        assert_eq!(
            inner.events(),
            [
                Event::Acquire,
                Event::Line("LINE_A\n".into()),
                Event::Line("LINE_B\n".into()),
                Event::Release,
            ]
        );
    }

    #[test]
    fn nested_arc_forwards_use_tracking_once_per_call() {
        let inner = Arc::new(CountingKeyLogSink::default());
        let nested: Arc<Arc<CountingKeyLogSink>> = Arc::new(inner.clone());
        nested.acquire();
        nested.acquire();
        nested.release();
        assert_eq!(inner.users(), 1);
        nested.release();
        assert_eq!(inner.users(), 0);
        assert_eq!((inner.acquires(), inner.releases()), (2, 2));
    }

    #[test]
    fn arc_blanket_stays_balanced_across_threads() {
        let inner = Arc::new(CountingKeyLogSink::default());
        let sink: Arc<dyn KeyLogSink> = inner.clone();
        thread::scope(|scope| {
            for _ in 0..8 {
                let sink = &sink;
                scope.spawn(move || {
                    for _ in 0..500 {
                        sink.acquire();
                        sink.write_line("L\n");
                        sink.release();
                    }
                });
            }
        });
        assert_eq!(inner.users(), 0);
        assert_eq!((inner.acquires(), inner.releases()), (4000, 4000));
        assert_eq!(inner.lines().len(), 4000);
    }
}
