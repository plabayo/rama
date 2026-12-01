use std::{fmt, sync::Arc};

use super::sink::KeyLogSink;

/// One user of a TLS context feeding a keylog sink: acquires the sink when
/// created or cloned and releases it when dropped, so calls stay balanced.
pub struct KeyLogLease {
    sink: Arc<dyn KeyLogSink>,
}

impl KeyLogLease {
    /// Acquire `sink` for a new user; the returned lease releases it once dropped.
    #[must_use]
    pub fn new(sink: Arc<dyn KeyLogSink>) -> Self {
        sink.acquire();
        Self { sink }
    }
}

impl Clone for KeyLogLease {
    // A clone is a user of its own that may outlive the original.
    fn clone(&self) -> Self {
        Self::new(self.sink.clone())
    }
}

impl Drop for KeyLogLease {
    fn drop(&mut self) {
        self.sink.release();
    }
}

impl fmt::Debug for KeyLogLease {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("KeyLogLease").field(&self.sink).finish()
    }
}

#[cfg(test)]
mod tests {
    use std::{panic, thread};

    use super::*;
    use crate::keylog::test_sink::{CountingKeyLogSink, Event};

    fn counting() -> (Arc<CountingKeyLogSink>, Arc<dyn KeyLogSink>) {
        let sink = Arc::new(CountingKeyLogSink::default());
        let dyn_sink: Arc<dyn KeyLogSink> = sink.clone();
        (sink, dyn_sink)
    }

    #[test]
    fn construction_acquires_once_and_drop_releases_once() {
        let (sink, dyn_sink) = counting();
        let lease = KeyLogLease::new(dyn_sink);
        assert_eq!(sink.events(), [Event::Acquire]);
        drop(lease);
        assert_eq!(sink.events(), [Event::Acquire, Event::Release]);
    }

    #[test]
    fn clone_acquires_again_and_each_clone_releases() {
        let (sink, dyn_sink) = counting();
        let lease = KeyLogLease::new(dyn_sink);
        let clone = lease.clone();
        assert_eq!(sink.users(), 2);
        drop(lease);
        assert_eq!(sink.users(), 1, "the clone is still a user");
        drop(clone);
        assert_eq!(sink.users(), 0);
        assert_eq!((sink.acquires(), sink.releases()), (2, 2));
    }

    #[test]
    fn panic_unwinding_still_releases() {
        let (sink, dyn_sink) = counting();
        let result = panic::catch_unwind(panic::AssertUnwindSafe(|| {
            let _lease = KeyLogLease::new(dyn_sink);
            panic!("handshake failed");
        }));
        assert!(result.is_err());
        assert_eq!(sink.events(), [Event::Acquire, Event::Release]);
    }

    #[test]
    fn leases_balance_across_threads() {
        let (sink, dyn_sink) = counting();
        let base = KeyLogLease::new(dyn_sink);
        thread::scope(|scope| {
            for _ in 0..8 {
                let base = &base;
                scope.spawn(move || {
                    for _ in 0..250 {
                        let lease = base.clone();
                        let nested = lease.clone();
                        drop(lease);
                        drop(nested);
                    }
                });
            }
        });
        assert_eq!(sink.users(), 1);
        drop(base);
        assert_eq!(sink.users(), 0);
        assert_eq!((sink.acquires(), sink.releases()), (4001, 4001));
    }
}
