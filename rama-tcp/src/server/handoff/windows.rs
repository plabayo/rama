//! On Unix a final racing accept can drain on the old worker. Windows
//! handoff promises a stricter cutoff for tracked listeners and relay polls.
//! A duplicated Winsock socket still consumes the same queue, so cancelling
//! the scope after COMMIT alone would let a woken reader take new traffic.
//! Stop tracked polls at the COMMIT write, before the successor starts.
//! Only the first registration allocates the listener's gate.

use super::{Control, Message, TcpListener};
use parking_lot::{Mutex, RwLock};
use rama_core::graceful::WeakScope;
use std::{
    future::poll_fn,
    io, iter,
    pin::pin,
    sync::{Arc, Weak},
    task::Poll,
    time::{Duration, Instant},
};

/// A gate for relay polls. Each tracked TCP listener has its own gate.
#[derive(Clone, Debug, Default)]
pub struct Readers(Arc<Gate>);

impl Readers {
    pub(in crate::server) fn poll<T>(&self, read: impl FnOnce() -> Poll<T>) -> Poll<T> {
        let retired = self.0.retired.read();
        if *retired {
            return Poll::Pending;
        }
        read()
    }

    /// Run bounded, nonblocking polls in a cancellable task on the inventory's
    /// scope. After COMMIT the future stays pending until cancellation. Do not
    /// nest gated polls, as a waiting writer takes precedence over new readers.
    pub async fn run<F: Future>(&self, future: F) -> F::Output {
        let mut future = pin!(future);
        poll_fn(|cx| self.poll(|| future.as_mut().poll(cx))).await
    }
}

// Ownership is separate from retirement. Abandoning an inventory allows a
// new one to claim the same gate, including after a partial capture failure.
// Only registration takes the owner lock. Accepts only touch the read lock.
#[derive(Debug, Default)]
struct Gate {
    retired: RwLock<bool>,
    owner: Mutex<Weak<()>>,
}

#[derive(Default)]
pub(super) struct Gates {
    pub(super) relay: Readers,
    owner: Arc<()>,
    tcp: Mutex<Vec<Readers>>,
}

impl Gates {
    pub(super) fn register(&self, listener: &TcpListener) -> io::Result<()> {
        let gate = listener.handoff.get_or_init(Readers::default);
        let mut owner = gate.0.owner.lock();
        if owner.upgrade().is_some() || *gate.0.retired.read() {
            return Err(io::Error::other("listener already tracked or retired"));
        }
        self.tcp.lock().push(gate.clone());
        *owner = Arc::downgrade(&self.owner);
        Ok(())
    }

    pub(super) fn commit(
        &self,
        stream: &Control,
        scope: &WeakScope,
        start: Instant,
        timeout: Duration,
    ) -> io::Result<()> {
        // Inventories have disjoint gates. Always lock the relay first, then
        // listeners in registration order. A failed decision drops all guards
        // with their original values, before the application rolls back.
        let tcp = self.tcp.lock();
        let mut guards = Vec::with_capacity(tcp.len() + 1);
        for gate in iter::once(&self.relay).chain(tcp.iter()) {
            guards.push(
                gate.0
                    .retired
                    .try_write_for(timeout.saturating_sub(start.elapsed()))
                    .ok_or(io::ErrorKind::TimedOut)?,
            );
        }
        if scope.is_cancelled() {
            return Err(io::ErrorKind::Interrupted.into());
        }
        if start.elapsed() >= timeout {
            return Err(io::ErrorKind::TimedOut.into());
        }
        stream.try_write_byte(Message::Commit as u8)?;
        for mut retired in guards {
            *retired = true;
        }
        Ok(())
    }
}
