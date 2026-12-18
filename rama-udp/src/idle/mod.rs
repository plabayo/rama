use std::{
    future::Future,
    io::{self, IoSliceMut},
    num::{NonZeroU64, NonZeroUsize},
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    task::{Context, Poll},
    time::Duration,
};

use rama_core::{bytes::Bytes, extensions::ExtensionsRef};
use rama_net::{address::SocketAddress, stream::Socket};
use rama_utils::time::deadline_after;
use tokio::time::{Instant, Sleep, sleep_until};

use crate::{
    BoxedConnectedDatagrams, ConnectedDatagramSender, ConnectedDatagrams, DatagramCapabilities,
    DatagramError, DatagramMetadata, DatagramSender, DatagramSocket, DatagramTransport,
    SendDatagram,
};

/// Idle policy for a dedicated UDP association.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DatagramIdleTimeout {
    initial: Duration,
    replied: Duration,
}

impl Default for DatagramIdleTimeout {
    /// Allow 30 seconds initially and 120 seconds once both directions have made progress.
    fn default() -> Self {
        Self {
            initial: Duration::from_secs(30),
            replied: Duration::from_secs(120),
        }
    }
}

impl From<Duration> for DatagramIdleTimeout {
    /// Use the same interval throughout the association.
    #[inline(always)]
    fn from(timeout: Duration) -> Self {
        Self {
            initial: timeout,
            replied: timeout,
        }
    }
}

impl DatagramIdleTimeout {
    rama_utils::macros::generate_set_and_with! {
        /// Set the bidirectional interval, clamped to at least the initial interval.
        #[inline(always)]
        pub fn reply_timeout(mut self, timeout: Duration) -> Self {
            self.replied = timeout.max(self.initial);
            self
        }
    }
}

// Keep deadlines within Tokio's timer horizon.
pub(crate) const MAX_TIMEOUT: Duration = Duration::from_hours(24 * 365 * 30);

/// Shared activity for one UDP association.
#[derive(Debug)]
pub struct DatagramActivity {
    epoch: Instant,
    reply_nanos: AtomicU64,
}

impl DatagramActivity {
    /// Record a reply accepted through a separate send path.
    #[inline(always)]
    pub fn record_reply(&self) {
        self.record_reply_at(Instant::now());
    }

    #[inline(always)]
    fn record_reply_at(&self, now: Instant) {
        // Zero marks an association that has never accepted a reply.
        let nanos = now.saturating_duration_since(self.epoch).as_nanos() + 1;
        let stamp = u64::try_from(nanos).unwrap_or(u64::MAX);
        self.reply_nanos.fetch_max(stamp, Ordering::Relaxed);
    }

    #[inline(always)]
    fn last_reply(&self) -> Option<Instant> {
        NonZeroU64::new(self.reply_nanos.load(Ordering::Relaxed))
            .map(|stamp| self.epoch + Duration::from_nanos(stamp.get() - 1))
    }
}

#[derive(Debug)]
enum ReceiveTimer {
    Unarmed,
    Armed(Pin<Box<Sleep>>),
    Closed,
}

#[derive(Debug)]
struct IdleReceive {
    timeout: DatagramIdleTimeout,
    last_ingress: Option<Instant>,
    activity: Arc<DatagramActivity>,
    timer: ReceiveTimer,
}

impl IdleReceive {
    fn check(&mut self, cx: &mut Context<'_>) -> Result<(), DatagramError> {
        if matches!(self.timer, ReceiveTimer::Unarmed) {
            let deadline = deadline_after(self.activity.epoch, self.timeout.initial);
            self.timer = ReceiveTimer::Armed(Box::pin(sleep_until(deadline)));
        }
        let ReceiveTimer::Armed(timer) = &mut self.timer else {
            return Err(DatagramError::Closed);
        };
        while timer.as_mut().poll(cx).is_ready() {
            // The receive side consults shared activity only when the timer fires.
            let now = Instant::now();
            let reply = self.activity.last_reply();
            let timeout = if self.last_ingress.is_some() && reply.is_some() {
                self.timeout.replied
            } else {
                self.timeout.initial
            };
            let last = self.last_ingress.max(reply).unwrap_or(self.activity.epoch);
            let deadline = deadline_after(last, timeout);
            if deadline <= now {
                self.timer = ReceiveTimer::Closed;
                return Err(DatagramError::Closed);
            }
            timer.as_mut().reset(deadline);
        }
        Ok(())
    }

    #[inline(always)]
    fn receive<T>(
        &mut self,
        poll: Poll<Result<T, DatagramError>>,
        has_entries: impl FnOnce(&T) -> bool,
    ) -> Poll<Result<T, DatagramError>> {
        if let Poll::Ready(Ok(entries)) = &poll
            && has_entries(entries)
        {
            self.last_ingress = Some(Instant::now());
        }
        poll
    }
}

/// A dedicated datagram socket whose receive side closes on idle.
///
/// Already-issued send handles can continue sending until their owner drops them.
/// Once a receive reports idle closure, later activity cannot reopen the receive side.
#[derive(Debug, ExtensionsRef)]
pub struct IdleDatagramSocket<S> {
    #[extensions_ref]
    inner: S,
    idle: IdleReceive,
}

impl<S> IdleDatagramSocket<S> {
    pub(crate) fn new(inner: S, timeout: DatagramIdleTimeout) -> Self {
        let activity = Arc::new(DatagramActivity {
            epoch: Instant::now(),
            reply_nanos: AtomicU64::new(0),
        });
        Self {
            inner,
            idle: IdleReceive {
                timeout: DatagramIdleTimeout {
                    initial: timeout.initial.min(MAX_TIMEOUT),
                    replied: timeout.replied.min(MAX_TIMEOUT),
                },
                activity,
                last_ingress: None,
                timer: ReceiveTimer::Unarmed,
            },
        }
    }

    /// Borrow the association's activity handle for a separate reply path.
    #[must_use]
    #[inline(always)]
    pub fn activity(&self) -> &Arc<DatagramActivity> {
        &self.idle.activity
    }
}

impl<S: Socket> Socket for IdleDatagramSocket<S> {
    #[inline(always)]
    fn local_addr(&self) -> io::Result<SocketAddress> {
        self.inner.local_addr()
    }

    #[inline(always)]
    fn peer_addr(&self) -> io::Result<SocketAddress> {
        self.inner.peer_addr()
    }
}

impl<S: DatagramSocket> DatagramSocket for IdleDatagramSocket<S> {
    type Sender = IdleDatagramSender<S::Sender>;

    fn into_transport(self) -> DatagramTransport<Self> {
        let Self { inner, idle } = self;
        match inner.into_transport() {
            DatagramTransport::Network(inner) => DatagramTransport::Network(Self { inner, idle }),
            DatagramTransport::Connected(inner) => {
                DatagramTransport::Connected(BoxedConnectedDatagrams::new(IdleDatagramSocket {
                    inner,
                    idle,
                }))
            }
        }
    }

    #[inline(always)]
    fn create_sender(&self) -> Self::Sender {
        IdleDatagramSender {
            inner: self.inner.create_sender(),
            activity: self.activity().clone(),
        }
    }

    #[inline(always)]
    fn poll_recv(
        &mut self,
        cx: &mut Context<'_>,
        buffers: &mut [IoSliceMut<'_>],
        metadata: &mut [DatagramMetadata],
    ) -> Poll<Result<usize, DatagramError>> {
        self.idle.check(cx)?;
        self.idle
            .receive(self.inner.poll_recv(cx, buffers, metadata), |&n| n != 0)
    }

    fn poll_recv_observed(
        &mut self,
        cx: &mut Context<'_>,
        buffers: &mut [IoSliceMut<'_>],
        metadata: &mut [DatagramMetadata],
        observations: &mut [Option<Box<crate::userspace::Observation>>],
    ) -> Poll<Result<usize, DatagramError>> {
        self.idle.check(cx)?;
        self.idle.receive(
            self.inner
                .poll_recv_observed(cx, buffers, metadata, observations),
            |&n| n != 0,
        )
    }

    #[inline(always)]
    fn poll_discard(
        &mut self,
        cx: &mut Context<'_>,
        limit: NonZeroUsize,
    ) -> Poll<Result<usize, DatagramError>> {
        self.idle.check(cx)?;
        self.idle
            .receive(self.inner.poll_discard(cx, limit), |&n| n != 0)
    }

    #[inline(always)]
    fn capabilities(&self) -> DatagramCapabilities {
        self.inner.capabilities()
    }
}

impl<S: ConnectedDatagrams> ConnectedDatagrams for IdleDatagramSocket<S> {
    type Sender = IdleDatagramSender<S::Sender>;

    #[inline(always)]
    fn payload_sender(&self) -> Self::Sender {
        IdleDatagramSender {
            inner: self.inner.payload_sender(),
            activity: self.activity().clone(),
        }
    }

    #[inline(always)]
    fn poll_recv(&mut self, cx: &mut Context<'_>) -> Poll<Result<Bytes, DatagramError>> {
        self.idle.check(cx)?;
        self.idle.receive(self.inner.poll_recv(cx), |_| true)
    }

    #[inline(always)]
    fn capabilities(&self) -> DatagramCapabilities {
        self.inner.capabilities()
    }
}

/// A send handle that records accepted replies for an idle-tracked socket.
#[derive(Debug, Clone)]
pub struct IdleDatagramSender<S> {
    inner: S,
    activity: Arc<DatagramActivity>,
}

impl<S: DatagramSender> DatagramSender for IdleDatagramSender<S> {
    #[inline(always)]
    fn poll_send(
        &mut self,
        cx: &mut Context<'_>,
        datagram: &SendDatagram<'_>,
    ) -> Poll<Result<(), DatagramError>> {
        let result = self.inner.poll_send(cx, datagram);
        if matches!(result, Poll::Ready(Ok(()))) {
            self.activity.record_reply();
        }
        result
    }

    #[inline(always)]
    fn poll_send_batch(
        &mut self,
        cx: &mut Context<'_>,
        datagrams: &[SendDatagram<'_>],
    ) -> Poll<Result<usize, DatagramError>> {
        let result = self.inner.poll_send_batch(cx, datagrams);
        if matches!(result, Poll::Ready(Ok(n)) if n != 0) {
            self.activity.record_reply();
        }
        result
    }

    #[inline(always)]
    fn capabilities(&self) -> DatagramCapabilities {
        self.inner.capabilities()
    }
}

impl<S: ConnectedDatagramSender> ConnectedDatagramSender for IdleDatagramSender<S> {
    #[inline(always)]
    fn poll_send(
        &mut self,
        cx: &mut Context<'_>,
        payload: &[u8],
    ) -> Poll<Result<(), DatagramError>> {
        let result = self.inner.poll_send(cx, payload);
        if matches!(result, Poll::Ready(Ok(()))) {
            self.activity.record_reply();
        }
        result
    }
}

#[cfg(test)]
mod tests;
