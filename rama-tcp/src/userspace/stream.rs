//! Application-facing stream and independent read/write readiness.

use super::{
    Handshake,
    driver::Signal,
    proto::{Connection, Failure, State},
};
use parking_lot::Mutex;
use rama_core::extensions::{Extensions, ExtensionsRef};
use rama_net::{client::ConnectorTarget, stream::SocketInfo};
use std::{
    io,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll, Waker},
};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    time::Instant,
};

pub(super) fn error(f: Failure) -> io::Error {
    match f {
        Failure::Aborted => io::ErrorKind::ConnectionAborted,
        Failure::Reset => io::ErrorKind::ConnectionReset,
        Failure::TimedOut => io::ErrorKind::TimedOut,
        Failure::Unreachable => io::ErrorKind::HostUnreachable,
        Failure::Shutdown => io::ErrorKind::BrokenPipe,
    }
    .into()
}

#[derive(Debug)]
pub(super) struct Shared {
    pub conn: Connection,
    pub reader: Option<Waker>,
    pub writer: Option<Waker>,
    pub dropped: Option<Instant>,
}

impl Shared {
    pub(super) fn new(conn: Connection) -> Arc<Mutex<Self>> {
        Arc::new(Mutex::new(Self {
            conn,
            reader: None,
            writer: None,
            dropped: None,
        }))
    }

    pub(super) fn collect(&mut self, wakes: &mut Vec<Waker>) {
        let e = self.conn.events();
        if e.readable != 0 || e.eof || e.failure.is_some() {
            wakes.extend(self.reader.take())
        }
        if e.writable != 0 || e.flushed || e.failure.is_some() || e.state == State::Closed {
            wakes.extend(self.writer.take())
        }
    }
}

/// A full-duplex flow. Flush completes when writes are in the TCP send queue.
/// Shutdown queues FIN behind buffered writes and leaves reads enabled.
#[derive(Debug, ExtensionsRef)]
pub struct Stream {
    id: usize,
    pub(super) shared: Arc<Mutex<Shared>>,
    pub(super) signal: Arc<Signal>,
    pub(super) origin: Instant,
    extensions: Extensions,
}

impl Stream {
    /// Immediately discard pending writes and schedule a TCP reset.
    pub fn abort(&mut self) {
        self.shared.lock().conn.abort();
        self.signal.wake(self.id)
    }

    pub(super) fn new(
        id: usize,
        shared: Arc<Mutex<Shared>>,
        signal: Arc<Signal>,
        origin: Instant,
        handshake: Handshake,
    ) -> Self {
        let extensions = Extensions::new();
        let local = handshake.local.source;
        let peer = handshake.local.destination;
        extensions.insert(SocketInfo::new(Some(local.into()), peer.into()));
        let target = if handshake.peer.role == super::Role::Passive {
            local
        } else {
            peer
        };
        extensions.insert(ConnectorTarget::Socket(target.into()));
        extensions.insert(handshake);
        let weak = Arc::downgrade(&shared);
        let notify = signal.clone();
        extensions.insert(rama_core::io::AbortIo::new(move || {
            if let Some(shared) = weak.upgrade() {
                shared.lock().conn.abort();
                notify.wake(id)
            }
        }));
        Self {
            id,
            shared,
            signal,
            origin,
            extensions,
        }
    }
}

impl AsyncRead for Stream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let mut s = self.shared.lock();
        let e = s.conn.events();
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        if e.readable > 0 {
            let (n, update) = s.conn.read_with_window_update(
                self.origin.elapsed(),
                buf.initialize_unfilled_to(e.readable.min(buf.remaining())),
            );
            buf.advance(n);
            drop(s);
            if update {
                self.signal.wake(self.id);
            }
            return Poll::Ready(Ok(()));
        }
        if e.eof {
            return Poll::Ready(Ok(()));
        }
        if let Some(f) = e.failure {
            return Poll::Ready(Err(error(f)));
        }
        s.reader = Some(cx.waker().clone());
        Poll::Pending
    }
}

impl AsyncWrite for Stream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        let mut s = self.shared.lock();
        let e = s.conn.events();
        if let Some(f) = e.failure {
            return Poll::Ready(Err(error(f)));
        }
        if s.conn.write_closed() {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        let n = s.conn.write(bytes);
        if n == 0 && !bytes.is_empty() {
            s.writer = Some(cx.waker().clone());
            return Poll::Pending;
        }
        let fits_window = s.conn.write_fits_window();
        drop(s);
        if fits_window {
            self.signal.wake_output(self.id);
        } else {
            self.signal.wake(self.id);
        }
        Poll::Ready(Ok(n))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(
            self.shared
                .lock()
                .conn
                .events()
                .failure
                .map_or(Ok(()), |f| Err(error(f))),
        )
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.shared.lock().conn.shutdown();
        self.signal.wake(self.id);
        let mut s = self.shared.lock();
        let e = s.conn.events();
        if let Some(f) = e.failure {
            return Poll::Ready(Err(error(f)));
        }
        if e.flushed {
            return Poll::Ready(Ok(()));
        }
        s.writer = Some(cx.waker().clone());
        Poll::Pending
    }
}

impl Drop for Stream {
    fn drop(&mut self) {
        let mut s = self.shared.lock();
        if s.conn.events().readable == 0 {
            s.conn.shutdown()
        } else {
            s.conn.abort()
        }
        s.dropped = Some(Instant::now());
        drop(s);
        self.signal.wake(self.id)
    }
}
