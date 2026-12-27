//! Read and write readiness for UDP sockets shared between processes.
//!
//! Linux notifies every epoll registration on the shared socket. A worker
//! sending a reply can wake a different worker just to report writability.
//! Keep read interest with the receiver and register writes only when a
//! send actually blocks. Ordinary Tokio sockets keep their registration.
//!
//! Safety invariant: only this module handles the AsyncFd values, through
//! Reader or shared references to a wait registration. No path lends mutable
//! access to the inner std socket, replaces it, or closes its raw fd.

use parking_lot::Mutex;
use rama_net::socket::{AsSocketRef, core::SockRef};
use std::{
    io,
    net::{SocketAddr, UdpSocket as StdSocket},
    os::fd::{AsFd, BorrowedFd},
    sync::{Arc, Weak},
    task::{Context, Poll, ready},
};
use tokio::{
    io::{Interest, Ready, unix::AsyncFd},
    net::UdpSocket,
};

#[derive(Debug)]
pub(crate) enum Registration {
    Tokio(UdpSocket),
    Shared(Shared),
}

// Blocked connections on the same socket share one writable registration.
// Keep error waiters separate: Tokio maps error interest to EPOLLIN, which
// would wake a draining send-only worker on every public packet.
#[derive(Debug)]
pub(crate) struct Shared {
    socket: StdSocket,
    writable: Waiters,
    error: Waiters,
}

type Waiters = Mutex<Weak<AsyncFd<StdSocket>>>;

impl Shared {
    // Each slot has a fixed interest. Never reuse a registration for a
    // different (or combined) interest: that edge may never be delivered.
    fn waiters(&self, interest: Interest) -> io::Result<&Waiters> {
        match interest {
            Interest::WRITABLE => Ok(&self.writable),
            Interest::ERROR => Ok(&self.error),
            _ => Err(io::ErrorKind::InvalidInput.into()),
        }
    }

    fn wait(&self, interest: Interest) -> io::Result<Arc<AsyncFd<StdSocket>>> {
        let mut slot = self.waiters(interest)?.lock();
        if let Some(wait) = slot.upgrade() {
            return Ok(wait);
        }
        let wait = Arc::new(register(&self.socket, interest)?);
        *slot = Arc::downgrade(&wait);
        Ok(wait)
    }
}

impl AsFd for Registration {
    fn as_fd(&self) -> BorrowedFd<'_> {
        match self {
            Self::Tokio(socket) => socket.as_fd(),
            Self::Shared(shared) => shared.socket.as_fd(),
        }
    }
}

fn register(socket: &StdSocket, interest: Interest) -> io::Result<AsyncFd<StdSocket>> {
    // Separate interests need distinct descriptors in the same epoll set.
    let owned = socket.try_clone()?;
    // SAFETY: AsyncFd::register_with_interest requires a stable, open fd
    // referring to the same file description throughout registration.
    // UdpSocket::try_clone gives us an independently owned open descriptor.
    // We move that concrete std socket into AsyncFd. By the module invariant
    // above, as_raw_fd() keeps returning this descriptor. Closing the original
    // cannot close the duplicate. Success transfers ownership to AsyncFd until
    // deregistration (forgetting it leaks both). On failure the error owns it.
    unsafe { AsyncFd::register_with_interest(owned, interest) }.map_err(Into::into)
}

impl Registration {
    pub(super) fn shared(socket: StdSocket) -> Self {
        Self::Shared(Shared {
            socket,
            writable: Mutex::default(),
            error: Mutex::default(),
        })
    }

    pub(crate) fn is_shared(&self) -> bool {
        matches!(self, Self::Shared(_))
    }

    pub(crate) fn local_addr(&self) -> io::Result<SocketAddr> {
        match self {
            Self::Tokio(socket) => socket.local_addr(),
            Self::Shared(shared) => shared.socket.local_addr(),
        }
    }

    pub(crate) fn peer_addr(&self) -> io::Result<SocketAddr> {
        match self {
            Self::Tokio(socket) => socket.peer_addr(),
            Self::Shared(shared) => shared.socket.peer_addr(),
        }
    }

    pub(crate) async fn ready(&self, interest: Interest) -> io::Result<Ready> {
        match self {
            Self::Tokio(socket) => socket.ready(interest).await,
            Self::Shared(shared) => {
                let wait = shared.wait(interest)?;
                Ok(wait.ready(interest).await?.ready())
            }
        }
    }

    pub(crate) fn try_io<T>(
        &self,
        interest: Interest,
        f: impl FnOnce() -> io::Result<T>,
    ) -> io::Result<T> {
        match self {
            Self::Tokio(socket) => socket.try_io(interest, f),
            Self::Shared(shared) => {
                // Tokio may gate the syscall if a concurrent waiter has
                // already cleared readiness. Either way the caller retries.
                // Clear readiness on a real WouldBlock while other waiters
                // still share it. The last waiter deregisters on completion,
                // so its retry can go directly to the nonblocking syscall.
                let wait = shared.waiters(interest)?.lock().upgrade();
                match wait {
                    Some(wait) => wait.try_io(interest, |_| f()),
                    None => f(),
                }
            }
        }
    }

    pub(crate) fn reader(&self) -> io::Result<Option<Box<Reader>>> {
        match self {
            Self::Tokio(_) => Ok(None),
            Self::Shared(shared) => {
                let reader = register(&shared.socket, Interest::READABLE)?;
                Ok(Some(Box::new(Reader(reader))))
            }
        }
    }

    pub(crate) fn poll_read<T>(
        &self,
        cx: &mut Context<'_>,
        reader: Option<&Reader>,
        read: impl FnOnce() -> io::Result<T>,
    ) -> Poll<io::Result<T>> {
        match self {
            Self::Tokio(socket) => {
                ready!(socket.poll_recv_ready(cx))?;
                Poll::Ready(socket.try_io(Interest::READABLE, read))
            }
            Self::Shared(_) => {
                let reader =
                    reader.ok_or_else(|| io::Error::other("missing UDP read registration"))?;
                reader.poll_io(cx, read)
            }
        }
    }
}

#[derive(Debug)]
pub(crate) struct Reader(AsyncFd<StdSocket>);

impl Reader {
    fn poll_io<T>(
        &self,
        cx: &mut Context<'_>,
        f: impl FnOnce() -> io::Result<T>,
    ) -> Poll<io::Result<T>> {
        let mut guard = ready!(self.0.poll_read_ready(cx))?;
        Poll::Ready(match guard.try_io(|_| f()) {
            Ok(result) => result,
            Err(_) => Err(io::ErrorKind::WouldBlock.into()),
        })
    }
}

impl AsSocketRef for Registration {
    fn as_socket_ref(&self) -> SockRef<'_> {
        self.into()
    }
}
