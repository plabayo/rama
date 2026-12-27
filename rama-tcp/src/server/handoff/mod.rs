//! Transfer nonblocking TCP listeners and bound UDP sockets over a private control stream.
//!
//! Use a fresh connected pair per attempt, shared only with the trusted
//! successor. These operations block and must run on a blocking thread.
//! The caller serializes attempts and supervises both processes. Keep the
//! original listeners serving until [Inventory::offer] succeeds. The existing connections
//! then drain on the original scope. Live streams stay with their owner.
//! For protocols that also need routing state, use [Inventory::offer_with]
//! or [Inventory::replace_with] and [Pending::receive_with]. On the receiver,
//! defer accept loops until [Pending::ready] or [PendingState::ready] succeeds.
//! Before offering sockets, pause workers with process-local state (such as
//! ACME challenge proofs) while the old listeners can still answer new requests.
//! Resume them only on rollback.
//!
//! Both generations must agree on addresses and socket options. Bind new
//! addresses separately before reporting readiness. On systems without
//! atomic close-on-exec for received descriptors, serialize receipt with
//! process creation. The control stream is a dedicated blocking stream.
//! Socket options and blocking mode are shared across descriptor copies.

#[cfg(windows)]
pub mod windows;

use super::TcpListener;
use parking_lot::Mutex;
use rama_core::graceful::{Cause, WeakScope};
use rama_net::socket::{
    core::{Socket, Type},
    handoff::{
        Child, Command, Control, Handoff, MAX_SOCKETS as MAX, Owned, duplicate, recv_sockets,
        send_sockets,
    },
};
use std::{
    io::{self, Read, Write},
    net::{SocketAddr, TcpListener as StdListener, UdpSocket as StdUdpSocket},
    sync::Arc,
    time::{Duration, Instant},
};
use tokio::net::{TcpListener as TokioListener, UdpSocket};

cfg_select! {
    unix => {
        use std::{os::fd::{AsFd as AsDescriptor, OwnedFd}, process::Stdio};
        #[cfg(target_vendor = "apple")]
        use std::os::unix::process::CommandExt as _;
    }
    windows => {
        use rama_net::socket::windows::handoff::is_listener;
        use std::os::windows::io::AsSocket as AsDescriptor;
    }
}

// Darwin can fork between accept/socket and setting FD_CLOEXEC. Fix the
// child's private descriptor table after stdio redirection. Mark descriptors
// instead of closing them so Command can still report a failed exec.
#[cfg(target_vendor = "apple")]
fn isolate_successor(command: &mut Command) -> io::Result<()> {
    // SAFETY: getdtablesize has no preconditions. Query it in the parent.
    let limit = unsafe { libc::getdtablesize() };
    if limit < 0 {
        return Err(io::Error::last_os_error());
    }

    let isolate = move || {
        for fd in 3..limit {
            // SAFETY: F_SETFD expects an int flag. Unused descriptors yield
            // EBADF. This changes only the child's descriptor flags.
            if unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) } == -1 {
                let err = io::Error::last_os_error();
                if err.raw_os_error() != Some(libc::EBADF) {
                    return Err(err);
                }
            }
        }

        Ok(())
    };

    // SAFETY: the child captures only an integer. Between fork and exec it
    // uses integer operations, async-signal-safe fcntl and errno access.
    // No locks, allocations, formatting or parent references are involved.
    unsafe { command.pre_exec(isolate) };

    Ok(())
}

// The descriptor tag is the inventory format version. The next byte
// identifies what follows, independently of the application's own format.
#[repr(u8)]
enum InventoryVersion {
    V1 = 1,
}

#[derive(Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
enum Message {
    Sockets = b'S',
    SocketsWithState = b'X',
    Ready = b'R',
    Commit = b'C',
}

fn invalid() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "invalid socket handoff")
}

fn configure(stream: Control, timeout: Duration) -> io::Result<Control> {
    #[cfg(unix)]
    stream.set_nonblocking(false)?;
    #[cfg(windows)]
    let mut stream = stream;
    stream.set_read_timeout(Some(timeout))?;
    stream.set_write_timeout(Some(timeout))?;
    Ok(stream)
}

/// A reusable copy of the complete set of listeners, retained by the
/// running process to allow retry after a failed startup.
pub struct Inventory {
    listeners: Arc<Mutex<Vec<Owned>>>,
    #[cfg(windows)]
    gates: windows::Gates,
    scope: WeakScope,
}

impl Inventory {
    /// Whether there are any sockets available for an offer.
    pub fn is_empty(&self) -> bool {
        self.listeners.lock().is_empty()
    }

    /// Duplicate one to sixteen listeners in a Tokio runtime. Cancellation
    /// releases the copies even when the inventory outlives the old server.
    pub fn capture(listeners: &[&TcpListener], scope: WeakScope) -> io::Result<Self> {
        if listeners.is_empty() || listeners.len() > MAX {
            return Err(invalid());
        }
        let inventory = Self::new(scope)?;
        for listener in listeners {
            inventory.track(listener)?;
        }
        Ok(inventory)
    }

    /// Start collecting listeners as they are bound during server preparation.
    pub fn new(scope: WeakScope) -> io::Result<Self> {
        let listeners = Arc::new(Mutex::new(Vec::new()));
        let weak = Arc::downgrade(&listeners);
        let cancelled = scope.cancelled();
        scope
            .try_hold()
            .map_err(io::Error::other)?
            .into_spawn_task(async move {
                cancelled.await;
                if let Some(listeners) = weak.upgrade() {
                    listeners.lock().clear();
                }
            });
        Ok(Self {
            listeners,
            scope,
            #[cfg(windows)]
            gates: Default::default(),
        })
    }

    /// Keep a duplicate for a future transfer, with the same lifetime as the scope.
    /// On Windows track before polling. A listener belongs to at most one
    /// live inventory. Dropping an uncommitted inventory releases the claim.
    pub fn track(&self, listener: &TcpListener) -> io::Result<()> {
        self.track_fd(listener, || {
            #[cfg(windows)]
            self.gates.register(listener)?;
            Ok(())
        })
    }

    /// Coordinate additional cancellable readers, such as a stateless UDP
    /// relay, with COMMIT. Terminating QUIC uses its own Handoff state.
    #[cfg(windows)]
    pub fn readers(&self) -> windows::Readers {
        self.gates.relay.clone()
    }

    /// Retain an unconnected, bound UDP socket for a router which restores
    /// its own protocol state. Never use this alone to migrate a QUIC endpoint.
    pub fn track_datagram(&self, socket: &UdpSocket) -> io::Result<()> {
        if socket.local_addr()?.port() == 0 || socket.peer_addr().is_ok() {
            return Err(invalid());
        }
        self.track_fd(socket, || Ok(()))
    }

    fn track_fd(
        &self,
        socket: &impl AsDescriptor,
        register: impl FnOnce() -> io::Result<()>,
    ) -> io::Result<()> {
        let mut sockets = self.listeners.lock();
        if self.scope.is_cancelled() {
            return Err(io::ErrorKind::Interrupted.into());
        }

        if sockets.len() >= MAX {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "handoff socket inventory is full",
            ));
        }

        let copy = duplicate(socket)?;
        register()?;
        sockets.push(copy);
        Ok(())
    }

    /// Launch a successor with a private control channel. The command
    /// must tell its child to call Pending::receive. On failure the child
    /// is killed and reaped. Run this on a blocking thread.
    ///
    /// Pass a fresh command per attempt. On Apple platforms, only standard
    /// streams are inherited across exec. Keep the process descriptor limit
    /// stable during replacement and above all open descriptors.
    ///
    /// On Windows, use [Pending::control] in the child. Inheritance is
    /// disabled. Only redirected standard output and error are duplicated.
    /// Track listeners before polling them. Use [Handoff] to quiesce stateful
    /// protocols and the inventory's readers for cancellable UDP relays.
    pub fn replace(&mut self, command: &mut Command, timeout: Duration) -> io::Result<Child> {
        self.launch(command, timeout, |this, stream, timeout| {
            this.offer(stream, timeout)
        })
    }

    /// Transfer application state along with the sockets. The successor
    /// must call [Pending::receive_with] with the same [Handoff] type.
    /// If either preparation or commit fails the original readers stay active.
    pub fn replace_with(
        &mut self,
        command: &mut Command,
        timeout: Duration,
        state: &mut dyn Handoff,
    ) -> io::Result<Child> {
        self.launch(command, timeout, |this, stream, timeout| {
            this.offer_with(stream, timeout, state)
        })
    }

    fn launch(
        &mut self,
        command: &mut Command,
        timeout: Duration,
        offer: impl FnOnce(&mut Self, Control, Duration) -> io::Result<()>,
    ) -> io::Result<Child> {
        cfg_select! {
            unix => {
                let (local, remote) = Control::pair()?;
                #[cfg(target_vendor = "apple")]
                isolate_successor(command)?;
                let mut child = command.stdin(Stdio::from(OwnedFd::from(remote))).spawn()?;
                // Command retains stdin, which otherwise masks an early child exit.
                command.stdin(Stdio::null());
            }
            windows => {
                let start = Instant::now();
                let (mut child, local) =
                    Control::spawn(command, timeout, || self.scope.is_cancelled())?;
                let timeout = timeout.saturating_sub(start.elapsed());
                let offered = Instant::now();
            }
        }
        if let Err(error) = offer(self, local, timeout) {
            // Dropping Pending closes a Windows pipe immediately, before
            // main can report a rejected configuration and flush its logs.
            // Allow normal teardown within the remaining startup deadline.
            #[cfg(windows)]
            if matches!(
                error.kind(),
                io::ErrorKind::BrokenPipe | io::ErrorKind::UnexpectedEof
            ) {
                let _status = child.wait_timeout(
                    timeout
                        .saturating_sub(offered.elapsed())
                        .min(Duration::from_secs(1)),
                );
            }
            let _kill = child.kill();
            let _wait = child.wait();
            return Err(error);
        }
        Ok(child)
    }

    /// Block until explicit readiness, then commit and cancel the old scope.
    /// On timeout or failure terminate and reap the failed successor before retry.
    pub fn offer(&mut self, stream: Control, timeout: Duration) -> io::Result<()> {
        self.transfer(stream, timeout, None)
    }

    /// Like [Self::offer], for an already supervised successor that also
    /// prepares application state. The caller owns termination on failure.
    pub fn offer_with(
        &mut self,
        stream: Control,
        timeout: Duration,
        state: &mut dyn Handoff,
    ) -> io::Result<()> {
        self.transfer(stream, timeout, Some(state))
    }

    fn transfer(
        &self,
        stream: Control,
        timeout: Duration,
        mut state: Option<&mut dyn Handoff>,
    ) -> io::Result<()> {
        let mut stream = configure(stream, timeout)?;
        if self.scope.is_cancelled() {
            return Err(io::ErrorKind::Interrupted.into());
        }
        {
            let sockets = self.listeners.lock();
            if sockets.is_empty() {
                return Err(invalid());
            }
            send_sockets(&stream, InventoryVersion::V1 as u8, &sockets)?;
        }
        let mut reply = [0];
        let start = Instant::now();
        if let Some(extra) = state.as_deref() {
            stream.write_all(&[Message::SocketsWithState as u8])?;
            extra.send(&stream)?;
        } else {
            stream.write_all(&[Message::Sockets as u8])?;
        }
        loop {
            if self.scope.is_cancelled() {
                return Err(io::ErrorKind::Interrupted.into());
            }
            let remaining = timeout.saturating_sub(start.elapsed());
            if remaining.is_zero() {
                return Err(io::ErrorKind::TimedOut.into());
            }
            stream.set_read_timeout(Some(remaining.min(Duration::from_millis(100))))?;
            match stream.read(&mut reply) {
                Ok(1) => break,
                Ok(_) => return Err(io::ErrorKind::UnexpectedEof.into()),
                Err(err)
                    if matches!(
                        err.kind(),
                        io::ErrorKind::WouldBlock
                            | io::ErrorKind::TimedOut
                            | io::ErrorKind::Interrupted
                    ) => {}
                Err(err) => return Err(err),
            }
        }
        if reply != [Message::Ready as u8] {
            return Err(invalid());
        }
        if self.scope.is_cancelled() {
            return Err(io::ErrorKind::Interrupted.into());
        }
        if let Some(extra) = state.as_mut() {
            extra.quiesce();
        }
        let result = cfg_select! {
            windows => self.gates.commit(&stream, &self.scope, start, timeout),
            unix => {
                if self.scope.is_cancelled() {
                    Err(io::ErrorKind::Interrupted.into())
                } else if start.elapsed() >= timeout {
                    Err(io::ErrorKind::TimedOut.into())
                } else {
                    stream.write_all(&[Message::Commit as u8])
                }
            }
        };
        if let Some(extra) = state {
            if result.is_err() {
                extra.rollback();
            } else {
                extra.commit();
            }
        }
        result?;
        self.listeners.lock().clear();
        self.scope.cancel(Cause::Handoff);
        Ok(())
    }
}

/// A one-use readiness signal. Dropping this without calling [Self::ready]
/// leaves the predecessor serving.
#[must_use]
pub struct Pending(Control);

/// The application state and its readiness decision travel together. Prepare
/// the received state in place and keep the result of [Self::ready] for the
/// next offer. The default value represents the very first startup.
#[derive(Default)]
#[must_use]
pub struct PendingState<T> {
    pending: Option<Pending>,
    state: T,
}

impl<T: Handoff> PendingState<T> {
    /// Is another worker waiting for this decision?
    pub fn is_successor(&self) -> bool {
        self.pending.is_some()
    }

    /// Prepare additional listeners and reconcile inherited state in place.
    pub fn state_mut(&mut self) -> &mut T {
        &mut self.state
    }

    /// Validate before READY and activate only after COMMIT. Run on a
    /// blocking thread for a successor. First startup needs no control I/O.
    pub fn ready(mut self) -> io::Result<T> {
        self.state.check_ready()?;
        if let Some(pending) = self.pending {
            pending.ready()?;
        }
        self.state.activate();
        Ok(self.state)
    }
}

/// Descriptors checked for socket type, local address and nonblocking mode.
/// Reconcile these with the new configuration before calling Pending::ready.
#[derive(Default)]
#[non_exhaustive]
pub struct Sockets {
    /// Unclaimed TCP listeners, initially in offer order.
    pub tcp: Vec<TcpListener>,
    /// Unclaimed UDP sockets, initially in offer order.
    pub udp: Vec<UdpSocket>,
}

impl Sockets {
    /// Remove one matching socket. Repeat for each member of a reuse-port group.
    pub fn take_tcp(&mut self, addr: SocketAddr) -> Option<TcpListener> {
        let index = self
            .tcp
            .iter()
            .position(|l| l.local_addr().ok() == Some(addr))?;
        Some(self.tcp.swap_remove(index))
    }

    /// Remove one matching bound UDP socket, retaining unrelated listeners.
    pub fn take_udp(&mut self, addr: SocketAddr) -> Option<UdpSocket> {
        let index = self
            .udp
            .iter()
            .position(|s| s.local_addr().ok() == Some(addr))?;
        Some(self.udp.swap_remove(index))
    }
}

impl Pending {
    /// Open the control channel provided by [Inventory::replace] in the child.
    pub fn control() -> io::Result<Control> {
        cfg_select! {
            unix => Ok(Control::from(io::stdin().as_fd().try_clone_to_owned()?)),
            windows => Control::connect(),
        }
    }

    /// Use a blocking thread inside a Tokio runtime. Reuse matching sockets
    /// once, bind additions and drop unused copies before reporting readiness.
    /// Check addresses and socket options against the new configuration.
    pub fn receive(
        stream: Control,
        timeout: Duration,
        scope: &WeakScope,
    ) -> io::Result<(Self, Sockets)> {
        let (pending, sockets, kind) = Self::read_offer(stream, timeout, scope)?;
        if kind != Message::Sockets {
            return Err(invalid());
        }
        Ok((pending, sockets))
    }

    /// Receive the inventory together with additional [Handoff] state.
    /// Use the default state for a plain offer, allowing new services to be
    /// added. The receiver must understand the sender's state format.
    pub fn receive_with<T: Handoff + Default>(
        stream: Control,
        timeout: Duration,
        scope: &WeakScope,
    ) -> io::Result<(PendingState<T>, Sockets)> {
        let (pending, sockets, kind) = Self::read_offer(stream, timeout, scope)?;
        let state = if kind == Message::SocketsWithState {
            T::receive(&pending.0)?
        } else {
            T::default()
        };
        Ok((
            PendingState {
                pending: Some(pending),
                state,
            },
            sockets,
        ))
    }

    fn read_offer(
        stream: Control,
        timeout: Duration,
        scope: &WeakScope,
    ) -> io::Result<(Self, Sockets, Message)> {
        let mut stream = configure(stream, timeout)?;
        let (version, fds) = recv_sockets(&stream)?;
        if version != InventoryVersion::V1 as u8 {
            return Err(invalid());
        }
        let mut kind = [0];
        stream.read_exact(&mut kind)?;
        let kind = match kind[0] {
            byte if byte == Message::Sockets as u8 => Message::Sockets,
            byte if byte == Message::SocketsWithState as u8 => Message::SocketsWithState,
            _ => return Err(invalid()),
        };
        let mut sockets = Sockets::default();
        for fd in fds {
            let socket = Socket::from(fd);
            #[cfg(unix)]
            if !socket.nonblocking()? {
                return Err(invalid());
            }
            // Winsock has no FIONBIO query. Only transfer Tokio sockets and
            // reaffirm their shared nonblocking mode before registration.
            #[cfg(windows)]
            socket.set_nonblocking(true)?;
            if socket.peer_addr().is_ok() {
                return Err(invalid());
            }
            match socket.r#type()? {
                Type::DGRAM => {
                    let socket = StdUdpSocket::from(socket);
                    if socket.local_addr()?.port() == 0 {
                        return Err(invalid());
                    }
                    sockets.udp.push(UdpSocket::from_std(socket)?);
                    continue;
                }
                Type::STREAM => {}
                _ => return Err(invalid()),
            }

            #[cfg(any(
                target_os = "linux",
                target_os = "android",
                target_os = "freebsd",
                target_os = "aix",
                target_os = "fuchsia"
            ))]
            if !socket.is_listener()? {
                return Err(invalid());
            }
            #[cfg(windows)]
            if !is_listener(socket.as_socket())? {
                return Err(invalid());
            }
            let listener = StdListener::from(socket);
            if listener.local_addr()?.port() == 0 {
                return Err(invalid());
            }
            sockets.tcp.push(TcpListener::from_tokio_tcp_listener(
                TokioListener::from_std(listener)?,
                scope.clone(),
            ));
        }
        Ok((Self(stream), sockets, kind))
    }

    /// Block for commit. Call once after all listeners and other required resources are ready.
    pub fn ready(mut self) -> io::Result<()> {
        self.0.write_all(&[Message::Ready as u8])?;
        let mut reply = [0];
        self.0.read_exact(&mut reply)?;
        if reply != [Message::Commit as u8] {
            return Err(invalid());
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests;
