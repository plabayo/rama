//! Transfer nonblocking TCP listeners and bound UDP sockets over a private Unix stream.
//!
//! Use a fresh connected pair per attempt, shared only with the trusted
//! successor. These operations block and must run on a blocking thread.
//! The caller serializes attempts and supervises both processes. Keep the
//! original listeners serving until [Inventory::offer] succeeds. The existing connections
//! then drain on the original scope. Live streams and protocol state are never transferred.
//! Before offering sockets, pause workers with process-local state (such as
//! ACME challenge proofs) while the old listeners can still answer new requests.
//! Resume them only on rollback.
//!
//! Both generations must agree on addresses and socket options. Bind new
//! addresses separately before reporting readiness. On systems without
//! atomic close-on-exec for received descriptors, serialize receipt with
//! process creation. The control stream is a dedicated blocking stream.
//! Socket options and blocking mode are shared across descriptor copies.

use super::TcpListener;
use parking_lot::Mutex;
use rama_core::graceful::{Cause, WeakScope};
use rama_net::socket::{
    core::{Socket, Type},
    unix::{MAX_FDS as MAX, recv_fds, send_fds},
};
#[cfg(target_vendor = "apple")]
use std::os::unix::process::CommandExt as _;

use std::{
    io::{self, Read, Write},
    net::{SocketAddr, TcpListener as StdListener},
    os::{fd::AsFd, unix::net::UnixStream},
    sync::Arc,
    time::Duration,
};

// Darwin can fork between accept/socket and setting FD_CLOEXEC. Fix the
// child's private descriptor table after stdio redirection. Mark descriptors
// instead of closing them so Command can still report a failed exec.
#[cfg(target_vendor = "apple")]
fn isolate_successor(command: &mut std::process::Command) -> io::Result<()> {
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

const VERSION: u8 = 1;

const READY: u8 = 0x52;

const COMMIT: u8 = 0x43;

fn invalid() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "invalid socket handoff")
}

fn configure(stream: &UnixStream, timeout: Duration) -> io::Result<()> {
    stream.set_nonblocking(false)?;
    stream.set_read_timeout(Some(timeout))?;
    stream.set_write_timeout(Some(timeout))
}

/// A reusable copy of the complete set of listeners, retained by the
/// running process to allow retry after a failed startup.
pub struct Inventory {
    listeners: Arc<Mutex<Vec<std::os::fd::OwnedFd>>>,
    scope: WeakScope,
}

impl Inventory {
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
        Ok(Self { listeners, scope })
    }

    /// Keep a duplicate for a future transfer, with the same lifetime as the scope.
    pub fn track(&self, listener: &TcpListener) -> io::Result<()> {
        self.track_fd(listener)
    }

    /// Retain an unconnected, bound UDP socket for a router which restores
    /// its own protocol state. Never use this alone to migrate a QUIC endpoint.
    pub fn track_datagram(&self, socket: &tokio::net::UdpSocket) -> io::Result<()> {
        if socket.local_addr()?.port() == 0 || socket.peer_addr().is_ok() {
            return Err(invalid());
        }
        self.track_fd(socket)
    }

    fn track_fd(&self, socket: &impl AsFd) -> io::Result<()> {
        let mut sockets = self.listeners.lock();
        if self.scope.is_cancelled() {
            return Err(invalid());
        }

        if sockets.len() >= MAX {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("handoff supports at most {MAX} sockets"),
            ));
        }

        sockets.push(socket.as_fd().try_clone_to_owned()?);
        Ok(())
    }

    /// Launch a successor with a private control socket on stdin. The command
    /// must tell its child to call Pending::receive_all. On failure the child
    /// is killed and reaped. Run this on a blocking thread.
    ///
    /// Pass a fresh command per attempt. On Apple platforms, only standard
    /// streams are inherited across exec. Keep the process descriptor limit
    /// stable during replacement and above all open descriptors.
    pub fn replace(
        &mut self,
        command: &mut std::process::Command,
        timeout: Duration,
    ) -> io::Result<std::process::Child> {
        use std::{os::fd::OwnedFd, process::Stdio};
        let (local, remote) = UnixStream::pair()?;
        #[cfg(target_vendor = "apple")]
        isolate_successor(command)?;

        let mut child = command.stdin(Stdio::from(OwnedFd::from(remote))).spawn()?;
        // Command retains its stdin, which otherwise masks an early child exit.
        command.stdin(Stdio::null());
        if let Err(error) = self.offer(local, timeout) {
            let _kill = child.kill();
            let _wait = child.wait();
            return Err(error);
        }
        Ok(child)
    }

    /// Block until explicit readiness, then commit and cancel the old scope.
    /// On timeout or failure terminate and reap the failed successor before retry.
    pub fn offer(&mut self, mut stream: UnixStream, timeout: Duration) -> io::Result<()> {
        configure(&stream, timeout)?;
        if self.scope.is_cancelled() {
            return Err(io::ErrorKind::Interrupted.into());
        }
        {
            let sockets = self.listeners.lock();
            if sockets.is_empty() {
                return Err(invalid());
            }
            send_fds(&stream, VERSION, &sockets)?;
        }
        let mut reply = [0];
        let start = std::time::Instant::now();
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
        if reply != [READY] {
            return Err(invalid());
        }
        if self.scope.is_cancelled() {
            return Err(io::ErrorKind::Interrupted.into());
        }
        stream.write_all(&[COMMIT])?;
        self.listeners.lock().clear();
        self.scope.cancel(Cause::Handoff);
        Ok(())
    }
}

/// A one-use readiness signal. Dropping this without calling [Self::ready]
/// leaves the predecessor serving.
#[must_use]
pub struct Pending(UnixStream);

/// Descriptors checked for socket type, local address and nonblocking mode.
/// Reconcile these with the new configuration before calling Pending::ready.
#[derive(Default)]
pub struct Sockets {
    pub tcp: Vec<TcpListener>,
    pub udp: Vec<tokio::net::UdpSocket>,
}

impl Pending {
    /// Receive the complete inventory on a blocking thread in a Tokio runtime.
    /// Return retained listeners in requested order. Removed addresses are dropped.
    /// Repeat addresses for each retained socket in a reuse-port group.
    /// A missing requested address or invalid descriptor aborts preparation.
    pub fn receive(
        stream: UnixStream,
        expected: &[SocketAddr],
        timeout: Duration,
        scope: &WeakScope,
    ) -> io::Result<(Self, Vec<TcpListener>)> {
        if expected.len() > MAX {
            return Err(invalid());
        }
        let (pending, mut listeners) = Self::receive_all(stream, timeout, scope)?;
        listeners.retain(|l| l.local_addr().is_ok_and(|addr| expected.contains(&addr)));
        if listeners.len() != expected.len() {
            return Err(invalid());
        }
        listeners.sort_by_key(|l| {
            expected
                .iter()
                .position(|a| Some(*a) == l.local_addr().ok())
        });
        for (l, addr) in listeners.iter().zip(expected) {
            if l.local_addr()? != *addr {
                return Err(invalid());
            }
        }
        Ok((pending, listeners))
    }

    /// Receive the validated inventory for a changed configuration. Reuse
    /// matching listeners once, bind additions and drop unused copies before ready.
    /// Callers must check addresses and socket options against their configuration.
    pub fn receive_all(
        stream: UnixStream,
        timeout: Duration,
        scope: &WeakScope,
    ) -> io::Result<(Self, Vec<TcpListener>)> {
        let (pending, sockets) = Self::receive_sockets(stream, timeout, scope)?;
        if !sockets.udp.is_empty() {
            return Err(invalid());
        }
        Ok((pending, sockets.tcp))
    }

    /// Receive a mixed inventory over a private stream from the trusted predecessor.
    pub fn receive_sockets(
        stream: UnixStream,
        timeout: Duration,
        scope: &WeakScope,
    ) -> io::Result<(Self, Sockets)> {
        configure(&stream, timeout)?;
        let (version, fds) = recv_fds(&stream)?;
        if version != VERSION {
            return Err(invalid());
        }
        let mut sockets = Sockets::default();
        for fd in fds {
            let socket = Socket::from(fd);
            if !socket.nonblocking()? || socket.peer_addr().is_ok() {
                return Err(invalid());
            }
            match socket.r#type()? {
                Type::DGRAM => {
                    let socket = std::net::UdpSocket::from(socket);
                    if socket.local_addr()?.port() == 0 {
                        return Err(invalid());
                    }
                    sockets.udp.push(tokio::net::UdpSocket::from_std(socket)?);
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
            let listener = StdListener::from(socket);
            if listener.local_addr()?.port() == 0 {
                return Err(invalid());
            }
            sockets.tcp.push(TcpListener::from_tokio_tcp_listener(
                tokio::net::TcpListener::from_std(listener)?,
                scope.clone(),
            ));
        }
        Ok((Self(stream), sockets))
    }

    /// Block for commit. Call once after all listeners and other required resources are ready.
    pub fn ready(mut self) -> io::Result<()> {
        self.0.write_all(&[READY])?;
        let mut reply = [0];
        self.0.read_exact(&mut reply)?;
        if reply != [COMMIT] {
            return Err(invalid());
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rama_core::graceful::Scope;

    const WAIT: Duration = Duration::from_secs(3);

    // From fork until exec the child temporarily holds all our listeners.
    // Wait for that window to close before testing an immediate rebind.
    #[cfg(target_vendor = "apple")]
    static FORK: Mutex<()> = Mutex::new(());

    #[cfg(target_vendor = "apple")]
    #[test]
    fn successor_excludes_inheritable_sockets_and_reports_exec_failure() -> io::Result<()> {
        use std::{os::fd::AsRawFd as _, process::Command};

        let _guard = FORK.lock();
        let (socket, _peer) = UnixStream::pair()?;
        let fd = socket.as_raw_fd();
        assert!(fd > 2);

        for isolated in [false, true] {
            let mut child = Command::new("/bin/sh");
            child.args(["-c", r#"test -e "/dev/fd/$1""#, "probe", &fd.to_string()]);

            let make_inheritable = move || {
                // SAFETY: the socket lives through spawn. F_SETFD takes an
                // int flag. Only the child's descriptor table is modified.
                if unsafe { libc::fcntl(fd, libc::F_SETFD, 0) } == -1 {
                    return Err(io::Error::last_os_error());
                }

                Ok(())
            };

            // SAFETY: the closure captures an integer by value and calls
            // only async-signal-safe fcntl and errno access before exec.
            unsafe { child.pre_exec(make_inheritable) };

            if isolated {
                isolate_successor(&mut child)?;
            }

            assert_eq!(child.status()?.success(), !isolated);
        }

        let mut missing = Command::new("/dev/null/no-such-program");
        isolate_successor(&mut missing)?;
        assert_eq!(
            missing.spawn().unwrap_err().raw_os_error(),
            Some(libc::ENOTDIR)
        );
        Ok(())
    }

    #[tokio::test]
    async fn stalled_successor_observes_deadline_and_cancellation() {
        for cancel in [true, false] {
            let old = Scope::new();
            let listener = TcpListener::bind_address("127.0.0.1:0", old.clone_weak())
                .await
                .unwrap();
            let mut inventory = Inventory::capture(&[&listener], old.clone_weak()).unwrap();
            let (local, remote) = UnixStream::pair().unwrap();
            let timeout = if cancel {
                Duration::from_secs(30)
            } else {
                Duration::from_millis(50)
            };
            let task = tokio::task::spawn_blocking(move || inventory.offer(local, timeout));
            let new = Scope::new();
            let next = new.clone_weak();
            let pending = tokio::task::spawn_blocking(move || {
                Pending::receive_all(remote, Duration::from_secs(3), &next)
            })
            .await
            .unwrap()
            .unwrap();
            if cancel {
                old.cancel(Cause::Owner);
            }
            let err = tokio::time::timeout(Duration::from_secs(3), task)
                .await
                .unwrap()
                .unwrap()
                .unwrap_err();
            assert_eq!(
                err.kind(),
                if cancel {
                    io::ErrorKind::Interrupted
                } else {
                    io::ErrorKind::TimedOut
                }
            );
            assert_eq!(old.is_cancelled(), cancel);
            drop(pending);
            old.cancel(Cause::Owner);
            new.cancel(Cause::Owner);
            old.join().await.unwrap();
            new.join().await.unwrap();
        }
    }

    #[tokio::test]
    async fn rejects_invalid_version_blocking_and_connected_sockets() {
        let scope = Scope::new();
        let listener = StdListener::bind("127.0.0.1:0").unwrap();
        let client = std::net::TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        client.set_nonblocking(true).unwrap();
        for (tag, socket) in [(VERSION, listener.as_fd()), (VERSION, client.as_fd())] {
            let (a, b) = UnixStream::pair().unwrap();
            send_fds(&a, tag, &[socket]).unwrap();
            assert!(
                matches!(Pending::receive_all(b, WAIT, &scope.clone_weak()), Err(e) if e.kind() == io::ErrorKind::InvalidData)
            );
        }
        listener.set_nonblocking(true).unwrap();
        let (a, b) = UnixStream::pair().unwrap();
        send_fds(&a, VERSION + 1, &[listener]).unwrap();
        assert!(
            matches!(Pending::receive_all(b, WAIT, &scope.clone_weak()), Err(e) if e.kind() == io::ErrorKind::InvalidData)
        );
        scope.cancel(Cause::Owner);
        scope.join().await.unwrap();
    }

    #[tokio::test]
    async fn cancellation_releases_copies() {
        let scope = Scope::new();
        let listener = TcpListener::bind_address("127.0.0.1:0", scope.clone_weak())
            .await
            .unwrap();
        let addr = listener.local_addr().unwrap();
        let inventory = Inventory::capture(&[&listener], scope.clone_weak()).unwrap();
        drop(listener);
        scope.cancel(Cause::Owner);
        scope.join().await.unwrap();

        assert!(inventory.listeners.lock().is_empty());
        #[cfg(target_vendor = "apple")]
        let _guard = FORK.lock();
        StdListener::bind(addr).unwrap();
    }

    #[tokio::test]
    async fn invalid_inventory_aborts_before_cancel() {
        let old = Scope::new();
        let new = Scope::new();
        let listener = TcpListener::bind_address("127.0.0.1:0", old.clone_weak())
            .await
            .unwrap();
        let mut inventory = Inventory::capture(&[&listener], old.clone_weak()).unwrap();
        let (a, b) = UnixStream::pair().unwrap();
        let send = tokio::task::spawn_blocking(move || inventory.offer(a, WAIT));
        let bad = "127.0.0.1:0".parse().unwrap();
        assert!(
            matches!(Pending::receive(b, &[bad], WAIT, &new.clone_weak()), Err(e) if e.kind() == io::ErrorKind::InvalidData)
        );
        send.await.unwrap().unwrap_err();
        assert!(!old.is_cancelled());
        old.cancel(Cause::Owner);
        old.join().await.unwrap();
    }

    #[tokio::test]
    async fn stalled_successor_cannot_commit_late() {
        let old = Scope::new();
        let new = Scope::new();
        let listener = TcpListener::bind_address("127.0.0.1:0", old.clone_weak())
            .await
            .unwrap();
        let mut inventory = Inventory::capture(&[&listener], old.clone_weak()).unwrap();
        let (a, b) = UnixStream::pair().unwrap();
        let send =
            tokio::task::spawn_blocking(move || inventory.offer(a, Duration::from_millis(100)));
        let (pending, staged) = Pending::receive(
            b,
            &[listener.local_addr().unwrap()],
            WAIT,
            &new.clone_weak(),
        )
        .unwrap();
        send.await.unwrap().unwrap_err();
        pending.ready().unwrap_err();
        drop(staged);
        assert!(!old.is_cancelled());
        old.cancel(Cause::Owner);
        old.join().await.unwrap();
    }
}
