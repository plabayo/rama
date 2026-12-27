//! Start the installed executable with the original arguments.

use rama::{
    error::{BoxError, BoxErrorExt as _},
    futures::future::join_all,
    graceful::{Cause, WeakScope},
    net::{
        address::SocketAddress,
        socket::{SocketOptions, handoff::Command},
    },
    quic::{
        Endpoint, EndpointBuilder,
        handoff::{Listeners, MAX_DRAIN},
    },
    serve::service::metrics,
    tcp::server::{
        TcpListener,
        handoff::{Inventory, Pending, PendingState, Sockets},
    },
    telemetry::tracing,
    tls::acme::Identity,
};
use std::{
    env, io,
    path::{Path, PathBuf},
    thread,
    time::{Duration, Instant},
};
use tokio::{net::UdpSocket, task::spawn_blocking};

cfg_select! {
    unix => {
        use tokio::signal::unix::{Signal as Requests, SignalKind, signal};
    }
    windows => {
        use rama::{
            graceful::windows::{Request, Subscription as Requests},
            tcp::server::handoff::windows::Readers,
        };
    }
}

const TIMEOUT: Duration = Duration::from_secs(30);

// DNS propagation alone can outlast the socket transfer deadline.
// Allow a 600 s order, 30 s cleanup and scheduling margin before transfer.
const MAINTENANCE_TIMEOUT: Duration = Duration::from_secs(660);

pub(super) struct Transfer {
    requests: Requests,
    incoming: Sockets,
    executable: PathBuf,
    grace: Option<Duration>,
    pending: PendingState<Listeners>,
    inventory: Inventory,
    pub(super) identities: Vec<Identity>,
}

impl Transfer {
    pub(super) async fn new(
        scope: WeakScope,
        successor: bool,
        grace: Option<Duration>,
    ) -> Result<Self, BoxError> {
        // Install before compiling the script, restoring credentials or
        // waiting for health checks. Signals during preparation coalesce.
        let requests = cfg_select! {
            unix => signal(SignalKind::user_defined2())?,
            windows => Request::Handoff.subscribe()?,
        };
        let inventory = Inventory::new(scope.clone())?;
        let executable = env::current_exe()?;
        let (pending, incoming) = if successor {
            spawn_blocking(move || {
                let stream = Pending::control()?;
                Pending::receive_with::<Listeners>(stream, TIMEOUT, &scope)
            })
            .await??
        } else {
            (PendingState::default(), Sockets::default())
        };
        Ok(Self {
            inventory,
            requests,
            incoming,
            executable,
            grace,
            pending,
            identities: Vec::new(),
        })
    }

    pub(super) fn take(&mut self, addr: SocketAddress) -> Option<io::Result<TcpListener>> {
        let listener = self.incoming.take_tcp(addr.into())?;
        Some(self.track(&listener).map(|()| listener))
    }

    pub(super) fn track(&self, listener: &TcpListener) -> io::Result<()> {
        self.inventory.track(listener)
    }

    #[cfg(windows)]
    pub(super) fn readers(&self) -> Readers {
        self.inventory.readers()
    }

    pub(super) fn take_udp(&mut self, addr: SocketAddress) -> Option<UdpSocket> {
        self.incoming.take_udp(addr.into())
    }

    pub(super) fn track_udp(&self, socket: &UdpSocket) -> io::Result<()> {
        self.inventory.track_datagram(socket)
    }

    pub(super) fn terminal(
        &mut self,
        addr: SocketAddress,
        builder: EndpointBuilder,
    ) -> Result<Endpoint, BoxError> {
        if self.grace.is_none_or(|d| d.is_zero() || d > MAX_DRAIN) {
            return Err(BoxError::from_static_str(
                "HTTP/3 handoff requires --graceful in (0, 300] seconds",
            ));
        }
        let socket = if let Some(socket) = self.take_udp(addr) {
            socket
        } else {
            bind_udp(addr)?
        };
        self.track_udp(&socket)?;
        Ok(self.pending.state_mut().prepare(socket, builder)?)
    }

    pub(super) fn is_successor(&self) -> bool {
        self.pending.is_successor()
    }

    pub(super) async fn commit(self, scope: WeakScope) -> Result<(), BoxError> {
        if self.inventory.is_empty() {
            return Err(BoxError::from_static_str(
                "handoff requires a transferable socket",
            ));
        }
        drop(self.incoming);
        let mut requests = self.requests;
        let executable = self.executable;
        let hold = scope.try_hold()?;
        let pending = self.pending;
        let mut quic = if pending.is_successor() {
            let active = spawn_blocking(move || pending.ready()).await??;
            metrics::record_replacement(true);
            active
        } else {
            pending.ready()?
        };
        let mut inventory = self.inventory;
        let identities = self.identities;
        hold.into_spawn_task(async move {
            loop {
                tokio::select! {
                    _ = scope.cancelled() => return,
                    request = requests.recv() => if request.is_none() { return },
                }
                // Freeze maintenance before the successor snapshots the store.
                // Keep accepting requests and serving proofs while waiting.
                if !identities.is_empty() {
                    tracing::info!(
                        timeout_secs = MAINTENANCE_TIMEOUT.as_secs(),
                        "waiting for ACME maintenance before handoff"
                    );
                }

                let pause = join_all(identities.iter().map(Identity::pause_maintenance));
                let _paused = tokio::select! {
                    biased;
                    _ = scope.cancelled() => return,
                    result = tokio::time::timeout(MAINTENANCE_TIMEOUT, pause) => match result {
                        Ok(guards) => guards,
                        Err(_elapsed) => {
                            metrics::record_replacement(false);
                            tracing::warn!(identities = identities.len(), "ACME maintenance still active, continuing to serve");
                            continue;
                        }
                    }
                };
                let started = Instant::now();
                let mut cmd = successor_command(&executable);
                let attempt = spawn_blocking(move || {
                    let result = if quic.is_empty() {
                        inventory.replace(&mut cmd, TIMEOUT)
                    } else {
                        inventory.replace_with(&mut cmd, TIMEOUT, &mut quic)
                    };
                    (inventory, quic, result)
                })
                .await;
                match attempt {
                    Ok((_, _, Ok(child))) => {
                        tracing::info!(pid = child.id(), ready_ms = started.elapsed().as_millis() as u64, "successor ready, draining");
                        // The worker outlives this process. Reap an early exit during drain.
                        thread::spawn(move || {
                            let mut child = child;
                            match child.wait() {
                                Ok(status) if status.success() => {}
                                Ok(status) => tracing::warn!(pid = child.id(), %status, "successor exited during drain"),
                                Err(error) => tracing::error!(%error, "could not reap successor"),
                            }
                        });
                        return;
                    }
                    Ok((retained, active, Err(error))) => {
                        quic = active;
                        metrics::record_replacement(false);
                        inventory = retained;
                        tracing::error!(%error, rollback_ms = started.elapsed().as_millis() as u64, "successor failed, continuing to serve");
                    }
                    Err(error) => {
                        // A panicking task lost the inventory at an unknown
                        // point in the handshake. Let the supervisor restart us.
                        tracing::error!(%error, "handoff supervisor stopped");
                        scope.abort(Cause::error(error));
                        return;
                    }
                }
            }
        });
        Ok(())
    }
}

fn successor_command(executable: &Path) -> Command {
    let mut cmd = Command::new(executable);
    let mut args = env::args_os().skip(1);
    for arg in args.by_ref() {
        cmd.arg(&arg);
        if arg == "--handoff" {
            cmd.arg("--handoff-child");
            break;
        }
    }
    cmd.args(args.skip_while(|arg| arg == "--handoff-child"));
    cmd
}

pub(super) fn bind_udp(addr: SocketAddress) -> io::Result<UdpSocket> {
    let socket = SocketOptions {
        address: Some(addr),
        #[cfg(windows)]
        exclusive_address_use: Some(true),
        ..SocketOptions::default_udp()
    }
    .try_build_socket(addr.into())?;
    socket.set_nonblocking(true)?;
    UdpSocket::from_std(socket.into())
}
