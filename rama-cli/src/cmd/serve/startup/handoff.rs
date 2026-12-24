//! SIGUSR2 starts the installed executable with the original arguments.
//! The private stdin socket belongs exclusively to a replacement attempt.

use super::*;
use rama::{
    futures::future::join_all,
    tcp::server::handoff::{Inventory, Pending, Sockets},
    telemetry::tracing,
    tls::acme::Identity,
};
use std::{
    io,
    os::{fd::AsFd, unix::net::UnixStream},
    process::Command,
    time::Duration,
};
use tokio::{
    signal::unix::{SignalKind, signal},
    task::spawn_blocking,
};

const TIMEOUT: Duration = Duration::from_secs(30);

// DNS propagation alone can outlast the socket transfer deadline.
// Allow a 600 s order, 30 s cleanup and scheduling margin before transfer.
const MAINTENANCE_TIMEOUT: Duration = Duration::from_secs(660);

pub(super) struct Transfer {
    incoming: Sockets,
    pending: Option<Pending>,
    inventory: Inventory,
    count: usize,
    pub(super) identities: Vec<Identity>,
}

impl Transfer {
    pub(super) async fn new(scope: WeakScope, successor: bool) -> Result<Self, BoxError> {
        let inventory = Inventory::new(scope.clone())?;
        let (pending, incoming) = if successor {
            let (pending, sockets) = spawn_blocking(move || {
                let stream = UnixStream::from(io::stdin().as_fd().try_clone_to_owned()?);
                Pending::receive_sockets(stream, TIMEOUT, &scope)
            })
            .await??;
            (Some(pending), sockets)
        } else {
            (None, Sockets::default())
        };
        Ok(Self {
            inventory,
            incoming,
            pending,
            count: 0,
            identities: Vec::new(),
        })
    }

    pub(super) fn take(&mut self, addr: SocketAddress) -> Option<io::Result<TcpListener>> {
        let index = self
            .incoming
            .tcp
            .iter()
            .position(|l| l.local_addr().ok() == Some(addr.into()))?;
        let listener = self.incoming.tcp.swap_remove(index);
        Some(self.track(&listener).map(|()| listener))
    }

    pub(super) fn track(&mut self, listener: &TcpListener) -> io::Result<()> {
        self.inventory.track(listener)?;
        self.count += 1;
        Ok(())
    }

    pub(super) fn take_udp(&mut self, addr: SocketAddress) -> Option<tokio::net::UdpSocket> {
        let index = self
            .incoming
            .udp
            .iter()
            .position(|s| s.local_addr().ok() == Some(addr.into()))?;
        Some(self.incoming.udp.swap_remove(index))
    }

    pub(super) fn track_udp(&mut self, socket: &tokio::net::UdpSocket) -> io::Result<()> {
        self.inventory.track_datagram(socket)?;
        self.count += 1;
        Ok(())
    }

    pub(super) fn is_successor(&self) -> bool {
        self.pending.is_some()
    }

    pub(super) async fn commit(self, scope: WeakScope) -> Result<(), BoxError> {
        if self.count == 0 {
            return Err(BoxError::from_static_str(
                "handoff requires a transferable socket",
            ));
        }
        drop(self.incoming);
        let mut requests = signal(SignalKind::user_defined2())?;
        let executable = std::env::current_exe()?;
        let hold = scope.try_hold()?;
        if let Some(pending) = self.pending {
            spawn_blocking(move || pending.ready()).await??;
            rama::serve::service::metrics::record_replacement(true);
        }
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
                            rama::serve::service::metrics::record_replacement(false);
                            tracing::warn!(identities = identities.len(), "ACME maintenance still active, continuing to serve");
                            continue;
                        }
                    }
                };
                let mut cmd = successor_command(&executable);
                let attempt = spawn_blocking(move || {
                    let result = inventory.replace(&mut cmd, TIMEOUT);
                    (inventory, result)
                })
                .await;
                match attempt {
                    Ok((_, Ok(child))) => {
                        tracing::info!(pid = child.id(), "successor ready, draining");
                        // The worker outlives this process. Reap an early exit during drain.
                        std::thread::spawn(move || {
                            let mut child = child;
                            let _wait = child.wait();
                        });
                        return;
                    }
                    Ok((retained, Err(error))) => {
                        rama::serve::service::metrics::record_replacement(false);
                        inventory = retained;
                        tracing::error!(%error, "successor failed, continuing to serve");
                    }
                    Err(error) => {
                        tracing::error!(%error, "handoff supervisor stopped");
                        return;
                    }
                }
            }
        });
        Ok(())
    }
}

fn successor_command(executable: &std::path::Path) -> Command {
    let mut cmd = Command::new(executable);
    let mut args = std::env::args_os().skip(1);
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
