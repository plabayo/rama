//! Graceful process replacement for terminating QUIC servers.
//!
//! Use a single [Listeners] set per process. With Rama's socket inventory,
//! start with a default `PendingState<Listeners>` or receive it using
//! `Pending::receive_with`. Track each bound socket with `track_datagram`
//! before calling [Listeners::prepare] through `state_mut()`. Once all
//! services are prepared, `ready()` checks the configuration and activates
//! readers at commit. Pass the returned set to `Inventory::replace_with`.
//!
//! Custom managers using the [Handoff] trait directly must call
//! [Handoff::activate] on first startup too. Keep endpoint drivers outside
//! the serving scope, and bound that scope's grace to [MAX_DRAIN].
//!
//! Each generation sends directly from the public socket. Only the newest
//! reads it. It forwards datagrams bearing a previous issuer's CID directly
//! to that worker, including across NAT rebinding and CID rotation (see
//! [QUIC manageability](https://www.rfc-editor.org/rfc/rfc9312)). TLS,
//! path validation, retirement and packet authentication stay at the owner.
//! Unfinished handshakes (including Retry) can require a reconnect.
//! Never expose the private descriptors or routing keys to untrusted peers.

mod receiver;
mod routes;
mod wire;

use self::{receiver::Receiver, routes::Routes};
use crate::{
    Endpoint, EndpointBuilder,
    driver::{Lifecycle, default_socket_config},
    proxy::backend::{IssuedCids, RoutedConnectionIdGenerator},
};
use parking_lot::Mutex;
use rama_net::{
    address::SocketAddress,
    socket::{
        core::SockRef,
        handoff::{Control, Handoff},
        opts::SocketBuffer,
    },
};
use rama_udp::{DatagramError, DatagramSocket as _};
use rand::TryRng as _;
use std::{io, sync::Arc, task::Waker, time::Duration};
use tokio::net::UdpSocket;

cfg_select! {
    unix => {
        use rama_net::socket::unix::{try_peek, try_send_vectored};
        use std::os::unix::net::{UnixDatagram as Datagram, UnixStream as Lifetime};
        use tokio::net::{UnixDatagram as Inbox, UnixStream as Monitor};

        fn datagrams() -> io::Result<(Datagram, Datagram)> {
            Datagram::pair()
        }

        fn lifetime() -> io::Result<(Lifetime, Lifetime)> {
            Lifetime::pair()
        }
    }
    windows => {
        mod windows;

        use self::windows::{datagrams, lifetime, try_peek, try_send_vectored};
        use std::net::{TcpStream as Lifetime, UdpSocket as Datagram};
        use tokio::net::{TcpStream as Monitor, UdpSocket as Inbox};
    }
}

/// Maximum overlap supported by the routing lease.
pub const MAX_DRAIN: Duration = Duration::from_mins(5);
/// The next offer fails while this many older owners are still draining.
pub const MAX_DRAINING_GENERATIONS: usize = 3;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Owner {
    Current,
    Previous(usize),
}

// Per-generation CID authentication material. Never log the seed.
#[derive(Clone)]
struct RoutingKey([u8; Self::SIZE]);

impl RoutingKey {
    const SIZE: usize = 32;

    fn generate() -> io::Result<Self> {
        let mut key = [0; Self::SIZE];
        rand::rngs::SysRng
            .try_fill_bytes(&mut key)
            .map_err(io::Error::other)?;
        Ok(Self(key))
    }

    fn issuer(&self) -> RoutedConnectionIdGenerator {
        RoutedConnectionIdGenerator::from_key(&self.0)
    }
}

/// A generation's terminating QUIC sockets. Dropping this set does not
/// close endpoints. The inventory retires its descriptors on commit.
#[derive(Default)]
pub struct Listeners {
    incoming: Routes,
    workers: Vec<Worker>,
}

impl Listeners {
    /// Build a gated endpoint in a Tokio runtime. Supply one bound, unconnected
    /// socket per address. The builder retains its configuration except for
    /// the CID generator. UDP payloads must be at most 1472 bytes.
    /// On Windows, preparation probes TCP and UDP loopback synchronously.
    /// Allow up to one second per probe when local filtering blocks traffic.
    pub fn prepare(
        &mut self,
        socket: UdpSocket,
        builder: EndpointBuilder,
    ) -> Result<Endpoint, DatagramError> {
        let addr = socket.local_addr()?;
        if self.workers.iter().any(|worker| worker.addr == addr) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "duplicate QUIC handoff address",
            )
            .into());
        }
        let (worker, endpoint) = Worker::prepare(socket, builder, &mut self.incoming)?;
        self.workers.push(worker);
        Ok(endpoint)
    }

    /// Whether this generation has any terminating listeners to offer.
    pub fn is_empty(&self) -> bool {
        self.workers.is_empty()
    }

    /// Snapshot per-address counters without per-packet atomics.
    pub fn stats(&self) -> impl Iterator<Item = (SocketAddress, Stats)> + '_ {
        self.workers
            .iter()
            .map(|worker| (worker.addr, worker.stats()))
    }
}

impl Handoff for Listeners {
    /// Reject configuration changes which would strand an old endpoint.
    fn check_ready(&self) -> io::Result<()> {
        if !self.incoming.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "handoff must retain terminating QUIC listeners",
            ));
        }
        Ok(())
    }

    /// Enable public reads after COMMIT, or on first startup.
    fn activate(&mut self) {
        for worker in &self.workers {
            worker.activate();
        }
    }

    fn send(&self, control: &Control) -> io::Result<()> {
        self.check_ready()?;
        Routes::send(control, &self.workers)
    }

    fn receive(control: &Control) -> io::Result<Self> {
        Ok(Self {
            incoming: Routes::receive(control)?,
            workers: Vec::new(),
        })
    }

    fn quiesce(&mut self) {
        for worker in &self.workers {
            worker.switch(Phase::Quiesced);
        }
    }

    fn rollback(&mut self) {
        self.activate();
    }

    fn commit(&mut self) {
        // Only the successor may keep earlier liveness streams open.
        for worker in self.workers.drain(..) {
            worker.drain();
            let stats = worker.stats();
            rama_core::telemetry::tracing::info!(
                address = %worker.addr, forwarded = stats.forwarded, frames = stats.forwarded_frames,
                dropped = stats.dropped,
                retired = stats.retired, "QUIC handoff reader stopped"
            );
            let mut state = worker.state.lock();
            state.previous.clear();
            state.router = None;
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Phase {
    Staged,
    Active,
    Quiesced,
    Draining,
}

struct State {
    phase: Phase,
    reader: Option<Waker>,
    previous: Vec<routes::Route>,
    router: Option<IssuedCids<Owner>>,
    shutdown: Option<Lifecycle>,
    stats: Stats,
}

/// Per-listener forwarding outcomes during all drains serviced by this reader.
#[derive(Debug, Default, Clone, Copy)]
#[non_exhaustive]
pub struct Stats {
    /// Datagrams accepted by the private sender. On Windows a successful
    /// UDP send does not guarantee delivery to the draining worker.
    pub forwarded: u64,
    /// Successful private writes. Each may carry multiple forwarded datagrams.
    pub forwarded_frames: u64,
    /// Invalid public receive entries and individual datagrams refused
    /// by the private sender. Excludes undetectable kernel queue losses.
    pub dropped: u64,
    /// Routes removed on expiry or owner shutdown.
    pub retired: u64,
}

/// The controller owns no endpoint handle. Dropping the endpoint closes its
/// private receiver even when an inventory still holds a route to it.
struct Worker {
    addr: SocketAddress,
    key: RoutingKey,
    forward: Datagram,
    group_limit: usize,
    owner: Lifetime,
    state: Arc<Mutex<State>>,
}

fn forwarding_pair() -> io::Result<(Datagram, Inbox)> {
    let (forward, receive) = datagrams()?;
    // Absorb bursts without ever blocking the public reader. Darwin
    // limits the receive queue, Linux charges the sending socket.
    SocketBuffer::Send.grow(&SockRef::from(&forward), crate::DEFAULT_SOCKET_BUFFER_SIZE);
    SocketBuffer::Receive.grow(&SockRef::from(&receive), crate::DEFAULT_SOCKET_BUFFER_SIZE);
    forward.set_nonblocking(true)?;
    receive.set_nonblocking(true)?;
    let receive = Inbox::from_std(receive)?;
    Ok((forward, receive))
}

impl Worker {
    fn prepare(
        socket: UdpSocket,
        mut builder: EndpointBuilder,
        routes: &mut Routes,
    ) -> Result<(Self, Endpoint), DatagramError> {
        let addr = SocketAddress::from(socket.local_addr()?);
        let mut config = builder.take_config()?;
        if config.get_max_udp_payload_size() > wire::PAYLOAD as u64 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "QUIC handoff requires UDP payloads of at most 1472 bytes",
            )
            .into());
        }
        let public = default_socket_config().wrap_shared(socket.into_std()?)?;
        let caps = public.capabilities();
        let group_limit = if caps.max_receive_segments > 1 {
            crate::driver::receive_slot_size(caps, &config)
        } else {
            0
        };
        #[cfg(windows)]
        let group_limit = group_limit.min(rama_udp::MAX_UDP_PAYLOAD_IPV4 - wire::HEADER);
        let (owner, reader) = lifetime()?;
        owner.set_nonblocking(true)?;
        reader.set_nonblocking(true)?;
        let reader = Monitor::from_std(reader)?;
        let (forward, receive) = forwarding_pair()?;
        let key = RoutingKey::generate()?;
        let issuer = key.issuer();
        config.set_cid_generator(Arc::new(move || Box::new(issuer.clone())));
        // Leave the offer intact until every fallible preparation step succeeds.
        let state = Arc::new(Mutex::new(State {
            phase: Phase::Staged,
            reader: None,
            previous: Vec::new(),
            router: None,
            shutdown: None,
            stats: Stats::default(),
        }));
        let socket = Receiver::new(public, reader, receive, state.clone())?;
        let endpoint = builder.with_config(config).with_datagram_socket(socket)?;
        {
            let mut state = state.lock();
            state.shutdown = Some(endpoint.shutdown_trigger());
            state.previous = routes.take(addr);
            if !state.previous.is_empty() {
                let mut router = IssuedCids::new(1024);
                router.register(Owner::Current, key.issuer());
                for route in &state.previous {
                    router.register(route.id, route.key.issuer());
                }
                state.router = Some(router);
            }
        }
        Ok((
            Self {
                addr,
                key,
                forward,
                group_limit,
                owner,
                state,
            },
            endpoint,
        ))
    }

    /// Snapshot counters without updating an atomic on every packet.
    fn stats(&self) -> Stats {
        self.state.lock().stats
    }

    /// Begin accepting public traffic after commit, or resume on rollback.
    fn activate(&self) {
        self.switch(Phase::Active);
    }

    /// Stop public reads synchronously. Continue receiving forwarded traffic.
    fn drain(&self) {
        self.switch(Phase::Draining);
    }

    fn switch(&self, phase: Phase) {
        let reader = {
            let mut state = self.state.lock();
            if state.phase == Phase::Staged && phase == Phase::Active {
                // Start the predecessor's drain lease at activation. Never
                // restart a full lease for an earlier generation.
                if let Some(first) = state.previous.first_mut() {
                    first.start_drain();
                }
            }
            state.phase = phase;
            state.reader.take()
        };
        if let Some(waker) = reader {
            waker.wake();
        }
    }
}

#[cfg(test)]
mod tests;
