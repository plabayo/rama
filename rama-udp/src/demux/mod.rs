//! One listening socket's datagrams, split into an association per client.

use std::{
    fmt,
    io::{self, IoSliceMut},
    num::NonZeroUsize,
    sync::Arc,
    task::{Context, Poll, ready},
    time::Duration,
};

use ahash::{HashMap, HashSet};
use parking_lot::Mutex;
use rama_core::{
    Service,
    bytes::Bytes,
    error::BoxError,
    extensions::{Extensions, ExtensionsRef},
    graceful::{Scope, WeakScope},
    layer::IntoErr,
    rt::IdleGuard,
    service::BoxService,
    telemetry::tracing,
};
use rama_net::{
    address::{SocketAddress, ip::IntoCanonicalIpAddr as _},
    client::ConnectorTarget,
    stream::Socket,
};
use tokio::{
    sync::mpsc,
    task::{Id, JoinSet},
};

use crate::{
    DatagramCapabilities, DatagramChannelConfig, DatagramChannelSocket, DatagramError,
    DatagramIngress, DatagramMetadata, DatagramSender, DatagramSocket, RetainedDatagram,
    SendDatagram, SharedQueueBudget,
    channel::budget::{AdmissionError, Charge, QueueBudgets},
    meta::validate_slots,
    sys,
};

mod budget;
pub use budget::{DemuxBytes, InvalidDemuxBytes};

mod drops;
use drops::DropCause;
pub use drops::{DemuxDropCounts, DemuxDrops};

mod host;
use host::HostAddresses;

mod receive;
use receive::{ReceiveBatch, scratch_budget};

mod reply;
use reply::{Reader, ReplyEvent, ReplyLease, ReplySockets};

/// Bounds of a [`DatagramDemux`].
#[derive(Debug, Clone, Copy)]
pub struct DemuxConfig {
    /// Associations open at once; datagrams that would open another are dropped.
    pub associations: NonZeroUsize,
    /// Datagrams queued per association; later ones are dropped until it catches up.
    pub queue: NonZeroUsize,
    /// An association that receives nothing for this long is closed.
    pub idle_timeout: Duration,
    /// The receive buffer, and the payload bytes queued per association and in total.
    pub bytes: DemuxBytes,
}

/// The addresses an association is fixed to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct Addresses {
    local: SocketAddress,
    peer: SocketAddress,
}

impl Addresses {
    #[inline(always)]
    fn new(local: SocketAddress, peer: SocketAddress) -> Self {
        Self {
            local: local.into_canonical_ip_addr(),
            peer: peer.into_canonical_ip_addr(),
        }
    }

    #[inline(always)]
    fn interface(&self) -> Option<u32> {
        self.local.interface_zone()
    }

    #[inline]
    fn needs_host_lookup(
        &self,
        listening: SocketAddress,
        has_target: bool,
        via_reply: bool,
    ) -> bool {
        via_reply
            || (has_target
                && self.local.port() == listening.port()
                && listening.ip_addr().is_unspecified())
    }

    #[inline(always)]
    fn reply_address(&self) -> SocketAddress {
        self.local
    }
}

#[derive(Debug)]
struct Entry {
    ingress: DatagramIngress,
    generation: u64,
}

#[derive(Debug, Default)]
struct Registry {
    associations: HashMap<Addresses, Entry>,
    next_generation: u64,
}

/// Splits the datagrams of one listening socket into an association per `(local, peer)`
/// address pair, each served by its own service as a [`DemuxedSocket`]: the datagram
/// counterpart of accepting connections.
///
/// Every association is bounded: by [`DemuxConfig::associations`], by its queue and its
/// [`DemuxBytes::association`], and by its idle timeout, and all end when the demux stops
/// serving; every datagram dropped is counted in its [`DemuxDrops`]. A reply leaves the
/// listening socket for the association's peer only, from the address the client sent to. A
/// transparently redirected datagram, whose original destination is not the listening address,
/// cannot be answered from there; it is dropped rather than answered from the wrong address,
/// unless the socket selects a reply's whole source ([`DatagramCapabilities::send_source_port`]
/// with `send_source_ip`), as a transparent proxy flow does, or the demux can bind a socket at
/// that destination ([`DatagramDemux::with_reply_sockets`]): then every original destination is
/// an association of its own, answered from that destination. A redirected association carries
/// its original destination as its [`ConnectorTarget`], which one addressed to this listener
/// itself never has (its port and its IP, or for a wildcard listener also loopback or any of
/// the host's addresses), so a bridge cannot loop it back. Admission and inspection limits
/// belong to the association's service.
pub struct DatagramDemux<S> {
    socket: S,
    config: DemuxConfig,
    registry: Arc<Mutex<Registry>>,
    /// Payload bytes queued across all associations.
    queued: SharedQueueBudget,
    host: HostAddresses,
    reply_sockets: Option<BoxService<SocketAddress, S, BoxError>>,
    shared_budget: Option<SharedQueueBudget>,
    drops: DemuxDrops,
}

impl<S: fmt::Debug> fmt::Debug for DatagramDemux<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DatagramDemux")
            .field("socket", &self.socket)
            .field("config", &self.config)
            .field("drops", &self.drops)
            .finish_non_exhaustive()
    }
}

/// A demux that stops serving ends its associations too: nothing more arrives for them.
impl<S> Drop for DatagramDemux<S> {
    fn drop(&mut self) {
        let entries = std::mem::take(&mut self.registry.lock().associations);
        drop(entries);
    }
}

impl<S: DatagramSocket> DatagramDemux<S> {
    pub fn new(socket: S, config: DemuxConfig) -> Self {
        Self {
            socket,
            config,
            registry: Arc::default(),
            queued: SharedQueueBudget::new(config.bytes.queued()),
            host: HostAddresses::new(),
            reply_sockets: None,
            shared_budget: None,
            drops: DemuxDrops::new(),
        }
    }

    rama_utils::macros::generate_set_and_with! {
        /// Count the datagrams this demux drops in `drops`, which other demuxes may share.
        pub fn drops(mut self, drops: DemuxDrops) -> Self {
            self.drops = drops;
            self
        }
    }

    /// The counts of the datagrams this demux drops, readable while it serves.
    #[must_use]
    pub fn drops(&self) -> DemuxDrops {
        self.drops.clone()
    }

    rama_utils::macros::generate_set_and_with! {
        /// Hold what this demux queues within `budget` too, which other demuxes may share.
        pub fn shared_budget(mut self, budget: SharedQueueBudget) -> Self {
            self.shared_budget = Some(budget);
            self
        }
    }

    /// Answer a redirected datagram the listening socket cannot from a socket that `bind`
    /// binds at its original destination, as a transparent proxy must for a client that
    /// accepts replies only from where it sent to.
    ///
    /// Associations addressed to one destination share its socket, which closes with the
    /// last of them and is read too, since redirection may deliver to it. The first
    /// datagram waits for a new bind and later datagrams to that destination are dropped
    /// while the bind is pending. Link-local destinations require a scope ID. On Linux, a
    /// [`UdpSocketFactory`](crate::UdpSocketFactory) binds such sockets when its
    /// [`SocketOptions`](rama_net::socket::SocketOptions) set `ip_transparent`,
    /// `ip_transparent_v6` and `reuse_address`.
    #[must_use]
    pub fn with_reply_sockets<B>(mut self, bind: B) -> Self
    where
        B: Service<SocketAddress, Output = S, Error: Into<BoxError>>,
    {
        self.reply_sockets = Some(IntoErr::<_, BoxError>::new(bind).boxed());
        self
    }

    /// Serve every new association with `service`, spawned on `scope`, until the listening
    /// socket fails or `scope`'s graceful shutdown begins.
    pub async fn serve<Svc>(
        mut self,
        weak_scope: WeakScope,
        service: Svc,
    ) -> Result<(), DatagramError>
    where
        S: Send + 'static,
        S::Sender: Clone,
        Svc: Service<DemuxedSocket<S::Sender>, Error: Into<BoxError>> + Clone,
    {
        let listening = self
            .socket
            .local_addr()
            .map_err(DatagramError::Io)?
            .into_canonical_ip_addr();
        let capabilities = self.socket.capabilities();
        let bytes = self.config.bytes;
        let budgets = QueueBudgets {
            demux: Some(self.queued.clone()),
            shared: self.shared_budget.clone(),
        };
        let channel = DatagramChannelConfig::new(self.config.queue, bytes.association())
            .with_budgets(budgets.clone());
        let scratch = scratch_budget();
        let mut buffer = ReceiveBatch::new(
            bytes.receive().get(),
            capabilities.max_receive_batch,
            &scratch,
        );
        let (incoming, mut from_reply_sockets) = mpsc::unbounded_channel();
        let mut reply = self.reply_sockets.take().map(|bind| ReplySockets {
            bind,
            bound: HashMap::default(),
            reader: Reader {
                incoming,
                budgets: budgets.clone(),
                slots: SharedQueueBudget::new(self.config.queue),
                drops: self.drops.clone(),
                receive_bytes: bytes.receive().get(),
                scratch,
            },
        });
        let mut pending = Pending::new(self.config.associations.get());
        // Serving holds the scope, so every association opened until the cancel is admitted.
        let Ok(scope) = weak_scope.try_hold() else {
            tracing::debug!("scope closed: not serving");
            return Ok(());
        };
        let context = ServeContext {
            listening,
            capabilities,
            channel,
            scope,
            service,
        };
        let mut cancelled = std::pin::pin!(weak_scope.cancelled());
        loop {
            let input = tokio::select! {
                received = buffer.recv(&mut self.socket) => {
                    let batch = match received {
                        Ok(batch) => batch,
                        Err(error) if sys::is_datagram_receive_error(&error) => {
                            tracing::trace!(%error, "ignored error of an earlier reply");
                            continue;
                        }
                        Err(error) => return Err(error),
                    };
                    for (metadata, payload, observation) in buffer.entries(batch) {
                        if let Err(error) = metadata.validate(payload.len()) {
                            tracing::trace!(%error, peer = %metadata.peer, "dropped invalid datagram");
                            self.drops.record(DropCause::Invalid, 1);
                            continue;
                        }
                        self.route_counted(Packet::Borrowed { metadata, observation, payload: &payload[..metadata.len] }, reply.as_ref(), &mut pending, &budgets, &context);
                    }
                    continue;
                }
                Some(event) = from_reply_sockets.recv(), if reply.is_some() => {
                    match event {
                        ReplyEvent::Retired(local) => {
                            if let Some(reply) = &mut reply {
                                reply.bound.remove(&local);
                            }
                            continue;
                        }
                        ReplyEvent::Datagram(packet, slot) => {
                            drop(slot);
                            Packet::Staged(packet)
                        }
                    }
                }
                Some(job) = pending.jobs.join_next_with_id(), if !pending.jobs.is_empty() => {
                    let id = match &job {
                        Ok((id, _)) => *id,
                        Err(error) => error.id(),
                    };
                    if let Some(opening) = pending.take(id) {
                        let datagrams = opening.packet.datagram.metadata.segment_count();
                        let result = match job {
                            Ok((_, result)) => self.finish_job(opening, result, reply.as_mut(), &mut pending, &context),
                            Err(error) => {
                                tracing::debug!(%error, "datagram opening job stopped");
                                Err(DropCause::NoReplySocket)
                            }
                        };
                        if let Err(cause) = result {
                            self.drops.record(cause, if matches!(cause, DropCause::Invalid) { 1 } else { datagrams });
                        }
                    }
                    continue;
                }
                () = &mut cancelled => return Ok(()),
            };
            self.route_counted(input, reply.as_ref(), &mut pending, &budgets, &context);
        }
    }

    fn route_counted<Svc>(
        &mut self,
        packet: Packet<'_>,
        reply: Option<&ReplySockets<S>>,
        pending: &mut Pending<S>,
        budgets: &QueueBudgets,
        context: &ServeContext<Svc>,
    ) where
        S::Sender: Clone,
        Svc: Service<DemuxedSocket<S::Sender>, Error: Into<BoxError>> + Clone,
    {
        let &DatagramMetadata {
            len, segment_size, ..
        } = packet.metadata();
        if let Err(cause) = self.route(packet, reply, pending, budgets, context) {
            let count = if matches!(cause, DropCause::Invalid) {
                1
            } else {
                DatagramMetadata::segment_count_for(len, segment_size)
            };
            self.drops.record(cause, count);
        }
    }

    fn route<Svc>(
        &mut self,
        packet: Packet<'_>,
        reply: Option<&ReplySockets<S>>,
        pending: &mut Pending<S>,
        budgets: &QueueBudgets,
        context: &ServeContext<Svc>,
    ) -> Result<(), DropCause>
    where
        S::Sender: Clone,
        Svc: Service<DemuxedSocket<S::Sender>, Error: Into<BoxError>> + Clone,
    {
        let metadata = packet.metadata();
        let listening = context.listening;
        let local = match &packet {
            // A reply socket's datagrams belong to the destination it serves.
            Packet::Staged(packet) => packet
                .bound
                .or(metadata.original_destination)
                .unwrap_or(metadata.local),
            Packet::Borrowed { .. } => metadata.original_destination.unwrap_or(metadata.local),
        };
        let local = if metadata.original_destination.is_none() && local.ip_addr().is_unspecified() {
            listening
        } else {
            local
        };
        let addresses = Addresses::new(local, metadata.peer);
        let ingress = {
            let registry = self.registry.try_lock().ok_or(DropCause::RegistryBusy)?;
            match registry.associations.get(&addresses) {
                Some(entry) => Some(entry.ingress.clone()),
                None if registry.associations.len() == self.config.associations.get() => {
                    return Err(DropCause::AssociationLimit);
                }
                None => None,
            }
        };
        if let Some(ingress) = ingress {
            match packet {
                Packet::Borrowed {
                    metadata,
                    payload,
                    observation,
                } => ingress.deliver_validated(metadata, None, observation, || {
                    Bytes::copy_from_slice(payload)
                }),
                Packet::Staged(packet) => packet.deliver(&ingress),
            }
            .map_err(DropCause::from)?;
            return Ok(());
        }

        let from_listener = context.can_reply_from(listening, addresses.local);
        let redirected = matches!(packet, Packet::Staged(_));
        let via_reply = redirected || !from_listener;
        if via_reply
            && (reply.is_none() || (!redirected && metadata.original_destination.is_none()))
        {
            return Err(DropCause::Unanswerable);
        }

        let mut target =
            (via_reply || metadata.original_destination.is_some()).then_some(addresses.local);
        let needs_host = if let Some(destination) = target {
            if context.is_listener_destination(listening, destination) {
                target = None;
            }
            addresses.needs_host_lookup(listening, target.is_some(), via_reply)
        } else {
            false
        };

        if pending.destinations.contains(&addresses.reply_address()) {
            return Err(DropCause::ReplyPending);
        }
        let host = if needs_host {
            match self.host.contains(addresses.local) {
                Ok(true) if via_reply => return Err(DropCause::RedirectedFromHost),
                Ok(true) => {
                    target = None;
                    None
                }
                Ok(false) => None,
                Err(snapshot) => Some(snapshot),
            }
        } else {
            None
        };
        if host.is_some() && pending.is_full() {
            return Err(DropCause::ReplyPending);
        }
        let opening = Opening {
            addresses,
            target,
            via_reply,
            packet: packet.stage(budgets)?,
        };
        if let Some(snapshot) = host {
            return pending.start(opening, async move {
                JobResult::Host(snapshot.wait(addresses.local).await)
            });
        }
        self.open_or_bind(opening, reply, pending, context)
    }

    fn finish_job<Svc>(
        &self,
        mut opening: Opening,
        result: JobResult<S>,
        reply: Option<&mut ReplySockets<S>>,
        pending: &mut Pending<S>,
        context: &ServeContext<Svc>,
    ) -> Result<(), DropCause>
    where
        S::Sender: Clone,
        Svc: Service<DemuxedSocket<S::Sender>, Error: Into<BoxError>> + Clone,
    {
        match result {
            JobResult::Host(true) if opening.via_reply => Err(DropCause::RedirectedFromHost),
            JobResult::Host(own) => {
                if own {
                    opening.target = None;
                }
                self.open_or_bind(opening, reply.as_deref(), pending, context)
            }
            JobResult::Bound(result) => {
                let address = opening.addresses.reply_address();
                let socket = result.map_err(|error| {
                    tracing::debug!(%error, local = %address, "no datagram reply socket at destination");
                    DropCause::NoReplySocket
                })?;
                let reply = reply.ok_or(DropCause::Unanswerable)?;
                let lease = reply.install(address, socket, &context.scope);
                self.open(opening, Some(lease), context)
            }
        }
    }

    fn open_or_bind<Svc>(
        &self,
        opening: Opening,
        reply: Option<&ReplySockets<S>>,
        pending: &mut Pending<S>,
        context: &ServeContext<Svc>,
    ) -> Result<(), DropCause>
    where
        S::Sender: Clone,
        Svc: Service<DemuxedSocket<S::Sender>, Error: Into<BoxError>> + Clone,
    {
        if !opening.via_reply {
            return self.open(opening, None, context);
        }
        let address = opening.addresses.reply_address();
        let reply = reply.ok_or(DropCause::Unanswerable)?;
        if let Some(bound) = reply.bound.get(&address) {
            let lease = bound.upgrade().ok_or(DropCause::ReplyPending)?;
            return self.open(opening, Some(lease), context);
        }
        if reply.bound.len() + pending.openings.len() >= self.config.associations.get() {
            return Err(DropCause::ReplyPending);
        }
        let bind = reply.bind.clone();
        pending.start(opening, async move {
            JobResult::Bound(bind.serve(address).await)
        })
    }

    fn open<Svc>(
        &self,
        opening: Opening,
        reply: Option<ReplyLease<S::Sender>>,
        context: &ServeContext<Svc>,
    ) -> Result<(), DropCause>
    where
        S::Sender: Clone,
        Svc: Service<DemuxedSocket<S::Sender>, Error: Into<BoxError>> + Clone,
    {
        let Opening {
            addresses,
            packet,
            target,
            ..
        } = opening;
        let listener = reply.is_none();
        let full_source = listener && full_source(context.capabilities);
        let sender = DemuxedSender {
            inner: reply.as_ref().map_or_else(
                || self.socket.create_sender(),
                |lease| lease.sender.lock().clone(),
            ),
            peer: addresses.peer,
            source: (full_source || (listener && context.listening.ip_addr().is_unspecified()))
                .then_some(addresses.local),
            full_source,
            source_interface: addresses.interface(),
        };
        let mut receive = context.capabilities;
        if let Some(lease) = &reply {
            // Either listening socket can receive subsequent packets for this association.
            receive.max_receive_segments = receive
                .max_receive_segments
                .max(lease.receive.max_receive_segments);
            receive.receive_ecn |= lease.receive.receive_ecn;
            receive.receive_local_ip |= lease.receive.receive_local_ip;
            receive.receive_interface |= lease.receive.receive_interface;
            receive.receive_original_destination = true;
            receive.receive_timestamp |= lease.receive.receive_timestamp;
            receive.receive_mark |= lease.receive.receive_mark;
        }
        let (mut channel, ingress) = DatagramChannelSocket::new(
            addresses.local,
            addresses.peer,
            sender,
            context.channel.clone().with_receive_capabilities(receive),
        );
        channel.reject_truncated();
        packet.deliver(&ingress).map_err(DropCause::from)?;
        let generation = {
            let mut registry = self.registry.try_lock().ok_or(DropCause::RegistryBusy)?;
            if registry.associations.len() == self.config.associations.get() {
                return Err(DropCause::AssociationLimit);
            }
            let generation = registry.next_generation;
            let std::collections::hash_map::Entry::Vacant(entry) =
                registry.associations.entry(addresses)
            else {
                return Err(DropCause::RegistryBusy);
            };
            entry.insert(Entry {
                ingress,
                generation,
            });
            registry.next_generation = generation.wrapping_add(1);
            generation
        };
        if let Some(destination) = target {
            channel
                .extensions()
                .insert(ConnectorTarget::Socket(destination));
        }
        let socket = DemuxedSocket {
            channel,
            interface: addresses.interface(),
            idle: IdleGuard::new(self.config.idle_timeout),
            release: Some(Release {
                registry: self.registry.clone(),
                addresses,
                generation,
            }),
            reply,
        };
        let service = context.service.clone();
        // Boxed in the task: spawning moves the task future several
        // times, which then copies a pointer, not the service's state.
        context.scope.spawn_task(async move {
            if let Err(error) = Box::pin(service.serve(socket)).await {
                let error: BoxError = error.into();
                tracing::debug!(%error, "datagram association ended with an error");
            }
        });
        Ok(())
    }
}

struct ServeContext<Svc> {
    listening: SocketAddress,
    capabilities: DatagramCapabilities,
    channel: DatagramChannelConfig,
    scope: Scope,
    service: Svc,
}

impl<Svc> ServeContext<Svc> {
    #[inline]
    fn can_reply_from(&self, listening: SocketAddress, local: SocketAddress) -> bool {
        if full_source(self.capabilities) || local == listening {
            return true;
        }
        self.capabilities.send_source_ip && Self::listener_accepts_source(listening, local)
    }

    fn listener_accepts_source(listening: SocketAddress, local: SocketAddress) -> bool {
        if listening.ip_addr().is_unspecified() {
            return local.port() == listening.port();
        }
        !listening.has_scope() && listening.eq_ip_port(&local)
    }

    fn is_listener_destination(
        &self,
        listening: SocketAddress,
        destination: SocketAddress,
    ) -> bool {
        if destination.ip_addr().is_unspecified() {
            return destination.port() == listening.port();
        }
        destination == listening
            || (!listening.ip_addr().is_unspecified()
                && self.capabilities.send_source_ip
                && Self::listener_accepts_source(listening, destination))
    }
}

#[expect(
    clippy::large_enum_variant,
    reason = "keep staged reply payloads inline"
)]
enum Packet<'a> {
    Borrowed {
        metadata: &'a DatagramMetadata,
        observation: Option<Box<crate::userspace::Observation>>,
        payload: &'a [u8],
    },
    Staged(OpeningPacket),
}

impl Packet<'_> {
    #[inline(always)]
    fn metadata(&self) -> &DatagramMetadata {
        match self {
            Self::Borrowed { metadata, .. } => metadata,
            Self::Staged(packet) => &packet.datagram.metadata,
        }
    }

    fn stage(self, budgets: &QueueBudgets) -> Result<OpeningPacket, DropCause> {
        match self {
            Self::Borrowed {
                metadata,
                payload,
                observation,
            } => Ok(OpeningPacket {
                charge: budgets.reserve(metadata.len)?,
                bound: None,
                observation,
                datagram: RetainedDatagram {
                    metadata: *metadata,
                    payload: Bytes::copy_from_slice(payload),
                },
            }),
            Self::Staged(packet) => Ok(packet),
        }
    }
}

struct OpeningPacket {
    observation: Option<Box<crate::userspace::Observation>>,
    bound: Option<SocketAddress>,
    datagram: RetainedDatagram,
    charge: Charge,
}

impl OpeningPacket {
    #[inline(always)]
    fn deliver(self, ingress: &DatagramIngress) -> Result<(), AdmissionError> {
        ingress.deliver_validated(
            &self.datagram.metadata,
            Some(self.charge),
            self.observation,
            || self.datagram.payload,
        )
    }
}

struct Opening {
    addresses: Addresses,
    target: Option<SocketAddress>,
    via_reply: bool,
    packet: OpeningPacket,
}

enum JobResult<S> {
    Host(bool),
    Bound(Result<S, BoxError>),
}

struct Pending<S> {
    limit: usize,
    destinations: HashSet<SocketAddress>,
    openings: HashMap<Id, Opening>,
    jobs: JoinSet<JobResult<S>>,
}

impl<S: Send + 'static> Pending<S> {
    fn new(limit: usize) -> Self {
        Self {
            limit,
            destinations: HashSet::default(),
            openings: HashMap::default(),
            jobs: JoinSet::new(),
        }
    }

    #[inline(always)]
    fn is_full(&self) -> bool {
        self.openings.len() == self.limit
    }

    fn start(
        &mut self,
        opening: Opening,
        job: impl Future<Output = JobResult<S>> + Send + 'static,
    ) -> Result<(), DropCause> {
        if self.is_full() {
            return Err(DropCause::ReplyPending);
        }
        let task = self.jobs.spawn(job);
        self.destinations.insert(opening.addresses.reply_address());
        self.openings.insert(task.id(), opening);
        Ok(())
    }

    #[inline(always)]
    fn take(&mut self, id: Id) -> Option<Opening> {
        let opening = self.openings.remove(&id)?;
        self.destinations.remove(&opening.addresses.reply_address());
        Some(opening)
    }
}

/// Removes an association from its demux once its socket is gone or idle, so the next
/// datagram from its peer opens a new one.
#[derive(Debug)]
struct Release {
    registry: Arc<Mutex<Registry>>,
    addresses: Addresses,
    generation: u64,
}

impl Release {
    fn release(&self) {
        let entry = {
            let mut registry = self.registry.lock();
            let key = self.addresses;
            if registry
                .associations
                .get(&key)
                .is_some_and(|entry| entry.generation == self.generation)
            {
                registry.associations.remove(&key)
            } else {
                None
            }
        };
        drop(entry);
    }
}

impl Drop for Release {
    fn drop(&mut self) {
        self.release();
    }
}

/// One association of a [`DatagramDemux`]: the datagrams one peer sent to one local
/// address, and replies to that peer only.
pub struct DemuxedSocket<T> {
    channel: DatagramChannelSocket<DemuxedSender<T>>,
    interface: Option<u32>,
    idle: IdleGuard,
    release: Option<Release>,
    reply: Option<ReplyLease<T>>,
}

impl<T: fmt::Debug> fmt::Debug for DemuxedSocket<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DemuxedSocket")
            .field("channel", &self.channel)
            .finish_non_exhaustive()
    }
}

impl<T> DemuxedSocket<T> {
    /// The zone of this association's link-local address, if it has one: what an egress
    /// to its destination must scope it with.
    #[must_use]
    #[inline(always)]
    pub fn interface_index(&self) -> Option<u32> {
        self.interface
    }
}

impl<T> ExtensionsRef for DemuxedSocket<T> {
    #[inline(always)]
    fn extensions(&self) -> &Extensions {
        self.channel.extensions()
    }
}

impl<T: DatagramSender + Clone> DemuxedSocket<T> {
    fn check_idle(&mut self, cx: &mut Context<'_>) -> Result<(), DatagramError> {
        if self.idle.poll_tick(cx).is_ready() {
            self.channel.close();
            drop(self.release.take());
            self.reply = None;
            return Err(DatagramError::Closed);
        }
        Ok(())
    }
}

impl<T: Send + 'static> Socket for DemuxedSocket<T> {
    fn local_addr(&self) -> io::Result<SocketAddress> {
        self.channel.local_addr()
    }

    fn peer_addr(&self) -> io::Result<SocketAddress> {
        self.channel.peer_addr()
    }
}

impl<T: DatagramSender + Clone> DatagramSocket for DemuxedSocket<T> {
    type Sender = DemuxedSender<T>;

    #[inline(always)]
    fn create_sender(&self) -> Self::Sender {
        self.channel.create_sender()
    }

    #[inline(always)]
    fn poll_recv(
        &mut self,
        cx: &mut Context<'_>,
        buffers: &mut [IoSliceMut<'_>],
        metadata: &mut [DatagramMetadata],
    ) -> Poll<Result<usize, DatagramError>> {
        validate_slots(buffers.len(), metadata.len())?;
        self.check_idle(cx)?;
        let count = ready!(self.channel.poll_receive(cx, buffers, metadata, None))?;
        self.idle.reset();
        Poll::Ready(Ok(count))
    }

    fn poll_recv_observed(
        &mut self,
        cx: &mut Context<'_>,
        buffers: &mut [IoSliceMut<'_>],
        metadata: &mut [DatagramMetadata],
        observations: &mut [Option<Box<crate::userspace::Observation>>],
    ) -> Poll<Result<usize, DatagramError>> {
        validate_slots(buffers.len(), metadata.len())?;
        validate_slots(buffers.len(), observations.len())?;
        self.check_idle(cx)?;
        let count = ready!(
            self.channel
                .poll_receive(cx, buffers, metadata, Some(observations))
        )?;
        self.idle.reset();
        Poll::Ready(Ok(count))
    }

    #[inline(always)]
    fn poll_discard(
        &mut self,
        cx: &mut Context<'_>,
        limit: NonZeroUsize,
    ) -> Poll<Result<usize, DatagramError>> {
        self.check_idle(cx)?;
        let count = ready!(self.channel.poll_discard(cx, limit))?;
        self.idle.reset();
        Poll::Ready(Ok(count))
    }

    #[inline(always)]
    fn capabilities(&self) -> DatagramCapabilities {
        self.channel.capabilities()
    }
}

/// Whether `capabilities` let a reply leave from any address, port included.
const fn full_source(capabilities: DatagramCapabilities) -> bool {
    capabilities.send_source_ip && capabilities.send_source_port
}

/// Sends a [`DemuxedSocket`]'s replies through its listening socket, to its peer only.
#[derive(Debug, Clone)]
pub struct DemuxedSender<T> {
    inner: T,
    peer: SocketAddress,
    source: Option<SocketAddress>,
    full_source: bool,
    source_interface: Option<u32>,
}

impl<T: DatagramSender> DatagramSender for DemuxedSender<T> {
    fn poll_send(
        &mut self,
        cx: &mut Context<'_>,
        datagram: &SendDatagram<'_>,
    ) -> Poll<Result<(), DatagramError>> {
        let destination = datagram.destination().into_canonical_ip_addr();
        if destination != self.peer {
            return Poll::Ready(Err(DatagramError::ForeignDestination(destination)));
        }
        let mut datagram = *datagram;
        if let Some(source) = self.source {
            let port = datagram
                .source_port()
                .or_else(|| self.full_source.then_some(source.port()));
            if datagram.source_ip().is_none() {
                let interface = datagram.source_interface();
                datagram.set_source_addr(source.into_std());
                if let Some(interface) = interface {
                    datagram.set_source_interface(interface);
                }
            }
            datagram.maybe_set_source_port(port);
        }
        if let (None, Some(interface)) = (datagram.source_interface(), self.source_interface) {
            datagram.set_source_interface(interface);
        }
        self.inner.poll_send(cx, &datagram)
    }

    fn capabilities(&self) -> DatagramCapabilities {
        self.inner.capabilities()
    }
}

#[cfg(test)]
mod tests;
