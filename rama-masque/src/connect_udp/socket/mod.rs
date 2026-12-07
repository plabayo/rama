use crate::{
    budget::{Charge, PrincipalSpend},
    context::ContextId,
};
use std::{
    fmt,
    future::Future as _,
    io,
    io::IoSliceMut,
    num::NonZeroUsize,
    pin::{Pin, pin},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    task::{Context, Poll, Waker},
    time::Duration,
};

use parking_lot::Mutex;
use rama_core::{
    bytes::{Bytes, BytesMut},
    extensions::{Extensions, ExtensionsRef, ExtensionsTransfer, SharedExtensionsTransfer},
    graceful::Scope,
    rt::{IdleActivity, IdleGuard},
    telemetry::tracing,
};
use rama_http::{
    datagram::{
        DatagramTransport, HttpDatagramSession, NativeDatagrams, NativeSendError, NativeSendPolicy,
        SessionConfig, SessionError, SessionEvent, SessionReceiver, SessionSender,
        capsule::MAX_OVERSIZED_DATAGRAM_PREFIX,
    },
    io::upgrade::Upgraded,
};
use rama_net::{
    address::{SocketAddress, ip::IntoCanonicalIpAddr as _},
    stream::{DefaultExtensionsTransfer, Socket},
};
use rama_udp::{
    DatagramCapabilities, DatagramError, DatagramMetadata, DatagramSender, DatagramSocket,
    SendDatagram, SendDatagramOptions,
};
use rama_utils::macros::{generate_set_and_with, nonzero};
use tokio::{
    io::{AsyncRead, AsyncWrite},
    sync::{Notify, futures::OwnedNotified, mpsc},
};

use super::{
    ConnectUdpStats, ContextPayloadError, MAX_UDP_PAYLOAD, TunnelBudget,
    budget::{FromClient, StatsCounters, ToClient, TunnelAccount},
    context::context_id_len,
    decode_context_payload,
    telemetry::TunnelEnd,
};

/// The default [close grace](ConnectUdpSocketConfig::with_close_grace).
const CLOSE_GRACE: Duration = Duration::from_secs(5);

/// Bytes of the Context ID prefix this socket sends: Context ID 0 encodes in one byte.
const CONTEXT_PREFIX: usize = 1;

/// The most a QUIC short header can grow from one direction to the other: a 0 to 20 byte
/// connection ID and a 1 to 4 byte packet number.
const RETURN_DIRECTION_MARGIN: usize = 23;

/// The most a native datagram costs in a proxy's packet: header with a 20-byte connection ID
/// and 4-byte packet number, AEAD tag, DATAGRAM frame, Quarter Stream ID and Context ID.
const NATIVE_DATAGRAM_OVERHEAD: usize = 1 + 20 + 4 + 16 + 3 + 4 + CONTEXT_PREFIX;

/// The packet size assumed for a proxy that does not say: common QUIC stacks start at 1280.
const DEFAULT_PROXY_PACKET_SIZE: u16 = 1280;

/// The [`SessionConfig`] a CONNECT-UDP tunnel's [`HttpDatagramSession`] needs.
///
/// Native sends report a full queue instead of dropping older payloads, so the socket can
/// apply backpressure, and oversized DATAGRAM capsules report their Context ID so a
/// context-0 payload above the UDP limit aborts the stream (RFC 9298 §5).
#[must_use]
pub fn session_config() -> SessionConfig {
    let mut config = SessionConfig {
        native_send: NativeSendPolicy::RejectWhenFull,
        ..Default::default()
    };
    config.capsules.oversized_datagram_prefix = MAX_OVERSIZED_DATAGRAM_PREFIX;
    config
}

/// Limits of a [`ConnectUdpSocket`].
///
/// The socket's extensions are a child connection of the carrier's, so
/// the carrier's flow-scoped extensions keep resolving through; only its
/// connection-scoped facts stop at the boundary, except what
/// [`Self::with_extensions_transfer`] carries over,
/// [`DefaultExtensionsTransfer`] by default.
#[derive(Debug, Clone)]
pub struct ConnectUdpSocketConfig {
    extensions_transfer: SharedExtensionsTransfer,
    /// UDP payloads accepted for sending but not yet handed to the HTTP carrier.
    queue: NonZeroUsize,
    /// How long the tunnel may forward nothing in either direction before it closes.
    idle_timeout: Duration,
    /// How long each step of a close may wait for the peer before the carrier is dropped.
    close_grace: Duration,
    /// The smallest payload limit the tunnel's owner can work with.
    min_payload: Option<usize>,
    proxy_packet_size: Option<u16>,
}

impl Default for ConnectUdpSocketConfig {
    fn default() -> Self {
        Self {
            queue: nonzero!(256),
            // RFC 9298 §3.1: idle closes SHOULD NOT use less than two minutes.
            idle_timeout: Duration::from_mins(2),
            close_grace: CLOSE_GRACE,
            min_payload: None,
            proxy_packet_size: None,
            extensions_transfer: DefaultExtensionsTransfer::new().into_shared(),
        }
    }
}

impl ConnectUdpSocketConfig {
    generate_set_and_with! {
        /// Which of the carrier's connection-scoped facts the tunnel keeps.
        ///
        /// [`DefaultExtensionsTransfer`] by default. The carrier's flow-scoped
        /// extensions are inherited either way.
        pub fn extensions_transfer(mut self, transfer: impl ExtensionsTransfer) -> Self {
            self.extensions_transfer = transfer.into_shared();
            self
        }
    }

    generate_set_and_with! {
        /// The smallest payload limit the owner can work with, such as QUIC's 1200 bytes: once
        /// the native limit falls below it, sends fail with [`ConnectUdpCapacityError`] and the
        /// tunnel closes ([`ConnectUdpClose::Capacity`]) instead of losing every payload.
        pub fn min_payload(mut self, min: Option<usize>) -> Self {
            self.min_payload = min;
            self
        }
    }

    generate_set_and_with! {
        /// The UDP payload size of the packets the proxy sends, such as the initial MTU of its
        /// QUIC transport: what comes back through the tunnel is sized to fit in them.
        ///
        /// Unknown by default, which assumes the 1280-byte packets common QUIC stacks start at.
        /// A proxy which sends larger packets leaves room for a QUIC connection tunneled
        /// through this one to tunnel QUIC itself.
        pub fn proxy_packet_size(mut self, size: Option<u16>) -> Self {
            self.proxy_packet_size = size;
            self
        }
    }

    generate_set_and_with! {
        /// UDP payloads accepted for sending but not yet handed to the HTTP carrier.
        pub fn queue(mut self, queue: NonZeroUsize) -> Self {
            self.queue = queue;
            self
        }
    }

    generate_set_and_with! {
        /// How long the tunnel may forward nothing before it closes (dropped datagrams
        /// never count as progress).
        pub fn idle_timeout(mut self, timeout: Duration) -> Self {
            self.idle_timeout = timeout;
            self
        }
    }

    generate_set_and_with! {
        /// How long a closing tunnel may wait for its peer, first to drain what a closed
        /// destination still receives and then to end its own direction, before the carrier
        /// is dropped. A peer that stopped reading holds the tunnel no longer than this, and
        /// the hard phase of the tunnel's scope ends the wait at once. Defaults to five
        /// seconds; zero drops the carrier without waiting.
        pub fn close_grace(mut self, grace: Duration) -> Self {
            self.close_grace = grace;
            self
        }
    }
}

/// Why a [`ConnectUdpSocket`] stopped.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ConnectUdpClose {
    /// The peer finished the tunnel or it was closed locally.
    Closed,
    /// Nothing was forwarded for the [idle timeout](ConnectUdpSocketConfig::with_idle_timeout).
    Idle,
    /// The HTTP carrier failed or the peer broke the protocol.
    Failed,
    /// The native payload limit fell below [`ConnectUdpSocketConfig::with_min_payload`].
    Capacity,
}

/// The tunnel's payload limit fell below what its owner needs
/// ([`ConnectUdpSocketConfig::with_min_payload`]); sent as the source of a
/// [`DatagramError::Io`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConnectUdpCapacityError {
    /// The current payload limit.
    pub max_payload: usize,
    /// The configured minimum.
    pub min_payload: usize,
}

impl fmt::Display for ConnectUdpCapacityError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "connect-udp tunnel carries {} byte payloads, its owner needs {}",
            self.max_payload, self.min_payload
        )
    }
}

impl std::error::Error for ConnectUdpCapacityError {}

struct Shared {
    native: Option<NativeDatagrams>,
    close: Mutex<Option<ConnectUdpClose>>,
    closed: AtomicBool,
    send_closed: AtomicBool,
    receiver_dropped: AtomicBool,
    recv_waker: Mutex<Option<Waker>>,
    // Notified whenever the pump takes a payload from the queue, and on close.
    space: Arc<Notify>,
    // Notified on close or receiver drop, so the pump rechecks what it can drain.
    stopped: Notify,
    progress: IdleActivity,
    local: Option<SocketAddress>,
    peer: Option<SocketAddress>,
    min_payload: Option<usize>,
    /// The most the proxy can send back in one native datagram.
    proxy_packet_size: Option<u16>,
    stats: StatsCounters,
    /// The proxy's budget for this tunnel, when it has one.
    account: Option<TunnelAccount>,
}

impl Shared {
    fn progressed(&self) {
        self.progress.record();
    }

    /// End the tunnel from any side: every waiter (receiver, senders, pump) is woken.
    fn close(&self, reason: ConnectUdpClose) {
        {
            let mut close = self.close.lock();
            if close.is_none() {
                *close = Some(reason);
                tracing::debug!(?reason, peer = ?self.peer, "connect-udp tunnel closed");
            }
        }
        self.send_closed.store(true, Ordering::Release);
        self.closed.store(true, Ordering::Release);
        if let Some(waker) = self.recv_waker.lock().take() {
            waker.wake();
        }
        self.space.notify_waiters();
        self.stopped.notify_waiters();
    }

    /// Resolves once the tunnel is closed.
    async fn wait_closed(&self) {
        loop {
            let mut notified = pin!(self.stopped.notified());
            // Registered before the check, so a close in between is not missed.
            notified.as_mut().enable();
            if self.is_closed() {
                return;
            }
            notified.await;
        }
    }

    /// A failed send still lets the receive owner drain, but no input can be
    /// delivered once that owner has gone.
    async fn wait_receive_end(&self) {
        loop {
            let mut notified = pin!(self.stopped.notified());
            notified.as_mut().enable();
            if self.is_closed() || self.receiver_dropped.load(Ordering::Acquire) {
                return;
            }
            notified.await;
        }
    }

    fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Acquire)
    }

    /// Close the tunnel when its payload limit fell below the owner's minimum.
    fn check_capacity(&self) -> Result<usize, DatagramError> {
        let max = self.max_payload();
        match self.min_payload {
            Some(min) if max < min => {
                self.close(ConnectUdpClose::Capacity);
                Err(DatagramError::Io(io::Error::other(
                    ConnectUdpCapacityError {
                        max_payload: max,
                        min_payload: min,
                    },
                )))
            }
            _ => Ok(max),
        }
    }

    fn max_payload(&self) -> usize {
        max_udp_payload(self.native.as_ref())
    }
}

/// What a proxy's tunnel is charged to and recorded by.
#[derive(Debug, Default)]
pub(crate) struct TunnelAccounting {
    /// The tunnel's own budget.
    pub(crate) budget: Option<TunnelBudget>,
    /// Its principal's budget, charged first.
    pub(crate) principal: Option<Arc<PrincipalSpend>>,
}

/// What a proxy keeps of a tunnel it hands to a relay, to record it when its task ends.
pub(crate) struct TunnelReport(Arc<Shared>);

impl TunnelReport {
    /// What the tunnel moved so far.
    pub(crate) fn stats(&self) -> ConnectUdpStats {
        self.0.stats.snapshot()
    }

    /// How the tunnel ended, or [`TunnelEnd::Closed`] when it has not closed itself.
    pub(crate) fn end(&self) -> TunnelEnd {
        self.0
            .close
            .lock()
            .map_or(TunnelEnd::Closed, TunnelEnd::from)
    }
}

/// A [`DatagramSocket`] carrying UDP payloads through a CONNECT-UDP tunnel ([RFC 9298]).
///
/// Wraps the [`HttpDatagramSession`] of an accepted tunnel on any HTTP version, so a QUIC
/// endpoint, a relay or a proxy can use the tunnel as a UDP socket fixed to one peer.
/// Payloads travel with Context ID 0; datagrams for other contexts are dropped. Sending
/// never waits for delivery, but a full queue applies backpressure (`Pending`) instead of
/// dropping older payloads. Native HTTP/3 payloads above the current limit are dropped,
/// never re-sent as capsules (RFC 9298 §6.1).
///
/// [RFC 9298]: https://datatracker.ietf.org/doc/html/rfc9298
#[derive(ExtensionsRef)]
pub struct ConnectUdpSocket<T = Upgraded> {
    receiver: SessionReceiver<T>,
    shared: Arc<Shared>,
    tx: mpsc::Sender<Bytes>,
    extensions: Extensions,
}

impl<T> Drop for ConnectUdpSocket<T> {
    fn drop(&mut self) {
        // Independent send handles may still send queued and new output. Only
        // the receive drain of an already failed send stops when its owner drops.
        self.shared.receiver_dropped.store(true, Ordering::Release);
        self.shared.stopped.notify_waiters();
    }
}

impl<T> fmt::Debug for ConnectUdpSocket<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ConnectUdpSocket")
            .field("local", &self.shared.local)
            .field("peer", &self.shared.peer)
            .field("close", &self.close_reason())
            .finish_non_exhaustive()
    }
}

impl<T> ConnectUdpSocket<T>
where
    T: AsyncRead + AsyncWrite + ExtensionsRef + Send + 'static,
{
    /// Turn an established tunnel's session into a socket fixed to `peer`.
    ///
    /// Build the session with [`session_config`].
    ///
    /// `local` and `peer` are what [`Socket`] reports: the target's address on the
    /// client side or the observed endpoint addresses on the proxy side.
    /// IPv4-mapped IPv6 addresses are reported as IPv4.
    pub fn new(
        scope: &Scope,
        session: HttpDatagramSession<T>,
        local: SocketAddress,
        peer: SocketAddress,
        config: ConnectUdpSocketConfig,
    ) -> Self {
        Self::with_accounting(
            scope,
            session,
            local,
            peer,
            config,
            TunnelAccounting::default(),
        )
    }

    /// Carry UDP over a session established by a client. The proxy resolves
    /// the requested target. Use [`rama_udp::ConnectedDatagrams`] to exchange
    /// complete payloads on this association. [`Socket::local_addr`] reports
    /// [`io::ErrorKind::AddrNotAvailable`]. [`Socket::peer_addr`] returns a
    /// canonical address for an IP literal and the same error for a hostname.
    /// Addressed datagram sends and receives require both socket addresses.
    /// On a client session both return `AddrNotAvailable` without consuming a payload.
    pub fn from_client_session(
        scope: &Scope,
        session: HttpDatagramSession<T>,
        target: super::ConnectUdpTarget,
        config: ConnectUdpSocketConfig,
    ) -> Self {
        let socket = Self::with_accounting(
            scope,
            session,
            None,
            target.socket_peer(),
            config,
            TunnelAccounting::default(),
        );
        socket.extensions().insert(target);
        socket
    }

    /// As [`ConnectUdpSocket::new`], charging what the tunnel moves to its principal's
    /// budget and then to its own, and recording its end.
    pub(crate) fn with_accounting(
        scope: &Scope,
        session: HttpDatagramSession<T>,
        local: impl Into<Option<SocketAddress>>,
        peer: impl Into<Option<SocketAddress>>,
        config: ConnectUdpSocketConfig,
        accounting: TunnelAccounting,
    ) -> Self {
        let TunnelAccounting { budget, principal } = accounting;
        let (local, peer) = (
            local.into().map(|addr| addr.into_canonical_ip_addr()),
            peer.into().map(|addr| addr.into_canonical_ip_addr()),
        );
        let native = session.native().cloned();
        let extensions = session
            .extensions()
            .fork_connection(&config.extensions_transfer);
        let (sender, receiver) = session.split();
        let shared = Arc::new(Shared {
            native,
            close: Mutex::new(None),
            closed: AtomicBool::new(false),
            send_closed: AtomicBool::new(false),
            receiver_dropped: AtomicBool::new(false),
            recv_waker: Mutex::new(None),
            space: Arc::new(Notify::new()),
            stopped: Notify::new(),
            progress: IdleActivity::new(),
            local,
            peer,
            min_payload: config.min_payload,
            proxy_packet_size: config.proxy_packet_size,
            stats: StatsCounters::default(),
            account: (budget.is_some() || principal.is_some()).then(|| {
                budget
                    .unwrap_or_else(TunnelBudget::unlimited)
                    .account_for(principal)
            }),
        });
        let (tx, rx) = mpsc::channel(config.queue.get());
        // The pump observes the hard phase itself, so its close and wakeups always run.
        scope.spawn_task_to_completion(pump(sender, rx, shared.clone(), config, scope.clone()));
        Self {
            receiver,
            shared,
            tx,
            extensions,
        }
    }
}

impl<T> ConnectUdpSocket<T> {
    /// What the tunnel received, forwarded and dropped so far.
    #[must_use]
    pub fn stats(&self) -> ConnectUdpStats {
        self.shared.stats.snapshot()
    }

    /// Why the tunnel stopped, once it did.
    #[must_use]
    pub fn close_reason(&self) -> Option<ConnectUdpClose> {
        *self.shared.close.lock()
    }

    /// A handle that outlives this socket, for the proxy to mark how its tunnel task ended.
    pub(crate) fn report(&self) -> TunnelReport {
        TunnelReport(self.shared.clone())
    }

    /// The largest UDP payload that can be sent now: the native datagram limit minus the
    /// Context ID, or the RFC 9298 maximum on capsule carriers.
    #[must_use]
    pub fn max_payload(&self) -> usize {
        self.shared.max_payload()
    }
}

/// Send handle of a [`ConnectUdpSocket`], with its own readiness registration.
///
/// A send waiting for room reserves nothing, so cancelling it holds no queue slot.
pub struct ConnectUdpSender {
    tx: mpsc::Sender<Bytes>,
    space: Option<Pin<Box<OwnedNotified>>>,
    shared: Arc<Shared>,
}

impl fmt::Debug for ConnectUdpSender {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ConnectUdpSender")
            .field("peer", &self.shared.peer)
            .finish_non_exhaustive()
    }
}

pub(super) fn max_udp_payload(native: Option<&NativeDatagrams>) -> usize {
    native
        .and_then(|native| native.channel().max_payload_size())
        .map_or(MAX_UDP_PAYLOAD, |max| {
            max.saturating_sub(CONTEXT_PREFIX).min(MAX_UDP_PAYLOAD)
        })
}

pub(super) fn tunnel_capabilities(
    native: Option<&NativeDatagrams>,
    proxy_packet_size: Option<u16>,
) -> DatagramCapabilities {
    let max = max_udp_payload(native);
    let mut capabilities = DatagramCapabilities::portable();
    capabilities.max_payload_ipv4 = max;
    capabilities.max_payload_ipv6 = max;
    // The return direction carries this end's connection ID and packet number, in packets of
    // the proxy's size: an estimate that holds for proxies starting at common packet sizes.
    if native.is_some() {
        let return_floor = usize::from(proxy_packet_size.unwrap_or(DEFAULT_PROXY_PACKET_SIZE))
            .saturating_sub(NATIVE_DATAGRAM_OVERHEAD);
        capabilities.max_receive_payload = Some(
            max.saturating_sub(RETURN_DIRECTION_MARGIN)
                .min(return_floor),
        );
    }
    // No MTU discovery through the tunnel: the inner sender sizes its packets itself.
    capabilities.may_fragment = true;
    capabilities.receive_truncation = true;
    capabilities
}

impl DatagramSender for ConnectUdpSender {
    fn poll_send(
        &mut self,
        cx: &mut Context<'_>,
        datagram: &SendDatagram<'_>,
    ) -> Poll<Result<(), DatagramError>> {
        if self.shared.send_closed.load(Ordering::Acquire) {
            return Poll::Ready(Err(DatagramError::Closed));
        }
        let Some(peer) = self.shared.peer.filter(|_| self.shared.local.is_some()) else {
            return Poll::Ready(Err(io::Error::from(io::ErrorKind::AddrNotAvailable).into()));
        };
        if datagram.destination() != peer {
            return Poll::Ready(Err(DatagramError::ForeignDestination(
                datagram.destination(),
            )));
        }
        let options = datagram.options();
        if options.contains(SendDatagramOptions::MARK) {
            return Poll::Ready(Err(DatagramError::Unsupported(
                rama_udp::DatagramFeature::SendMark,
            )));
        }
        if options.contains(SendDatagramOptions::SEGMENTATION) {
            return Poll::Ready(Err(DatagramError::TooManySegments { count: 2, max: 1 }));
        }
        rama_udp::ConnectedDatagramSender::poll_send(self, cx, datagram.payload())
    }

    fn capabilities(&self) -> DatagramCapabilities {
        tunnel_capabilities(self.shared.native.as_ref(), self.shared.proxy_packet_size)
    }
}

impl rama_udp::ConnectedDatagramSender for ConnectUdpSender {
    fn poll_send(
        &mut self,
        cx: &mut Context<'_>,
        payload: &[u8],
    ) -> Poll<Result<(), DatagramError>> {
        if self.shared.send_closed.load(Ordering::Acquire) {
            return Poll::Ready(Err(DatagramError::Closed));
        }
        let max = match self.shared.check_capacity() {
            Ok(max) => max,
            Err(error) => return Poll::Ready(Err(error)),
        };
        if payload.len() > max {
            return Poll::Ready(Err(DatagramError::PayloadTooLarge {
                len: payload.len(),
                max,
            }));
        }
        let mut encoded = BytesMut::with_capacity(CONTEXT_PREFIX + payload.len());
        encoded.extend_from_slice(&[0x00]);
        encoded.extend_from_slice(payload);
        let mut encoded = encoded.freeze();
        loop {
            // Registered before the attempt: room made in between wakes this registration.
            let space = self
                .space
                .get_or_insert_with(|| Box::pin(self.shared.space.clone().notified_owned()));
            match self.tx.try_send(encoded) {
                Ok(()) => {
                    self.space = None;
                    return Poll::Ready(Ok(()));
                }
                Err(mpsc::error::TrySendError::Closed(_)) => {
                    return Poll::Ready(Err(DatagramError::Closed));
                }
                Err(mpsc::error::TrySendError::Full(returned)) => encoded = returned,
            }
            if space.as_mut().poll(cx).is_pending() {
                return Poll::Pending;
            }
            self.space = None;
            if self.shared.send_closed.load(Ordering::Acquire) {
                return Poll::Ready(Err(DatagramError::Closed));
            }
        }
    }
}

impl<T> Socket for ConnectUdpSocket<T>
where
    T: Send + 'static,
{
    fn local_addr(&self) -> io::Result<SocketAddress> {
        self.shared
            .local
            .ok_or_else(|| io::ErrorKind::AddrNotAvailable.into())
    }

    fn peer_addr(&self) -> io::Result<SocketAddress> {
        self.shared
            .peer
            .ok_or_else(|| io::ErrorKind::AddrNotAvailable.into())
    }
}

impl<T> DatagramSocket for ConnectUdpSocket<T>
where
    T: AsyncRead + Send + 'static,
{
    type Sender = ConnectUdpSender;

    fn into_transport(self) -> rama_udp::DatagramTransport<Self> {
        rama_udp::DatagramTransport::Connected(rama_udp::BoxedConnectedDatagrams::new(self))
    }

    fn create_sender(&self) -> Self::Sender {
        ConnectUdpSender {
            tx: self.tx.clone(),
            space: None,
            shared: self.shared.clone(),
        }
    }

    fn poll_recv(
        &mut self,
        cx: &mut Context<'_>,
        buffers: &mut [IoSliceMut<'_>],
        metadata: &mut [DatagramMetadata],
    ) -> Poll<Result<usize, DatagramError>> {
        let (Some(buffer), Some(meta)) = (buffers.first_mut(), metadata.first_mut()) else {
            return Poll::Ready(Err(DatagramError::EmptyReceiveBatch));
        };
        let peer = self.peer_addr()?;
        let local = self.local_addr()?;
        let udp = std::task::ready!(self.poll_payload(cx))?;
        let copied = udp.len().min(buffer.len());
        buffer[..copied].copy_from_slice(&udp[..copied]);
        let mut received = DatagramMetadata::empty();
        received.len = copied;
        received.original_len = udp.len();
        received.peer = peer;
        received.local = local;
        received.truncated = copied < udp.len();
        *meta = received;
        self.shared
            .stats
            .count_from_client(FromClient::Forwarded(copied as u64));
        Poll::Ready(Ok(1))
    }

    #[inline(always)]
    fn poll_discard(
        &mut self,
        cx: &mut Context<'_>,
        _limit: std::num::NonZeroUsize,
    ) -> Poll<Result<usize, DatagramError>> {
        self.poll_payload(cx).map_ok(|_| 1)
    }

    fn capabilities(&self) -> DatagramCapabilities {
        tunnel_capabilities(self.shared.native.as_ref(), self.shared.proxy_packet_size)
    }
}

impl<T: AsyncRead + Send + 'static> rama_udp::ConnectedDatagrams for ConnectUdpSocket<T> {
    type Sender = ConnectUdpSender;
    fn payload_sender(&self) -> Self::Sender {
        DatagramSocket::create_sender(self)
    }
    fn capabilities(&self) -> DatagramCapabilities {
        DatagramSocket::capabilities(self)
    }
    fn poll_recv(&mut self, cx: &mut Context<'_>) -> Poll<Result<Bytes, DatagramError>> {
        let bytes = std::task::ready!(self.poll_payload(cx))?;
        self.shared
            .stats
            .count_from_client(FromClient::Forwarded(bytes.len() as u64));
        Poll::Ready(Ok(bytes))
    }
}

impl<T: AsyncRead + Send + 'static> ConnectUdpSocket<T> {
    fn poll_payload(&mut self, cx: &mut Context<'_>) -> Poll<Result<Bytes, DatagramError>> {
        // Skipped contexts/capsules must not monopolize a worker under sustained input.
        for _ in 0..32 {
            if self.shared.is_closed() {
                return Poll::Ready(Err(DatagramError::Closed));
            }
            let event = match self.receiver.poll_recv(cx) {
                Poll::Pending => {
                    *self.shared.recv_waker.lock() = Some(cx.waker().clone());
                    // A close between the check above and this registration must not be missed.
                    if self.shared.is_closed() {
                        return Poll::Ready(Err(DatagramError::Closed));
                    }
                    return Poll::Pending;
                }
                Poll::Ready(Ok(Some(event))) => event,
                Poll::Ready(Ok(None)) => {
                    self.shared.close(ConnectUdpClose::Closed);
                    return Poll::Ready(Err(DatagramError::Closed));
                }
                Poll::Ready(Err(error)) => {
                    self.shared.close(ConnectUdpClose::Failed);
                    return Poll::Ready(Err(session_error(error)));
                }
            };
            let stats = &self.shared.stats;
            match event {
                SessionEvent::Datagram { payload, transport } => {
                    let after_id = context_id_len(&payload).map_or(0, |id| payload.len() - id);
                    stats.count_from_client(FromClient::Received(Some(transport), after_id as u64));
                    let udp = match decode_context_payload(&payload) {
                        // The protocol before the budget: an oversized UDP payload aborts.
                        Err(ContextPayloadError::UdpPayloadTooLarge) => {
                            stats.count_from_client(FromClient::Oversize);
                            return Poll::Ready(Err(self.abort()));
                        }
                        Ok((ContextId::UDP, udp)) => Some(udp),
                        Ok(_) | Err(ContextPayloadError::Truncated) => None,
                    };
                    if !self.paid(payload.len() as u64) {
                        continue;
                    }
                    let Some(udp) = udp else {
                        tracing::trace!("connect-udp drops a datagram for an unknown context");
                        stats.count_from_client(FromClient::UnknownContext);
                        continue;
                    };
                    if !self.may_reach_target(udp.len() as u64) {
                        continue;
                    }
                    self.shared.progressed();
                    return Poll::Ready(Ok(payload.slice_ref(udp)));
                }
                SessionEvent::OversizedDatagram { prefix, length } => {
                    stats.count_from_client(FromClient::Received(
                        Some(DatagramTransport::Capsule),
                        0,
                    ));
                    let declared =
                        context_id_len(&prefix).map_or(0, |id| length.saturating_sub(id as u64));
                    stats.count_from_client(FromClient::DeclaredOversize(declared));
                    // RFC 9298 §5: a context-0 payload above the UDP limit aborts the stream.
                    if super::context::oversized_udp(&prefix, length) {
                        stats.count_from_client(FromClient::Oversize);
                        return Poll::Ready(Err(self.abort()));
                    }
                    if self.paid(length) {
                        tracing::trace!(length, "connect-udp drops an oversized datagram");
                        stats.count_from_client(FromClient::Oversize);
                    }
                }
                // Control and unknown capsules carry nothing for this tunnel.
                SessionEvent::Capsule { .. }
                | SessionEvent::UnknownCapsule(_)
                | SessionEvent::UnknownCapsuleData(_) => {}
            }
        }
        cx.waker().wake_by_ref();
        Poll::Pending
    }
}

impl<T> ConnectUdpSocket<T> {
    /// Charge a datagram of `len` bytes from the client; a refused one is counted dropped.
    fn paid(&self, len: u64) -> bool {
        let Some(account) = &self.shared.account else {
            return true;
        };
        let charge = account.charge_to_target(len);
        self.shared
            .stats
            .count_from_client(FromClient::Charged(charge));
        charge == Charge::Paid
    }

    /// Whether a paid UDP payload may go to a target that may not have answered yet.
    fn may_reach_target(&self, len: u64) -> bool {
        let allowed = self
            .shared
            .account
            .as_ref()
            .is_none_or(|account| account.may_reach_target(len));
        if !allowed {
            self.shared.stats.count_from_client(FromClient::Unanswered);
        }
        allowed
    }

    fn abort(&self) -> DatagramError {
        self.receiver.abort_malformed();
        self.shared.close(ConnectUdpClose::Failed);
        DatagramError::Io(io::ErrorKind::InvalidData.into())
    }
}

fn session_error(error: SessionError) -> DatagramError {
    match error {
        SessionError::Io(error) => DatagramError::Io(error),
        error => {
            let kind = match &error {
                SessionError::Malformed(_) => io::ErrorKind::InvalidData,
                SessionError::NativeRecv(_) => io::ErrorKind::ConnectionAborted,
                _ => io::ErrorKind::Other,
            };
            DatagramError::Io(io::Error::new(kind, error))
        }
    }
}

/// Hand queued payloads to the carrier in order, and end the tunnel when idle or closed.
async fn pump<T: AsyncWrite + Send>(
    mut sender: SessionSender<T>,
    mut rx: mpsc::Receiver<Bytes>,
    shared: Arc<Shared>,
    config: ConnectUdpSocketConfig,
    scope: Scope,
) {
    let mut idle = IdleGuard::for_activity(config.idle_timeout, &shared.progress);
    let end = scope
        .run_until_aborted(forward(&mut sender, &mut rx, &shared, &mut idle))
        .await
        .unwrap_or(PumpEnd::Tunnel(ConnectUdpClose::Closed));
    // Stop admitting output immediately, without hiding input already received or
    // still being filed by the carrier's driver. No outbound payload survives this point.
    shared.send_closed.store(true, Ordering::Release);
    // Payloads accepted but never taken from the queue are dropped here, and counted so.
    rx.close();
    while let Ok(payload) = rx.try_recv() {
        let len = payload.len().saturating_sub(CONTEXT_PREFIX) as u64;
        shared.stats.count_to_client(ToClient::Unsent, len);
    }
    drop(rx);
    shared.space.notify_waiters();
    match end {
        PumpEnd::DestinationClosed => {
            let drain = async {
                tokio::select! {
                    () = shared.wait_receive_end() => ConnectUdpClose::Closed,
                    () = idle.expired(&shared.progress) => ConnectUdpClose::Idle,
                }
            };
            let reason = scope
                .run_until_aborted_within(config.close_grace, drain)
                .await
                .unwrap_or(ConnectUdpClose::Closed);
            shared.close(reason);
        }
        PumpEnd::Tunnel(reason) => shared.close(reason),
    }
    // A graceful end of our direction, else the carrier is dropped: a peer that stopped
    // reading must not hold the stream, nor may the hard phase wait on it.
    let closed = scope
        .run_until_aborted_within(config.close_grace, sender.close())
        .await;
    if !matches!(closed, Ok(Ok(()))) {
        sender.abort();
    }
}

enum PumpEnd {
    DestinationClosed,
    Tunnel(ConnectUdpClose),
}

/// Forward queued payloads until the tunnel closes or idles out; every wait, including a
/// carrier send blocked by the peer, is bounded by the idle deadline and a close.
async fn forward<T: AsyncWrite>(
    sender: &mut SessionSender<T>,
    rx: &mut mpsc::Receiver<Bytes>,
    shared: &Shared,
    idle: &mut IdleGuard,
) -> PumpEnd {
    let mut closed = pin!(shared.wait_closed());
    loop {
        let payload = tokio::select! {
            () = &mut closed => return PumpEnd::Tunnel(ConnectUdpClose::Closed),
            payload = rx.recv() => payload,
            () = idle.expired(&shared.progress) => return PumpEnd::Tunnel(ConnectUdpClose::Idle),
        };
        let Some(payload) = payload else {
            // Every socket and sender handle is gone: finish our side of the tunnel.
            return PumpEnd::Tunnel(ConnectUdpClose::Closed);
        };
        shared.space.notify_waiters();
        let len = payload.len().saturating_sub(CONTEXT_PREFIX) as u64;
        // Charged once, as it leaves the queue: a payload is never dequeued twice.
        let charge = shared
            .account
            .as_ref()
            .map_or(Charge::Paid, |account| account.charge_to_client(len));
        if charge != Charge::Paid {
            shared.stats.count_to_client(ToClient::Charged(charge), len);
            continue;
        }
        let outgoing = Outgoing {
            stats: &shared.stats,
            len,
            counted: false,
        };
        tokio::select! {
            () = &mut closed => return PumpEnd::Tunnel(ConnectUdpClose::Closed),
            sent = send(sender, shared, payload, outgoing) => match sent {
                Ok(()) => (),
                Err(ConnectUdpClose::Closed) => return PumpEnd::DestinationClosed,
                Err(reason) => return PumpEnd::Tunnel(reason),
            },
            () = idle.expired(&shared.progress) => return PumpEnd::Tunnel(ConnectUdpClose::Idle),
        }
    }
}

/// A paid payload on its way to the client, counted once by what became of it: unsent when it
/// goes uncounted, as when the tunnel ends while its send waits.
struct Outgoing<'a> {
    stats: &'a StatsCounters,
    len: u64,
    counted: bool,
}

impl Outgoing<'_> {
    fn count(mut self, outcome: ToClient) {
        self.counted = true;
        self.stats.count_to_client(outcome, self.len);
    }
}

impl Drop for Outgoing<'_> {
    fn drop(&mut self) {
        if !self.counted {
            self.stats.count_to_client(ToClient::Unsent, self.len);
        }
    }
}

async fn send<T: AsyncWrite>(
    sender: &mut SessionSender<T>,
    shared: &Shared,
    payload: Bytes,
    outgoing: Outgoing<'_>,
) -> Result<(), ConnectUdpClose> {
    loop {
        // Registered before the attempt, so room made in between is not missed.
        let ready = shared
            .native
            .as_ref()
            .map(|native| native.channel().send_ready());
        match sender.send_datagram(payload.clone()).await {
            Ok(_) => {
                outgoing.count(ToClient::Charged(Charge::Paid));
                shared.progressed();
                return Ok(());
            }
            Err(SessionError::Native(NativeSendError::TooLarge { .. })) => {
                tracing::trace!(
                    len = payload.len(),
                    "connect-udp drops a payload too large for the native carrier"
                );
                outgoing.count(ToClient::TooLarge);
                if shared.check_capacity().is_err() {
                    return Err(ConnectUdpClose::Capacity);
                }
                return Ok(());
            }
            Err(SessionError::Native(NativeSendError::Full)) => match ready {
                Some(ready) => ready.await,
                None => return Ok(()),
            },
            Err(error) if error.is_send_closed() => return Err(ConnectUdpClose::Closed),
            Err(_) => return Err(ConnectUdpClose::Failed),
        }
        if shared.is_closed() {
            return Err(ConnectUdpClose::Closed);
        }
    }
}

#[cfg(any(test, all(fuzzing, feature = "fuzz-utils")))]
pub(crate) mod fuzzing;

#[cfg(test)]
mod tests;
