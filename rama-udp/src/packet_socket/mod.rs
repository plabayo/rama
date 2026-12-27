//! Tokio-backed implementation of the protocol-neutral datagram traits.

#[cfg(any(
    target_os = "linux",
    target_os = "android",
    target_vendor = "apple",
    windows
))]
use std::num::NonZeroUsize;
use std::{
    any::Any,
    future::Future,
    io::{self, IoSliceMut},
    mem,
    net::{SocketAddr, SocketAddrV6},
    pin::Pin,
    sync::Arc,
    task::{Context, Poll, ready},
    time::Duration,
};

use tokio::{
    io::Interest,
    time::{Instant, Sleep, sleep_until},
};
use tokio_util::sync::ReusableBoxFuture;

use rama_core::{
    error::BoxError,
    extensions::{Extensions, ExtensionsRef},
    io::DatagramIo,
};
use rama_net::{
    address::{SocketAddress, ip::IntoCanonicalIpAddr as _},
    socket,
    stream::Socket,
};

use crate::{
    DatagramCapabilities, DatagramError, DatagramMetadata, DatagramSender, DatagramSocket,
    IcmpErrorReceiver, PrefixedDatagramSocket, ReceiveTimestamp, SendDatagram, UdpSocket,
    meta::{MAX_UDP_PAYLOAD_IPV4, MAX_UDP_PAYLOAD_IPV6, merge_interfaces, validate_slots},
    packet::resolve_destination_zone,
    sys,
};

#[cfg(target_vendor = "apple")]
mod apple;
#[cfg(target_vendor = "apple")]
pub(crate) use apple::WeakPacketSender;
#[cfg(target_vendor = "apple")]
use apple::common_capabilities;
#[cfg(target_os = "linux")]
mod linux;

/// Packet-oriented Tokio UDP socket with portable ancillary metadata.
///
/// Factory-created dual-stack wildcard sockets on Apple platforms own one socket per IP
/// family, bound to the same port. This prevents IPv4 sockets from taking traffic destined for
/// a dual-stack socket whose ephemeral allocation did not reserve that port in both families.
#[derive(Debug, ExtensionsRef)]
pub struct UdpPacketSocket {
    primary: PacketSocket,
    extensions: Extensions,
    bound_interface: u32,
    #[cfg(target_vendor = "apple")]
    ipv4: Option<PacketSocket>,
    #[cfg(target_vendor = "apple")]
    receive_ipv4_first: bool,
}

impl UdpPacketSocket {
    /// Bind a packet-oriented socket using default socket options.
    pub async fn bind(
        address: impl TryInto<SocketAddress, Error: Into<BoxError>>,
    ) -> Result<Self, DatagramError> {
        crate::UdpSocketFactory::default().bind(address).await
    }

    /// Finds a packet socket through the supported datagram wrappers.
    #[must_use]
    pub fn from_datagram_socket(socket: &dyn Any) -> Option<&Self> {
        socket
            .downcast_ref::<Self>()
            .or_else(|| {
                socket
                    .downcast_ref::<PrefixedDatagramSocket<Self>>()
                    .map(PrefixedDatagramSocket::get_ref)
            })
            .or_else(|| {
                socket
                    .downcast_ref::<DatagramIo<Self>>()
                    .map(|socket| &**socket)
            })
            .or_else(|| {
                socket
                    .downcast_ref::<DatagramIo<PrefixedDatagramSocket<Self>>>()
                    .map(|socket| socket.get_ref())
            })
            .or_else(|| {
                socket
                    .downcast_ref::<PrefixedDatagramSocket<DatagramIo<Self>>>()
                    .map(|socket| &**socket.get_ref())
            })
    }

    /// The interface selected by socket options when this socket was created, or zero.
    #[must_use]
    #[inline]
    pub fn bound_interface_index(&self) -> u32 {
        self.bound_interface
    }

    #[cfg(any(
        target_vendor = "apple",
        target_os = "android",
        target_os = "illumos",
        target_os = "linux",
        target_os = "solaris",
        target_os = "windows",
    ))]
    pub(crate) fn set_bound_interface_index(&mut self, index: u32) {
        self.bound_interface = index;
        self.primary.bound_interface = index;
    }

    fn single(primary: PacketSocket) -> Self {
        Self {
            primary,
            extensions: Extensions::new(),
            bound_interface: 0,
            #[cfg(target_vendor = "apple")]
            ipv4: None,
            #[cfg(target_vendor = "apple")]
            receive_ipv4_first: false,
        }
    }

    #[inline(always)]
    pub(crate) fn from_registered(
        socket: UdpSocket,
        setup: sys::SocketSetup,
    ) -> Result<Self, DatagramError> {
        PacketSocket::from_registered(socket, setup).map(Self::single)
    }

    /// Resolve a dial target to the socket interface.
    pub fn resolve_dial_address(
        &self,
        address: SocketAddress,
    ) -> Result<SocketAddress, DatagramError> {
        if address.needs_interface_zone() {
            resolve_send_destination(
                Some(&self.primary.io),
                address,
                self.primary.send_interface(),
            )
        } else {
            Ok(address)
        }
    }

    /// Wrap an existing Tokio UDP socket and enable best-effort packet metadata.
    ///
    /// The caller retains responsibility for the bound socket's address-family coverage.
    /// ICMP reports are set up as by [`UdpSocketConfig::wrap_core`](crate::UdpSocketConfig::wrap_core).
    #[inline(always)]
    pub fn from_socket(socket: UdpSocket) -> Result<Self, DatagramError> {
        Self::from_registered(socket, sys::SocketSetup::default())
    }

    #[inline(always)]
    pub(crate) fn from_std(
        socket: std::net::UdpSocket,
        setup: sys::SocketSetup,
    ) -> Result<Self, DatagramError> {
        PacketSocket::from_std(socket, setup).map(Self::single)
    }

    /// Cache the bound address used to build receive metadata. This saves a socket address
    /// lookup per receive on sockets wrapped with [`from_socket`](Self::from_socket) or
    /// [`UdpSocketConfig`](crate::UdpSocketConfig). Factory-created sockets already cache it.
    ///
    /// Call this after binding and connecting, if applicable, and only if the local address
    /// will stay fixed. Connecting or disconnecting through a duplicated handle can change it.
    /// The destination IP supplied by packet metadata still takes precedence on wildcard binds.
    pub fn cache_bound_address(&mut self) -> Result<(), DatagramError> {
        self.primary.cache_bound_address()
    }

    /// Start receiving the ICMP error reports about datagrams this socket sends.
    ///
    /// See [`IcmpErrorReceiver`] for what turning them on changes. Only Linux and Android
    /// queue them; elsewhere this fails with an [`io::ErrorKind::Unsupported`] error.
    pub fn icmp_error_receiver(&self) -> Result<IcmpErrorReceiver, DatagramError> {
        IcmpErrorReceiver::new(self.primary.io.clone())
    }

    #[cfg(all(
        test,
        any(
            windows,
            target_vendor = "apple",
            target_os = "linux",
            target_os = "android",
            target_os = "illumos",
            target_os = "solaris"
        )
    ))]
    pub(crate) fn socket_ref(&self) -> socket::core::SockRef<'_> {
        socket::core::SockRef::from(&**self.primary.io)
    }

    pub(crate) fn shared_port_addr(&self) -> Result<SocketAddr, DatagramError> {
        let address = self.primary.receive_bound_address()?;
        #[cfg(target_vendor = "apple")]
        if self.ipv4.is_some() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "expected one UDP origin socket",
            )
            .into());
        }
        match self.primary.io.peer_addr() {
            Err(error) if error.kind() == io::ErrorKind::NotConnected && address.port() != 0 => {
                Ok(address)
            }
            Err(error) if error.kind() != io::ErrorKind::NotConnected => Err(error.into()),
            _ => Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "expected a bound, unconnected UDP origin socket",
            )
            .into()),
        }
    }

    #[inline(always)]
    pub(crate) fn poll_recv_raw(
        &self,
        cx: &mut Context<'_>,
        buffers: &mut [IoSliceMut<'_>],
        metadata: &mut [sys::RecvMeta],
    ) -> Poll<Result<usize, DatagramError>> {
        debug_assert_eq!(buffers.len(), metadata.len());
        debug_assert!(!buffers.is_empty());
        self.primary.poll_recv_raw(cx, buffers, metadata)
    }

    fn poll_receive_from_families<T>(
        &mut self,
        mut receive: impl FnMut(&mut PacketSocket) -> Poll<Result<T, DatagramError>>,
    ) -> Poll<Result<T, DatagramError>> {
        #[cfg(target_vendor = "apple")]
        if let Some(ipv4) = &mut self.ipv4 {
            // Alternate priority and register both sockets if neither has input.
            let (first, second) = if self.receive_ipv4_first {
                (ipv4, &mut self.primary)
            } else {
                (&mut self.primary, ipv4)
            };
            self.receive_ipv4_first = !self.receive_ipv4_first;
            if let ready @ Poll::Ready(_) = receive(first) {
                return ready;
            }
            return receive(second);
        }
        receive(&mut self.primary)
    }
}

impl DatagramSocket for UdpPacketSocket {
    type Sender = UdpPacketSender;

    fn create_sender(&self) -> Self::Sender {
        UdpPacketSender {
            primary: self.primary.create_sender(),
            #[cfg(target_vendor = "apple")]
            ipv4: self.ipv4.as_ref().map(DatagramSocket::create_sender),
        }
    }

    #[inline(always)]
    fn poll_recv(
        &mut self,
        cx: &mut Context<'_>,
        buffers: &mut [IoSliceMut<'_>],
        metadata: &mut [DatagramMetadata],
    ) -> Poll<Result<usize, DatagramError>> {
        self.poll_receive_from_families(|socket| socket.poll_recv(cx, buffers, metadata))
    }

    #[cfg(any(
        target_os = "linux",
        target_os = "android",
        target_vendor = "apple",
        windows
    ))]
    #[inline(always)]
    fn poll_discard(
        &mut self,
        cx: &mut Context<'_>,
        limit: NonZeroUsize,
    ) -> Poll<Result<usize, DatagramError>> {
        self.poll_receive_from_families(|socket| {
            socket.poll_native_discard(cx, limit.get().min(sys::BATCH_SIZE))
        })
    }

    fn capabilities(&self) -> DatagramCapabilities {
        let primary = self.primary.capabilities();
        #[cfg(target_vendor = "apple")]
        if let Some(ipv4) = &self.ipv4 {
            return common_capabilities(primary, ipv4.capabilities());
        }
        primary
    }
}

impl Socket for UdpPacketSocket {
    fn local_addr(&self) -> io::Result<SocketAddress> {
        self.primary.local_addr()
    }

    fn peer_addr(&self) -> io::Result<SocketAddress> {
        self.primary.peer_addr()
    }
}

/// Send handle for a [`UdpPacketSocket`].
/// Clones wait independently for send readiness.
#[derive(Debug, Clone)]
pub struct UdpPacketSender {
    primary: PacketSender,
    #[cfg(target_vendor = "apple")]
    ipv4: Option<PacketSender>,
}

impl UdpPacketSender {
    pub(crate) fn resolve_destination(
        &self,
        destination: SocketAddress,
    ) -> Result<SocketAddress, DatagramError> {
        if destination.needs_interface_zone() {
            resolve_send_destination(
                Some(&self.primary.io),
                destination,
                self.primary.bound_interface,
            )
        } else {
            Ok(destination)
        }
    }

    /// Send a datagram and report its selected destination.
    pub async fn send_resolved(
        &mut self,
        datagram: SendDatagram<'_>,
    ) -> (SocketAddress, Result<(), DatagramError>) {
        #[cfg(target_vendor = "apple")]
        if datagram.destination().is_ipv4()
            && let Some(ipv4) = &mut self.ipv4
        {
            return std::future::poll_fn(|cx| ipv4.poll_send_resolved(cx, &datagram)).await;
        }
        std::future::poll_fn(|cx| self.primary.poll_send_resolved(cx, &datagram)).await
    }

    /// Attempt to send a datagram immediately, without registering for write readiness.
    ///
    /// An `Io` error of kind `WouldBlock` means the socket could not accept it.
    /// The caller can drop the datagram or use [`DatagramSender::poll_send`] to wait.
    #[inline(always)]
    pub fn try_send(&self, datagram: &SendDatagram<'_>) -> Result<(), DatagramError> {
        #[cfg(target_vendor = "apple")]
        if datagram.destination().is_ipv4()
            && let Some(ipv4) = &self.ipv4
        {
            return ipv4.try_send(datagram, datagram.destination());
        }
        self.primary.try_send(datagram, datagram.destination())
    }

    #[inline(always)]
    pub(crate) fn try_send_to(
        &self,
        datagram: &SendDatagram<'_>,
        destination: SocketAddr,
    ) -> Result<(), DatagramError> {
        self.primary.try_send(datagram, destination.into())
    }
}

impl DatagramSender for UdpPacketSender {
    fn poll_send(
        &mut self,
        cx: &mut Context<'_>,
        datagram: &SendDatagram<'_>,
    ) -> Poll<Result<(), DatagramError>> {
        #[cfg(target_vendor = "apple")]
        if datagram.destination().is_ipv4()
            && let Some(ipv4) = &mut self.ipv4
        {
            return ipv4.poll_send(cx, datagram);
        }
        self.primary.poll_send(cx, datagram)
    }

    #[cfg(target_os = "linux")]
    #[inline(always)]
    fn poll_send_batch(
        &mut self,
        cx: &mut Context<'_>,
        datagrams: &[SendDatagram<'_>],
    ) -> Poll<Result<usize, DatagramError>> {
        self.poll_send_batch_linux(cx, datagrams)
    }

    fn capabilities(&self) -> DatagramCapabilities {
        let primary = self.primary.capabilities();
        #[cfg(target_vendor = "apple")]
        if let Some(ipv4) = &self.ipv4 {
            return common_capabilities(primary, ipv4.capabilities());
        }
        primary
    }
}

/// Packet-oriented Tokio UDP socket with portable ancillary metadata.
#[derive(Debug)]
struct PacketSocket {
    #[cfg(target_os = "linux")]
    // Keep the size cost for ordinary sockets to one pointer.
    reader: Option<Box<sys::Reader>>,
    io: Arc<sys::PairedSocket>,
    socket_is_ipv6: bool,
    cached_bound_address: Option<ReceiveEndpoints>,
    bound_interface: u32,
}

impl PacketSocket {
    /// Wrap a socket already registered with the runtime, with the metadata a configuration asks
    /// for.
    ///
    /// Reached through [`UdpSocketConfig::wrap_tokio`](crate::UdpSocketConfig::wrap_tokio), which
    /// also validates the features that configuration requires.
    #[inline(always)]
    pub(crate) fn from_registered(
        socket: UdpSocket,
        setup: sys::SocketSetup,
    ) -> Result<Self, DatagramError> {
        let socket_is_ipv6 = socket.local_addr()?.is_ipv6();
        let io = sys::PairedSocket::new(socket, setup)?;
        Ok(Self {
            #[cfg(target_os = "linux")]
            reader: None,
            io: Arc::new(io),
            socket_is_ipv6,
            cached_bound_address: None,
            bound_interface: 0,
        })
    }

    /// Wrap a bound socket with the metadata a configuration asks for.
    ///
    /// Reached through [`UdpSocketConfig::wrap_std`](crate::UdpSocketConfig::wrap_std), which
    /// also validates the features that configuration requires.
    pub(crate) fn from_std(
        socket: std::net::UdpSocket,
        setup: sys::SocketSetup,
    ) -> Result<Self, DatagramError> {
        // Registration needs a runtime. Reported here, before the socket is handed to Tokio,
        // which panics instead.
        if tokio::runtime::Handle::try_current().is_err() {
            return Err(DatagramError::Io(io::Error::other(
                "no async runtime found",
            )));
        }
        socket.set_nonblocking(true)?;
        let socket_is_ipv6 = socket.local_addr()?.is_ipv6();
        #[cfg(target_os = "linux")]
        let io = if setup.shared {
            sys::PairedSocket::shared(socket, setup)?
        } else {
            sys::PairedSocket::new(UdpSocket::from_std(socket)?, setup)?
        };
        #[cfg(not(target_os = "linux"))]
        let io = sys::PairedSocket::new(UdpSocket::from_std(socket)?, setup)?;
        Ok(Self {
            #[cfg(target_os = "linux")]
            // Fail before a handoff reports readiness, while rollback is possible.
            reader: io.reader()?,
            io: Arc::new(io),
            socket_is_ipv6,
            cached_bound_address: None,
            bound_interface: 0,
        })
    }

    fn cache_bound_address(&mut self) -> Result<(), DatagramError> {
        self.cached_bound_address = Some(ReceiveEndpoints::new(self.io.local_addr()?.into()));
        Ok(())
    }

    fn receive_bound_address(&self) -> io::Result<SocketAddr> {
        match self.cached_bound_address {
            Some(address) => Ok(address.bound.into_std()),
            None => self.io.local_addr(),
        }
    }

    #[inline(always)]
    fn send_interface(&self) -> u32 {
        if self.bound_interface != 0 {
            self.bound_interface
        } else {
            self.cached_bound_address
                .and_then(|bound| bound.bound.interface_zone())
                .unwrap_or(0)
        }
    }

    fn current_capabilities(&self) -> DatagramCapabilities {
        capabilities(self.io.state())
    }

    #[cfg(any(
        target_os = "linux",
        target_os = "android",
        target_vendor = "apple",
        windows
    ))]
    fn poll_native_discard(
        &self,
        cx: &mut Context<'_>,
        limit: usize,
    ) -> Poll<Result<usize, DatagramError>> {
        self.poll_read(cx, || self.io.discard(limit))
    }

    fn poll_read(
        &self,
        cx: &mut Context<'_>,
        mut read: impl FnMut() -> io::Result<usize>,
    ) -> Poll<Result<usize, DatagramError>> {
        loop {
            cfg_select! {
                target_os = "linux" => {
                    let result = ready!(self.io.poll_read(cx, self.reader.as_deref(), &mut read));
                }
                _ => {
                    ready!(self.io.poll_recv_ready(cx))?;
                    let result = self.io.try_io(Interest::READABLE, &mut read);
                }
            }
            match result {
                Ok(received) => return Poll::Ready(Ok(received)),
                Err(error) if is_would_block(&error) => {}
                // A burst of absorbed ICMP errors: try again after other tasks ran.
                Err(error) if error.kind() == io::ErrorKind::Interrupted => {
                    cx.waker().wake_by_ref();
                    return Poll::Pending;
                }
                Err(error) => return Poll::Ready(Err(error.into())),
            }
        }
    }

    fn poll_recv_raw(
        &self,
        cx: &mut Context<'_>,
        buffers: &mut [IoSliceMut<'_>],
        metadata: &mut [sys::RecvMeta],
    ) -> Poll<Result<usize, DatagramError>> {
        self.poll_read(cx, || self.io.recv(buffers, metadata))
    }
}

impl DatagramSocket for PacketSocket {
    type Sender = PacketSender;

    fn create_sender(&self) -> Self::Sender {
        PacketSender {
            io: self.io.clone(),
            socket_is_ipv6: self.socket_is_ipv6,
            bound_interface: self.send_interface(),
            writable: None,
            closed_retry: ClosedRetry::Unused,
        }
    }

    fn poll_recv(
        &mut self,
        cx: &mut Context<'_>,
        buffers: &mut [IoSliceMut<'_>],
        metadata: &mut [DatagramMetadata],
    ) -> Poll<Result<usize, DatagramError>> {
        self.poll_recv_metadata(cx, buffers, metadata)
    }

    fn capabilities(&self) -> DatagramCapabilities {
        self.current_capabilities()
    }
}

impl PacketSocket {
    fn poll_recv_metadata(
        &self,
        cx: &mut Context<'_>,
        buffers: &mut [IoSliceMut<'_>],
        metadata: &mut [DatagramMetadata],
    ) -> Poll<Result<usize, DatagramError>> {
        validate_slots(buffers.len(), metadata.len())?;
        let count = buffers.len().min(sys::BATCH_SIZE);
        let mut raw = [sys::RecvMeta::default(); sys::BATCH_SIZE];
        let received = ready!(self.poll_recv_raw(cx, &mut buffers[..count], &mut raw[..count]))?;
        let receive = match self.cached_bound_address {
            Some(receive) => receive,
            None => ReceiveEndpoints::new(self.io.local_addr()?.into()),
        };
        for (metadata, raw) in metadata.iter_mut().zip(&raw[..received]) {
            let peer = ReceiveEndpoints::peer(raw).with_interface_zone(
                receive
                    .bound
                    .interface_zone()
                    .unwrap_or(self.bound_interface),
            );
            *metadata = receive.metadata(raw, peer, self.bound_interface);
        }
        Poll::Ready(Ok(received))
    }
}

impl Socket for PacketSocket {
    fn local_addr(&self) -> io::Result<SocketAddress> {
        if let Some(cached) = self.cached_bound_address {
            return Ok(cached.bound.into_canonical_ip_addr());
        }
        self.io
            .local_addr()
            .map(|address| address.into_canonical_ip_addr().into())
    }

    fn peer_addr(&self) -> io::Result<SocketAddress> {
        self.io
            .peer_addr()
            .map(|address| address.into_canonical_ip_addr().into())
    }
}

// Construct every replacement through the same function so its layout always matches
// the future already stored in the reusable allocation.
async fn wait_writable(io: Arc<sys::PairedSocket>) -> io::Result<WriteReadiness> {
    io.ready(Interest::WRITABLE)
        .await
        .map(|ready| match ready.is_write_closed() {
            true => WriteReadiness::Closed,
            false => WriteReadiness::Open,
        })
}

/// What a completed wait for send readiness reported.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum WriteReadiness {
    /// The socket accepts a send.
    Open,
    /// Tokio holds the socket write-closed, so every later wait completes at once.
    Closed,
}

/// Send handle for a [`UdpPacketSocket`].
struct PacketSender {
    io: Arc<sys::PairedSocket>,
    socket_is_ipv6: bool,
    bound_interface: u32,
    writable: Option<ReusableBoxFuture<'static, io::Result<WriteReadiness>>>,
    closed_retry: ClosedRetry,
}

/// Paces send attempts on a write-closed socket whose buffer is full: Tokio no longer reports
/// when such a socket drains, so the next attempt waits for a timer instead.
///
/// The timer is allocated the first time this state is reached and reused after that.
#[derive(Debug, Default)]
enum ClosedRetry {
    /// The state was never reached.
    #[default]
    Unused,
    /// The timer elapsed: attempts go ahead.
    Idle(Pin<Box<Sleep>>),
    /// The next attempt waits for the timer.
    Armed(Pin<Box<Sleep>>),
}

impl ClosedRetry {
    /// A send buffer drains as fast as the link transmits: a 208 KiB Linux default empties in
    /// under 2 ms at 1 Gbit/s, and 1 ms is the resolution of Tokio's timer.
    const DELAY: Duration = Duration::from_millis(1);

    fn arm(&mut self) {
        let deadline = Instant::now() + Self::DELAY;
        *self = match mem::take(self) {
            Self::Unused => Self::Armed(Box::pin(sleep_until(deadline))),
            Self::Idle(mut sleep) | Self::Armed(mut sleep) => {
                sleep.as_mut().reset(deadline);
                Self::Armed(sleep)
            }
        };
    }

    /// Ready once no armed timer holds the next attempt back.
    fn poll_elapsed(&mut self, cx: &mut Context<'_>) -> Poll<()> {
        let Self::Armed(sleep) = self else {
            return Poll::Ready(());
        };
        ready!(sleep.as_mut().poll(cx));
        if let Self::Armed(sleep) = mem::take(self) {
            *self = Self::Idle(sleep);
        }
        Poll::Ready(())
    }
}

/// Another handle with its own readiness registration, as [`DatagramSocket::create_sender`]
/// gives.
impl Clone for PacketSender {
    fn clone(&self) -> Self {
        Self {
            io: self.io.clone(),
            socket_is_ipv6: self.socket_is_ipv6,
            bound_interface: self.bound_interface,
            writable: None,
            closed_retry: ClosedRetry::Unused,
        }
    }
}

impl std::fmt::Debug for PacketSender {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("PacketSender")
            .finish_non_exhaustive()
    }
}

impl PacketSender {
    /// Wait for send readiness and `send` once the socket takes it.
    fn poll_transmit<T>(
        &mut self,
        cx: &mut Context<'_>,
        mut send: impl FnMut(&sys::PairedSocket) -> io::Result<T>,
    ) -> Poll<io::Result<T>> {
        // A writable socket needs neither a task registration nor a heap allocation.
        if self.writable.is_none() {
            match send(&self.io) {
                Err(error) if is_would_block(&error) => {}
                result => return Poll::Ready(result),
            }
        }

        loop {
            ready!(self.closed_retry.poll_elapsed(cx));
            let writable = self
                .writable
                .get_or_insert_with(|| ReusableBoxFuture::new(wait_writable(self.io.clone())));
            let readiness = ready!(writable.poll(cx));
            // Keep pending registrations intact and reuse the allocation only after completion.
            // Reset errors too: no completed future may be polled a second time.
            writable.set(wait_writable(self.io.clone()));
            let readiness = readiness?;

            // `try_io` must observe `WouldBlock` from the syscall so Tokio can
            // clear its cached WRITABLE readiness before we wait again.
            let result = self.io.try_io(Interest::WRITABLE, || send(&self.io));
            #[cfg(target_os = "linux")]
            if self.io.is_shared() && !matches!(&result, Err(error) if is_would_block(error)) {
                // A shared socket uses a one-shot wait. The next send must
                // start optimistically again, without registering a waiter.
                self.writable = None;
            }
            match result {
                Ok(sent) => return Poll::Ready(Ok(sent)),
                // Tokio keeps an ICMP-errored UDP socket write-closed: wait on a timer instead.
                Err(error) if is_would_block(&error) && readiness == WriteReadiness::Closed => {
                    self.closed_retry.arm();
                }
                Err(error) if is_would_block(&error) => {}
                Err(error) => return Poll::Ready(Err(error)),
            }
        }
    }

    #[inline(always)]
    fn prepare_transmit<'a>(
        datagram: &SendDatagram<'a>,
        destination: SocketAddress,
        socket_is_ipv6: bool,
        bound_interface: u32,
        socket: Option<&sys::PairedSocket>,
        capabilities: &DatagramCapabilities,
    ) -> Result<(sys::Transmit<'a>, SocketAddress), DatagramError> {
        let source = datagram.source_address();
        datagram.validate_with_source_ip(capabilities, source.map(|source| source.ip_addr()))?;
        let explicit = datagram.source_interface().unwrap_or(0);
        let source_zone = source
            .and_then(|source| source.interface_zone())
            .unwrap_or(0);
        let interface = if source_zone == 0 {
            explicit
        } else {
            merge_interfaces(source_zone, explicit)
                .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error))?
        };
        let destination = if destination.needs_interface_zone() {
            resolve_send_destination(socket, destination, bound_interface)?
        } else {
            destination
        };
        let mut transmit = sys::Transmit::new(
            sys_destination(destination.into_std(), socket_is_ipv6),
            datagram,
        );
        if interface != 0 && source.is_some_and(|source| source.is_ipv6()) {
            transmit.src_interface = Some(interface);
        }
        Ok((transmit, destination))
    }

    #[inline(always)]
    fn send_error(io: &sys::PairedSocket, segmented: bool, error: io::Error) -> DatagramError {
        if segmented && io.state().max_gso_segments() == 1 && is_segmentation_rejection(&error) {
            DatagramError::SegmentationRejected(error)
        } else {
            error.into()
        }
    }

    #[inline(always)]
    fn try_send(
        &self,
        datagram: &SendDatagram<'_>,
        destination: SocketAddress,
    ) -> Result<(), DatagramError> {
        Self::try_transmit(
            &self.io,
            self.socket_is_ipv6,
            self.bound_interface,
            datagram,
            destination,
        )
    }

    #[inline(always)]
    fn try_transmit(
        io: &sys::PairedSocket,
        socket_is_ipv6: bool,
        bound_interface: u32,
        datagram: &SendDatagram<'_>,
        destination: SocketAddress,
    ) -> Result<(), DatagramError> {
        let (transmit, _) = Self::prepare_transmit(
            datagram,
            destination,
            socket_is_ipv6,
            bound_interface,
            Some(io),
            &capabilities(io.state()),
        )?;
        io.try_send(&transmit)
            .map_err(|error| Self::send_error(io, transmit.segment_size.is_some(), error))
    }
}

impl PacketSender {
    fn poll_send_resolved(
        &mut self,
        cx: &mut Context<'_>,
        datagram: &SendDatagram<'_>,
    ) -> Poll<(SocketAddress, Result<(), DatagramError>)> {
        let (transmit, destination) = match Self::prepare_transmit(
            datagram,
            datagram.destination(),
            self.socket_is_ipv6,
            self.bound_interface,
            Some(&self.io),
            &self.capabilities(),
        ) {
            Ok(prepared) => prepared,
            Err(error) => return Poll::Ready((datagram.destination(), Err(error))),
        };
        let result = ready!(self.poll_transmit(cx, |io| io.try_send(&transmit)));
        Poll::Ready((
            destination,
            result.map_err(|error| {
                Self::send_error(&self.io, transmit.segment_size.is_some(), error)
            }),
        ))
    }
}

impl DatagramSender for PacketSender {
    fn poll_send(
        &mut self,
        cx: &mut Context<'_>,
        datagram: &SendDatagram<'_>,
    ) -> Poll<Result<(), DatagramError>> {
        self.poll_send_resolved(cx, datagram)
            .map(|(_, result)| result)
    }

    fn capabilities(&self) -> DatagramCapabilities {
        capabilities(self.io.state())
    }
}

fn resolve_send_destination(
    socket: Option<&sys::PairedSocket>,
    destination: SocketAddress,
    interface: u32,
) -> Result<SocketAddress, DatagramError> {
    match socket {
        Some(socket) if interface == 0 => Ok(socket::SocketOptions::resolve_bound_socket_zone(
            &**socket,
            destination,
        )?),
        _ => resolve_destination_zone(destination, interface),
    }
}

#[inline(always)]
fn sys_destination(destination: SocketAddr, socket_is_ipv6: bool) -> SocketAddr {
    match (destination, socket_is_ipv6) {
        (SocketAddr::V4(destination), true) => SocketAddr::V6(SocketAddrV6::new(
            destination.ip().to_ipv6_mapped(),
            destination.port(),
            0,
            0,
        )),
        (destination, _) => destination,
    }
}

#[cfg(test)]
fn receive_metadata(bound: SocketAddr, raw: &sys::RecvMeta) -> DatagramMetadata {
    let receive = ReceiveEndpoints::new(SocketAddress::from_std(bound));
    receive.metadata(raw, ReceiveEndpoints::peer(raw), 0)
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct ReceiveEndpoints {
    bound: SocketAddress,
}

impl ReceiveEndpoints {
    pub(crate) const fn new(bound: SocketAddress) -> Self {
        Self { bound }
    }

    pub(crate) const fn is_ipv4(&self) -> bool {
        self.bound.is_ipv4()
    }

    #[inline]
    pub(crate) fn peer(raw: &sys::RecvMeta) -> SocketAddress {
        SocketAddress::from_std(raw.addr)
            .into_canonical_ip_addr()
            .with_interface_zone(raw.interface_index.unwrap_or(0))
    }

    #[inline]
    pub(crate) fn metadata(
        &self,
        raw: &sys::RecvMeta,
        peer: SocketAddress,
        bound_interface: u32,
    ) -> DatagramMetadata {
        let interface = raw.interface_index.filter(|&index| index != 0);
        let local = raw
            .dst_ip
            .map_or(self.bound, |ip| SocketAddress::new(ip, self.bound.port()))
            .into_canonical_ip_addr();
        let local = if local.needs_interface_zone() {
            let zone = interface
                .or_else(|| {
                    self.bound
                        .interface_zone()
                        .filter(|_| local.ip_addr() == self.bound.ip_addr())
                })
                .unwrap_or(bound_interface);
            local.with_interface_zone(zone)
        } else {
            local
        };
        DatagramMetadata {
            len: raw.len,
            original_len: raw.original_len,
            segment_size: raw.segment_size(),
            peer,
            local,
            original_destination: raw.original_destination.map(|address| {
                SocketAddress::from_std(address)
                    .into_canonical_ip_addr()
                    .with_interface_zone(
                        interface
                            .or_else(|| self.bound.interface_zone())
                            .unwrap_or(bound_interface),
                    )
            }),
            interface_index: raw.interface_index,
            #[cfg(target_os = "linux")]
            mark: raw.mark,
            #[cfg(not(target_os = "linux"))]
            mark: None,
            ecn: raw.ecn,
            timestamp: raw.timestamp.map(ReceiveTimestamp::UnixEpoch),
            truncated: raw.truncated,
        }
    }
}

// Keep platform error classification in the socket backend. A shared capability decrease
// alone is insufficient: a different sender may have triggered that decrease concurrently.
fn is_segmentation_rejection(error: &io::Error) -> bool {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        matches!(error.raw_os_error(), Some(libc::EIO | libc::EINVAL))
    }
    #[cfg(windows)]
    {
        use windows_sys::Win32::Networking::WinSock::{WSAEINVAL, WSAENOPROTOOPT, WSAEOPNOTSUPP};
        matches!(
            error.raw_os_error(),
            Some(WSAEINVAL | WSAENOPROTOOPT | WSAEOPNOTSUPP)
        )
    }
    #[cfg(not(any(target_os = "linux", target_os = "android", windows)))]
    {
        let _ = error;
        false
    }
}

fn is_would_block(error: &io::Error) -> bool {
    error.kind() == io::ErrorKind::WouldBlock
}

fn capabilities(state: &sys::UdpSocketState) -> DatagramCapabilities {
    let sys = state.capabilities();
    let max_gso_segments = state.max_gso_segments();
    let max_gro_segments = state.gro_segments();
    DatagramCapabilities {
        max_payload_ipv4: MAX_UDP_PAYLOAD_IPV4,
        max_payload_ipv6: MAX_UDP_PAYLOAD_IPV6,
        max_receive_payload: None,
        max_receive_batch: sys::BATCH_SIZE,
        max_send_batch: if cfg!(target_os = "linux") {
            sys::BATCH_SIZE
        } else {
            1
        },
        max_send_segments: max_gso_segments,
        max_receive_segments: max_gro_segments,
        min_receive_buffer_size: 0,
        may_fragment: state.may_fragment(),
        send_ecn: sys.send_ecn,
        receive_ecn: sys.receive_ecn,
        send_source_ip: sys.send_source_ip,
        send_source_port: false,
        receive_local_ip: sys.receive_local_ip,
        receive_interface: sys.receive_interface,
        receive_original_destination: sys.receive_original_destination,
        receive_mark: sys.receive_mark,
        send_mark: sys.send_mark,
        receive_timestamp: sys.receive_timestamp,
        receive_truncation: sys.receive_truncation,
    }
}

#[cfg(test)]
mod tests;
