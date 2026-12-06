//! Tokio-backed implementation of the protocol-neutral datagram traits.

use std::{
    future::Future,
    io::{self, IoSliceMut},
    mem,
    net::{IpAddr, SocketAddr, SocketAddrV6},
    num::NonZeroUsize,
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
};
use rama_net::{
    address::{SocketAddress, ip::IntoCanonicalIpAddr as _},
    stream::Socket,
};

use crate::{
    DatagramCapabilities, DatagramError, DatagramMetadata, DatagramSender, DatagramSocket,
    IcmpErrorReceiver, ReceiveTimestamp, SendDatagram, UdpSocket,
    meta::{MAX_UDP_PAYLOAD_IPV4, MAX_UDP_PAYLOAD_IPV6, validate_slots},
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

    fn single(primary: PacketSocket) -> Self {
        Self {
            primary,
            extensions: Extensions::new(),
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
            target_os = "ios",
            target_os = "visionos",
            target_os = "macos",
            target_os = "tvos",
            target_os = "watchos",
            target_os = "illumos",
            target_os = "solaris",
            target_os = "linux",
            target_os = "android",
            windows,
        )
    ))]
    pub(crate) fn socket_ref(&self) -> rama_net::socket::core::SockRef<'_> {
        rama_net::socket::core::SockRef::from(&**self.primary.io)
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

    fn poll_receive_from_families(
        &mut self,
        mut receive: impl FnMut(&mut PacketSocket) -> Poll<Result<usize, DatagramError>>,
    ) -> Poll<Result<usize, DatagramError>> {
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
#[derive(Debug)]
/// Cloning gives another handle with its own readiness registration.
#[derive(Clone)]
pub struct UdpPacketSender {
    primary: PacketSender,
    #[cfg(target_vendor = "apple")]
    ipv4: Option<PacketSender>,
}

impl UdpPacketSender {
    /// Attempt to send a datagram immediately, without registering for write readiness.
    ///
    /// An `Io` error of kind `WouldBlock` means the socket could not accept it.
    /// The caller can drop the datagram or use [`DatagramSender::poll_send`] to wait.
    #[inline(always)]
    pub fn try_send(&self, datagram: &SendDatagram<'_>) -> Result<(), DatagramError> {
        #[cfg(target_vendor = "apple")]
        if datagram.destination().ip_addr.is_ipv4()
            && let Some(ipv4) = &self.ipv4
        {
            return ipv4.try_send(datagram, datagram.destination().into());
        }
        self.try_send_to(datagram, datagram.destination().into())
    }

    #[inline(always)]
    pub(crate) fn try_send_to(
        &self,
        datagram: &SendDatagram<'_>,
        destination: SocketAddr,
    ) -> Result<(), DatagramError> {
        self.primary.try_send(datagram, destination)
    }
}

impl DatagramSender for UdpPacketSender {
    fn poll_send(
        &mut self,
        cx: &mut Context<'_>,
        datagram: &SendDatagram<'_>,
    ) -> Poll<Result<(), DatagramError>> {
        #[cfg(target_vendor = "apple")]
        if datagram.destination().ip_addr.is_ipv4()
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
    io: Arc<sys::PairedSocket>,
    socket_is_ipv6: bool,
    cached_bound_address: Option<SocketAddr>,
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
            io: Arc::new(io),
            socket_is_ipv6,
            cached_bound_address: None,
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
        let io = sys::PairedSocket::new(UdpSocket::from_std(socket)?, setup)?;
        Ok(Self {
            io: Arc::new(io),
            socket_is_ipv6,
            cached_bound_address: None,
        })
    }

    fn cache_bound_address(&mut self) -> Result<(), DatagramError> {
        self.cached_bound_address = Some(self.io.local_addr()?);
        Ok(())
    }

    fn receive_bound_address(&self) -> io::Result<SocketAddr> {
        match self.cached_bound_address {
            Some(address) => Ok(address),
            None => self.io.local_addr(),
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
        loop {
            ready!(self.io.poll_recv_ready(cx))?;
            match self
                .io
                .try_io(Interest::READABLE, || self.io.discard(limit))
            {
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
        loop {
            ready!(self.io.poll_recv_ready(cx))?;
            let result = self
                .io
                .try_io(Interest::READABLE, || self.io.recv(buffers, metadata));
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
}

impl DatagramSocket for PacketSocket {
    type Sender = PacketSender;

    fn create_sender(&self) -> Self::Sender {
        PacketSender {
            io: self.io.clone(),
            socket_is_ipv6: self.socket_is_ipv6,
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
        validate_slots(buffers.len(), metadata.len())?;
        let count = buffers.len().min(sys::BATCH_SIZE);
        let mut raw = [sys::RecvMeta::default(); sys::BATCH_SIZE];
        let received = ready!(self.poll_recv_raw(cx, &mut buffers[..count], &mut raw[..count]))?;
        let bound = self.receive_bound_address()?;
        for (metadata, raw) in metadata.iter_mut().zip(&raw[..received]) {
            *metadata = receive_metadata(bound, raw);
        }
        Poll::Ready(Ok(received))
    }

    fn capabilities(&self) -> DatagramCapabilities {
        self.current_capabilities()
    }
}

impl Socket for PacketSocket {
    fn local_addr(&self) -> io::Result<SocketAddress> {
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
            match self.io.try_io(Interest::WRITABLE, || send(&self.io)) {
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
        destination: SocketAddr,
        socket_is_ipv6: bool,
        capabilities: &DatagramCapabilities,
    ) -> Result<sys::Transmit<'a>, DatagramError> {
        datagram.validate_with_source_ip(capabilities, datagram.source_ip())?;
        let destination = sys_destination(destination, socket_is_ipv6);
        Ok(sys::Transmit::new(destination, datagram))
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
        destination: SocketAddr,
    ) -> Result<(), DatagramError> {
        Self::try_transmit(&self.io, self.socket_is_ipv6, datagram, destination)
    }

    #[inline(always)]
    fn try_transmit(
        io: &sys::PairedSocket,
        socket_is_ipv6: bool,
        datagram: &SendDatagram<'_>,
        destination: SocketAddr,
    ) -> Result<(), DatagramError> {
        let transmit = Self::prepare_transmit(
            datagram,
            destination,
            socket_is_ipv6,
            &capabilities(io.state()),
        )?;
        io.try_send(&transmit)
            .map_err(|error| Self::send_error(io, transmit.segment_size.is_some(), error))
    }
}

impl DatagramSender for PacketSender {
    fn poll_send(
        &mut self,
        cx: &mut Context<'_>,
        datagram: &SendDatagram<'_>,
    ) -> Poll<Result<(), DatagramError>> {
        let transmit = Self::prepare_transmit(
            datagram,
            datagram.destination().into(),
            self.socket_is_ipv6,
            &self.capabilities(),
        )?;
        let result = ready!(self.poll_transmit(cx, |io| io.try_send(&transmit)));
        Poll::Ready(
            result.map_err(|error| {
                Self::send_error(&self.io, transmit.segment_size.is_some(), error)
            }),
        )
    }

    fn capabilities(&self) -> DatagramCapabilities {
        capabilities(self.io.state())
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

fn receive_local_address(bound: SocketAddr, destination_ip: Option<IpAddr>) -> SocketAddress {
    SocketAddr::new(destination_ip.unwrap_or(bound.ip()), bound.port())
        .into_canonical_ip_addr()
        .into()
}

pub(crate) fn receive_metadata(bound: SocketAddr, raw: &sys::RecvMeta) -> DatagramMetadata {
    DatagramMetadata {
        len: raw.len,
        original_len: raw.original_len,
        segment_size: raw.segment_size(),
        peer: raw.addr.into_canonical_ip_addr().into(),
        local: receive_local_address(bound, raw.dst_ip),
        original_destination: raw
            .original_destination
            .map(|address| address.into_canonical_ip_addr().into()),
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
