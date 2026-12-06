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
    IcmpErrorReceiver, ReceiveTimestamp, SendDatagram, UdpSocket, meta::MAX_UDP_PAYLOAD_IPV4,
    meta::MAX_UDP_PAYLOAD_IPV6, sys,
};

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
    pub fn from_socket(socket: UdpSocket) -> Result<Self, DatagramError> {
        Self::from_registered(socket, sys::SocketSetup::default())
    }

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

    #[cfg(target_vendor = "apple")]
    pub(crate) fn with_ipv4(mut self, ipv4: Self) -> Self {
        self.ipv4 = Some(ipv4.primary);
        self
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

    pub(crate) fn poll_recv_from(
        &self,
        cx: &mut Context<'_>,
        buffers: &mut [IoSliceMut<'_>],
        metadata: &mut [DatagramMetadata],
        peers: &mut [SocketAddr],
    ) -> Poll<Result<usize, DatagramError>> {
        self.primary
            .poll_recv_impl(cx, buffers, metadata, |index, peer| peers[index] = peer)
    }

    #[cfg(target_vendor = "apple")]
    pub(crate) fn connected_sender(&self) -> WeakPacketSender {
        WeakPacketSender {
            io: Arc::downgrade(&self.primary.io),
            socket_is_ipv6: self.primary.socket_is_ipv6,
        }
    }

    #[inline]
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

/// A connected leg stops intercepting packets when its receive owner goes away.
#[cfg(target_vendor = "apple")]
pub(crate) struct WeakPacketSender {
    io: std::sync::Weak<sys::PairedSocket>,
    socket_is_ipv6: bool,
}

#[cfg(target_vendor = "apple")]
impl WeakPacketSender {
    pub(crate) fn try_send(
        &self,
        datagram: &SendDatagram<'_>,
        destination: SocketAddr,
    ) -> Result<(), DatagramError> {
        let io = self.io.upgrade().ok_or(DatagramError::Closed)?;
        PacketSender::try_transmit(&io, self.socket_is_ipv6, datagram, destination)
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
    pub fn try_send(&self, datagram: &SendDatagram<'_>) -> Result<(), DatagramError> {
        #[cfg(target_vendor = "apple")]
        if datagram.destination().ip_addr.is_ipv4()
            && let Some(ipv4) = &self.ipv4
        {
            return ipv4.try_send(datagram, datagram.destination().into());
        }
        self.try_send_to(datagram, datagram.destination().into())
    }

    pub(crate) fn try_send_to(
        &self,
        datagram: &SendDatagram<'_>,
        destination: SocketAddr,
    ) -> Result<(), DatagramError> {
        self.primary.try_send(datagram, destination)
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn try_send_batch_to(
        &self,
        datagrams: &[SendDatagram<'_>],
        destination: SocketAddr,
    ) -> Result<usize, DatagramError> {
        self.primary.try_send_batch(datagrams, |_| destination)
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
    fn poll_send_batch(
        &mut self,
        cx: &mut Context<'_>,
        datagrams: &[SendDatagram<'_>],
    ) -> Poll<Result<usize, DatagramError>> {
        match datagrams {
            [] => Poll::Ready(Ok(0)),
            [datagram] => self.poll_send(cx, datagram).map_ok(|()| 1),
            _ => self.primary.poll_send_batch(cx, datagrams),
        }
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

// A paired socket promises only features available on both underlying sockets. Keep this
// exhaustive so a new capability cannot accidentally be advertised for only one family.
#[cfg(target_vendor = "apple")]
fn common_capabilities(a: DatagramCapabilities, b: DatagramCapabilities) -> DatagramCapabilities {
    DatagramCapabilities {
        max_payload_ipv4: b.max_payload_ipv4,
        max_payload_ipv6: a.max_payload_ipv6,
        max_receive_payload: match (a.max_receive_payload, b.max_receive_payload) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        },
        min_receive_buffer_size: a.min_receive_buffer_size.max(b.min_receive_buffer_size),
        max_receive_batch: a.max_receive_batch.min(b.max_receive_batch),
        max_send_batch: a.max_send_batch.min(b.max_send_batch),
        max_send_segments: a.max_send_segments.min(b.max_send_segments),
        max_receive_segments: a.max_receive_segments.min(b.max_receive_segments),
        may_fragment: a.may_fragment || b.may_fragment,
        send_ecn: a.send_ecn && b.send_ecn,
        receive_ecn: a.receive_ecn && b.receive_ecn,
        send_source_ip: a.send_source_ip && b.send_source_ip,
        send_source_port: a.send_source_port && b.send_source_port,
        receive_local_ip: a.receive_local_ip && b.receive_local_ip,
        receive_interface: a.receive_interface && b.receive_interface,
        receive_original_destination: a.receive_original_destination
            && b.receive_original_destination,
        receive_mark: a.receive_mark && b.receive_mark,
        send_mark: a.send_mark && b.send_mark,
        receive_timestamp: a.receive_timestamp && b.receive_timestamp,
        receive_truncation: a.receive_truncation && b.receive_truncation,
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

    fn poll_recv_impl(
        &self,
        cx: &mut Context<'_>,
        buffers: &mut [IoSliceMut<'_>],
        metadata: &mut [DatagramMetadata],
        mut record_peer: impl FnMut(usize, SocketAddr),
    ) -> Poll<Result<usize, DatagramError>> {
        if buffers.len() != metadata.len() {
            return Poll::Ready(Err(DatagramError::ReceiveSlotMismatch {
                buffers: buffers.len(),
                metadata: metadata.len(),
            }));
        }
        if buffers.is_empty() {
            return Poll::Ready(Err(DatagramError::EmptyReceiveBatch));
        }

        let count = buffers.len().min(sys::BATCH_SIZE);
        let mut raw_metadata = [sys::RecvMeta::default(); sys::BATCH_SIZE];
        loop {
            if let Err(error) = ready!(self.io.poll_recv_ready(cx)) {
                return Poll::Ready(Err(error.into()));
            }

            let result = self.io.try_io(Interest::READABLE, || {
                self.io
                    .recv(&mut buffers[..count], &mut raw_metadata[..count])
            });
            match result {
                Ok(received) => {
                    let bound = match self.receive_bound_address() {
                        Ok(address) => address,
                        Err(error) => return Poll::Ready(Err(error.into())),
                    };
                    for index in 0..received {
                        let raw = raw_metadata[index];
                        record_peer(index, raw.addr);
                        let local = receive_local_address(bound, raw.dst_ip);
                        let segment_size = receive_segment_size(raw);
                        metadata[index] = DatagramMetadata {
                            len: raw.len,
                            original_len: raw.original_len,
                            segment_size,
                            peer: raw.addr.into_canonical_ip_addr().into(),
                            local,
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
                        };
                    }
                    return Poll::Ready(Ok(received));
                }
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
        self.poll_recv_impl(cx, buffers, metadata, |_, _| {})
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

    fn prepare_transmit<'a>(
        datagram: &SendDatagram<'a>,
        destination: SocketAddr,
        socket_is_ipv6: bool,
        capabilities: &DatagramCapabilities,
    ) -> Result<sys::Transmit<'a>, DatagramError> {
        datagram.validate_with_source_ip(capabilities, datagram.source_ip())?;
        Ok(sys::Transmit {
            destination: sys_destination(destination, socket_is_ipv6),
            ecn: datagram.ecn(),
            #[cfg(target_os = "linux")]
            mark: datagram.mark(),
            contents: datagram.payload(),
            segment_size: datagram.segment_size().map(NonZeroUsize::get),
            src_ip: datagram.source_ip(),
            src_interface: datagram.source_interface(),
        })
    }

    fn send_error(io: &sys::PairedSocket, segmented: bool, error: io::Error) -> DatagramError {
        if segmented && io.state().max_gso_segments() == 1 && is_segmentation_rejection(&error) {
            DatagramError::SegmentationRejected(error)
        } else {
            error.into()
        }
    }

    fn try_send(
        &self,
        datagram: &SendDatagram<'_>,
        destination: SocketAddr,
    ) -> Result<(), DatagramError> {
        Self::try_transmit(&self.io, self.socket_is_ipv6, datagram, destination)
    }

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

    #[cfg(target_os = "linux")]
    fn prepare_batch<'a>(
        datagrams: &[SendDatagram<'a>],
        destination: impl Fn(&SendDatagram<'a>) -> SocketAddr,
        socket_is_ipv6: bool,
        capabilities: &DatagramCapabilities,
        transmits: &mut [std::mem::MaybeUninit<sys::Transmit<'a>>; sys::BATCH_SIZE],
    ) -> Result<usize, DatagramError> {
        let mut count = 0;
        for (slot, datagram) in transmits.iter_mut().zip(datagrams) {
            match Self::prepare_transmit(
                datagram,
                destination(datagram),
                socket_is_ipv6,
                capabilities,
            ) {
                Ok(transmit) => {
                    slot.write(transmit);
                    count += 1;
                }
                Err(error) if count == 0 => return Err(error),
                Err(_) => break,
            }
        }
        Ok(count)
    }

    #[cfg(target_os = "linux")]
    fn transmit_batch(
        io: &sys::PairedSocket,
        transmits: &[sys::Transmit<'_>],
    ) -> io::Result<usize> {
        match transmits {
            [] => Ok(0),
            [transmit] => io.try_send(transmit).map(|()| 1),
            _ => io.try_send_batch(transmits),
        }
    }

    #[cfg(target_os = "linux")]
    fn try_send_batch(
        &self,
        datagrams: &[SendDatagram<'_>],
        destination: impl Fn(&SendDatagram<'_>) -> SocketAddr,
    ) -> Result<usize, DatagramError> {
        let mut slots = [const { std::mem::MaybeUninit::uninit() }; sys::BATCH_SIZE];
        let count = Self::prepare_batch(
            datagrams,
            destination,
            self.socket_is_ipv6,
            &self.capabilities(),
            &mut slots,
        )?;
        // SAFETY: prepare_batch initialized every slot in the returned prefix.
        let transmits = unsafe { std::slice::from_raw_parts(slots.as_ptr().cast(), count) };
        Self::transmit_batch(&self.io, transmits).map_err(|error| {
            Self::send_error(
                &self.io,
                datagrams
                    .first()
                    .is_some_and(|d| d.segment_size().is_some()),
                error,
            )
        })
    }

    #[cfg(target_os = "linux")]
    fn poll_send_batch(
        &mut self,
        cx: &mut Context<'_>,
        datagrams: &[SendDatagram<'_>],
    ) -> Poll<Result<usize, DatagramError>> {
        let mut slots = [const { std::mem::MaybeUninit::uninit() }; sys::BATCH_SIZE];
        let count = Self::prepare_batch(
            datagrams,
            |d| d.destination().into(),
            self.socket_is_ipv6,
            &self.capabilities(),
            &mut slots,
        )?;
        // SAFETY: prepare_batch initialized every slot in the returned prefix.
        let transmits = unsafe { std::slice::from_raw_parts(slots.as_ptr().cast(), count) };
        let result = ready!(self.poll_transmit(cx, |io| Self::transmit_batch(io, transmits)));
        Poll::Ready(result.map_err(|error| {
            Self::send_error(&self.io, datagrams[0].segment_size().is_some(), error)
        }))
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

fn receive_segment_size(metadata: sys::RecvMeta) -> Option<NonZeroUsize> {
    (metadata.stride < metadata.original_len)
        .then(|| NonZeroUsize::new(metadata.stride))
        .flatten()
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
mod tests {
    use std::assert_matches;
    use std::{
        future::Future,
        io::IoSliceMut,
        net::{IpAddr, Ipv4Addr, SocketAddr},
        sync::atomic::{AtomicBool, Ordering},
        task::{Wake, Waker},
        time::Duration,
    };

    use super::*;
    use crate::{DatagramSenderExt as _, DatagramSocketExt as _, EcnCodepoint};
    use rama_net::socket::SocketOptions;
    #[cfg(target_vendor = "apple")]
    use rama_net::socket::core::SockRef;
    #[cfg(any(target_vendor = "apple", target_os = "linux", target_os = "android"))]
    use std::os::fd::AsRawFd as _;

    async fn bind_pair(ipv6: bool) -> (UdpPacketSocket, UdpPacketSocket) {
        let address: SocketAddr = if ipv6 {
            "[::1]:0".parse().unwrap()
        } else {
            "127.0.0.1:0".parse().unwrap()
        };
        let receiver = UdpPacketSocket::bind(address).await.unwrap();
        let sender = UdpPacketSocket::bind(address).await.unwrap();
        (receiver, sender)
    }

    #[tokio::test]
    async fn native_discard_consumes_empty_and_truncated_entries_and_rearms_readiness() {
        tokio::time::timeout(Duration::from_secs(5), async {
            for ipv6 in [false, true] {
                let (mut receiver, source) = bind_pair(ipv6).await;
                let destination = receiver.local_addr().unwrap();
                let mut sender = source.create_sender();
                for payload in [b"".as_slice(), &[1; 1400]] {
                    sender
                        .send(SendDatagram::new(destination, payload))
                        .await
                        .unwrap();
                    let discarded =
                        std::future::poll_fn(|cx| receiver.poll_discard(cx, NonZeroUsize::MIN))
                            .await
                            .unwrap();
                    assert_eq!(discarded, 1);
                }

                let mut discard = std::pin::pin!(std::future::poll_fn(|cx| {
                    receiver.poll_discard(cx, NonZeroUsize::MIN)
                }));
                assert!(
                    rama_core::futures::poll(discard.as_mut())
                        .await
                        .is_pending()
                );
                sender
                    .send(SendDatagram::new(destination, b"next"))
                    .await
                    .unwrap();
                assert_eq!(discard.await.unwrap(), 1);
            }
        })
        .await
        .unwrap();
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn native_discard_respects_the_batch_limit_on_a_ready_socket() {
        tokio::time::timeout(Duration::from_secs(5), async {
            let (mut receiver, source) = bind_pair(false).await;
            let destination = receiver.local_addr().unwrap();
            let mut sender = source.create_sender();
            for _ in 0..39 {
                sender
                    .send(SendDatagram::new(destination, b"packet"))
                    .await
                    .unwrap();
            }
            let limit = NonZeroUsize::new(32).unwrap();
            for expected in [32, 7] {
                let count = std::future::poll_fn(|cx| receiver.poll_discard(cx, limit))
                    .await
                    .unwrap();
                assert_eq!(count, expected);
            }
        })
        .await
        .unwrap();
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn native_discard_counts_gro_groups_as_one_receive_entry() {
        tokio::time::timeout(Duration::from_secs(5), async {
            for ipv6 in [false, true] {
                let (mut receiver, source) = bind_pair(ipv6).await;
                let destination = receiver.local_addr().unwrap();
                let mut sender = source.create_sender();
                let payload = [0; 3600];
                let grouped = SendDatagram::new(destination, &payload)
                    .with_segment_size(NonZeroUsize::new(1200).unwrap());
                sender.send(grouped).await.unwrap();
                let meta = receiver.recv(&mut [0; 3600]).await.unwrap();
                assert_eq!(meta.segment_count(), 3);

                sender.send(grouped).await.unwrap();
                assert_eq!(
                    std::future::poll_fn(|cx| receiver.poll_discard(cx, NonZeroUsize::MIN))
                        .await
                        .unwrap(),
                    1
                );
                sender
                    .send(SendDatagram::new(destination, b"next"))
                    .await
                    .unwrap();
                assert_eq!(receiver.recv(&mut [0; 4]).await.unwrap().len, 4);

                sys::set_socket_option(&**receiver.primary.io, libc::SOL_UDP, libc::UDP_GRO, 0)
                    .unwrap();
                sender.send(grouped).await.unwrap();
                for _ in 0..3 {
                    assert_eq!(
                        std::future::poll_fn(|cx| receiver.poll_discard(cx, NonZeroUsize::MIN))
                            .await
                            .unwrap(),
                        1,
                    );
                }
            }
        })
        .await
        .unwrap();
    }

    #[cfg(target_vendor = "apple")]
    #[tokio::test]
    async fn native_discard_on_connected_darwin_udp() {
        tokio::time::timeout(Duration::from_secs(5), async {
            let source = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let connected = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            source
                .connect(connected.local_addr().unwrap())
                .await
                .unwrap();
            connected
                .connect(source.local_addr().unwrap())
                .await
                .unwrap();
            let mut socket = crate::UdpSocketConfig::default()
                .wrap_tokio(connected)
                .unwrap();
            source.send(&[4; 1200]).await.unwrap();
            assert_eq!(
                std::future::poll_fn(|cx| socket.poll_discard(cx, NonZeroUsize::MIN))
                    .await
                    .unwrap(),
                1
            );
            let mut discard = std::pin::pin!(std::future::poll_fn(|cx| {
                socket.poll_discard(cx, NonZeroUsize::MIN)
            }));
            assert!(
                rama_core::futures::poll(discard.as_mut())
                    .await
                    .is_pending()
            );
            source.send(&[]).await.unwrap();
            assert_eq!(discard.await.unwrap(), 1);
        })
        .await
        .unwrap();
    }

    async fn loopback_batch(ipv6: bool) {
        let (mut receiver, sender_socket) = bind_pair(ipv6).await;
        let destination = receiver.local_addr().unwrap();
        let mut sender = sender_socket.create_sender();
        let packets = [
            SendDatagram::new(destination, b"first"),
            SendDatagram::new(destination, b"second"),
        ];
        assert_eq!(sender.send_batch(&packets).await.unwrap(), 2);

        let mut first = [0; 8];
        let mut second = [0; 8];
        let mut buffers = [IoSliceMut::new(&mut first), IoSliceMut::new(&mut second)];
        let mut metadata = [DatagramMetadata::empty(); 2];
        let received = receiver
            .recv_batch(&mut buffers, &mut metadata)
            .await
            .unwrap();
        assert!((1..=receiver.capabilities().max_receive_batch.min(2)).contains(&received));
        assert_eq!(&first[..metadata[0].len], b"first");
        if received == 2 {
            assert_eq!(&second[..metadata[1].len], b"second");
        } else {
            let metadata = receiver.recv(&mut second).await.unwrap();
            assert_eq!(&second[..metadata.len], b"second");
        }
    }

    #[tokio::test]
    async fn ipv4_single_and_batch_loopback() {
        loopback_batch(false).await;
    }

    #[tokio::test]
    async fn ipv6_single_and_batch_loopback() {
        loopback_batch(true).await;
    }

    #[tokio::test]
    async fn factory_cache_preserves_bound_and_wildcard_receive_metadata() {
        for address in ["127.0.0.1:0", "[::1]:0", "0.0.0.0:0", "[::]:0"] {
            let mut receiver = UdpPacketSocket::bind(address).await.unwrap();
            let bound = receiver.primary.io.local_addr().unwrap();
            assert_eq!(receiver.primary.cached_bound_address, Some(bound));
            assert_ne!(bound.port(), 0);
            let sender_address = if bound.is_ipv6() {
                "[::1]:0"
            } else {
                "127.0.0.1:0"
            };
            let sender_socket = UdpPacketSocket::bind(sender_address).await.unwrap();
            let destination =
                SocketAddress::new(sender_socket.local_addr().unwrap().ip_addr, bound.port());
            tokio::time::timeout(Duration::from_secs(5), async {
                sender_socket
                    .create_sender()
                    .send(SendDatagram::new(destination, b"cached"))
                    .await
                    .unwrap();
                let mut buffer = [0; 8];
                let metadata = receiver.recv(&mut buffer).await.unwrap();
                assert_eq!(&buffer[..metadata.len], b"cached");
                assert_eq!(metadata.local.port, bound.port());
                if receiver.capabilities().receive_local_ip {
                    assert_eq!(metadata.local, destination);
                } else {
                    // Best-effort ancillary data can still provide an address even when the
                    // platform does not advertise this capability for every address family.
                    assert!(
                        metadata.local == destination
                            || metadata.local == receiver.local_addr().unwrap()
                    );
                }
            })
            .await
            .unwrap();
        }
    }

    #[tokio::test]
    async fn wrapped_socket_can_cache_a_stable_bind() {
        let underlying = UdpSocket::bind("0.0.0.0:0").await.unwrap();
        let bound = underlying.local_addr().unwrap();
        let mut wrapped = UdpPacketSocket::from_socket(underlying).unwrap();
        wrapped.cache_bound_address().unwrap();
        assert_eq!(wrapped.primary.cached_bound_address, Some(bound));

        let sender = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let destination = SocketAddr::from(([127, 0, 0, 1], bound.port()));
        sender.send_to(b"cached", destination).await.unwrap();
        let mut buffer = [0; 8];
        let metadata = wrapped.recv(&mut buffer).await.unwrap();
        assert_eq!(&buffer[..metadata.len], b"cached");
        assert_eq!(metadata.local.port, bound.port());
        if wrapped.capabilities().receive_local_ip {
            assert_eq!(metadata.local, SocketAddress::from(destination));
        }
    }

    #[tokio::test]
    async fn wrapped_socket_alias_updates_receive_address_fallback() {
        for wrap_tokio in [false, true] {
            let original = std::net::UdpSocket::bind("0.0.0.0:0").unwrap();
            let alias = original.try_clone().unwrap();
            let socket = if wrap_tokio {
                original.set_nonblocking(true).unwrap();
                UdpPacketSocket::from_socket(UdpSocket::from_std(original).unwrap()).unwrap()
            } else {
                crate::UdpSocketConfig::default()
                    .wrap_std(original)
                    .unwrap()
            };
            assert!(socket.primary.cached_bound_address.is_none());
            assert!(
                socket
                    .primary
                    .receive_bound_address()
                    .unwrap()
                    .ip()
                    .is_unspecified()
            );
            let peer = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
            alias.connect(peer.local_addr().unwrap()).unwrap();
            let changed = alias.local_addr().unwrap();
            assert!(changed.ip().is_loopback());
            assert_eq!(SocketAddr::from(socket.local_addr().unwrap()), changed);

            // Exercise the same fallback construction used when a receive supplies no dst_ip.
            // Kernels with destination ancillary data would otherwise hide a stale bound IP.
            let fallback =
                receive_local_address(socket.primary.receive_bound_address().unwrap(), None);
            assert_eq!(SocketAddr::from(fallback), changed);
        }
    }

    /// The segmentation probe sets a socket-wide segment size before undoing
    /// it. A datagram larger than that probe size must still leave as one
    /// datagram: a receive that coalesces would otherwise reassemble the
    /// pieces and only the missing segment size would tell.
    #[tokio::test]
    async fn gso_probe_preserves_ordinary_datagrams() {
        let (mut receiver, sender_socket) = bind_pair(false).await;
        let destination = receiver.local_addr().unwrap();
        let payload = vec![0x5a; 2_000];
        sender_socket
            .create_sender()
            .send(SendDatagram::new(destination, &payload))
            .await
            .unwrap();

        let mut buffer = vec![0; payload.len()];
        let metadata = receiver.recv(&mut buffer).await.unwrap();
        assert_eq!(metadata.len, payload.len());
        assert_eq!(metadata.segment_size, None);
        assert!(!metadata.truncated);
        assert_eq!(buffer, payload);
    }

    #[cfg(any(unix, windows))]
    #[tokio::test]
    async fn exposes_detected_socket_capabilities_to_senders() {
        let (socket, _peer) = bind_pair(false).await;
        let capabilities = socket.capabilities();
        assert!(capabilities.receive_truncation);
        assert_eq!(socket.create_sender().capabilities(), capabilities);
    }

    #[test]
    fn retries_only_would_block_errors() {
        assert!(is_would_block(&io::Error::from(io::ErrorKind::WouldBlock)));
        assert!(!is_would_block(&io::Error::from(io::ErrorKind::BrokenPipe)));
    }

    /// Only a refusal of the segmentation request itself may be reported as
    /// [`DatagramError::SegmentationRejected`], which invites the caller to
    /// retry without segmentation. An ordinary send failure must not be, or a
    /// datagram that could never be delivered would be retried pointlessly.
    ///
    /// Windows leans on this hardest: its backend drops the offload capability
    /// after any failed segmented send, so this classification alone decides
    /// whether the error is reported as a rejection.
    #[cfg(any(target_os = "linux", target_os = "android", windows))]
    #[test]
    fn only_segmentation_refusals_are_reported_as_rejections() {
        let raw = |code| is_segmentation_rejection(&io::Error::from_raw_os_error(code));

        #[cfg(any(target_os = "linux", target_os = "android"))]
        {
            assert!(raw(libc::EIO));
            assert!(raw(libc::EINVAL));
            assert!(!raw(libc::EMSGSIZE));
            assert!(!raw(libc::ENETUNREACH));
            assert!(!raw(libc::ENOBUFS));
            assert!(!raw(libc::EPERM));
        }

        #[cfg(windows)]
        {
            use windows_sys::Win32::Networking::WinSock::{
                WSAEINVAL, WSAEMSGSIZE, WSAENETUNREACH, WSAENOBUFS, WSAENOPROTOOPT, WSAEOPNOTSUPP,
                WSAEWOULDBLOCK,
            };

            assert!(raw(WSAEINVAL));
            assert!(raw(WSAENOPROTOOPT));
            assert!(raw(WSAEOPNOTSUPP));
            assert!(!raw(WSAEMSGSIZE));
            assert!(!raw(WSAENETUNREACH));
            assert!(!raw(WSAENOBUFS));
            assert!(!raw(WSAEWOULDBLOCK));
        }

        // A synthetic error carries no native code and is never a rejection.
        assert!(!is_segmentation_rejection(&io::Error::other("x")));
    }

    /// The retry timer is allocated only once the state is reached, holds attempts back for
    /// its delay, and is reused when armed again.
    #[tokio::test(start_paused = true)]
    async fn the_closed_retry_waits_its_delay_and_reuses_its_timer() {
        let mut cx = Context::from_waker(Waker::noop());
        let mut retry = ClosedRetry::default();
        assert!(retry.poll_elapsed(&mut cx).is_ready());
        assert_matches!(
            retry,
            ClosedRetry::Unused,
            "nothing is allocated before it is armed"
        );

        retry.arm();
        let ClosedRetry::Armed(sleep) = &retry else {
            panic!("armed: {retry:?}");
        };
        let timer = std::ptr::from_ref::<Sleep>(sleep);
        assert!(retry.poll_elapsed(&mut cx).is_pending());
        tokio::time::advance(Duration::from_micros(999)).await;
        assert!(retry.poll_elapsed(&mut cx).is_pending());
        tokio::time::advance(Duration::from_micros(1)).await;
        assert!(retry.poll_elapsed(&mut cx).is_ready());
        assert!(
            retry.poll_elapsed(&mut cx).is_ready(),
            "an elapsed timer stays out of the way"
        );

        retry.arm();
        let ClosedRetry::Armed(sleep) = &retry else {
            panic!("armed again: {retry:?}");
        };
        assert_eq!(
            std::ptr::from_ref::<Sleep>(sleep),
            timer,
            "the timer is reused"
        );
        assert!(retry.poll_elapsed(&mut cx).is_pending());
    }

    /// A socket Tokio holds write-closed after an ICMP error, with a full send buffer, tries
    /// again once per retry delay instead of on every poll. The full buffer is simulated: no
    /// unprivileged loopback setup keeps a UDP send buffer full.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    #[tokio::test(start_paused = true)]
    async fn a_write_closed_socket_with_a_full_buffer_retries_on_a_timer() {
        let closed: SocketAddr = std::net::UdpSocket::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap();
        let socket = crate::UdpSocketConfig::default()
            .connect(closed)
            .await
            .unwrap();
        let mut sender = socket.create_sender();
        sender
            .send(SendDatagram::new(closed, b"void"))
            .await
            .unwrap();
        let mut poll = libc::pollfd {
            fd: socket.socket_ref().as_raw_fd(),
            events: 0,
            revents: 0,
        };
        // SAFETY: `poll(2)` reads and writes the one live `pollfd` it is given.
        let ready = unsafe { libc::poll(&raw mut poll, 1, 5_000) };
        assert_eq!(ready, 1, "the ICMP error");
        let mut observed = false;
        for _ in 0..10_000 {
            let ready = socket.primary.io.ready(Interest::WRITABLE).await.unwrap();
            if ready.is_write_closed() {
                observed = true;
                break;
            }
            tokio::task::yield_now().await;
        }
        assert!(observed, "Tokio reports the errored socket write-closed");

        let attempts = std::cell::Cell::new(0);
        let full = |_: &sys::PairedSocket| {
            attempts.set(attempts.get() + 1);
            Err::<(), _>(io::ErrorKind::WouldBlock.into())
        };
        let mut cx = Context::from_waker(Waker::noop());
        let primary = &mut sender.primary;
        assert!(primary.poll_transmit(&mut cx, full).is_pending());
        assert_eq!(
            attempts.get(),
            2,
            "optimistic attempt and readiness recheck"
        );
        assert!(primary.poll_transmit(&mut cx, full).is_pending());
        assert_eq!(attempts.get(), 2, "no attempt before the delay");
        tokio::time::advance(ClosedRetry::DELAY).await;
        assert!(primary.poll_transmit(&mut cx, full).is_pending());
        assert_eq!(attempts.get(), 3);
        tokio::time::advance(ClosedRetry::DELAY).await;
        assert_matches!(
            primary.poll_transmit(&mut cx, |_| Ok(())),
            Poll::Ready(Ok(()))
        );
    }

    #[tokio::test]
    async fn zero_length_truncation_and_following_packet() {
        let (mut receiver, sender_socket) = bind_pair(false).await;
        let destination = receiver.local_addr().unwrap();
        let mut sender = sender_socket.create_sender();
        sender
            .send(SendDatagram::new(destination, b""))
            .await
            .unwrap();
        sender
            .send(SendDatagram::new(destination, b"oversize"))
            .await
            .unwrap();
        sender
            .send(SendDatagram::new(destination, b"ok"))
            .await
            .unwrap();

        let mut buffer = [0; 16];
        let zero = receiver.recv(&mut buffer).await.unwrap();
        assert_eq!(zero.len, 0);
        assert_eq!(zero.segment_size, None);
        assert!(!zero.truncated);

        let mut small = [0; 2];
        let truncated = receiver.recv(&mut small).await.unwrap();
        assert_eq!(&small, b"ov");
        assert!(truncated.truncated);
        assert_eq!(truncated.segment_size, None);
        if cfg!(any(target_os = "linux", target_os = "android")) {
            assert_eq!(truncated.original_len, 8);
        }

        let following = receiver.recv(&mut small).await.unwrap();
        assert_eq!(&small[..following.len], b"ok");
        assert!(!following.truncated);
    }

    #[test]
    fn ordinary_truncation_is_not_coalescing() {
        let truncated = sys::RecvMeta {
            len: 2,
            original_len: 8,
            stride: 8,
            truncated: true,
            ..sys::RecvMeta::default()
        };
        assert_eq!(receive_segment_size(truncated), None);

        let coalesced = sys::RecvMeta {
            len: 8,
            original_len: 8,
            stride: 3,
            ..sys::RecvMeta::default()
        };
        assert_eq!(receive_segment_size(coalesced), NonZeroUsize::new(3));
    }

    #[tokio::test]
    async fn cancellation_does_not_consume_a_packet() {
        let (mut receiver, sender_socket) = bind_pair(false).await;
        let destination = receiver.local_addr().unwrap();
        let mut buffer = [0; 8];
        {
            let mut future = std::pin::pin!(receiver.recv(&mut buffer));
            assert_matches!(
                future
                    .as_mut()
                    .poll(&mut Context::from_waker(std::task::Waker::noop())),
                Poll::Pending,
            );
        }

        let mut sender = sender_socket.create_sender();
        sender
            .send(SendDatagram::new(destination, b"after"))
            .await
            .unwrap();
        let metadata = receiver.recv(&mut buffer).await.unwrap();
        assert_eq!(&buffer[..metadata.len], b"after");
    }

    #[derive(Default)]
    struct SendWake {
        woken: AtomicBool,
        notification: tokio::sync::Notify,
    }

    impl Wake for SendWake {
        fn wake(self: Arc<Self>) {
            self.wake_by_ref();
        }

        fn wake_by_ref(self: &Arc<Self>) {
            self.woken.store(true, Ordering::Relaxed);
            self.notification.notify_one();
        }
    }

    #[tokio::test(flavor = "current_thread")]
    async fn pending_senders_wake_independently_after_other_senders_are_dropped() {
        // Register synchronously, then poll every sender before the reactor can publish readiness.
        let mut receiver = UdpPacketSocket::from_std(
            std::net::UdpSocket::bind("127.0.0.1:0").unwrap(),
            sys::SocketSetup::default(),
        )
        .unwrap();
        let socket = UdpPacketSocket::from_std(
            std::net::UdpSocket::bind("127.0.0.1:0").unwrap(),
            sys::SocketSetup::default(),
        )
        .unwrap();
        let destination = receiver.local_addr().unwrap();
        let mut senders: Vec<_> = (0_u8..32)
            .map(|payload| {
                (
                    payload,
                    Some(socket.create_sender()),
                    Arc::new(SendWake::default()),
                )
            })
            .collect();

        for (_, sender, wake) in &mut senders {
            let sender = sender.as_mut().unwrap();
            assert!(sender.primary.writable.is_none());
            let waker = Waker::from(wake.clone());
            assert!(
                sender
                    .primary
                    .poll_transmit(&mut Context::from_waker(&waker), |_| Err::<(), _>(
                        io::ErrorKind::WouldBlock.into()
                    ),)
                    .is_pending()
            );
            assert!(sender.primary.writable.is_some());
        }
        for (payload, sender, _) in &mut senders {
            if *payload % 3 == 0 {
                *sender = None;
            }
        }

        tokio::time::timeout(Duration::from_secs(5), async {
            for (payload, sender, wake) in &mut senders {
                let Some(sender) = sender else {
                    continue;
                };
                // The notification must come from this handle's registered waker.
                wake.notification.notified().await;
                sender
                    .send(SendDatagram::new(destination, &[*payload]))
                    .await
                    .unwrap();
                let mut buffer = [0; 1];
                let metadata = receiver.recv(&mut buffer).await.unwrap();
                assert_eq!(metadata.len, 1);
                assert_eq!(buffer, [*payload]);
            }
        })
        .await
        .unwrap();
    }

    #[tokio::test(flavor = "current_thread")]
    async fn cancelled_pending_send_uses_replacement_payload_and_waker() {
        let mut receiver = UdpPacketSocket::from_std(
            std::net::UdpSocket::bind("127.0.0.1:0").unwrap(),
            sys::SocketSetup::default(),
        )
        .unwrap();
        let socket = UdpPacketSocket::from_std(
            std::net::UdpSocket::bind("127.0.0.1:0").unwrap(),
            sys::SocketSetup::default(),
        )
        .unwrap();
        let destination = receiver.local_addr().unwrap();
        let mut sender = socket.create_sender();
        let cancelled_wake = Arc::new(SendWake::default());
        let replacement_wake = Arc::new(SendWake::default());
        {
            let waker = Waker::from(cancelled_wake.clone());
            let mut cancelled = std::pin::pin!(std::future::poll_fn(|cx| {
                sender
                    .primary
                    .poll_transmit(cx, |_| Err::<(), _>(io::ErrorKind::WouldBlock.into()))
            }));
            assert!(
                cancelled
                    .as_mut()
                    .poll(&mut Context::from_waker(&waker))
                    .is_pending()
            );
        }

        // Moving the handle must preserve the pinned registration, and repolling must update it.
        let mut sender = sender;
        {
            let waker = Waker::from(replacement_wake.clone());
            let mut replacement =
                std::pin::pin!(sender.send(SendDatagram::new(destination, b"replacement")));
            assert!(
                replacement
                    .as_mut()
                    .poll(&mut Context::from_waker(&waker))
                    .is_pending()
            );
            tokio::time::timeout(Duration::from_secs(5), async {
                replacement_wake.notification.notified().await;
                assert!(!cancelled_wake.woken.load(Ordering::Relaxed));
                replacement.await.unwrap();
            })
            .await
            .unwrap();
        }

        tokio::time::timeout(Duration::from_secs(5), async {
            // A subsequent send exercises resetting the completed reusable future too.
            sender
                .send(SendDatagram::new(destination, b"following"))
                .await
                .unwrap();
            for expected in [b"replacement".as_slice(), b"following".as_slice()] {
                let mut buffer = [0; 16];
                let metadata = receiver.recv(&mut buffer).await.unwrap();
                assert_eq!(&buffer[..metadata.len], expected);
            }
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn writable_send_does_not_create_a_waiter() {
        let (mut receiver, source) = bind_pair(false).await;
        let mut sender = source.create_sender();
        let destination = receiver.local_addr().unwrap();
        sender
            .send(SendDatagram::new(destination, b"ready"))
            .await
            .unwrap();
        assert!(sender.primary.writable.is_none());
        let mut buffer = [0; 5];
        assert_eq!(receiver.recv(&mut buffer).await.unwrap().len, buffer.len());
        assert_eq!(&buffer, b"ready");
    }

    async fn roundtrip_ancillary_metadata(ipv6: bool) {
        let (mut receiver, sender_socket) = bind_pair(ipv6).await;
        let receive_capabilities = receiver.capabilities();
        let destination = receiver.local_addr().unwrap();
        let mut sender = sender_socket.create_sender();
        let send_capabilities = sender.capabilities();
        let mut datagram = SendDatagram::new(destination, b"ecn");
        if send_capabilities.send_ecn {
            datagram.set_ecn(EcnCodepoint::Ect0);
        }
        if send_capabilities.send_source_ip {
            datagram.set_source_ip(if ipv6 {
                IpAddr::V6(std::net::Ipv6Addr::LOCALHOST)
            } else {
                IpAddr::V4(Ipv4Addr::LOCALHOST)
            });
        }
        sender.send(datagram).await.unwrap();

        let mut buffer = [0; 8];
        let metadata = receiver.recv(&mut buffer).await.unwrap();
        if send_capabilities.send_ecn && receive_capabilities.receive_ecn {
            assert_eq!(metadata.ecn, Some(EcnCodepoint::Ect0));
        }
        if receive_capabilities.receive_local_ip {
            assert_eq!(metadata.local, destination);
        }
        if receive_capabilities.receive_interface {
            assert!(metadata.interface_index.is_some());
        }
        assert_eq!(metadata.peer.ip_addr, destination.ip_addr);
    }

    #[tokio::test]
    async fn roundtrips_ecn_and_destination_metadata_when_supported() {
        roundtrip_ancillary_metadata(false).await;
        roundtrip_ancillary_metadata(true).await;
    }

    #[tokio::test]
    async fn dual_stack_reports_ipv4_traffic_canonically() {
        let mut options = SocketOptions::default_udp();
        options.only_v6 = Some(false);
        let config = crate::UdpSocketConfig::new().with_socket_options(options);
        let factory = crate::UdpSocketFactory::new(config);
        let mut receiver = factory.bind("[::]:0").await.unwrap();
        let sender_socket = UdpPacketSocket::bind("127.0.0.1:0").await.unwrap();
        let destination = SocketAddress::new(
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            receiver.local_addr().unwrap().port,
        );
        let capabilities = receiver.capabilities();
        let mut sender = sender_socket.create_sender();
        sender
            .send(SendDatagram::new(destination, b"mapped"))
            .await
            .unwrap();

        let mut buffer = [0; 16];
        let metadata = receiver.recv(&mut buffer).await.unwrap();
        assert!(metadata.peer.ip_addr.is_ipv4());
        if capabilities.receive_local_ip {
            assert_eq!(metadata.local, destination);
        }

        let mut reply_sender = receiver.create_sender();
        reply_sender
            .send(SendDatagram::new(metadata.peer, b"reply"))
            .await
            .unwrap();
        let mut sender_socket = sender_socket;
        let reply = sender_socket.recv(&mut buffer).await.unwrap();
        assert_eq!(&buffer[..reply.len], b"reply");
    }

    #[cfg(target_vendor = "apple")]
    #[tokio::test]
    async fn dual_stack_receive_rotates_between_ready_families() {
        let mut options = SocketOptions::default_udp();
        options.only_v6 = Some(false);
        options.unicast_hops_v6 = Some(42);
        options.multicast_loop_v6 = Some(false);
        options.recv_hoplimit_v6 = Some(true);
        let mut socket = crate::UdpSocketFactory::new(
            crate::UdpSocketConfig::new().with_socket_options(options),
        )
        .bind(SocketAddress::default_ipv6(0))
        .await
        .unwrap();
        assert_eq!(
            SockRef::from(&**socket.primary.io)
                .unicast_hops_v6()
                .unwrap(),
            42,
        );
        assert!(
            !SockRef::from(&**socket.primary.io)
                .multicast_loop_v6()
                .unwrap()
        );
        let port = socket.local_addr().unwrap().port;
        let ipv4 = socket.ipv4.as_ref().unwrap().io.clone();
        assert_eq!(queued_datagrams(&socket.primary.io), 0);
        assert_eq!(queued_datagrams(&ipv4), 0);
        for address in [
            SocketAddress::local_ipv4(port),
            SocketAddress::local_ipv6(port),
        ] {
            let peer = UdpPacketSocket::bind(SocketAddress::new(address.ip_addr, 0))
                .await
                .unwrap();
            for _ in 0..4 {
                peer.create_sender()
                    .send(SendDatagram::new(address, b"queued"))
                    .await
                    .unwrap();
            }
        }
        tokio::time::timeout(Duration::from_secs(2), async {
            // Loopback delivery is asynchronous: an emptied queue would clear its readiness
            // mid-loop, so both must hold every datagram and be known readable first.
            while queued_datagrams(&socket.primary.io) < 4 || queued_datagrams(&ipv4) < 4 {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
            socket.primary.io.readable().await.unwrap();
            ipv4.readable().await.unwrap();
            let mut buffer = [0; 8];
            for _ in 0..2 {
                let first = socket.recv(&mut buffer).await.unwrap();
                let second = socket.recv(&mut buffer).await.unwrap();
                assert_ne!(first.peer.ip_addr.is_ipv4(), second.peer.ip_addr.is_ipv4());
            }
            for remaining in [1, 0] {
                for _ in 0..2 {
                    assert_eq!(
                        std::future::poll_fn(|cx| socket.poll_discard(cx, NonZeroUsize::MIN))
                            .await
                            .unwrap(),
                        1
                    );
                }
                assert_eq!(queued_datagrams(&socket.primary.io), remaining);
                assert_eq!(queued_datagrams(&ipv4), remaining);
            }
        })
        .await
        .unwrap();
    }

    /// Datagrams waiting in a socket's receive buffer (Darwin's `SO_NUMRCVPKT`, not in libc).
    #[cfg(target_vendor = "apple")]
    fn queued_datagrams(socket: &UdpSocket) -> libc::c_int {
        const SO_NUMRCVPKT: libc::c_int = 0x1112;
        let mut count: libc::c_int = 0;
        let mut len = size_of::<libc::c_int>() as libc::socklen_t;
        // SAFETY: `getsockopt(2)` writes at most `*option_len` bytes at `option_value` and the
        // written size to `option_len`: the live locals `count` (an integer, valid for any
        // bytes) and `len`, its size. The descriptor is open for the borrow of `socket`.
        let result = unsafe {
            libc::getsockopt(
                socket.as_raw_fd(),
                libc::SOL_SOCKET,
                SO_NUMRCVPKT,
                (&raw mut count).cast(),
                &raw mut len,
            )
        };
        assert_eq!(result, 0, "{}", std::io::Error::last_os_error());
        count
    }

    #[cfg(target_vendor = "apple")]
    #[test]
    fn dual_stack_capabilities_do_not_overpromise_either_family() {
        let mut ipv6 = DatagramCapabilities::portable();
        ipv6.send_ecn = true;
        ipv6.max_send_segments = 8;
        ipv6.may_fragment = false;
        let ipv4 = DatagramCapabilities::portable();
        assert_eq!(common_capabilities(ipv6, ipv4), ipv4);
        assert_eq!(common_capabilities(ipv4, ipv6), ipv4);
        assert_eq!(common_capabilities(ipv6, ipv6), ipv6);
    }

    #[cfg(any(target_os = "linux", target_os = "android", windows))]
    #[tokio::test]
    async fn segmented_loopback_preserves_each_datagram_boundary() {
        let (mut receiver, sender_socket) = bind_pair(false).await;
        let destination = receiver.local_addr().unwrap();
        let mut sender = sender_socket.create_sender();
        if sender.capabilities().max_send_segments == 1 {
            return;
        }

        let expected = [vec![b'a'; 128], vec![b'b'; 128], vec![b'c'; 64]];
        let payload = expected.concat();
        let datagram = SendDatagram::new(destination, &payload)
            .with_segment_size(NonZeroUsize::new(128).unwrap());
        if let Err(error) = sender.send(datagram).await {
            assert_matches!(error, DatagramError::Io(_));
            assert_eq!(sender.capabilities().max_send_segments, 1);
            return;
        }

        let mut segments = Vec::new();
        while segments.len() < 3 {
            let mut buffer = vec![0; payload.len()];
            let metadata = receiver.recv(&mut buffer).await.unwrap();
            assert!(!metadata.truncated);
            if let Some(size) = metadata.segment_size {
                let chunks: Vec<_> = buffer[..metadata.len].chunks(size.get()).collect();
                assert!(chunks.iter().all(|chunk| !chunk.is_empty()));
                assert!(
                    chunks
                        .iter()
                        .take(chunks.len().saturating_sub(1))
                        .all(|chunk| chunk.len() == size.get())
                );
                segments.extend(chunks.into_iter().map(<[u8]>::to_vec));
            } else {
                segments.push(buffer[..metadata.len].to_vec());
            }
        }
        assert_eq!(segments, expected);
    }

    /// The transparent-proxy option is requested with a numeric constant this
    /// crate defines itself rather than one `libc` exposes, so only a running
    /// kernel can confirm it is the right one. Enabling it has to be accepted,
    /// reported as a capability, and deliver the address the datagram was
    /// actually addressed to.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    #[tokio::test]
    async fn original_destination_metadata_arrives_from_the_kernel() {
        for address in ["127.0.0.1:0", "[::1]:0"] {
            let config = crate::UdpSocketConfig::new().with_receive_original_destination(true);
            let mut receiver = crate::UdpSocketFactory::new(config)
                .bind(address)
                .await
                .unwrap();
            assert!(
                receiver.capabilities().receive_original_destination,
                "the kernel accepted the option for {address}"
            );

            let destination = receiver.local_addr().unwrap();
            let sender_socket = UdpPacketSocket::bind(address).await.unwrap();
            let mut sender = sender_socket.create_sender();
            sender
                .send(SendDatagram::new(destination, b"origdst"))
                .await
                .unwrap();

            let mut buffer = [0; 8];
            let metadata = receiver.recv(&mut buffer).await.unwrap();
            assert_eq!(&buffer[..metadata.len], b"origdst", "{address}");
            assert_eq!(
                metadata.original_destination,
                Some(destination),
                "{address}"
            );
        }
    }

    /// Linux turns on `SO_TIMESTAMPNS` for every packet socket, so each receive
    /// carries a kernel receive time on the Unix-epoch timeline. A control
    /// message decoded on the wrong timeline, or with its seconds and
    /// nanoseconds swapped, lands far outside the interval around the send.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    #[tokio::test]
    async fn a_kernel_receive_timestamp_accompanies_each_datagram() {
        let (mut receiver, sender_socket) = bind_pair(false).await;
        assert!(receiver.capabilities().receive_timestamp);

        let epoch = std::time::UNIX_EPOCH;
        let before = std::time::SystemTime::now().duration_since(epoch).unwrap();
        let destination = receiver.local_addr().unwrap();
        let mut sender = sender_socket.create_sender();
        sender
            .send(SendDatagram::new(destination, b"stamped"))
            .await
            .unwrap();

        let mut buffer = [0; 8];
        let metadata = receiver.recv(&mut buffer).await.unwrap();
        let after = std::time::SystemTime::now().duration_since(epoch).unwrap();

        let Some(ReceiveTimestamp::UnixEpoch(stamp)) = metadata.timestamp else {
            panic!(
                "a Linux receive reports a Unix-epoch timestamp, got {:?}",
                metadata.timestamp
            );
        };
        assert!(
            (before..=after).contains(&stamp),
            "{stamp:?} is outside {before:?}..={after:?}"
        );
    }

    /// Linux is the platform whose offload and path-MTU controls Rama actually
    /// turns on, and each one reaches callers only through this snapshot. A
    /// kernel that quietly refuses one degrades every segmented send or
    /// coalesced receive to the portable fallback, and nothing else in the
    /// suite would notice: the loopback tests pass either way.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    #[tokio::test]
    async fn the_offload_capabilities_linux_enables_are_all_reported() {
        let socket = UdpPacketSocket::bind("127.0.0.1:0").await.unwrap();
        let capabilities = socket.capabilities();

        assert!(
            capabilities.max_send_segments > 1,
            "UDP_SEGMENT has been available since kernel 4.18, got {}",
            capabilities.max_send_segments
        );
        assert!(
            capabilities.max_receive_segments > 1,
            "UDP_GRO has been available since kernel 5.0, got {}",
            capabilities.max_receive_segments
        );
        assert!(
            !capabilities.may_fragment,
            "IP_MTU_DISCOVER forbids fragmenting an outgoing datagram on Linux"
        );
        assert!(capabilities.receive_ecn, "IP_RECVTOS");
        assert!(capabilities.receive_local_ip, "IP_PKTINFO");
        assert!(capabilities.receive_interface, "IP_PKTINFO");
        assert!(capabilities.receive_timestamp, "SO_TIMESTAMPNS");
    }

    /// An unscoped link-local destination is only reachable over a named interface: the
    /// source's zone picks it. macOS gives loopback the link-local fe80::1%lo0.
    #[cfg(target_vendor = "apple")]
    #[tokio::test]
    async fn a_link_local_send_goes_out_over_its_source_interface() {
        // SAFETY: `if_nametoindex(3)` reads a NUL-terminated name: a static C string literal.
        let lo0 = unsafe { libc::if_nametoindex(c"lo0".as_ptr()) };
        assert_ne!(lo0, 0, "lo0 has an index");
        let wildcard: SocketAddr = "[::]:0".parse().unwrap();
        let mut receiver = UdpPacketSocket::bind(wildcard).await.unwrap();
        let sender = UdpPacketSocket::bind(wildcard).await.unwrap();
        let port = receiver.local_addr().unwrap().port;
        let link_local: IpAddr = "fe80::1".parse().unwrap();
        let destination = SocketAddress::new(link_local, port);
        sender
            .create_sender()
            .send(
                SendDatagram::new(destination, b"over lo0")
                    .with_source_ip(link_local)
                    .with_source_interface(lo0),
            )
            .await
            .unwrap();
        let mut buffer = [0; 64];
        let metadata = tokio::time::timeout(Duration::from_secs(2), receiver.recv(&mut buffer))
            .await
            .expect("the datagram must arrive over lo0")
            .unwrap();
        assert_eq!(&buffer[..metadata.len], b"over lo0");
        assert_eq!(metadata.interface_index, Some(lo0));
    }
}
