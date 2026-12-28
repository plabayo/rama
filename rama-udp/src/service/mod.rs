//! Socket configuration and Rama service integration.

use std::{
    io,
    net::{SocketAddr, UdpSocket as StdUdpSocket},
};

use rama_core::{Service, error::BoxError, telemetry::tracing};
use rama_net::{
    address::SocketAddress,
    socket::{
        SocketOptions,
        core::Socket,
        opts::{Domain, Protocol, SocketBuffer as Buffer, Type},
    },
};

use crate::{
    DatagramError, DatagramFeature, DatagramSocket as _, UdpPacketSocket, UdpSocket,
    sys::SocketSetup,
};

#[cfg(target_vendor = "apple")]
mod dual_stack;

/// Configuration shared by UDP packet-socket factories.
#[derive(Debug, Clone)]
pub struct UdpSocketConfig {
    socket_options: SocketOptions,
    required_features: Vec<DatagramFeature>,
    setup: SocketSetup,
    min_buffer_size: Option<usize>,
}

impl UdpSocketConfig {
    /// Construct default UDP socket configuration.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    rama_utils::macros::generate_set_and_with! {
        /// Replace Rama's general platform socket options.
        ///
        /// The address supplied to `bind` takes precedence over `options.address`.
        /// On Apple platforms the packet adapter can raise an explicitly small
        /// send buffer to avoid a kernel `sendmsg` ancillary-data defect.
        pub fn socket_options(mut self, options: SocketOptions) -> Self {
            self.socket_options = options;
            self
        }
    }

    /// Inspect the general platform socket options.
    #[must_use]
    pub fn socket_options(&self) -> &SocketOptions {
        &self.socket_options
    }

    /// Create a socket with these options and connect it to `peer`.
    ///
    /// Without a configured local address the socket binds the wildcard of the peer's family.
    pub(crate) fn connect(&self, peer: SocketAddr) -> Result<UdpPacketSocket, DatagramError> {
        self.connect_with_options(peer, self.socket_options.clone())
    }

    fn connect_with_options(
        &self,
        peer: SocketAddr,
        mut options: SocketOptions,
    ) -> Result<UdpPacketSocket, DatagramError> {
        options.address.get_or_insert_with(|| {
            if peer.is_ipv4() {
                SocketAddress::default_ipv4(0)
            } else {
                SocketAddress::default_ipv6(0)
            }
        });
        options.r#type = Type::Datagram;
        options.protocol = Some(Protocol::UDP);
        let (socket, peer) = options.try_build_socket_for_peer(peer.into())?;
        let peer = peer.into_std();
        socket.connect(&peer.into())?;
        self.prepare_socket(socket, &options, Some(peer))
    }

    #[cfg(target_vendor = "apple")]
    pub(crate) fn connect_bound(
        &self,
        local: SocketAddr,
        peer: SocketAddr,
    ) -> Result<UdpPacketSocket, DatagramError> {
        let mut options = self.socket_options.clone();
        options.address = Some(local.into());
        options.broadcast = Some(false);
        self.connect_with_options(peer, options)
    }

    pub(crate) fn prepare_socket(
        &self,
        socket: Socket,
        options: &SocketOptions,
        _fixed_peer: Option<SocketAddr>,
    ) -> Result<UdpPacketSocket, DatagramError> {
        let setup = cfg_select! {
            target_os = "linux" => SocketSetup { fixed_peer: _fixed_peer, ..self.setup },
            _ => self.setup,
        };
        self.prepare_with_setup(socket, options, setup)
    }

    fn prepare_with_setup(
        &self,
        socket: Socket,
        options: &SocketOptions,
        setup: SocketSetup,
    ) -> Result<UdpPacketSocket, DatagramError> {
        if let Some(wanted) = self.min_buffer_size {
            if options.recv_buffer_size.is_none() {
                grow_buffer(&socket, Buffer::Receive, wanted);
            }
            if options.send_buffer_size.is_none() {
                grow_buffer(&socket, Buffer::Send, wanted);
            }
        }
        let mut socket = UdpPacketSocket::from_std(socket.into(), setup)?;
        #[cfg(any(
            target_vendor = "apple",
            target_os = "android",
            target_os = "illumos",
            target_os = "linux",
            target_os = "solaris",
            target_os = "windows",
        ))]
        socket.set_bound_interface_index(options.interface_index.map_or(0, |index| index.get()));
        self.validate_capabilities(socket.capabilities())?;
        socket.cache_bound_address()?;
        Ok(socket)
    }

    /// Features that socket creation must provide.
    #[must_use]
    pub fn required_features(&self) -> &[DatagramFeature] {
        &self.required_features
    }

    /// Wrap a socket the caller bound, as if this configuration had created it.
    ///
    /// Only the packet metadata this configuration asks for is set up, and the features it
    /// requires are validated. This configuration's [`SocketOptions`] are only applied when
    /// creating sockets. Packet options such as UDP receive coalescing also apply here. A socket
    /// whose capabilities do not meet a required feature is refused, and the socket is dropped
    /// with the error rather than returned.
    ///
    /// On Windows an unconnected socket stops reporting port-unreachable replies; connecting
    /// it later through a handle the caller kept does not turn that back on.
    pub fn wrap_core(
        &self,
        socket: rama_net::socket::core::Socket,
    ) -> Result<UdpPacketSocket, DatagramError> {
        self.wrap_std(socket.into())
    }

    /// The same for a standard socket. See [`wrap_core`](Self::wrap_core).
    #[inline(always)]
    pub fn wrap_std(&self, socket: StdUdpSocket) -> Result<UdpPacketSocket, DatagramError> {
        let socket = UdpPacketSocket::from_std(socket, self.setup)?;
        self.validate_capabilities(socket.capabilities())?;
        Ok(socket)
    }

    /// Adopt a bound, unconnected socket shared between workers.
    /// Its local address must remain stable. For ordinary sockets use
    /// [Self::wrap_std].
    /// Apply the same buffer floor, receive metadata and address caching as
    /// the factory. Bind-time options remain the caller's responsibility.
    ///
    /// On Linux the receiver owns a separate read registration. Dropping
    /// the receiver disarms it even while senders still share the socket.
    /// Blocked senders share a temporary writable registration. Waiting
    /// for ICMP errors uses one more descriptor and can wake the runtime
    /// on incoming datagrams even when no receiver remains.
    pub fn wrap_shared(&self, socket: StdUdpSocket) -> Result<UdpPacketSocket, DatagramError> {
        if socket.local_addr()?.port() == 0 || socket.peer_addr().is_ok() {
            return Err(io::Error::from(io::ErrorKind::InvalidInput).into());
        }
        let setup = SocketSetup {
            #[cfg(target_os = "linux")]
            shared: true,
            ..self.setup
        };
        self.prepare_with_setup(socket.into(), &self.socket_options, setup)
    }

    /// Wrap a registered socket whose default peer can change.
    pub fn wrap_tokio(&self, socket: UdpSocket) -> Result<UdpPacketSocket, DatagramError> {
        let socket = UdpPacketSocket::from_registered(socket, self.setup)?;
        self.validate_capabilities(socket.capabilities())?;
        Ok(socket)
    }

    fn validate_capabilities(
        &self,
        capabilities: crate::DatagramCapabilities,
    ) -> Result<(), DatagramError> {
        for &feature in &self.required_features {
            if !capabilities.supports(feature) {
                return Err(DatagramError::Unsupported(feature));
            }
        }
        Ok(())
    }

    rama_utils::macros::generate_set_and_with! {
        /// Enable transparent-proxy original-destination metadata when supported.
        #[inline(always)]
        pub fn receive_original_destination(mut self, enabled: bool) -> Self {
            self.setup.receive_original_destination = enabled;
            self
        }
    }

    rama_utils::macros::generate_set_and_with! {
        /// Request Linux kernel packet-mark metadata when available. Defaults to `false`.
        #[inline(always)]
        pub fn receive_mark(mut self, enabled: bool) -> Self {
            self.setup.receive_mark = enabled;
            self
        }
    }

    rama_utils::macros::generate_set_and_with! {
        /// Probe per-datagram send mark support at runtime using disposable loopback sockets on Linux.
        /// [`SocketOptions::mark`](https://docs.rs/rama-net/latest/rama_net/socket/opts/struct.SocketOptions.html#structfield.mark)
        /// sets a socket-wide default on supported compile targets.
        ///
        /// Defaults to `false`. Linux checks for `CAP_NET_RAW` or `CAP_NET_ADMIN` in the
        /// user namespace that owns the socket's network namespace. The probe checks the
        /// setup credentials, and each send remains subject to kernel checks.
        #[inline(always)]
        pub fn send_mark(mut self, enabled: bool) -> Self {
            self.setup.send_mark = enabled;
            self
        }
    }

    rama_utils::macros::generate_set_and_with! {
        /// Control Linux and Android UDP receive coalescing, including on wrapped sockets.
        ///
        /// Defaults to `true`. Disable it when each receive must carry its own packet metadata.
        #[inline(always)]
        pub fn receive_gro(mut self, enabled: bool) -> Self {
            self.setup.receive_gro = enabled;
            self
        }
    }

    rama_utils::macros::generate_set_and_with! {
        /// Ask for at least this many bytes of kernel receive and send buffer (`SO_RCVBUF`,
        /// `SO_SNDBUF`) on the sockets this configuration binds, as far as the platform allows.
        ///
        /// A platform limit (`net.core.rmem_max` on Linux, `kern.ipc.maxsockbuf` on macOS) caps
        /// the request without failing the bind; on Linux the cap is lifted with the `*FORCE`
        /// options when the process holds `CAP_NET_ADMIN`. A buffer given an explicit size in
        /// [`SocketOptions`] is left to that size. Wrapped sockets are not resized.
        pub fn min_buffer_size(mut self, bytes: Option<usize>) -> Self {
            self.min_buffer_size = bytes;
            self
        }
    }

    /// The buffer floor [`Self::with_min_buffer_size`] asks for.
    #[must_use]
    pub fn min_buffer_size(&self) -> Option<usize> {
        self.min_buffer_size
    }

    rama_utils::macros::generate_set_and_with! {
        /// Require `feature`, failing socket creation when it is unavailable.
        #[inline(always)]
        pub fn required_feature(mut self, feature: DatagramFeature) -> Self {
            if !self.required_features.contains(&feature) {
                self.required_features.push(feature);
            }
            match feature {
                DatagramFeature::ReceiveOriginalDestination => self.setup.receive_original_destination = true,
                DatagramFeature::ReceiveMark => self.setup.receive_mark = true,
                DatagramFeature::SendMark => self.setup.send_mark = true,
                _ => {}
            }
            self
        }
    }
}

impl Default for UdpSocketConfig {
    fn default() -> Self {
        Self {
            socket_options: SocketOptions::default_udp(),
            required_features: Vec::new(),
            setup: SocketSetup::default(),
            min_buffer_size: None,
        }
    }
}

/// Lift the platform cap for a privileged process; anything refused is left as it was.
#[cfg(any(target_os = "linux", target_os = "android"))]
fn force(buffer: Buffer, socket: &Socket, bytes: usize) {
    let name = match buffer {
        Buffer::Receive => libc::SO_RCVBUFFORCE,
        Buffer::Send => libc::SO_SNDBUFFORCE,
    };
    // The kernel takes the value as a C int; a request past that is simply not forceable.
    let Ok(value) = libc::c_int::try_from(bytes) else {
        return;
    };
    drop(crate::sys::set_socket_option(
        socket,
        libc::SOL_SOCKET,
        name,
        value,
    ));
}

/// Grow one buffer of `socket` towards `wanted` bytes: the platform may cap the request, a
/// request over the platform's maximum is halved until one is taken, and a privileged process
/// lifts the cap. The size read back is what the kernel accounts with, so a Linux socket that
/// reports the doubled value counts as satisfied.
fn grow_buffer(socket: &Socket, buffer: Buffer, wanted: usize) {
    let before = buffer.grow(socket, wanted);
    if before >= wanted {
        return;
    }
    #[cfg(any(target_os = "linux", target_os = "android"))]
    if buffer.get(socket).unwrap_or(0) < wanted {
        force(buffer, socket, wanted);
    }
    let after = buffer.get(socket).unwrap_or(0);
    if after < wanted {
        tracing::debug!(
            ?buffer,
            before,
            after,
            wanted,
            "udp socket buffer stays under the requested floor: the platform limit applies"
        );
    }
}

/// Rama service/factory for configured [`UdpPacketSocket`] instances.
#[derive(Debug, Clone, Default)]
pub struct UdpSocketFactory {
    config: UdpSocketConfig,
}

#[cfg(target_vendor = "apple")]
#[inline]
fn is_ipv6_wildcard(address: SocketAddress) -> bool {
    address.is_ipv6() && address.ip_addr().is_unspecified()
}

impl UdpSocketFactory {
    /// Construct a factory from `config`.
    #[must_use]
    pub const fn new(config: UdpSocketConfig) -> Self {
        Self { config }
    }

    /// Inspect this factory's configuration.
    #[must_use]
    pub const fn config(&self) -> &UdpSocketConfig {
        &self.config
    }

    /// Bind a configured packet socket.
    ///
    /// On Apple platforms a dual-stack IPv6 wildcard binding uses two sockets on the same
    /// port. Both binds must succeed before this returns; without explicit reuse options, an
    /// occupied port in either family fails the bind. IPv6-only bindings and caller-wrapped
    /// sockets keep their native behavior. Common socket options apply to both sockets; IPv6 options apply only to
    /// the IPv6 socket.
    pub async fn bind<A>(&self, address: A) -> Result<UdpPacketSocket, DatagramError>
    where
        A: TryInto<SocketAddress, Error: Into<BoxError>>,
    {
        let address = address
            .try_into()
            .map_err(|error| io::Error::other(error.into()))?;
        self.bind_address(address)
    }

    fn bind_address(&self, address: SocketAddress) -> Result<UdpPacketSocket, DatagramError> {
        let mut options = self.config.socket_options.clone();
        options.address = Some(address);
        #[cfg(target_vendor = "apple")]
        {
            options.address = None;
        }
        options.r#type = Type::Datagram;
        options.protocol = Some(Protocol::UDP);
        let socket = options.try_build_socket(Domain::from(address))?;
        #[cfg(target_vendor = "apple")]
        {
            if is_ipv6_wildcard(address) && !socket.only_v6()? {
                return dual_stack::bind(self, options, socket, address);
            }
            let address = options.resolve_interface_zone(address)?;
            socket.bind(&SocketAddr::from(address).into())?;
            options.address = Some(address);
        }
        self.config.prepare_socket(socket, &options, None)
    }
}

impl Service<SocketAddress> for UdpSocketFactory {
    type Output = UdpPacketSocket;
    type Error = DatagramError;

    async fn serve(&self, address: SocketAddress) -> Result<Self::Output, Self::Error> {
        self.bind_address(address)
    }
}

#[cfg(test)]
mod tests;
