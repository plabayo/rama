//! Options and types in function of creating [`Socket`]s.

#[cfg(any(
    target_os = "ios",
    target_os = "visionos",
    target_os = "macos",
    target_os = "tvos",
    target_os = "watchos",
    target_os = "illumos",
    target_os = "solaris",
    target_os = "linux",
    target_os = "android",
    target_os = "windows",
))]
use core::num::NonZeroU32;
#[cfg(target_os = "windows")]
use std::os::windows::io::AsRawSocket as _;
use std::{
    io,
    net::{Ipv4Addr, SocketAddr},
    time::Duration,
};

use rama_core::{
    error::{BoxError, BoxErrorExt as _, ErrorExt as _},
    telemetry::tracing,
};
use serde::{Deserialize, Serialize};
#[cfg(target_os = "windows")]
use windows_sys::Win32::Networking::WinSock::{
    SO_EXCLUSIVEADDRUSE, SOCKET, SOCKET_ERROR, SOL_SOCKET, WSAGetLastError, setsockopt,
};

#[cfg(target_os = "windows")]
use super::windows::{compartment, interface};
use super::{
    AsSocketRef,
    core::{
        Domain as SocketDomain, Protocol as SocketProtocol, Socket,
        TcpKeepalive as SocketTcpKeepAlive, Type as SocketType,
    },
};
use crate::address::SocketAddress;

/// Which kernel buffer of a socket to grow.
#[derive(Debug, Clone, Copy)]
pub enum SocketBuffer {
    /// Incoming queue.
    Receive,
    /// Outgoing queue.
    Send,
}

impl SocketBuffer {
    /// Kernel-reported buffer size in bytes.
    pub fn get(self, socket: &Socket) -> io::Result<usize> {
        match self {
            Self::Receive => socket.recv_buffer_size(),
            Self::Send => socket.send_buffer_size(),
        }
    }

    fn set(self, socket: &Socket, bytes: usize) -> io::Result<()> {
        match self {
            Self::Receive => socket.set_recv_buffer_size(bytes),
            Self::Send => socket.set_send_buffer_size(bytes),
        }
    }

    /// Best effort. Keep any larger buffer. If the platform refuses a
    /// request over its limit, try progressively smaller increases. The
    /// actual size may be capped or include kernel accounting overhead.
    ///
    /// Returns the original size in bytes, or zero if it could not be queried.
    pub fn grow(self, socket: &Socket, wanted: usize) -> usize {
        let before = self.get(socket).unwrap_or(0);
        let mut request = wanted;
        while request > before && self.set(socket, request).is_err() {
            request /= 2;
        }
        before
    }
}

/// Specification of the communication domain for a [`Socket`].
#[derive(Debug, Clone, Copy, Serialize, Deserialize, Default, Eq, PartialEq)]
pub enum Domain {
    /// Domain for IPv4 communication, corresponding to `AF_INET`.
    #[default]
    IPv4,
    /// Domain for IPv6 communication, corresponding to `AF_INET6`.
    IPv6,
    /// Domain for Unix socket communication, corresponding to `AF_UNIX`.
    Unix,
}

impl From<SocketAddr> for Domain {
    fn from(value: SocketAddr) -> Self {
        if value.is_ipv4() {
            Self::IPv4
        } else {
            Self::IPv6
        }
    }
}

impl From<SocketAddress> for Domain {
    fn from(value: SocketAddress) -> Self {
        if value.is_ipv4() {
            Self::IPv4
        } else {
            Self::IPv6
        }
    }
}

impl Domain {
    #[inline]
    #[must_use]
    pub fn as_socket_domain(self) -> SocketDomain {
        self.into()
    }
}

impl From<Domain> for SocketDomain {
    fn from(value: Domain) -> Self {
        match value {
            Domain::IPv4 => Self::IPV4,
            Domain::IPv6 => Self::IPV6,
            Domain::Unix => Self::UNIX,
        }
    }
}

/// Protocol specification used for creating [`Socket`]s.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, Default, Eq, PartialEq)]
pub enum Protocol {
    /// Protocol corresponding to `ICMPv4` (`sys::IPPROTO_ICMP`)
    ICMPV4,
    /// Protocol corresponding to `ICMPv6` (`sys::IPPROTO_ICMPV6`)
    ICMPV6,
    #[default]
    /// Protocol corresponding to `TCP` (`sys::IPPROTO_TCP`)
    TCP,
    /// Protocol corresponding to `UDP` (`sys::IPPROTO_UDP`)
    UDP,
    #[cfg(target_os = "linux")]
    #[cfg_attr(docsrs, doc(cfg(target_os = "linux")))]
    /// Protocol corresponding to `MPTCP` (`sys::IPPROTO_MPTCP`)
    MPTCP,
    #[cfg(target_os = "linux")]
    #[cfg_attr(docsrs, doc(cfg(target_os = "linux")))]
    /// Protocol corresponding to `DCCP` (`sys::IPPROTO_DCCP`)
    DCCP,
    #[cfg(any(target_os = "freebsd", target_os = "linux"))]
    #[cfg_attr(docsrs, doc(cfg(any(target_os = "freebsd", target_os = "linux"))))]
    /// Protocol corresponding to `SCTP` (`sys::IPPROTO_SCTP`)
    SCTP,
}

impl Protocol {
    #[inline]
    #[must_use]
    pub fn as_socket_protocol(self) -> SocketProtocol {
        self.into()
    }
}

impl From<Protocol> for SocketProtocol {
    fn from(value: Protocol) -> Self {
        match value {
            Protocol::ICMPV4 => Self::ICMPV4,
            Protocol::ICMPV6 => Self::ICMPV6,
            Protocol::TCP => Self::TCP,
            Protocol::UDP => Self::UDP,
            #[cfg(target_os = "linux")]
            Protocol::MPTCP => Self::MPTCP,
            #[cfg(target_os = "linux")]
            Protocol::DCCP => Self::DCCP,
            #[cfg(any(target_os = "freebsd", target_os = "linux"))]
            Protocol::SCTP => Self::SCTP,
        }
    }
}

/// Specification of communication semantics on a [`Socket`].
#[derive(Debug, Clone, Copy, Serialize, Deserialize, Default, Eq, PartialEq)]
pub enum Type {
    /// Type corresponding to `SOCK_STREAM`.
    ///
    /// Used for protocols such as [`Protocol::TCP`].
    #[default]
    Stream,
    /// Type corresponding to `SOCK_DGRAM`.
    ///
    /// Used for protocols such as [`Protocol::UDP`].
    Datagram,
    #[cfg(target_os = "linux")]
    #[cfg_attr(docsrs, doc(cfg(target_os = "linux")))]
    /// Type corresponding to `SOCK_DCCP`.
    ///
    /// Used for the [`Protocol::DCCP`].
    DCCP,
    #[cfg(not(target_os = "espidf"))]
    #[cfg_attr(docsrs, doc(cfg(not(target_os = "espidf"))))]
    /// Type corresponding to `SOCK_SEQPACKET`.
    SequencePacket,
    #[cfg(not(any(target_os = "redox", target_os = "espidf")))]
    #[cfg_attr(docsrs, doc(cfg(not(any(target_os = "redox", target_os = "espidf")))))]
    /// Type corresponding to `SOCK_RAW`.
    Raw,
}

impl Type {
    #[inline]
    #[must_use]
    pub fn as_socket_type(self) -> SocketType {
        self.into()
    }
}

impl From<Type> for SocketType {
    fn from(value: Type) -> Self {
        match value {
            Type::Stream => Self::STREAM,
            Type::Datagram => Self::DGRAM,
            #[cfg(target_os = "linux")]
            Type::DCCP => Self::DCCP,
            #[cfg(not(target_os = "espidf"))]
            Type::SequencePacket => Self::SEQPACKET,
            #[cfg(not(any(target_os = "redox", target_os = "espidf")))]
            Type::Raw => Self::RAW,
        }
    }
}

#[derive(Debug, Clone, Default, Serialize)]
/// Configures a [`Socket`]'s TCP keepalive parameters.
///
/// See [`SocketOptions::tcp_keep_alive`].
pub struct TcpKeepAlive {
    /// Set the amount of time after which TCP keepalive probes will be sent on
    /// idle connections.
    ///
    /// This will set `TCP_KEEPALIVE` on macOS and iOS, and
    /// `TCP_KEEPIDLE` on all other Unix operating systems, except
    /// OpenBSD and Haiku which don't support any way to set this
    /// option. On Windows, this sets the value of the `tcp_keepalive`
    /// struct's `keepalivetime` field.
    ///
    /// Some platforms specify this value in seconds, so sub-second
    /// specifications may be omitted.
    pub time: Option<Duration>,

    #[cfg(not(any(
        target_os = "openbsd",
        target_os = "redox",
        target_os = "solaris",
        target_os = "nto",
        target_os = "espidf",
        target_os = "vita",
        target_os = "haiku",
    )))]
    #[cfg_attr(
        docsrs,
        doc(cfg(not(any(
            target_os = "openbsd",
            target_os = "redox",
            target_os = "solaris",
            target_os = "nto",
            target_os = "espidf",
            target_os = "vita",
            target_os = "haiku",
        ))))
    )]
    /// Set the value of the `TCP_KEEPINTVL` option. On Windows, this sets the
    /// value of the `tcp_keepalive` struct's `keepaliveinterval` field.
    ///
    /// Sets the time interval between TCP keepalive probes.
    ///
    /// Some platforms specify this value in seconds, so sub-second
    /// specifications may be omitted.
    pub interval: Option<Duration>,

    #[cfg(not(any(
        target_os = "openbsd",
        target_os = "redox",
        target_os = "solaris",
        target_os = "windows",
        target_os = "nto",
        target_os = "espidf",
        target_os = "vita",
        target_os = "haiku",
    )))]
    #[cfg_attr(
        docsrs,
        doc(cfg(not(any(
            target_os = "openbsd",
            target_os = "redox",
            target_os = "solaris",
            target_os = "windows",
            target_os = "nto",
            target_os = "espidf",
            target_os = "vita",
            target_os = "haiku",
        ))))
    )]
    /// Set the value of the `TCP_KEEPCNT` option.
    ///
    /// Set the maximum number of TCP keepalive probes that will be sent before
    /// dropping a connection, if TCP keepalive is enabled on this [`Socket`].
    pub retries: Option<u32>,
}

impl<'de> Deserialize<'de> for TcpKeepAlive {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum Variants {
            Time(Option<Duration>),
            Options {
                time: Option<Duration>,
                #[cfg(not(any(
                    target_os = "openbsd",
                    target_os = "redox",
                    target_os = "solaris",
                    target_os = "nto",
                    target_os = "espidf",
                    target_os = "vita",
                    target_os = "haiku",
                )))]
                interval: Option<Duration>,
                #[cfg(not(any(
                    target_os = "openbsd",
                    target_os = "redox",
                    target_os = "solaris",
                    target_os = "windows",
                    target_os = "nto",
                    target_os = "espidf",
                    target_os = "vita",
                    target_os = "haiku",
                )))]
                retries: Option<u32>,
            },
        }

        match Variants::deserialize(deserializer)? {
            Variants::Time(time) => Ok(Self {
                time,
                ..Default::default()
            }),
            Variants::Options {
                time,
                #[cfg(not(any(
                    target_os = "openbsd",
                    target_os = "redox",
                    target_os = "solaris",
                    target_os = "nto",
                    target_os = "espidf",
                    target_os = "vita",
                    target_os = "haiku",
                )))]
                interval,
                #[cfg(not(any(
                    target_os = "openbsd",
                    target_os = "redox",
                    target_os = "solaris",
                    target_os = "windows",
                    target_os = "nto",
                    target_os = "espidf",
                    target_os = "vita",
                    target_os = "haiku",
                )))]
                retries,
            } => Ok(Self {
                time,
                #[cfg(not(any(
                    target_os = "openbsd",
                    target_os = "redox",
                    target_os = "solaris",
                    target_os = "nto",
                    target_os = "espidf",
                    target_os = "vita",
                    target_os = "haiku",
                )))]
                interval,
                #[cfg(not(any(
                    target_os = "openbsd",
                    target_os = "redox",
                    target_os = "solaris",
                    target_os = "windows",
                    target_os = "nto",
                    target_os = "espidf",
                    target_os = "vita",
                    target_os = "haiku",
                )))]
                retries,
            }),
        }
    }
}

impl TcpKeepAlive {
    #[inline]
    #[must_use]
    pub fn into_socket_keep_alive(self) -> SocketTcpKeepAlive {
        self.into()
    }
}

impl From<TcpKeepAlive> for SocketTcpKeepAlive {
    fn from(value: TcpKeepAlive) -> Self {
        let ka = Self::new();

        let ka = match value.time {
            Some(time) => ka.with_time(time),
            None => ka,
        };

        #[cfg(not(any(
            target_os = "openbsd",
            target_os = "redox",
            target_os = "solaris",
            target_os = "nto",
            target_os = "espidf",
            target_os = "vita",
            target_os = "haiku",
        )))]
        let ka = match value.interval {
            Some(interval) => ka.with_interval(interval),
            None => ka,
        };

        #[cfg(not(any(
            target_os = "openbsd",
            target_os = "redox",
            target_os = "solaris",
            target_os = "windows",
            target_os = "nto",
            target_os = "espidf",
            target_os = "vita",
            target_os = "haiku",
        )))]
        let ka = match value.retries {
            Some(retries) => ka.with_retries(retries),
            None => ka,
        };

        ka
    }
}

impl SocketOptions {
    /// Create a default TCP [`SocketOptions`], with `TCP_NODELAY` on and, where
    /// supported, `TCP_NOTSENT_LOWAT` at 128 KiB.
    ///
    /// Set [`Self::tcp_no_delay`] to `Some(false)` to keep Nagle's algorithm,
    /// or either option to `None` to leave the operating system default.
    #[inline]
    #[must_use]
    pub fn default_tcp() -> Self {
        Self {
            // Request/response traffic otherwise waits on the peer's delayed ACK.
            tcp_no_delay: Some(true),
            #[cfg(any(target_os = "android", target_os = "linux", target_vendor = "apple"))]
            tcp_notsent_lowat: Some(super::tcp::DEFAULT_NOTSENT_LOWAT),
            ..Default::default()
        }
    }

    /// Create a default UDP [`SocketOptions`].
    #[inline]
    #[must_use]
    pub fn default_udp() -> Self {
        Self {
            r#type: Type::Datagram,
            protocol: Some(Protocol::UDP),
            ..Default::default()
        }
    }
}

/// Options applied when building a socket.
///
/// IPv6-level options are skipped for an IPv4 socket, so one set can bind either family.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct SocketOptions {
    pub r#type: Type,
    pub protocol: Option<Protocol>,

    /// Bind the [`Socket`] to the specified address.
    pub address: Option<SocketAddress>,

    #[cfg(any(target_os = "android", target_os = "fuchsia", target_os = "linux"))]
    #[cfg_attr(
        docsrs,
        doc(cfg(any(target_os = "android", target_os = "fuchsia", target_os = "linux")))
    )]
    /// Bind the [`Socket`] to the specified device.
    ///
    /// Sets the value for the `SO_BINDTODEVICE` option on this [`Socket`]].
    ///
    /// If a socket is bound to an interface, only packets received from
    /// that particular interface are processed by the socket.
    /// Note that this only works for some socket types, particularly [`Domain::IPv4`] [`Socket`]s.
    pub device: Option<super::DeviceName>,

    #[cfg(any(
        target_os = "ios",
        target_os = "visionos",
        target_os = "macos",
        target_os = "tvos",
        target_os = "watchos",
        target_os = "illumos",
        target_os = "solaris",
        target_os = "linux",
        target_os = "android",
        target_os = "windows",
    ))]
    #[cfg_attr(
        docsrs,
        doc(cfg(any(
            target_os = "ios",
            target_os = "visionos",
            target_os = "macos",
            target_os = "tvos",
            target_os = "watchos",
            target_os = "illumos",
            target_os = "solaris",
            target_os = "linux",
            target_os = "android",
            target_os = "windows",
        )))
    )]
    /// Bind the [`Socket`] to the network interface with this index.
    ///
    /// On Windows, this selects the outgoing unicast interface and supplies the
    /// zone for a link-local IPv6 bind. Use the index for the socket's IP
    /// family in the selected compartment. Indexed dual-stack sockets are
    /// unsupported, and IPv4 indexes must fit in 24 bits.
    ///
    /// On Apple platforms, illumos and Solaris, this restricts traffic in both
    /// directions via `IP_BOUND_IF` / `IPV6_BOUND_IF`. Linux and Android use
    /// `SO_BINDTOIFINDEX`.
    pub interface_index: Option<NonZeroU32>,

    #[cfg(target_os = "windows")]
    #[cfg_attr(docsrs, doc(cfg(target_os = "windows")))]
    /// Create the IP socket in this Windows network compartment.
    ///
    /// `None` uses the calling thread's compartment. For a different compartment,
    /// [`Self::try_build_socket`] switches the calling thread only for socket
    /// creation via Windows' reserved `SetCurrentThreadCompartmentId`, as in
    /// [Microsoft's ctsTraffic](https://github.com/microsoft/ctsTraffic/blob/4468b8085b6ac58c531596216f10e812287174ea/ctsTraffic/ctsConfig.cpp#L5590-L5636).
    pub compartment: Option<NonZeroU32>,

    /// Set the value of the `SO_BROADCAST` option for this [`Socket`].
    ///
    /// When enabled, this [`Socket`] is allowed to send packets to a broadcast address.
    pub broadcast: Option<bool>,

    /// Set value for the `SO_KEEPALIVE` option on this [`Socket`].
    ///
    /// Enable sending of keep-alive messages on connection-oriented [`Socket`]s.
    pub keep_alive: Option<bool>,

    /// Set value for the `SO_LINGER` option on this socket.
    ///
    /// If linger is not None, a close(2) or shutdown(2)
    /// will not return until all queued messages for the socket have
    /// been successfully sent or the linger timeout has been reached.
    /// Otherwise, the call returns immediately and the closing is done in
    /// the background. When the socket is closed as part of exit(2),
    /// it always lingers in the background.
    ///
    /// ## Notes
    ///
    /// On most OSs the duration only has a precision of seconds and will be silently truncated.
    ///
    /// On Apple platforms (e.g. macOS, iOS, etc) this uses `SO_LINGER_SEC`.
    pub linger: Option<Duration>,

    #[cfg(not(target_os = "redox"))]
    #[cfg_attr(docsrs, doc(cfg(not(target_os = "redox"))))]
    /// Set value for the SO_OOBINLINE option on this [`Socket`].
    ///
    /// If this option is enabled,
    /// out-of-band data is directly placed into the receive data stream.
    /// Otherwise, out-of-band data is passed only when the `MSG_OOB` flag
    /// is set during receiving. As per [RFC6093], TCP [`Socket`]s using the Urgent
    /// mechanism are encouraged to set this flag.
    ///
    /// [RFC6093]: https://datatracker.ietf.org/doc/html/rfc6093
    pub out_of_band_inline: Option<bool>,

    #[cfg(all(target_family = "unix", target_os = "linux"))]
    #[cfg_attr(docsrs, doc(cfg(all(target_family = "unix", target_os = "linux"))))]
    /// Set value for the `SO_PASSCRED` option on this [`Socket`].
    ///
    /// If this option is enabled, enables the receiving of the `SCM_CREDENTIALS` control messages.
    pub passcred: Option<bool>,

    /// Set value for the `SO_RCVBUF` option on this [`Socket`].
    ///
    /// Changes the size of the operating system’s receive buffer associated with the [`Socket`].
    pub recv_buffer_size: Option<usize>,

    /// Set value for the `SO_RCVTIMEO` option on this [`Socket`].
    ///
    /// If timeout is None, then read and recv calls will block indefinitely.
    pub read_timeout: Option<Duration>,

    /// Set value for the `SO_REUSEADDR` option on this [`Socket`].
    ///
    /// This indicates that further calls to bind may allow reuse of local addresses.
    /// For IPv4 [`Socket`]s this means that a [`Socket`] may bind even when there’s a [`Socket`] already
    /// listening on this port.
    pub reuse_address: Option<bool>,

    #[cfg(target_os = "windows")]
    #[cfg_attr(docsrs, doc(cfg(target_os = "windows")))]
    /// Set value for the `SO_EXCLUSIVEADDRUSE` option on this [`Socket`].
    ///
    /// Without it, Windows lets another socket bind the same port on a more specific address
    /// and take this one's traffic. A TCP listener using it cannot be bound again while its
    /// connections linger in `TIME_WAIT`.
    pub exclusive_address_use: Option<bool>,

    /// Set value for the `SO_SNDBUF` option on this [`Socket`].
    ///
    /// Changes the size of the operating system’s send buffer
    /// associated with the [`Socket`].
    pub send_buffer_size: Option<usize>,

    /// Set value for the SO_SNDTIMEO option on this [`Socket`].
    ///
    /// If timeout is None, then write and send calls will block indefinitely.
    pub write_timeout: Option<Duration>,

    #[cfg(not(any(target_os = "redox", target_os = "espidf")))]
    #[cfg_attr(docsrs, doc(cfg(not(any(target_os = "redox", target_os = "espidf")))))]
    /// Set the value of the `IP_HDRINCL` option on this [`Socket`].
    ///
    /// If enabled, the user supplies an IP header in front of the user data.
    /// Valid only for [`Type::Raw`] [`Socket`]s; see [raw(7)] for more information.
    ///
    /// When this flag is enabled, the values set by
    /// `IP_OPTIONS`, [`IP_TTL`], and [`IP_TOS`] are ignored.
    ///
    /// [raw(7)]: https://man7.org/linux/man-pages/man7/raw.7.html
    /// [`IP_TTL`]: SocketOptions::ttl
    /// [`IP_TOS`]: SocketOptions::tos
    pub header_included: Option<bool>,

    #[cfg(not(any(
        target_os = "redox",
        target_os = "espidf",
        target_os = "openbsd",
        target_os = "freebsd",
        target_os = "dragonfly",
        target_os = "netbsd"
    )))]
    #[cfg_attr(
        docsrs,
        doc(cfg(not(any(
            target_os = "redox",
            target_os = "espidf",
            target_os = "openbsd",
            target_os = "freebsd",
            target_os = "dragonfly",
            target_os = "netbsd"
        ))))
    )]
    /// Set the value of the `IPV6_HDRINCL` option on this [`Socket`]; skipped for an IPv4 socket.
    ///
    /// If enabled, the user supplies an IPv6 header in front of the user data.
    /// Valid only for [`Type::Raw`] [`Socket`]s; see [raw(7)] for more information.
    ///
    /// [raw(7)]: https://man7.org/linux/man-pages/man7/raw.7.html
    pub header_included_v6: Option<bool>,

    #[cfg(target_os = "linux")]
    #[cfg_attr(docsrs, doc(cfg(target_os = "linux")))]
    /// Set the value of the `IP_TRANSPARENT` option on this [`Socket`].
    ///
    /// Setting this boolean option enables transparent proxying on this [`Socket`].
    ///
    /// This [`Socket`] option allows the calling application to bind to a
    /// nonlocal IP address and operate both as a client and a server with
    /// the foreign address as the local endpoint.
    ///
    /// ## NOTE
    ///
    /// This requires that routing be set up in a way that packets
    /// going to the foreign address are routed through the TProxy box
    /// (i.e., the system hosting the application that employs the `IP_TRANSPARENT` socket option).
    /// Enabling this [`Socket`] option requires superuser privileges (the `CAP_NET_ADMIN` capability).
    ///
    /// TProxy redirection with the iptables `TPROXY` target also requires
    /// that this option be set on the redirected socket.
    pub ip_transparent: Option<bool>,

    #[cfg(target_os = "linux")]
    #[cfg_attr(docsrs, doc(cfg(target_os = "linux")))]
    /// Set the value of the `IPV6_TRANSPARENT` option on this [`Socket`].
    ///
    /// This is the IPv6 counterpart of [`ip_transparent`] (which sets
    /// `IP_TRANSPARENT`, governing IPv4 sockets only). A dual-stack TProxy
    /// listener must set both: `IP_TRANSPARENT` for the IPv4 path and
    /// `IPV6_TRANSPARENT` for the IPv6 path. See [`ip_transparent`] for the
    /// routing and privilege (`CAP_NET_ADMIN`) requirements, which are
    /// identical. It is skipped for an IPv4 socket, so one set of options can bind
    /// either family.
    ///
    /// [`ip_transparent`]: SocketOptions::ip_transparent
    pub ip_transparent_v6: Option<bool>,

    /// Set the value of the `IP_TTL` option for this [`Socket`].
    ///
    /// This value sets the time-to-live field that
    /// is used in every packet sent from this [`Socket`].
    pub ttl: Option<u32>,

    #[cfg(not(any(
        target_os = "fuchsia",
        target_os = "redox",
        target_os = "solaris",
        target_os = "illumos",
        target_os = "haiku",
    )))]
    #[cfg_attr(
        docsrs,
        doc(cfg(not(any(
            target_os = "fuchsia",
            target_os = "redox",
            target_os = "solaris",
            target_os = "illumos",
            target_os = "haiku",
        ))))
    )]
    /// Set the value of the `IP_TOS` option for this [`Socket`].
    ///
    /// This value sets the type-of-service field that is used in every packet sent from this [`Socket`].
    ///
    /// ## NOTE
    ///
    /// <https://docs.microsoft.com/en-us/windows/win32/winsock/ipproto-ip-socket-options>
    /// documents that not all versions of windows support `IP_TOS`.
    pub tos: Option<u32>,

    #[cfg(not(any(
        target_os = "aix",
        target_os = "dragonfly",
        target_os = "fuchsia",
        target_os = "hurd",
        target_os = "illumos",
        target_os = "netbsd",
        target_os = "openbsd",
        target_os = "redox",
        target_os = "solaris",
        target_os = "haiku",
        target_os = "nto",
        target_os = "espidf",
        target_os = "vita",
    )))]
    #[cfg_attr(
        docsrs,
        doc(cfg(not(any(
            target_os = "aix",
            target_os = "dragonfly",
            target_os = "fuchsia",
            target_os = "hurd",
            target_os = "illumos",
            target_os = "netbsd",
            target_os = "openbsd",
            target_os = "redox",
            target_os = "solaris",
            target_os = "haiku",
            target_os = "nto",
            target_os = "espidf",
            target_os = "vita",
        ))))
    )]
    /// Set the value of the `IP_RECVTOS` option for this [`Socket`].
    ///
    /// If enabled, the `IP_TOS` ancillary message is passed with incoming packets.
    /// It contains a byte which specifies the Type of Service/Precedence field of the packet header.
    pub recv_tos: Option<bool>,

    /// Set the value of the `IPV6_MULTICAST_HOPS` option for this [`Socket`].
    ///
    /// Indicates the number of "routers" multicast packets will transit for this [`Socket`].
    /// The default value is 1 which means that multicast packets don’t leave the local network unless
    /// explicitly requested.
    pub multicast_hops_v6: Option<u32>,

    #[cfg(target_os = "linux")]
    #[cfg_attr(docsrs, doc(cfg(target_os = "linux")))]
    /// Set the value of the `IP_MULTICAST_ALL` option for this [`Socket`].
    ///
    /// This option can be used to modify the delivery policy of
    /// multicast messages. The argument is a boolean (defaults to true).
    /// If set to true, the socket will receive messages from all the groups
    /// that have been joined globally on the whole system.
    /// Otherwise, it will deliver messages only from the groups
    /// that have been explicitly joined
    /// (for example via the `IP_ADD_MEMBERSHIP` option)
    /// on this particular socket.
    pub multicast_all_v4: Option<bool>,

    #[cfg(target_os = "linux")]
    #[cfg_attr(docsrs, doc(cfg(target_os = "linux")))]
    /// Set the value of the `IPV6_MULTICAST_ALL` option for this [`Socket`].
    ///
    /// This option can be used to modify the delivery policy of multicast messages.
    /// The argument is a boolean (defaults to true). If set to true,
    /// the socket will receive messages from all the groups that have been
    /// joined globally on the whole system. Otherwise, it will deliver messages
    /// only from the groups that have been explicitly joined (for example via the
    /// `IPV6_ADD_MEMBERSHIP` option) on this particular socket.
    pub multicast_all_v6: Option<bool>,

    /// Set the value of the `IP_MULTICAST_IF` option for this [`Socket`].
    ///
    /// If enabled, multicast packets will be looped back to the local socket.
    /// Note that this may not have any affect on IPv6 sockets.
    pub multicast_interface_v4: Option<Ipv4Addr>,

    /// Set the value of the `IPV6_MULTICAST_IF` option for this [`Socket`].
    ///
    /// Specifies the interface to use for routing multicast packets.
    /// Unlike ipv4, this is generally required in ipv6 contexts where
    /// network routing prefixes may overlap.
    pub multicast_interface_v6: Option<u32>,

    /// Set the value of the `IP_MULTICAST_LOOP` option for this [`Socket`].
    ///
    /// If enabled, multicast packets will be looped back to the local [`Socket`].
    /// Note that this may not have any affect on IPv6 [`Socket`]s.
    pub multicast_loop_v4: Option<bool>,

    /// Set the value of the `IPV6_MULTICAST_LOOP` option for this [`Socket`].
    ///
    /// Controls whether this [`Socket`] sees the multicast packets
    /// it sends itself. Note that this may not have any affect on IPv4 [`Socket`]s.
    pub multicast_loop_v6: Option<bool>,

    /// Set the value of the `IP_MULTICAST_TTL` option for this [`Socket`].
    ///
    /// Indicates the time-to-live value of outgoing multicast packets
    /// for this [`Socket`]. The default value is 1 which means that multicast
    /// packets don’t leave the local network unless explicitly requested.
    ///
    /// Note that this may not have any affect on IPv6 [`Socket`]s.
    pub multicast_ttl_v4: Option<u32>,

    /// Set the value for the `IPV6_UNICAST_HOPS` option on this [`Socket`].
    ///
    /// Specifies the hop limit for ipv6 unicast packets
    pub unicast_hops_v6: Option<u32>,

    /// Set the value for the IPV6_V6ONLY option on this [`Socket`].
    ///
    /// If this is set to true then the socket is restricted to
    /// sending and receiving IPv6 packets only.
    /// In this case two IPv4 and IPv6 applications can bind the same port at the same time.
    ///
    /// If this is set to false then the socket can be used to send
    /// and receive packets from an IPv4-mapped IPv6 address.
    ///
    /// It is skipped for an IPv4 socket.
    pub only_v6: Option<bool>,

    /// The `IPV6_V6ONLY` value to request when the platform may refuse it, for an IPv6 domain.
    ///
    /// The value is the one requested, as [`only_v6`](Self::only_v6) is: `Some(false)` asks for a
    /// dual-stack socket. A platform that refuses the option leaves the socket as it is and the
    /// refusal is traced; socket creation continues. [`only_v6`](Self::only_v6) takes precedence
    /// and stays strict, so a refusal there fails.
    pub only_v6_best_effort: Option<bool>,

    #[cfg(not(any(
        target_os = "dragonfly",
        target_os = "fuchsia",
        target_os = "illumos",
        target_os = "netbsd",
        target_os = "openbsd",
        target_os = "redox",
        target_os = "solaris",
        target_os = "haiku",
        target_os = "hurd",
        target_os = "espidf",
        target_os = "vita",
    )))]
    #[cfg_attr(
        docsrs,
        doc(cfg(not(any(
            target_os = "dragonfly",
            target_os = "fuchsia",
            target_os = "illumos",
            target_os = "netbsd",
            target_os = "openbsd",
            target_os = "redox",
            target_os = "solaris",
            target_os = "haiku",
            target_os = "hurd",
            target_os = "espidf",
            target_os = "vita",
        ))))
    )]
    /// Set the value of the `IPV6_RECVTCLASS` option for this [`Socket`].
    ///
    /// If enabled, the `IPV6_TCLASS` ancillary message is passed
    /// with incoming packets. It contains a byte which specifies
    /// the traffic class field of the packet header.
    pub recv_tclass_v6: Option<bool>,

    #[cfg(any(
        target_os = "android",
        target_os = "dragonfly",
        target_os = "freebsd",
        target_os = "fuchsia",
        target_os = "linux",
        target_os = "macos",
        target_os = "netbsd",
        target_os = "openbsd"
    ))]
    #[cfg_attr(
        docsrs,
        doc(cfg(any(
            target_os = "android",
            target_os = "dragonfly",
            target_os = "freebsd",
            target_os = "fuchsia",
            target_os = "linux",
            target_os = "macos",
            target_os = "netbsd",
            target_os = "openbsd"
        )))
    )]
    /// Set the value of the `IPV6_TCLASS` option for this [`Socket`].
    ///
    /// Specifies the traffic class field that is used in every packets
    /// sent from this [`Socket`].
    pub tclass_v6: Option<u32>,

    #[cfg(not(any(
        target_os = "windows",
        target_os = "dragonfly",
        target_os = "fuchsia",
        target_os = "illumos",
        target_os = "netbsd",
        target_os = "openbsd",
        target_os = "redox",
        target_os = "solaris",
        target_os = "haiku",
        target_os = "hurd",
        target_os = "espidf",
        target_os = "vita",
    )))]
    #[cfg_attr(
        docsrs,
        doc(cfg(not(any(
            target_os = "windows",
            target_os = "dragonfly",
            target_os = "fuchsia",
            target_os = "illumos",
            target_os = "netbsd",
            target_os = "openbsd",
            target_os = "redox",
            target_os = "solaris",
            target_os = "haiku",
            target_os = "hurd",
            target_os = "espidf",
            target_os = "vita",
        ))))
    )]
    /// Set the value of the `IPV6_RECVHOPLIMIT` option for this [`Socket`].
    ///
    /// The received hop limit is returned as ancillary data by `recvmsg()`
    /// only if the application has enabled the `IPV6_RECVHOPLIMIT` [`Socket`] option.
    pub recv_hoplimit_v6: Option<bool>,

    /// Set parameters configuring TCP keepalive probes for this [`Socket`].
    ///
    /// The supported parameters depend on the operating system, and are
    /// configured using the [`TcpKeepAlive`] struct. At a minimum, all systems
    /// support configuring the [keepalive time]: the time after which the OS
    /// will start sending keepalive messages on an idle connection.
    ///
    /// [keepalive time]: TcpKeepAlive::time
    ///
    /// # Notes
    ///
    /// * This will enable `SO_KEEPALIVE` on this [`Socket`], if it is not already
    ///   enabled.
    /// * On some platforms, such as Windows, any keepalive parameters *not*
    ///   configured by the `TcpKeepalive` struct passed to this function may be
    ///   overwritten with their default values. Therefore, this function should
    ///   either only be called once per [`Socket`], or the same parameters should
    ///   be passed every time it is called.
    pub tcp_keep_alive: Option<TcpKeepAlive>,

    /// Set the value of the `TCP_NODELAY` option on this [`Socket`].
    ///
    /// If set, this option disables the Nagle algorithm.
    /// This means that segments are always sent as soon as possible,
    /// even if there is only a small amount of data. When not set,
    /// data is buffered until there is a sufficient amount to send out,
    /// thereby avoiding the frequent sending of small packets.
    pub tcp_no_delay: Option<bool>,

    #[cfg(all(target_family = "unix", not(target_os = "redox")))]
    #[cfg_attr(
        docsrs,
        doc(cfg(all(target_family = "unix", not(target_os = "redox"))))
    )]
    /// Sets the value of the `TCP_MAXSEG` option on this [`Socket`].
    ///
    /// The `TCP_MAXSEG` option denotes the TCP Maximum Segment Size
    /// and is only available on TCP [`Socket`]s.
    pub tcp_max_segments: Option<u32>,

    #[cfg(any(target_os = "freebsd", target_os = "linux"))]
    #[cfg_attr(docsrs, doc(cfg(any(target_os = "freebsd", target_os = "linux"))))]
    /// Set the value of the `TCP_CONGESTION` option for this [`Socket`].
    ///
    /// Specifies the TCP congestion control algorithm to use for this socket.
    ///
    /// The value must be a valid TCP congestion control algorithm name of the
    /// platform. For example, Linux may supports "reno", "cubic".
    pub tcp_congestion: Option<String>,

    #[cfg(any(target_os = "android", target_os = "fuchsia", target_os = "linux"))]
    #[cfg_attr(
        docsrs,
        doc(cfg(any(target_os = "android", target_os = "fuchsia", target_os = "linux")))
    )]
    /// Sets the value for the `SO_MARK` option on this [`Socket`].
    ///
    /// This is a socket-wide default exposed at compile time where the OS supports it.
    /// For UDP marks selected or reported per datagram at runtime, see
    /// [`UdpSocketConfig::with_send_mark`](https://docs.rs/rama-udp/latest/rama_udp/struct.UdpSocketConfig.html#method.with_send_mark),
    /// [`SendDatagram::with_mark`](https://docs.rs/rama-udp/latest/rama_udp/struct.SendDatagram.html#method.with_mark), and
    /// [`DatagramMetadata::mark`](https://docs.rs/rama-udp/latest/rama_udp/struct.DatagramMetadata.html#structfield.mark).
    /// Changing the mark can be used for mark-based routing without netfilter or for packet filtering.
    ///
    /// On Linux this requires `CAP_NET_ADMIN` or, since Linux 5.17, `CAP_NET_RAW`.
    pub mark: Option<u32>,

    #[cfg(any(target_os = "android", target_os = "fuchsia", target_os = "linux"))]
    #[cfg_attr(
        docsrs,
        doc(cfg(any(target_os = "android", target_os = "fuchsia", target_os = "linux")))
    )]
    /// Set the value of the `TCP_CORK` option on this [`Socket`].
    ///
    /// If set, don't send out partial frames. All queued partial frames are
    /// sent when the option is cleared again. There is a 200 millisecond ceiling on
    /// the time for which output is corked by `TCP_CORK`. If this ceiling is reached,
    /// then queued data is automatically transmitted.
    pub tcp_cork: Option<bool>,

    #[cfg(any(target_os = "android", target_os = "fuchsia", target_os = "linux"))]
    #[cfg_attr(
        docsrs,
        doc(cfg(any(target_os = "android", target_os = "fuchsia", target_os = "linux")))
    )]
    /// Set the value of the `TCP_QUICKACK` option on this [`Socket`].
    ///
    /// If set, acks are sent immediately, rather than delayed if needed in accordance to normal
    /// TCP operation. This flag is not permanent, it only enables a switch to or from quickack mode.
    /// Subsequent operation of the TCP protocol will once again enter/leave quickack mode depending on
    /// internal protocol processing and factors such as delayed ack timeouts occurring and data transfer.
    pub tcp_quick_ack: Option<bool>,

    #[cfg(target_os = "linux")]
    #[cfg_attr(docsrs, doc(cfg(target_os = "linux")))]
    /// Save the incoming SYN headers on each accepted TCP connection.
    /// Read them once with [super::tcp::take_tcp_saved_syn].
    pub tcp_save_syn: Option<bool>,

    #[cfg(any(target_os = "android", target_os = "fuchsia", target_os = "linux"))]
    #[cfg_attr(
        docsrs,
        doc(cfg(any(target_os = "android", target_os = "fuchsia", target_os = "linux")))
    )]
    /// Set the value of the `TCP_THIN_LINEAR_TIMEOUTS` option on this [`Socket`].
    ///
    /// If set, the kernel will dynamically detect a thin-stream connection
    /// if there are less than four packets in flight.
    /// With less than four packets in flight the normal TCP fast retransmission will not be effective.
    /// The kernel will modify the retransmission to avoid the very high latencies that thin stream
    /// suffer because of exponential backoff.
    pub tcp_thin_linear_timeouts: Option<bool>,

    #[cfg(any(target_os = "android", target_os = "fuchsia", target_os = "linux"))]
    #[cfg_attr(
        docsrs,
        doc(cfg(any(target_os = "android", target_os = "fuchsia", target_os = "linux")))
    )]
    /// Set the value of the `TCP_USER_TIMEOUT` option on this [`Socket`].
    ///
    /// If set, this specifies the maximum amount of time that transmitted data may remain
    /// unacknowledged or buffered data may remain untransmitted before TCP will forcibly close the
    /// corresponding connection.
    ///
    /// Setting `timeout` to `None` or a zero duration causes the system default timeouts to
    /// be used. If `timeout` in milliseconds is larger than `c_uint::MAX`, the timeout is clamped
    /// to `c_uint::MAX`. For example, when `c_uint` is a 32-bit value, this limits the timeout to
    /// approximately 49.71 days.
    pub tcp_user_timeout: Option<Duration>,

    #[cfg(any(target_os = "android", target_os = "linux", target_vendor = "apple"))]
    #[cfg_attr(
        docsrs,
        doc(cfg(any(target_os = "android", target_os = "linux", target_vendor = "apple")))
    )]
    /// Set the value of the `TCP_NOTSENT_LOWAT` option on this [`Socket`].
    ///
    /// See [`super::tcp::set_tcp_notsent_lowat`].
    pub tcp_notsent_lowat: Option<u32>,

    #[cfg(any(target_os = "android", target_os = "fuchsia", target_os = "linux"))]
    #[cfg_attr(
        docsrs,
        doc(cfg(any(target_os = "android", target_os = "fuchsia", target_os = "linux")))
    )]
    /// Set value for the `IP_FREEBIND` option on this [`Socket`].
    ///
    /// If enabled, this boolean option allows binding to an IP address that is
    /// nonlocal or does not (yet) exist.  This permits listening on a [`Socket`],
    /// without requiring the underlying network interface or the specified
    /// dynamic IP address to be up at the time that the application is trying
    /// to bind to it.
    pub freebind: Option<bool>,

    #[cfg(any(target_os = "android", target_os = "linux"))]
    #[cfg_attr(docsrs, doc(cfg(any(target_os = "android", target_os = "linux"))))]
    /// Set value for the `IPV6_FREEBIND` option on this [`Socket`].
    ///
    /// This is an IPv6 counterpart of `IP_FREEBIND` [`Socket`] option on
    /// Android/Linux. For more information about this option, see
    /// [`set_freebind`]. It is skipped for an IPv4 socket.
    ///
    /// [`set_freebind`]: SocketOptions::freebind
    pub freebind_ipv6: Option<bool>,

    #[cfg(target_os = "linux")]
    #[cfg_attr(docsrs, doc(cfg(target_os = "linux")))]
    /// Set value for the `SO_INCOMING_CPU` option on this [`Socket`].
    ///
    /// Sets the CPU affinity of the [`Socket`].
    pub cpu_affinity: Option<usize>,

    #[cfg(all(
        target_family = "unix",
        not(any(target_os = "solaris", target_os = "illumos"))
    ))]
    #[cfg_attr(
        docsrs,
        doc(cfg(all(
            target_family = "unix",
            not(any(target_os = "solaris", target_os = "illumos"))
        )))
    )]
    /// Set value for the `SO_REUSEPORT` option on this [`Socket`].
    ///
    /// This indicates that further calls to `bind` may allow reuse of local
    /// addresses. For IPv4 [`Socket`]s this means that a [`Socket`] may bind even when
    /// there's a [`Socket`] already listening on this port.
    pub reuse_port: Option<bool>,

    #[cfg(target_os = "linux")]
    #[cfg_attr(docsrs, doc(cfg(target_os = "linux")))]
    /// Set value for the `DCCP_SOCKOPT_SERVICE` option on this [`Socket`].
    ///
    /// Sets the DCCP service. The specification mandates use of service codes.
    /// If this [`Socket`] option is not set, the [`Socket`] will fall back to 0 (which
    /// means that no meaningful service code is present). On active [`Socket`]s
    /// this is set before [`connect`]. On passive [`Socket`]s up to 32 service
    /// codes can be set before calling [`bind`]
    ///
    /// [`connect`]: Socket::connect
    /// [`bind`]: Socket::bind
    pub dccp_service: Option<u32>,

    #[cfg(target_os = "linux")]
    #[cfg_attr(docsrs, doc(cfg(target_os = "linux")))]
    /// Set value for the `DCCP_SOCKOPT_CCID` option on this [`Socket`].
    ///
    /// This option sets both the TX and RX CCIDs at the same time.
    pub dccp_ccid: Option<u8>,

    #[cfg(target_os = "linux")]
    #[cfg_attr(docsrs, doc(cfg(target_os = "linux")))]
    /// Set value for the `DCCP_SOCKOPT_SERVER_TIMEWAIT` option on this [`Socket`].
    ///
    /// Enables a listening [`Socket`] to hold timewait state when closing the
    /// connection. This option must be set after `accept` returns.
    pub dccp_server_timewait: Option<bool>,

    #[cfg(target_os = "linux")]
    #[cfg_attr(docsrs, doc(cfg(target_os = "linux")))]
    /// Set value for the `DCCP_SOCKOPT_SEND_CSCOV` option on this [`Socket`].
    ///
    /// Both this option and `DCCP_SOCKOPT_RECV_CSCOV` are used for setting the
    /// partial checksum coverage. The default is that checksums always cover
    /// the entire packet and that only fully covered application data is
    /// accepted by the receiver. Hence, when using this feature on the sender,
    /// it must be enabled at the receiver too, with suitable choice of CsCov.
    pub dccp_send_cscov: Option<u32>,

    #[cfg(target_os = "linux")]
    #[cfg_attr(docsrs, doc(cfg(target_os = "linux")))]
    /// Set the value of the `DCCP_SOCKOPT_RECV_CSCOV` option on this [`Socket`].
    ///
    /// This option is only useful when combined with [`dccp_send_cscov`].
    ///
    /// [`dccp_send_cscov`]: Socket::dccp_send_cscov
    pub dccp_recv_cscov: Option<u32>,

    #[cfg(target_os = "linux")]
    #[cfg_attr(docsrs, doc(cfg(target_os = "linux")))]
    /// Set value for the `DCCP_SOCKOPT_QPOLICY_TXQLEN` option on this [`Socket`].
    ///
    /// This option sets the maximum length of the output queue. A zero value is
    /// interpreted as unbounded queue length.
    pub dccp_qpolicy_txqlen: Option<u32>,
}

impl SocketOptions {
    /// Supply a missing zone from this socket's configured local interface.
    pub fn resolve_interface_zone(&self, address: SocketAddress) -> io::Result<SocketAddress> {
        if !address.needs_interface_zone() {
            return Ok(address);
        }
        let index = self.address.map_or(0, |local| local.scope_id());
        if index != 0 {
            return require_interface_zone(address, index);
        }
        #[cfg(any(
            target_vendor = "apple",
            target_os = "android",
            target_os = "illumos",
            target_os = "linux",
            target_os = "solaris",
            target_os = "windows",
        ))]
        let index = self.interface_index.map_or(index, NonZeroU32::get);
        #[cfg(any(target_os = "linux", target_os = "android", target_os = "fuchsia"))]
        let index = match &self.device {
            Some(device) if index == 0 => device_index(device)?,
            _ => index,
        };
        let index = if index == 0 && address.ip_addr().is_multicast() {
            self.multicast_interface_v6.unwrap_or_default()
        } else {
            index
        };
        require_interface_zone(address, index)
    }

    /// Supply a missing destination zone from the bound socket.
    #[cfg(any(unix, windows))]
    pub fn resolve_bound_socket_zone(
        socket: &impl AsSocketRef,
        address: SocketAddress,
    ) -> io::Result<SocketAddress> {
        if !address.needs_interface_zone() {
            return Ok(address);
        }
        let index = Self::bound_ipv6_interface(socket)?;
        let index = if index == 0 && address.ip_addr().is_multicast() {
            socket.as_socket_ref().multicast_if_v6()?
        } else {
            index
        };
        require_interface_zone(address, index)
    }

    /// Return the IPv6 interface reported by a bound socket, or zero when unset.
    #[cfg(any(unix, windows))]
    pub fn bound_ipv6_interface(socket: &impl AsSocketRef) -> io::Result<u32> {
        let socket = socket.as_socket_ref();
        let index = socket
            .local_addr()
            .ok()
            .and_then(|address| address.as_socket_ipv6())
            .map_or(0, |address| address.scope_id());
        if index != 0 {
            return Ok(index);
        }
        #[cfg(any(target_vendor = "apple", target_os = "illumos", target_os = "solaris"))]
        let index = socket.device_index_v6()?.map_or(0, NonZeroU32::get);
        // Kernels without the index option still report a device bound by name.
        #[cfg(any(target_os = "android", target_os = "linux"))]
        let index = match socket.device_index_v6() {
            Ok(index) => index.map_or(0, NonZeroU32::get),
            Err(error) if error.raw_os_error() == Some(libc::ENOPROTOOPT) => 0,
            Err(error) => return Err(error),
        };
        #[cfg(any(target_os = "android", target_os = "linux"))]
        if index != 0 {
            return Ok(index);
        }
        #[cfg(any(target_os = "android", target_os = "fuchsia", target_os = "linux"))]
        let index = match socket.device()? {
            Some(name) => {
                let name = super::DeviceName::try_from(name)
                    .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error))?;
                device_index(&name)?
            }
            None => 0,
        };
        #[cfg(windows)]
        let index = interface::bound_ipv6_interface(&socket)?;
        Ok(index)
    }

    /// Build a socket for a peer and return the effective peer address.
    pub fn try_build_socket_for_peer(
        &self,
        peer: SocketAddress,
    ) -> io::Result<(Socket, SocketAddress)> {
        let socket = self.try_build_socket(peer.into())?;
        #[cfg(any(unix, windows))]
        let peer = Self::resolve_bound_socket_zone(&socket, peer)?;
        #[cfg(not(any(unix, windows)))]
        let peer = self.resolve_interface_zone(peer)?;
        Ok((socket, peer))
    }

    /// Create, configure and optionally bind a socket on the calling thread.
    ///
    /// If restoring a Windows network compartment fails, the build returns an error.
    /// Later calls on that thread retry the restore before building a socket.
    /// Until then, direct std, Tokio or Winsock opens on that thread can still
    /// land in the foreign compartment.
    #[inline]
    pub fn try_build_socket(&self, domain: Domain) -> io::Result<Socket> {
        let local = self
            .address
            .map(|address| self.resolve_interface_zone(address))
            .transpose()?;
        self.build_socket(domain, local)
    }

    fn build_socket(&self, domain: Domain, local: Option<SocketAddress>) -> io::Result<Socket> {
        let socket_domain = domain.into();
        let socket_type = self.r#type.into();
        let protocol = self.protocol.map(Into::into);
        let open = || Socket::new(socket_domain, socket_type, protocol);
        #[cfg(target_os = "windows")]
        let (socket, unicast_interface) = compartment::create(
            self.compartment,
            domain,
            || interface::UnicastInterface::for_options(self, domain),
            open,
        )?;
        #[cfg(not(target_os = "windows"))]
        let socket = open()?;
        self.configure_socket(
            socket,
            domain,
            local,
            #[cfg(target_os = "windows")]
            unicast_interface,
        )
    }

    fn configure_socket(
        &self,
        socket: Socket,
        domain: Domain,
        local: Option<SocketAddress>,
        #[cfg(target_os = "windows")] unicast_interface: Option<interface::UnicastInterface>,
    ) -> io::Result<Socket> {
        if let Some(broadcast) = self.broadcast {
            socket.set_broadcast(broadcast)?;
        }
        if let Some(keep_alive) = self.keep_alive {
            socket.set_keepalive(keep_alive)?;
        }
        if let Some(linger) = self.linger {
            socket.set_linger(Some(linger))?;
        }
        #[cfg(not(target_os = "redox"))]
        if let Some(oob) = self.out_of_band_inline {
            socket.set_out_of_band_inline(oob)?;
        }
        #[cfg(all(target_family = "unix", target_os = "linux"))]
        if let Some(passcred) = self.passcred {
            socket.set_passcred(passcred)?;
        }
        if let Some(n) = self.recv_buffer_size {
            socket.set_recv_buffer_size(n)?;
        }
        if let Some(duration) = self.read_timeout {
            socket.set_read_timeout(Some(duration))?;
        }
        if let Some(reuse) = self.reuse_address {
            socket.set_reuse_address(reuse)?;
        }
        #[cfg(target_os = "windows")]
        if let Some(exclusive) = self.exclusive_address_use {
            set_exclusive_address_use(&socket, exclusive)?;
        }
        if let Some(n) = self.send_buffer_size {
            socket.set_send_buffer_size(n)?;
        }
        if let Some(duration) = self.write_timeout {
            socket.set_write_timeout(Some(duration))?;
        }
        #[cfg(not(any(target_os = "redox", target_os = "espidf")))]
        if let Some(header_included) = self.header_included {
            socket.set_header_included_v4(header_included)?;
        }
        #[cfg(not(any(
            target_os = "redox",
            target_os = "espidf",
            target_os = "openbsd",
            target_os = "freebsd",
            target_os = "dragonfly",
            target_os = "netbsd"
        )))]
        if domain == Domain::IPv6
            && let Some(header_included) = self.header_included_v6
        {
            socket.set_header_included_v6(header_included)?;
        }
        #[cfg(target_os = "linux")]
        if let Some(transparent) = self.ip_transparent {
            socket.set_ip_transparent_v4(transparent)?;
        }
        // An IPv6-level option is refused by an IPv4 socket; skipping it lets one config bind both.
        #[cfg(target_os = "linux")]
        if domain == Domain::IPv6
            && let Some(transparent) = self.ip_transparent_v6
        {
            socket.set_ip_transparent_v6(transparent)?;
        }
        if let Some(ttl) = self.ttl {
            socket.set_ttl_v4(ttl)?;
        }
        #[cfg(not(any(
            target_os = "fuchsia",
            target_os = "redox",
            target_os = "solaris",
            target_os = "illumos",
            target_os = "haiku",
        )))]
        if let Some(tos) = self.tos {
            socket.set_tos_v4(tos)?;
        }
        #[cfg(not(any(
            target_os = "aix",
            target_os = "dragonfly",
            target_os = "fuchsia",
            target_os = "hurd",
            target_os = "illumos",
            target_os = "netbsd",
            target_os = "openbsd",
            target_os = "redox",
            target_os = "solaris",
            target_os = "haiku",
            target_os = "nto",
            target_os = "espidf",
            target_os = "vita",
        )))]
        if let Some(recv_tos) = self.recv_tos {
            socket.set_recv_tos_v4(recv_tos)?;
        }
        if let Some(loop_v4) = self.multicast_loop_v4 {
            socket.set_multicast_loop_v4(loop_v4)?;
        }
        if domain == Domain::IPv6
            && let Some(loop_v6) = self.multicast_loop_v6
        {
            socket.set_multicast_loop_v6(loop_v6)?;
        }
        if let Some(ttl) = self.multicast_ttl_v4 {
            socket.set_multicast_ttl_v4(ttl)?;
        }
        if domain == Domain::IPv6
            && let Some(hops) = self.multicast_hops_v6
        {
            socket.set_multicast_hops_v6(hops)?;
        }
        #[cfg(target_os = "linux")]
        if let Some(all) = self.multicast_all_v4 {
            socket.set_multicast_all_v4(all)?;
        }
        #[cfg(target_os = "linux")]
        if domain == Domain::IPv6
            && let Some(all) = self.multicast_all_v6
        {
            socket.set_multicast_all_v6(all)?;
        }
        if let Some(interface) = self.multicast_interface_v4.as_ref() {
            socket.set_multicast_if_v4(interface)?;
        }
        if domain == Domain::IPv6
            && let Some(interface) = self.multicast_interface_v6
        {
            socket.set_multicast_if_v6(interface)?;
        }
        if domain == Domain::IPv6
            && let Some(hops) = self.unicast_hops_v6
        {
            socket.set_unicast_hops_v6(hops)?;
        }
        if domain == Domain::IPv6
            && let Some(only_v6) = self.only_v6
        {
            set_only_v6(&socket, only_v6)?;
        } else if domain == Domain::IPv6
            && let Some(only_v6) = self.only_v6_best_effort
            && let Err(error) = set_only_v6(&socket, only_v6)
        {
            tracing::debug!(
                %error,
                only_v6,
                "the platform refused the requested IPV6_V6ONLY value; keeping the socket as it is"
            );
        }

        #[cfg(not(any(
            target_os = "windows",
            target_os = "dragonfly",
            target_os = "fuchsia",
            target_os = "illumos",
            target_os = "netbsd",
            target_os = "openbsd",
            target_os = "redox",
            target_os = "solaris",
            target_os = "haiku",
            target_os = "hurd",
            target_os = "espidf",
            target_os = "vita",
        )))]
        if domain == Domain::IPv6
            && let Some(recv) = self.recv_hoplimit_v6
        {
            socket.set_recv_hoplimit_v6(recv)?;
        }

        #[cfg(not(any(
            target_os = "windows",
            target_os = "dragonfly",
            target_os = "fuchsia",
            target_os = "illumos",
            target_os = "netbsd",
            target_os = "openbsd",
            target_os = "redox",
            target_os = "solaris",
            target_os = "haiku",
            target_os = "hurd",
            target_os = "espidf",
            target_os = "vita",
        )))]
        if domain == Domain::IPv6
            && let Some(recv) = self.recv_tclass_v6
        {
            socket.set_recv_tclass_v6(recv)?;
        }

        #[cfg(any(
            target_os = "android",
            target_os = "dragonfly",
            target_os = "freebsd",
            target_os = "fuchsia",
            target_os = "linux",
            target_os = "macos",
            target_os = "netbsd",
            target_os = "openbsd"
        ))]
        if domain == Domain::IPv6
            && let Some(tclass_v6) = self.tclass_v6
        {
            socket.set_tclass_v6(tclass_v6)?;
        }

        if let Some(keep_alive) = self.tcp_keep_alive.clone() {
            socket.set_tcp_keepalive(&keep_alive.into_socket_keep_alive())?;
        }
        if let Some(no_delay) = self.tcp_no_delay {
            socket.set_tcp_nodelay(no_delay)?;
        }

        #[cfg(all(target_family = "unix", not(target_os = "redox")))]
        if let Some(mss) = self.tcp_max_segments {
            socket.set_tcp_mss(mss)?;
        }

        #[cfg(any(target_os = "freebsd", target_os = "linux"))]
        if let Some(algo) = self.tcp_congestion.as_ref() {
            socket.set_tcp_congestion(algo.as_bytes())?;
        }

        #[cfg(any(target_os = "android", target_os = "fuchsia", target_os = "linux"))]
        {
            if let Some(mark) = self.mark {
                socket.set_mark(mark)?;
            }
            if let Some(cork) = self.tcp_cork {
                socket.set_tcp_cork(cork)?;
            }
            #[cfg(target_os = "linux")]
            if let Some(enabled) = self.tcp_save_syn {
                super::tcp::set_tcp_save_syn(&socket, enabled)?;
            }
            if let Some(quickack) = self.tcp_quick_ack {
                socket.set_tcp_quickack(quickack)?;
            }
            if let Some(timeouts) = self.tcp_thin_linear_timeouts {
                socket.set_tcp_thin_linear_timeouts(timeouts)?;
            }
            if let Some(tcp_user_timeout) = self.tcp_user_timeout {
                socket.set_tcp_user_timeout(Some(tcp_user_timeout))?;
            }
            if let Some(freebind) = self.freebind {
                socket.set_freebind_v4(freebind)?;
            }
            #[cfg(any(target_os = "android", target_os = "linux"))]
            if domain == Domain::IPv6
                && let Some(freebind_ipv6) = self.freebind_ipv6
            {
                socket.set_freebind_v6(freebind_ipv6)?;
            }
        }

        #[cfg(any(target_os = "android", target_os = "linux", target_vendor = "apple"))]
        if let Some(lowat) = self.tcp_notsent_lowat {
            super::tcp::set_tcp_notsent_lowat(&socket, lowat)?;
        }

        #[cfg(target_os = "linux")]
        if let Some(cpu) = self.cpu_affinity {
            socket.set_cpu_affinity(cpu)?;
        }

        #[cfg(all(
            target_family = "unix",
            not(any(target_os = "solaris", target_os = "illumos"))
        ))]
        if let Some(reuse) = self.reuse_port {
            socket.set_reuse_port(reuse)?;
        }

        #[cfg(target_os = "linux")]
        {
            if let Some(service) = self.dccp_service {
                socket.set_dccp_service(service)?;
            }
            if let Some(ccid) = self.dccp_ccid {
                socket.set_dccp_ccid(ccid)?;
            }
            if let Some(timewait) = self.dccp_server_timewait {
                socket.set_dccp_server_timewait(timewait)?;
            }
            if let Some(send_cscov) = self.dccp_send_cscov {
                socket.set_dccp_send_cscov(send_cscov)?;
            }
            if let Some(recv_cscov) = self.dccp_recv_cscov {
                socket.set_dccp_recv_cscov(recv_cscov)?;
            }
            if let Some(txqlen) = self.dccp_qpolicy_txqlen {
                socket.set_dccp_qpolicy_txqlen(txqlen)?;
            }
        }

        // Applied before the address bind so an interface-scoped address resolves on it.
        #[cfg(any(
            target_os = "ios",
            target_os = "visionos",
            target_os = "macos",
            target_os = "tvos",
            target_os = "watchos",
            target_os = "illumos",
            target_os = "solaris",
            target_os = "linux",
            target_os = "android",
        ))]
        if let Some(index) = self.interface_index {
            bind_interface_index(&socket, domain, index)?;
        }
        #[cfg(target_os = "windows")]
        if let Some(interface) = unicast_interface {
            interface.apply(&socket)?;
        }

        if let Some(addr) = local {
            socket.bind(&addr.into())?;
        }

        #[cfg(any(target_os = "android", target_os = "fuchsia", target_os = "linux"))]
        if let Some(ref device) = self.device {
            socket.bind_device(Some(device.as_bytes()))?;
        }

        Ok(socket)
    }
}

fn require_interface_zone(address: SocketAddress, index: u32) -> io::Result<SocketAddress> {
    if index == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            BoxError::from_static_str("scoped IPv6 socket requires an interface zone")
                .context_field("address", address),
        ));
    }
    Ok(address.with_interface_zone(index))
}

#[cfg(any(target_os = "linux", target_os = "android", target_os = "fuchsia"))]
fn device_index(device: &super::DeviceName) -> io::Result<u32> {
    super::interface_index_by_name(device.as_str()).map(core::num::NonZeroU32::get)
}

#[cfg(any(
    target_os = "ios",
    target_os = "visionos",
    target_os = "macos",
    target_os = "tvos",
    target_os = "watchos",
    target_os = "illumos",
    target_os = "solaris",
    target_os = "linux",
    target_os = "android",
))]
fn bind_interface_index(socket: &Socket, domain: Domain, index: NonZeroU32) -> io::Result<()> {
    match domain {
        Domain::IPv4 => socket.bind_device_by_index_v4(Some(index)),
        Domain::IPv6 => socket.bind_device_by_index_v6(Some(index)),
        Domain::Unix => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "interface index binding requires an IP socket",
        )),
    }
}

/// Request `IPV6_V6ONLY`. A test may make this refuse, so the suppression of a platform's refusal
/// can be exercised where no platform refuses it.
fn set_only_v6(socket: &Socket, only_v6: bool) -> io::Result<()> {
    #[cfg(test)]
    if tests::refusing_only_v6() {
        return Err(io::Error::from(io::ErrorKind::InvalidInput));
    }
    socket.set_only_v6(only_v6)
}

#[cfg(target_os = "windows")]
fn set_exclusive_address_use(socket: &Socket, exclusive: bool) -> io::Result<()> {
    let value = i32::from(exclusive);
    // SAFETY: per the setsockopt docs the call only reads `optlen` bytes at
    // `optval`; `value` is a live, initialized i32 (the BOOL that
    // `SO_EXCLUSIVEADDRUSE` takes) and `optlen` is its size. `socket` is
    // borrowed, so its handle stays open for the call.
    let result = unsafe {
        setsockopt(
            socket.as_raw_socket() as SOCKET,
            SOL_SOCKET,
            SO_EXCLUSIVEADDRUSE,
            (&raw const value).cast(),
            size_of::<i32>() as i32,
        )
    };
    if result == SOCKET_ERROR {
        // SAFETY: this takes no arguments and reads the preceding Winsock error on this thread.
        Err(io::Error::from_raw_os_error(unsafe { WSAGetLastError() }))
    } else {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use core::cell::Cell;
    use std::net::{Ipv4Addr, Ipv6Addr};

    use super::*;

    /// Windows lets a wildcard bind share a port another socket holds on a more specific
    /// address, unless the binding socket asks for the port exclusively.
    #[cfg(target_os = "windows")]
    #[test]
    fn an_exclusive_wildcard_bind_refuses_a_port_held_on_a_specific_address() {
        let held = std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let port = held.local_addr().unwrap().port();
        let wildcard = |exclusive_address_use| SocketOptions {
            address: Some(SocketAddress::new(Ipv4Addr::UNSPECIFIED.into(), port)),
            exclusive_address_use,
            ..SocketOptions::default_udp()
        };
        wildcard(Some(true))
            .try_build_socket(Domain::IPv4)
            .unwrap_err();
        wildcard(None).try_build_socket(Domain::IPv4).unwrap();
    }

    #[test]
    fn peer_zone_cannot_qualify_the_local_bind() {
        let options = SocketOptions {
            address: Some("[fe80::2]:0".parse().unwrap()),
            ..SocketOptions::default_tcp()
        };
        let peer = "[fe80::1%3]:443".parse().unwrap();
        assert_eq!(
            options.try_build_socket_for_peer(peer).unwrap_err().kind(),
            io::ErrorKind::InvalidInput,
        );
    }

    std::thread_local! {
        // Socket construction is synchronous; refusal must not affect concurrent tests.
        static REFUSE_ONLY_V6: Cell<bool> = const { Cell::new(false) };
    }

    pub(super) fn refusing_only_v6() -> bool {
        REFUSE_ONLY_V6.get()
    }

    fn udp_options(address: SocketAddr) -> SocketOptions {
        let mut options = SocketOptions::default_udp();
        options.address = Some(address.into());
        options
    }

    fn v6() -> SocketAddr {
        SocketAddr::new(Ipv6Addr::LOCALHOST.into(), 0)
    }

    fn v4() -> SocketAddr {
        SocketAddr::new(Ipv4Addr::LOCALHOST.into(), 0)
    }

    /// The requested value is the one applied, whether it is asked for strictly or as best effort.
    #[test]
    fn the_requested_only_v6_value_is_applied() {
        // A specific IPv6 bind can force IPV6_V6ONLY on Linux. Test the option on a wildcard.
        for requested in [true, false] {
            let mut options = udp_options(SocketAddr::new(Ipv6Addr::UNSPECIFIED.into(), 0));
            options.only_v6 = Some(requested);
            let socket = options.try_build_socket(Domain::IPv6).unwrap();
            assert_eq!(socket.only_v6().unwrap(), requested, "strict {requested}");

            let mut options = udp_options(SocketAddr::new(Ipv6Addr::UNSPECIFIED.into(), 0));
            options.only_v6_best_effort = Some(requested);
            let socket = options.try_build_socket(Domain::IPv6).unwrap();
            assert_eq!(
                socket.only_v6().unwrap(),
                requested,
                "best effort {requested}"
            );
        }
    }

    /// The strict field wins when both are set, and its value is the one on the socket.
    #[test]
    fn a_strict_only_v6_takes_precedence_over_the_best_effort_one() {
        let mut options = udp_options(v6());
        options.only_v6 = Some(true);
        options.only_v6_best_effort = Some(false);
        let socket = options.try_build_socket(Domain::IPv6).unwrap();
        assert!(socket.only_v6().unwrap());
    }

    /// Best-effort requests preserve the socket on refusal; strict requests return the error.
    #[test]
    fn a_refused_best_effort_only_v6_keeps_the_socket_and_a_strict_one_does_not() {
        REFUSE_ONLY_V6.set(true);
        let mut options = udp_options(v6());
        options.only_v6_best_effort = Some(false);
        let best_effort = options.try_build_socket(Domain::IPv6);
        options.only_v6 = Some(false);
        let strict = options.try_build_socket(Domain::IPv6);
        REFUSE_ONLY_V6.set(false);

        let socket = best_effort.expect("the refusal does not fail socket creation");
        let address = socket.local_addr().unwrap().as_socket().unwrap();
        assert_eq!(address.ip(), v6().ip(), "the requested address is bound");
        assert_ne!(address.port(), 0, "the socket has an assigned port");
        assert_eq!(
            strict.expect_err("a refused strict request fails").kind(),
            io::ErrorKind::InvalidInput,
            "the strict request preserves the option error"
        );
        assert!(
            options.try_build_socket(Domain::IPv6).is_ok(),
            "a supported strict request succeeds"
        );
    }

    /// The best-effort request is for an IPv6 socket only: on an IPv4 one it is not attempted, so
    /// it cannot fail there.
    #[test]
    fn the_best_effort_request_is_skipped_for_an_ipv4_socket() {
        REFUSE_ONLY_V6.set(true);
        let mut options = udp_options(v4());
        options.only_v6_best_effort = Some(true);
        let built = options.try_build_socket(Domain::IPv4);
        REFUSE_ONLY_V6.set(false);
        assert!(
            built.is_ok(),
            "the option is never asked for, so the seam cannot refuse it"
        );
    }

    /// A strict request is IPv6-level too: an IPv4 socket never asks for it.
    #[test]
    fn the_strict_only_v6_request_is_skipped_for_an_ipv4_socket() {
        REFUSE_ONLY_V6.set(true);
        let mut options = udp_options(v4());
        options.only_v6 = Some(true);
        let built = options.try_build_socket(Domain::IPv4);
        REFUSE_ONLY_V6.set(false);
        assert!(built.is_ok(), "the option is never asked for on IPv4");
    }

    #[cfg(any(
        target_os = "ios",
        target_os = "visionos",
        target_os = "macos",
        target_os = "tvos",
        target_os = "watchos",
        target_os = "illumos",
        target_os = "solaris",
        target_os = "linux",
        target_os = "android",
    ))]
    mod interface_index {
        use std::net::{TcpListener, UdpSocket};

        use super::*;
        use crate::socket::{InterfaceFlags, interfaces};

        fn loopback_interface_index() -> NonZeroU32 {
            interfaces()
                .unwrap()
                .into_iter()
                .find(|iface| iface.flags().contains(InterfaceFlags::LOOPBACK))
                .and_then(|iface| iface.index())
                .and_then(NonZeroU32::new)
                .expect("the host has a loopback interface with an index")
        }

        /// A UDP socket bound to the loopback interface reports the binding and exchanges locally.
        #[test]
        fn binds_a_udp_socket_to_the_interface() {
            let index = loopback_interface_index();
            let mut options = udp_options(v4());
            options.interface_index = Some(index);
            let socket = options.try_build_socket(Domain::IPv4).unwrap();
            assert_eq!(socket.device_index_v4().unwrap(), Some(index));

            let peer = UdpSocket::bind(v4()).unwrap();
            let socket: UdpSocket = socket.into();
            socket.send_to(b"ping", peer.local_addr().unwrap()).unwrap();
            let mut buf = [0u8; 4];
            let (n, from) = peer.recv_from(&mut buf).unwrap();
            assert_eq!(&buf[..n], b"ping");
            assert_eq!(from, socket.local_addr().unwrap());

            let mut options = udp_options(v6());
            options.interface_index = Some(index);
            let socket = options.try_build_socket(Domain::IPv6).unwrap();
            assert_eq!(socket.device_index_v6().unwrap(), Some(index));
        }

        /// A TCP socket bound to the loopback interface reports the binding and connects locally.
        #[test]
        fn binds_a_tcp_socket_to_the_interface() {
            let index = loopback_interface_index();
            let listener = TcpListener::bind(v4()).unwrap();
            let options = SocketOptions {
                interface_index: Some(index),
                ..SocketOptions::default_tcp()
            };
            let socket = options.try_build_socket(Domain::IPv4).unwrap();
            assert_eq!(socket.device_index_v4().unwrap(), Some(index));
            socket
                .connect(&listener.local_addr().unwrap().into())
                .unwrap();
            listener.accept().unwrap();
        }
    }

    /// `IPV6_HDRINCL` follows its own field, not the IPv4 `IP_HDRINCL` one.
    #[cfg(target_os = "linux")]
    #[test]
    fn header_included_v6_follows_its_own_field() {
        let built = SocketOptions {
            r#type: Type::Raw,
            protocol: Some(Protocol::UDP),
            header_included_v6: Some(true),
            ..Default::default()
        }
        .try_build_socket(Domain::IPv6);
        // Raw sockets need CAP_NET_RAW; without it there is nothing to observe.
        if let Ok(socket) = built {
            // socket2 0.6.7 sets IPV6_HDRINCL on Linux but its IPv6
            // getter reads IP_HDRINCL. Query the actual Linux option.
            let mut value: libc::c_int = 0;
            let mut len = size_of_val(&value) as libc::socklen_t;
            // SAFETY: socket owns the live descriptor. IPV6_HDRINCL returns
            // an int. Both outputs are exclusive and aligned, and len gives
            // the exact capacity. getsockopt retains neither pointer.
            let result = unsafe {
                libc::getsockopt(
                    std::os::fd::AsRawFd::as_raw_fd(&socket),
                    libc::IPPROTO_IPV6,
                    libc::IPV6_HDRINCL,
                    (&raw mut value).cast(),
                    &raw mut len,
                )
            };
            assert_eq!(result, 0, "{}", std::io::Error::last_os_error());
            assert_eq!(len as usize, size_of_val(&value));
            assert_ne!(value, 0);
        }
    }

    /// An IPv4 socket refuses IPv6-level options, so one set of options binds either family.
    #[cfg(target_os = "linux")]
    #[test]
    fn ipv6_level_options_are_skipped_for_an_ipv4_socket() {
        let mut options = udp_options(v4());
        options.freebind = Some(true);
        options.freebind_ipv6 = Some(true);
        options.try_build_socket(Domain::IPv4).unwrap();
        options.address = Some(v6().into());
        let socket = options.try_build_socket(Domain::IPv6).unwrap();
        assert!(socket.freebind_v6().unwrap());
    }
}
