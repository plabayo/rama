use crate::address::SocketAddress;
use crate::ip::{
    IpProtocol, Ipv4Packet,
    io::{
        PacketCapabilities, PacketIoError, PacketMetadata, PacketReceiver, PacketSender,
        check_receive_slots,
    },
};
use crate::socket::{
    DeviceName, SocketOptions,
    core::Socket,
    opts::{Domain, Protocol, Type},
};
use std::{
    future::Future,
    io::{self, IoSlice, IoSliceMut, Read},
    net::{IpAddr, Ipv4Addr, SocketAddr},
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    task::{Context, Poll, ready},
};
use tokio::{io::unix::AsyncFd, sync::watch};

const CAPS: PacketCapabilities = PacketCapabilities {
    rewrites_zero_ipv4_id: true,
    ..PacketCapabilities::new(u16::MAX as usize, 1, 1)
};

#[derive(Debug)]
struct Shared {
    local: Ipv4Addr,
    protocol: IpProtocol,
    closed: watch::Sender<bool>,
}

pub(super) fn selection(options: &SocketOptions) -> io::Result<(Ipv4Addr, IpProtocol)> {
    if options.r#type != Type::Raw || options.header_included != Some(true) {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "complete IPv4 packets require SOCK_RAW and IP_HDRINCL",
        ));
    }
    let protocol = match options.protocol {
        Some(Protocol::TCP) => IpProtocol::TCP,
        Some(Protocol::UDP) => IpProtocol::UDP,
        _ => {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "expected TCP or UDP",
            ));
        }
    };
    let address = options.address.ok_or(io::ErrorKind::InvalidInput)?;
    let IpAddr::V4(local) = address.ip_addr() else {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "IPv6 raw sockets omit the IP header",
        ));
    };
    if options.device.is_none()
        || address.port() != 0
        || local.is_unspecified()
        || local.is_multicast()
        || local.is_broadcast()
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "expected a device and a local unicast IPv4 address with port zero",
        ));
    }
    Ok((local, protocol))
}

/// A protocol-specific socket for observing IPv4 traffic across ports.
///
/// Kernel TCP and UDP still receive their own copies. See the
/// [raw socket guide](crate::ip::io::raw) for packet boundaries.
#[derive(Debug)]
pub struct RawIpv4Socket {
    socket: AsyncFd<Socket>,
    shared: Arc<Shared>,
    stats: RawIpv4Stats,
}

/// Independently wakeable send handle for a [RawIpv4Socket].
pub struct RawIpv4Sender {
    socket: AsyncFd<Socket>,
    shared: Arc<Shared>,
    closing: Pin<Box<dyn Future<Output = ()> + Send>>,
}

impl std::fmt::Debug for RawIpv4Sender {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RawIpv4Sender")
            .field("socket", &self.socket)
            .finish_non_exhaustive()
    }
}

/// Shared receive counters. Holding this handle keeps no descriptor open.
#[derive(Clone, Debug, Default)]
pub struct RawIpv4Stats(Arc<AtomicUsize>);

impl RawIpv4Stats {
    /// Datagram count rejected for framing, protocol or destination mismatch.
    /// Wraps at the machine word size.
    pub fn rejected(&self) -> usize {
        self.0.load(Ordering::Relaxed)
    }
}

impl RawIpv4Socket {
    /// Read rejection counts independently of the receiving task.
    pub fn receive_stats(&self) -> RawIpv4Stats {
        self.stats.clone()
    }

    /// Observe incoming TCP or UDP packets with the default socket options.
    /// See [Self::open] for privileges and interface binding semantics.
    pub fn bind(device: DeviceName, local: Ipv4Addr, protocol: Protocol) -> io::Result<Self> {
        Self::open(&SocketOptions {
            r#type: Type::Raw,
            address: Some(SocketAddress::new(local.into(), 0)),
            device: Some(device),
            protocol: Some(protocol),
            header_included: Some(true),
            ..Default::default()
        })
    }

    /// Bind to one device and a local unicast IPv4 address with port zero.
    /// Set `Type::Raw`, TCP or UDP, and `header_included: Some(true)`.
    /// The socket supports sending complete packets, so even passive callers
    /// must select this header mode. It has no effect on receive.
    /// Packets queued during binding can originate on another interface.
    /// Requires `CAP_NET_RAW` and a Tokio runtime with I/O enabled.
    pub fn open(options: &SocketOptions) -> io::Result<Self> {
        Self::open_with(options, || options.try_build_socket(Domain::IPv4))
    }

    fn open_with(
        options: &SocketOptions,
        create: impl FnOnce() -> io::Result<Socket>,
    ) -> io::Result<Self> {
        let (local, protocol) = selection(options)?;
        let socket = create()?;
        socket.set_nonblocking(true)?;
        Ok(Self {
            stats: RawIpv4Stats::default(),
            socket: register_fd(socket)?,
            shared: Arc::new(Shared {
                local,
                protocol,
                closed: watch::channel(false).0,
            }),
        })
    }
}

impl PacketReceiver for RawIpv4Socket {
    type Sender = RawIpv4Sender;

    fn capabilities(&self) -> PacketCapabilities {
        CAPS
    }

    fn create_sender(&self) -> Result<RawIpv4Sender, PacketIoError> {
        let mut rx = self.shared.closed.subscribe();
        Ok(RawIpv4Sender {
            socket: register_fd(self.socket.get_ref().try_clone()?)?,
            shared: self.shared.clone(),
            closing: Box::pin(async move {
                let _closed = rx.wait_for(|v| *v).await;
            }),
        })
    }

    fn poll_recv(
        &mut self,
        cx: &mut Context<'_>,
        buffers: &mut [IoSliceMut<'_>],
        meta: &mut [PacketMetadata],
    ) -> Poll<Result<usize, PacketIoError>> {
        check_receive_slots(buffers, meta, &CAPS)?;
        for _ in 0..32 {
            let mut guard = ready!(self.socket.poll_read_ready(cx))?;
            // Every legal IPv4 packet fits, even after reassembly.
            if let Ok(result) = guard.try_io(|fd| fd.get_ref().read(&mut buffers[0])) {
                let n = result?;
                if !Ipv4Packet::parse(&buffers[0][..n]).is_ok_and(|packet| {
                    packet.as_bytes().len() == n
                        && packet.protocol() == self.shared.protocol
                        && packet.destination() == self.shared.local
                }) {
                    self.stats.0.fetch_add(1, Ordering::Relaxed);
                    continue;
                }
                meta[0] = PacketMetadata::new(n);
                return Poll::Ready(Ok(1));
            }
        }
        cx.waker().wake_by_ref();
        Poll::Pending
    }
}

impl PacketSender for RawIpv4Sender {
    fn capabilities(&self) -> PacketCapabilities {
        CAPS
    }

    fn poll_close(&mut self, _: &mut Context<'_>) -> Poll<Result<(), PacketIoError>> {
        self.shared.closed.send_replace(true);
        Poll::Ready(Ok(()))
    }

    fn poll_send(
        &mut self,
        cx: &mut Context<'_>,
        packets: &[IoSlice<'_>],
    ) -> Poll<Result<usize, PacketIoError>> {
        if *self.shared.closed.borrow() || self.closing.as_mut().poll(cx).is_ready() {
            return Poll::Ready(Err(PacketIoError::Closed));
        }
        let Some(bytes) = packets.first() else {
            return Poll::Ready(Ok(0));
        };
        if bytes.len() > CAPS.max_packet_size {
            return Poll::Ready(Err(PacketIoError::PacketTooLarge {
                len: bytes.len(),
                max: CAPS.max_packet_size,
            }));
        }
        let ip = Ipv4Packet::parse(bytes).map_err(|_err| PacketIoError::MalformedPacket)?;
        if ip.as_bytes().len() != bytes.len()
            || ip.protocol() != self.shared.protocol
            || ip.source() != self.shared.local
        {
            return Poll::Ready(Err(PacketIoError::MalformedPacket));
        }
        // IP_HDRINCL assigns a fresh ID on *each* syscall for zero.
        if ip.fragment().is_fragmented() && ip.fragment().identification == 0 {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "raw IPv4 fragments require a shared nonzero ID",
            )
            .into()));
        }
        let dst = SocketAddr::new(ip.destination().into(), 0).into();
        loop {
            let mut guard = ready!(self.socket.poll_write_ready(cx))?;
            if let Ok(result) = guard.try_io(|fd| fd.get_ref().send_to(bytes, &dst)) {
                if result
                    .as_ref()
                    .is_err_and(|e| e.raw_os_error() == Some(libc::EMSGSIZE))
                {
                    // No route MTU is available on an unconnected raw socket.
                    // This is the upper bound proved by the failed datagram.
                    return Poll::Ready(Err(PacketIoError::PacketTooLarge {
                        len: bytes.len(),
                        max: bytes.len() - 1,
                    }));
                }
                if result? != bytes.len() {
                    return Poll::Ready(Err(io::Error::from(io::ErrorKind::WriteZero).into()));
                }
                return Poll::Ready(Ok(1));
            }
        }
    }
}

fn register_fd(socket: Socket) -> io::Result<AsyncFd<Socket>> {
    // SAFETY: AsyncFd exclusively owns the socket and no mutable or raw
    // descriptor access escapes. Each sender owns a separate duplicate.
    unsafe { AsyncFd::register(socket) }.map_err(Into::into)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ip::{
        Ipv4Header,
        io::{PacketReceiverExt, PacketSenderExt, raw::check},
    };
    use std::{future::poll_fn, net::UdpSocket, time::Duration};

    fn options() -> SocketOptions {
        SocketOptions {
            r#type: Type::Raw,
            address: Some(SocketAddress::local_ipv4(0)),
            device: Some(DeviceName::new("lo")),
            protocol: Some(Protocol::UDP),
            header_included: Some(true),
            ..Default::default()
        }
    }

    #[test]
    fn required_options() {
        let mut valid = options();
        check(&valid).unwrap();
        valid.protocol = Some(Protocol::TCP);
        check(&valid).unwrap();

        for invalid in [
            SocketOptions {
                r#type: Type::Datagram,
                ..options()
            },
            SocketOptions {
                header_included: None,
                ..options()
            },
            SocketOptions {
                header_included: Some(false),
                ..options()
            },
            SocketOptions {
                protocol: None,
                ..options()
            },
            SocketOptions {
                protocol: Some(Protocol::ICMPV4),
                ..options()
            },
            SocketOptions {
                address: Some(SocketAddress::local_ipv6(0)),
                ..options()
            },
        ] {
            assert_eq!(
                check(&invalid).unwrap_err().kind(),
                io::ErrorKind::Unsupported
            );
        }

        for invalid in [
            SocketOptions {
                address: None,
                ..options()
            },
            SocketOptions {
                device: None,
                ..options()
            },
            SocketOptions {
                address: Some(SocketAddress::local_ipv4(80)),
                ..options()
            },
            SocketOptions {
                address: Some(SocketAddress::default_ipv4(0)),
                ..options()
            },
        ] {
            assert_eq!(
                check(&invalid).unwrap_err().kind(),
                io::ErrorKind::InvalidInput
            );
        }
    }

    #[test]
    fn permission_denial() {
        let e = RawIpv4Socket::open_with(&options(), || {
            Err(io::Error::from(io::ErrorKind::PermissionDenied))
        })
        .unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::PermissionDenied);
    }

    #[tokio::test]
    async fn cancellation_truncation_close_and_cleanup() {
        let sock = UdpSocket::bind("127.0.0.1:0").unwrap();
        let addr = sock.local_addr().unwrap();

        let mut endpoint = RawIpv4Socket::open_with(&options(), || Ok(sock.into())).unwrap();
        let stats = endpoint.receive_stats();
        let mut first = endpoint.create_sender().unwrap();
        let mut second = endpoint.create_sender().unwrap();
        let mut buf = vec![0; 65535];
        assert!(matches!(
            endpoint.recv(&mut buf[..10]).await,
            Err(PacketIoError::BufferTooSmall { .. })
        ));
        tokio::time::timeout(Duration::from_millis(5), endpoint.recv(&mut buf))
            .await
            .unwrap_err();
        let peer = UdpSocket::bind("127.0.0.1:0").unwrap();
        let mut bytes = [0; 28];
        Ipv4Header::new(Ipv4Addr::LOCALHOST, Ipv4Addr::LOCALHOST, IpProtocol::UDP)
            .encode(&[], &[0; 8], &mut bytes)
            .unwrap();
        peer.send_to(&bytes, addr).unwrap();
        for _ in 0..33 {
            peer.send_to(&bytes[..22], addr).unwrap();
        }
        let mut other = vec![0; 65535];
        let mut slots = [IoSliceMut::new(&mut buf), IoSliceMut::new(&mut other)];
        let mut meta = [PacketMetadata::new(0); 2];
        assert_eq!(endpoint.recv_batch(&mut slots, &mut meta).await.unwrap(), 1);
        assert_eq!(meta[0].len, 28);
        assert_eq!(meta[1].len, 0);
        peer.send_to(&bytes, addr).unwrap();
        assert_eq!(endpoint.recv(&mut buf).await.unwrap().len, 28);
        assert_eq!(stats.rejected(), 33);
        let mut fragment = [0; 28];
        let mut header = Ipv4Header::new(Ipv4Addr::LOCALHOST, Ipv4Addr::LOCALHOST, IpProtocol::UDP);
        header.dont_fragment = false;
        header
            .try_with_fragment(0, true)
            .unwrap()
            .encode(&[], &[0; 8], &mut fragment)
            .unwrap();
        assert!(
            matches!(first.send(&fragment).await, Err(PacketIoError::Io(e)) if e.kind() == io::ErrorKind::InvalidInput)
        );
        assert!(matches!(
            first.send(&bytes[..22]).await,
            Err(PacketIoError::MalformedPacket)
        ));
        poll_fn(|cx| first.poll_close(cx)).await.unwrap();
        assert!(matches!(
            second.send(&bytes).await,
            Err(PacketIoError::Closed)
        ));
        drop((endpoint, first, second));
        UdpSocket::bind(addr).unwrap();
        assert_eq!(stats.rejected(), 33);
    }
}
