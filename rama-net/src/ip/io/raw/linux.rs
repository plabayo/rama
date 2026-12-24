use super::Config;
use crate::ip::{
    IpProtocol, Ipv4Packet,
    io::{
        PacketCapabilities, PacketIoError, PacketMetadata, PacketReceiver, PacketSender,
        check_receive_slots,
    },
};
use socket2::{Domain, Protocol, Socket, Type};
use std::{
    future::Future,
    io::{self, IoSlice, IoSliceMut, Read},
    net::{IpAddr, SocketAddr},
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
    local: IpAddr,
    protocol: IpProtocol,
    closed: watch::Sender<bool>,
}

/// Observe incoming IPv4 packets or send test packets on an isolated link.
///
/// Linux also delivers incoming packets to its TCP or UDP stack. It may
/// reset a connection or send ICMP port unreachable even if Rama received
/// the packet. See the [raw socket guide](crate::ip::io::raw).
///
/// Duplicate send registrations share close state.
#[derive(Debug)]
pub struct Endpoint {
    socket: AsyncFd<Socket>,
    shared: Arc<Shared>,
    stats: ReceiveStats,
}

/// Independently wakeable send handle for an IPv4 raw endpoint.
pub struct Sender {
    socket: AsyncFd<Socket>,
    shared: Arc<Shared>,
    closing: Pin<Box<dyn Future<Output = ()> + Send>>,
}

impl std::fmt::Debug for Sender {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Sender")
            .field("socket", &self.socket)
            .finish_non_exhaustive()
    }
}

/// Shared receive counters. Holding this handle keeps no descriptor open.
#[derive(Clone, Debug, Default)]
pub struct ReceiveStats(Arc<AtomicUsize>);

impl ReceiveStats {
    /// Datagram count rejected for framing, protocol or destination mismatch.
    /// Wraps at the machine word size.
    pub fn rejected(&self) -> usize {
        self.0.load(Ordering::Relaxed)
    }
}

impl Endpoint {
    /// Keep a handle before moving the endpoint into a transport driver.
    pub fn receive_stats(&self) -> ReceiveStats {
        self.stats.clone()
    }

    /// Open a protocol socket covering all ports on the selected address.
    /// Requires `CAP_NET_RAW` and a Tokio runtime with I/O enabled.
    pub fn open(config: Config<'_>) -> io::Result<Self> {
        Self::open_with(config, |protocol| {
            Socket::new(Domain::IPV4, Type::RAW, Some(protocol))
        })
    }

    fn open_with(
        config: Config<'_>,
        create: impl FnOnce(Protocol) -> io::Result<Socket>,
    ) -> io::Result<Self> {
        config.check()?;
        let socket = create(Protocol::from(i32::from(config.protocol.value())))?;
        socket.bind_device(Some(config.interface.as_bytes()))?;
        socket.set_header_included_v4(true)?;
        socket.bind(&SocketAddr::new(config.local, 0).into())?;
        socket.set_nonblocking(true)?;
        Self::register(config, socket)
    }

    fn register(config: Config<'_>, socket: Socket) -> io::Result<Self> {
        Ok(Self {
            stats: ReceiveStats::default(),
            socket: register_fd(socket)?,
            shared: Arc::new(Shared {
                local: config.local,
                protocol: config.protocol,
                closed: watch::channel(false).0,
            }),
        })
    }
}

impl PacketReceiver for Endpoint {
    type Sender = Sender;

    fn capabilities(&self) -> PacketCapabilities {
        CAPS
    }

    fn create_sender(&self) -> Result<Sender, PacketIoError> {
        let mut rx = self.shared.closed.subscribe();
        Ok(Sender {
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
                        && IpAddr::V4(packet.destination()) == self.shared.local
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

impl PacketSender for Sender {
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
            || IpAddr::V4(ip.source()) != self.shared.local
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
    use crate::ip::io::{PacketReceiverExt, PacketSenderExt, raw::Header};
    use std::{net::UdpSocket, time::Duration};

    const CONFIG: Config<'static> = Config {
        local: IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
        interface: "lo",
        protocol: IpProtocol::UDP,
        header: Header::Caller,
    };

    #[test]
    fn permission_denial() {
        let e = Endpoint::open_with(CONFIG, |_| {
            Err(io::Error::from(io::ErrorKind::PermissionDenied))
        })
        .unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::PermissionDenied);
    }

    #[tokio::test]
    async fn cancellation_truncation_close_and_cleanup() {
        let sock = UdpSocket::bind("127.0.0.1:0").unwrap();
        let addr = sock.local_addr().unwrap();
        sock.set_nonblocking(true).unwrap();
        let mut endpoint = Endpoint::register(CONFIG, sock.into()).unwrap();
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
        crate::ip::Ipv4Header::new(
            std::net::Ipv4Addr::LOCALHOST,
            std::net::Ipv4Addr::LOCALHOST,
            IpProtocol::UDP,
        )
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
        let mut header = crate::ip::Ipv4Header::new(
            std::net::Ipv4Addr::LOCALHOST,
            std::net::Ipv4Addr::LOCALHOST,
            IpProtocol::UDP,
        );
        header.dont_fragment = false;
        header
            .try_with_fragment(0, true)
            .unwrap()
            .encode(&[], &[0; 8], &mut fragment)
            .unwrap();
        assert!(
            matches!(first.send(&fragment).await,Err(PacketIoError::Io(e)) if e.kind()==io::ErrorKind::InvalidInput)
        );
        assert!(matches!(
            first.send(&bytes[..22]).await,
            Err(PacketIoError::MalformedPacket)
        ));
        std::future::poll_fn(|cx| first.poll_close(cx))
            .await
            .unwrap();
        assert!(matches!(
            second.send(&bytes).await,
            Err(PacketIoError::Closed)
        ));
        drop((endpoint, first, second));
        UdpSocket::bind(addr).unwrap();
        assert_eq!(stats.rejected(), 33);
    }
}
