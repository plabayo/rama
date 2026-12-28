use super::{
    Datagram, Lifetime, MAX_DRAIN, MAX_DRAINING_GENERATIONS, Owner, RoutingKey, Stats, Worker,
    try_peek, try_send_vectored,
    wire::{self, FrameVersion, RouteRecord},
};
use rama_net::{
    address::SocketAddress,
    socket::{
        core::{Socket, Type},
        handoff::{Control, MAX_SOCKETS, Owned, duplicate, recv_sockets, send_sockets},
    },
};
use rama_udp::DatagramMetadata;
use std::io::{self, IoSlice, Read, Write};
use tokio::time::Instant;

#[repr(u8)]
enum RoutesVersion {
    V1 = 1,
}

// One message per listener, with the direct predecessor first, then any
// living older generations. Each entry has a data and a liveness descriptor.
const LISTENER: u8 = b'L';
const DESCRIPTORS_PER_ROUTE: usize = 2;

pub(super) struct Route {
    pub(super) id: Owner,
    socket: Datagram,
    owner: Lifetime,
    pub(super) key: RoutingKey,
    format: FrameVersion,
    group_limit: usize,
    expires: Instant,
}

impl Route {
    pub(super) fn forward(&self, meta: &DatagramMetadata, packet: &[u8]) -> bool {
        if meta.segment_size.map_or(packet.len(), |size| size.get()) > wire::PAYLOAD {
            return false;
        }
        let header = match self.format {
            FrameVersion::V1 => wire::encode_header(meta),
        };
        let parts = [IoSlice::new(&header), IoSlice::new(packet)];
        matches!(try_send_vectored(&self.socket, &parts),
            Ok(n) if n == header.len() + packet.len())
    }

    /// All segments have the same verified CID. A datagram write is
    /// atomic, so a failed group can safely be retried as single packets.
    /// Stop at the first refused packet to bound work on a saturated queue.
    pub(super) fn forward_group(&self, meta: &DatagramMetadata, group: &[u8], stats: &mut Stats) {
        if group.len() <= self.group_limit && self.forward(meta, group) {
            stats.forwarded += meta.segment_count() as u64;
            stats.forwarded_frames += 1;
            return;
        }
        let mut single = *meta;
        single.segment_size = None;
        let sent = meta
            .segments(group)
            .take_while(|packet| self.forward(&single, packet))
            .count();
        stats.forwarded += sent as u64;
        stats.forwarded_frames += sent as u64;
        stats.dropped += (meta.segment_count() - sent) as u64;
    }

    pub(super) fn start_drain(&mut self) {
        self.expires = Instant::now() + MAX_DRAIN;
    }

    pub(super) fn live(&self, now: Instant) -> bool {
        now < self.expires
            && matches!(try_peek(&self.owner), Err(err)
            if matches!(err.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted))
    }
}

/// A bounded set of direct routes to previous generations, per UDP address.
/// Transfer on a blocking thread using the same private stream as the listeners.
#[derive(Default)]
pub(super) struct Routes(Vec<(SocketAddress, Vec<Route>)>);

fn invalid() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "invalid QUIC handoff routes")
}

impl Routes {
    /// Write every terminating listener. Reject another upgrade while three
    /// previous generations of any one listener are still draining.
    pub(super) fn send(mut stream: &Control, workers: &[Worker]) -> io::Result<()> {
        if !(1..=MAX_SOCKETS).contains(&workers.len()) {
            return Err(invalid());
        }
        stream.write_all(&[RoutesVersion::V1 as u8, workers.len() as u8])?;
        for worker in workers {
            let mut sockets = vec![duplicate(&worker.forward)?, duplicate(&worker.owner)?];
            let mut records = vec![RouteRecord {
                format: FrameVersion::V1,
                group_limit: worker.group_limit,
                key: worker.key.clone(),
                lease: MAX_DRAIN,
            }];
            {
                let state = worker.state.lock();
                let now = Instant::now();
                for route in &state.previous {
                    if route.live(now) {
                        sockets.push(duplicate(&route.socket)?);
                        sockets.push(duplicate(&route.owner)?);
                        records.push(RouteRecord {
                            format: route.format,
                            group_limit: route.group_limit,
                            key: route.key.clone(),
                            lease: route.expires - now,
                        });
                    }
                }
            }
            if records.len() > MAX_DRAINING_GENERATIONS {
                return Err(io::Error::other("too many draining QUIC generations"));
            }
            send_sockets(stream, LISTENER, &sockets)?;
            stream.write_all(&wire::encode_address(worker.addr))?;
            for record in records {
                stream.write_all(&record.encode())?;
            }
        }
        Ok(())
    }

    /// Receive trusted routing state before preparing endpoints.
    pub(super) fn receive(mut stream: &Control) -> io::Result<Self> {
        let mut header = [0; 2];
        stream.read_exact(&mut header)?;
        if header[0] != RoutesVersion::V1 as u8
            || !(1..=MAX_SOCKETS).contains(&usize::from(header[1]))
        {
            return Err(invalid());
        }
        let mut listeners = Self::default();
        for _ in 0..header[1] {
            let (marker, fds) = recv_sockets(stream)?;
            if marker != LISTENER
                || !fds.len().is_multiple_of(DESCRIPTORS_PER_ROUTE)
                || !(1..=MAX_DRAINING_GENERATIONS).contains(&(fds.len() / DESCRIPTORS_PER_ROUTE))
            {
                return Err(invalid());
            }
            let mut bytes = [0; wire::ADDRESS];
            stream.read_exact(&mut bytes)?;
            let addr = wire::decode_address(&bytes).ok_or_else(invalid)?;
            if addr.port() == 0 || listeners.0.iter().any(|(a, _)| *a == addr) {
                return Err(invalid());
            }
            let mut routes = Vec::new();
            let mut descriptors = fds.into_iter();
            while let Some(fd) = descriptors.next() {
                let socket = checked(fd, Type::DGRAM)?;
                let owner = checked(descriptors.next().ok_or_else(invalid)?, Type::STREAM)?;
                let mut record = [0; wire::ROUTE];
                stream.read_exact(&mut record)?;
                let RouteRecord {
                    format,
                    group_limit,
                    key,
                    lease,
                } = RouteRecord::decode(&record).ok_or_else(invalid)?;
                routes.push(Route {
                    format,
                    group_limit,
                    id: Owner::Previous(routes.len()),
                    owner: owner.into(),
                    socket: socket.into(),
                    key,
                    expires: Instant::now() + lease,
                });
            }
            listeners.0.push((addr, routes));
        }
        Ok(listeners)
    }

    /// Reject configuration changes which would strand an old endpoint or
    /// switch a terminating socket to an unrelated relay during drain.
    pub(super) fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub(super) fn take(&mut self, addr: SocketAddress) -> Vec<Route> {
        self.0
            .iter()
            .position(|(a, _)| *a == addr)
            .map(|index| self.0.swap_remove(index).1)
            .unwrap_or_default()
    }
}

fn checked(fd: Owned, kind: Type) -> io::Result<Socket> {
    let socket = Socket::from(fd);
    if socket.r#type()? != kind {
        return Err(invalid());
    }
    #[cfg(windows)]
    {
        if !socket
            .local_addr()?
            .as_socket()
            .is_some_and(|a| a.ip().is_loopback())
            || !socket
                .peer_addr()?
                .as_socket()
                .is_some_and(|a| a.ip().is_loopback())
        {
            return Err(invalid());
        }
        socket.set_nonblocking(true)?;
    }
    #[cfg(unix)]
    if !socket.nonblocking()? || !socket.local_addr()?.is_unix() {
        return Err(invalid());
    }
    Ok(socket)
}
