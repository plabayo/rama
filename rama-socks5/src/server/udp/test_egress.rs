use std::{
    io,
    net::Ipv4Addr,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
};

use parking_lot::Mutex;
use rama_core::{Service, error::BoxError};
use rama_net::{
    address::{Host, HostWithPort, SocketAddress, ip::IntoCanonicalIpAddr as _},
    client::{ConnectRequest, EstablishedClientConnection},
};
use rama_udp::{
    DatagramError, DatagramSenderExt as _, DatagramSocket, DatagramSocketExt as _, SendDatagram,
    UdpSocket, test_utils::MemoryDatagramSocket,
};
use rama_utils::macros::nonzero;

use super::DirectDatagramEgress;
use super::egress::{DatagramEgressSeal, ReceivedDatagram};

pub(crate) fn direct_egress(socket: UdpSocket) -> DirectDatagramEgress {
    DirectDatagramEgress::from_socket(socket).unwrap()
}

/// An egress over a socket that can inject what it received.
#[derive(Debug)]
pub(crate) struct MemoryEgress {
    socket: MemoryDatagramSocket,
    sender: <MemoryDatagramSocket as DatagramSocket>::Sender,
}

impl MemoryEgress {
    pub(crate) fn new(socket: MemoryDatagramSocket) -> Self {
        let sender = socket.create_sender();
        Self { socket, sender }
    }
}

impl DatagramEgressSeal for MemoryEgress {
    async fn send(
        &mut self,
        destination: &HostWithPort,
        payload: &[u8],
    ) -> Result<(), DatagramError> {
        let ip = destination.host.try_as_ip().map_err(|error| {
            DatagramError::Io(io::Error::new(io::ErrorKind::InvalidInput, error))
        })?;
        self.sender
            .send(SendDatagram::new(
                SocketAddress::new(ip, destination.port),
                payload,
            ))
            .await
    }

    async fn recv(&mut self, buffer: &mut [u8]) -> Result<ReceivedDatagram, DatagramError> {
        let metadata = self.socket.recv(buffer).await?;
        Ok(ReceivedDatagram {
            destination: HostWithPort::from(metadata.peer.into_canonical_ip_addr()),
            metadata,
        })
    }
}

#[derive(Debug, Default, Clone)]
pub(crate) struct PairConnector {
    ends: Arc<Mutex<Vec<(HostWithPort, MemoryDatagramSocket)>>>,
    targets: Arc<Mutex<Vec<HostWithPort>>>,
    port: Arc<AtomicUsize>,
}

impl PairConnector {
    pub(crate) fn targets(&self) -> Vec<HostWithPort> {
        self.targets.lock().clone()
    }

    pub(crate) fn end_of(&self, target: &HostWithPort) -> MemoryDatagramSocket {
        let mut ends = self.ends.lock();
        let index = ends
            .iter()
            .position(|(open, _)| open == target)
            .expect("connector opened this target");
        ends.swap_remove(index).1
    }
}

impl Service<ConnectRequest> for PairConnector {
    type Output = EstablishedClientConnection<MemoryDatagramSocket, ConnectRequest>;
    type Error = BoxError;

    async fn serve(&self, input: ConnectRequest) -> Result<Self::Output, Self::Error> {
        let local = self.port.fetch_add(1, Ordering::Relaxed) as u16;
        let peer = match &input.authority.host {
            Host::Address(ip) => SocketAddress::new(*ip, input.authority.port),
            _ => SocketAddress::new(Ipv4Addr::new(192, 0, 0, 8).into(), input.authority.port),
        };
        let (conn, end) = MemoryDatagramSocket::pair(
            SocketAddress::new(Ipv4Addr::LOCALHOST.into(), 40000 + local),
            peer,
            nonzero!(8usize),
        );
        self.targets.lock().push(input.authority.clone());
        self.ends.lock().push((input.authority.clone(), end));
        Ok(EstablishedClientConnection { input, conn })
    }
}
