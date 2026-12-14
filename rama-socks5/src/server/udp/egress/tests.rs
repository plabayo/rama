use std::{
    net::Ipv4Addr,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

use parking_lot::Mutex;
use rama_core::{
    Service,
    error::{BoxError, BoxErrorExt as _},
};
use rama_net::{
    address::{Domain, Host, HostWithPort, SocketAddress},
    client::{ConnectRequest, EstablishedClientConnection},
};
use rama_udp::{SendFailure, bind_udp_with_address, test_utils::MemoryDatagramSocket};
use rama_utils::macros::nonzero;

use super::*;
use crate::server::udp::DefaultUdpBinder;

#[derive(Debug, Default)]
struct PairConnector {
    targets: Arc<Mutex<Vec<(HostWithPort, MemoryDatagramSocket)>>>,
    opened: Arc<AtomicUsize>,
    port: AtomicUsize,
}

impl PairConnector {
    fn target_end(&self, target: &HostWithPort) -> MemoryDatagramSocket {
        let mut targets = self.targets.lock();
        let index = targets
            .iter()
            .position(|(open, _)| open == target)
            .expect("connector opened this target");
        targets.swap_remove(index).1
    }
}

impl Service<ConnectRequest> for PairConnector {
    type Output = EstablishedClientConnection<MemoryDatagramSocket, ConnectRequest>;
    type Error = BoxError;

    async fn serve(&self, input: ConnectRequest) -> Result<Self::Output, Self::Error> {
        self.opened.fetch_add(1, Ordering::Relaxed);
        let local = self.port.fetch_add(1, Ordering::Relaxed) as u16;
        let peer = match &input.authority.host {
            Host::Address(ip) => SocketAddress::new(*ip, input.authority.port),
            _ => SocketAddress::new(Ipv4Addr::new(192, 0, 0, 8).into(), input.authority.port),
        };
        let (conn, target) = MemoryDatagramSocket::pair(
            SocketAddress::new(Ipv4Addr::LOCALHOST.into(), 40000 + local),
            peer,
            nonzero!(4usize),
        );
        self.targets.lock().push((input.authority.clone(), target));
        Ok(EstablishedClientConnection { input, conn })
    }
}

#[derive(Debug)]
struct RefusingConnector;

impl Service<ConnectRequest> for RefusingConnector {
    type Output = EstablishedClientConnection<MemoryDatagramSocket, ConnectRequest>;
    type Error = BoxError;

    async fn serve(&self, _input: ConnectRequest) -> Result<Self::Output, Self::Error> {
        Err(BoxError::from_static_str("no tunnel for you"))
    }
}

fn named(name: &'static str, port: u16) -> HostWithPort {
    HostWithPort {
        host: Host::Name(Domain::from_static(name)),
        port,
    }
}

fn address(port: u16) -> HostWithPort {
    HostWithPort::from(SocketAddress::new(Ipv4Addr::LOCALHOST.into(), port))
}

fn connector_egress(
    connector: PairConnector,
    config: DatagramEgressConfig,
) -> ConnectorDatagramEgress<PairConnector> {
    ConnectorDatagramEgress::new(connector, Extensions::new(), config)
}

#[tokio::test]
async fn opens_one_destination_per_target_and_reports_replies_under_it() {
    let connector = PairConnector::default();
    let opened = connector.opened.clone();
    let mut egress = connector_egress(connector, DatagramEgressConfig::default());

    let name = named("example.com", 53);
    let ip = address(9999);
    egress.send(&name, b"to the name").await.unwrap();
    egress.send(&ip, b"to the address").await.unwrap();
    egress.send(&name, b"again").await.unwrap();

    assert_eq!(opened.load(Ordering::Relaxed), 2, "one tunnel per target");
    assert_eq!(egress.destination_count(), 2);

    let mut named_end = egress_target(&egress, &name);
    let mut ip_end = egress_target(&egress, &ip);

    let mut buffer = [0; 64];
    let metadata = named_end.recv(&mut buffer).await.unwrap();
    assert_eq!(&buffer[..metadata.len], b"to the name");
    let metadata = named_end.recv(&mut buffer).await.unwrap();
    assert_eq!(&buffer[..metadata.len], b"again");
    let metadata = ip_end.recv(&mut buffer).await.unwrap();
    assert_eq!(&buffer[..metadata.len], b"to the address");

    named_end
        .create_sender()
        .send(SendDatagram::new(
            named_end.peer_addr().unwrap(),
            b"from the name",
        ))
        .await
        .unwrap();
    ip_end
        .create_sender()
        .send(SendDatagram::new(
            ip_end.peer_addr().unwrap(),
            b"from the address",
        ))
        .await
        .unwrap();

    let mut seen = Vec::new();
    for _ in 0..2 {
        let received = egress.recv(&mut buffer).await.unwrap();
        seen.push((
            received.destination,
            buffer[..received.metadata.len].to_vec(),
        ));
    }
    seen.sort_by(|a, b| a.1.cmp(&b.1));
    assert_eq!(
        seen,
        vec![
            (ip.clone(), b"from the address".to_vec()),
            (name.clone(), b"from the name".to_vec()),
        ],
        "a reply keeps the target it was asked for, placeholder peer or not",
    );
}

#[tokio::test]
async fn destination_limit_closes_the_least_recently_used_target() {
    let connector = PairConnector::default();
    let opened = connector.opened.clone();
    let mut egress = connector_egress(
        connector,
        DatagramEgressConfig::default().with_destinations(nonzero!(2usize)),
    );

    let first = address(1);
    let second = address(2);
    let third = address(3);
    egress.send(&first, b"a").await.unwrap();
    egress.send(&second, b"b").await.unwrap();
    egress.send(&first, b"c").await.unwrap();
    egress.send(&third, b"d").await.unwrap();

    assert_eq!(egress.destination_count(), 2);
    assert_eq!(opened.load(Ordering::Relaxed), 3);
    egress.send(&first, b"e").await.unwrap();
    assert_eq!(opened.load(Ordering::Relaxed), 3);
    egress.send(&second, b"f").await.unwrap();
    assert_eq!(
        opened.load(Ordering::Relaxed),
        4,
        "the second target was the quiet one, so it is the one that was closed",
    );
}

#[tokio::test(start_paused = true)]
async fn idle_timeout_closes_a_quiet_destination() {
    let connector = PairConnector::default();
    let opened = connector.opened.clone();
    let mut egress = connector_egress(
        connector,
        DatagramEgressConfig::default().with_idle_timeout(Duration::from_secs(30)),
    );

    let destination = address(1);
    egress.send(&destination, b"a").await.unwrap();
    tokio::time::advance(Duration::from_secs(20)).await;
    egress.send(&destination, b"b").await.unwrap();

    let mut buffer = [0; 64];
    let waited = tokio::time::timeout(Duration::from_secs(25), egress.recv(&mut buffer)).await;
    assert!(waited.is_err(), "no reply arrived");
    assert_eq!(
        egress.destination_count(),
        1,
        "the second datagram pushed the idle deadline out",
    );

    let waited = tokio::time::timeout(Duration::from_secs(60), egress.recv(&mut buffer)).await;
    assert!(waited.is_err(), "no reply arrived");
    assert_eq!(egress.destination_count(), 0, "quiet for its idle timeout");

    egress.send(&destination, b"c").await.unwrap();
    assert_eq!(opened.load(Ordering::Relaxed), 2);
    assert_eq!(egress.destination_count(), 1);
}

#[tokio::test]
async fn a_closed_destination_is_reopened_by_the_next_datagram() {
    let connector = PairConnector::default();
    let opened = connector.opened.clone();
    let mut egress = connector_egress(connector, DatagramEgressConfig::default());

    let destination = address(1);
    egress.send(&destination, b"a").await.unwrap();
    let target_end = egress_target(&egress, &destination);
    drop(target_end);

    let mut buffer = [0; 16];
    tokio::time::timeout(Duration::from_millis(50), egress.recv(&mut buffer))
        .await
        .expect_err("the only destination is gone: nothing is left to receive from");
    assert_eq!(egress.destination_count(), 0);

    egress.send(&destination, b"b").await.unwrap();
    assert_eq!(opened.load(Ordering::Relaxed), 2);
    assert_eq!(egress.destination_count(), 1);
}

fn egress_target(
    egress: &ConnectorDatagramEgress<PairConnector>,
    destination: &HostWithPort,
) -> MemoryDatagramSocket {
    egress.connector.target_end(destination)
}

#[tokio::test]
async fn a_refused_destination_loses_its_datagram_only() {
    let mut egress = ConnectorDatagramEgress::new(
        RefusingConnector,
        Extensions::new(),
        DatagramEgressConfig::default(),
    );

    let error = egress.send(&address(1), b"a").await.unwrap_err();
    assert_eq!(
        error.send_failure(),
        SendFailure::Datagram,
        "a destination that cannot be opened loses its datagram, not the egress",
    );
    assert_eq!(egress.destination_count(), 0);
    assert!(error.to_string().contains("no tunnel for you"));
}

async fn direct_egress() -> DirectDatagramEgress {
    DirectUdpEgress::new(DefaultUdpBinder)
        .with_bind_address(SocketAddress::local_ipv4(0))
        .create_egress(&Extensions::new())
        .await
        .unwrap()
}

#[tokio::test]
async fn every_destination_of_a_direct_egress_sees_one_source() {
    let mut egress = direct_egress().await;
    let source = egress.local_addr().unwrap();

    let first = bind_udp_with_address(SocketAddress::local_ipv4(0))
        .await
        .unwrap();
    let second = bind_udp_with_address(SocketAddress::local_ipv4(0))
        .await
        .unwrap();
    let first_address = HostWithPort::from(SocketAddress::from(first.local_addr().unwrap()));
    let second_address = HostWithPort::from(SocketAddress::from(second.local_addr().unwrap()));

    egress.send(&first_address, b"first").await.unwrap();
    egress.send(&second_address, b"second").await.unwrap();

    let mut buffer = [0; 64];
    let (len, from) = first.recv_from(&mut buffer).await.unwrap();
    assert_eq!(&buffer[..len], b"first");
    assert_eq!(SocketAddress::from(from), source);
    let (len, from) = second.recv_from(&mut buffer).await.unwrap();
    assert_eq!(&buffer[..len], b"second");
    assert_eq!(
        SocketAddress::from(from),
        source,
        "both destinations see the same source port",
    );

    second.send_to(b"reply", source.into_std()).await.unwrap();
    let received = egress.recv(&mut buffer).await.unwrap();
    assert_eq!(&buffer[..received.metadata.len], b"reply");
    assert_eq!(received.destination, second_address);
}

#[tokio::test]
async fn a_direct_egress_without_a_resolver_refuses_a_named_destination() {
    let mut egress = direct_egress().await;
    let named = HostWithPort::new(Host::Name(Domain::from_static("example.com")), 53);

    let error = egress.send(&named, b"unresolved").await.unwrap_err();
    assert_eq!(
        error.send_failure(),
        SendFailure::Datagram,
        "a name nobody can resolve loses its datagram, not the association",
    );
}
