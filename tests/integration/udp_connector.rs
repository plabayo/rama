use rama::net::address::SocketAddress;
use rama::{
    Service,
    dns::client::{DnsConnector, resolver::DnsAddressResolver},
    futures::{Stream, stream},
    net::{
        address::{Domain, Host, HostWithPort, Ipv6AddrWithOptZone},
        client::{ConnectRequest, EstablishedClientConnection},
    },
    udp::{
        DatagramSenderExt as _, DatagramSocket, DatagramSocketExt as _, SendDatagram, UdpSocket,
        proxy::UdpConnector,
    },
};
use std::{convert::Infallible, net::Ipv4Addr};

#[derive(Debug, Clone)]
struct Loopback;

impl DnsAddressResolver for Loopback {
    type Error = Infallible;

    fn lookup_ipv4(
        &self,
        _: Domain,
    ) -> impl Stream<Item = Result<Ipv4Addr, Self::Error>> + Send + '_ {
        stream::iter([Ok(Ipv4Addr::LOCALHOST)])
    }

    fn lookup_ipv6(
        &self,
        _: Domain,
    ) -> impl Stream<Item = Result<Ipv6AddrWithOptZone, Self::Error>> + Send + '_ {
        stream::empty()
    }
}

#[tokio::test]
async fn a_resolved_name_reaches_its_udp_peer() {
    let echo = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let echo_address = echo.local_addr().unwrap();

    let target = HostWithPort::new(
        Host::Name(Domain::from_static("example.com")),
        echo_address.port(),
    );
    let EstablishedClientConnection { conn, .. } =
        DnsConnector::with_resolver(UdpConnector::new(), Loopback)
            .serve(ConnectRequest::new(target))
            .await
            .expect("connect the resolved name");

    conn.create_sender()
        .send(SendDatagram::new(
            SocketAddress::from(echo_address),
            b"ping",
        ))
        .await
        .expect("send to the resolved peer");

    let mut buffer = [0; 64];
    let (len, from) = echo.recv_from(&mut buffer).await.unwrap();
    assert_eq!(&buffer[..len], b"ping");

    echo.send_to(b"pong", from).await.unwrap();
    let mut conn = conn;
    let received = conn.recv(&mut buffer).await.expect("receive the reply");
    assert_eq!(&buffer[..received.len], b"pong");
    assert_eq!(received.peer, SocketAddress::from(echo_address));
}
