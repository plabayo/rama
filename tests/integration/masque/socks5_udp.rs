//! SOCKS5 UDP ASSOCIATE and CONNECT-UDP, each as the other's egress, with no HTTP client
//! in between.

use rama::{
    Service,
    extensions::Extensions,
    graceful::WeakScope,
    net::{
        address::{HostWithPort, ProxyAddress, SocketAddress},
        client::{
            ConnectRequest, ConnectionError, ConnectorService, EstablishedClientConnection,
            ProxyRoute,
        },
    },
    proxy::masque::limits::TunnelLimits,
    proxy::{
        masque::connect_udp::{DestinationScopePolicy, TunnelBudget},
        socks5::{
            Socks5Acceptor, Socks5Client, Socks5UdpAssociateProxyConnector,
            client::udp::UdpSocketRelay, server::DefaultUdpRelay,
        },
    },
    tcp::{
        TcpStream,
        client::{default_tcp_connect, service::TcpConnector},
        server::TcpListener,
    },
    udp::DatagramSocket,
};
use std::sync::atomic::Ordering;
use tokio::time::timeout;

use super::{
    Carrier, DEADLINE, ProxyAuth, QuicTls, Tasks, echo, get_through, h3_origin, masque_proxy,
    masque_proxy_with_egress, masque_tunnels, open_tunnel, proxy_address, tunneling_client,
    udp_echo, with_version,
};

#[derive(Debug, Clone)]
struct RouteThroughProxy<C> {
    proxy: ProxyAddress,
    inner: C,
}

impl<C, Conn> Service<ConnectRequest> for RouteThroughProxy<C>
where
    C: ConnectorService<ConnectRequest, Connection = Conn>,
    Conn: DatagramSocket + Send + 'static,
{
    type Output = EstablishedClientConnection<Conn, ConnectRequest>;
    type Error = ConnectionError;

    async fn serve(&self, input: ConnectRequest) -> Result<Self::Output, Self::Error> {
        input
            .extensions
            .insert(ProxyRoute::Proxy(self.proxy.clone()));
        self.inner.connect(input).await
    }
}

async fn socks5_udp_proxy(proxy: ProxyAddress) -> (SocketAddress, Tasks) {
    let listener = TcpListener::bind_address(SocketAddress::local_ipv4(0), WeakScope::detached())
        .await
        .unwrap();
    let address = listener.local_addr().unwrap().into();
    let egress = RouteThroughProxy {
        proxy,
        inner: masque_tunnels(WeakScope::detached()),
    };
    let acceptor = Socks5Acceptor::new(WeakScope::detached()).with_udp_associator(
        DefaultUdpRelay::default()
            .with_bind_ingress_address(SocketAddress::local_ipv4(0))
            .with_connector_egress(egress),
    );
    let task = tokio::spawn(async move {
        _ = listener.serve(acceptor).await;
    });
    (address, Tasks::new(vec![task], None))
}

async fn associate(socks5: SocketAddress) -> UdpSocketRelay<TcpStream> {
    let extensions = Extensions::default();
    let (stream, _) = default_tcp_connect(&extensions, socks5.into())
        .await
        .unwrap();
    Socks5Client::new()
        .handshake_udp(stream)
        .await
        .unwrap()
        .bind_address(SocketAddress::local_ipv4(0))
        .await
        .unwrap()
}

#[tokio::test]
async fn socks5_udp_associations_relay_through_connect_udp_on_every_carrier() {
    timeout(DEADLINE, async {
        for carrier in Carrier::ALL {
            let (target, _echo) = udp_echo().await;
            let (proxy, proxy_tasks) = masque_proxy(
                None,
                DestinationScopePolicy::allow_private(),
                carrier != Carrier::Http3Capsule,
            )
            .await;
            let proxy = with_version(proxy_address("h3+udp://", proxy), carrier.version());
            let (socks5, _socks5) = socks5_udp_proxy(proxy).await;

            let mut relay = associate(socks5).await;
            let mut buffer = [0; 2048];
            for payload in [&b"hello"[..], b"", &[7; 1000]] {
                relay.send_to(payload, target).await.unwrap();
                let (len, from) = timeout(DEADLINE, relay.recv_from(&mut buffer))
                    .await
                    .unwrap_or_else(|_| panic!("{carrier:?}: no reply"))
                    .unwrap();
                assert_eq!(&buffer[..len], payload, "{carrier:?}");
                assert_eq!(from, HostWithPort::from(target), "{carrier:?}");
            }
            assert_eq!(
                proxy_tasks.proxy.as_ref().unwrap().opened(),
                1,
                "{carrier:?}: one tunnel carries the association's only destination",
            );
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn several_destinations_of_one_association_take_a_tunnel_each() {
    timeout(DEADLINE, async {
        let (first, _first) = udp_echo().await;
        let (second, _second) = udp_echo().await;
        let (proxy, proxy_tasks) =
            masque_proxy(None, DestinationScopePolicy::allow_private(), true).await;
        let proxy = with_version(proxy_address("h3+udp://", proxy), Carrier::Http2.version());
        let (socks5, _socks5) = socks5_udp_proxy(proxy).await;

        let mut relay = associate(socks5).await;
        let mut buffer = [0; 2048];
        for (destination, payload) in [(first, &b"to the first"[..]), (second, b"to the second")] {
            relay.send_to(payload, destination).await.unwrap();
            let (len, from) = timeout(DEADLINE, relay.recv_from(&mut buffer))
                .await
                .expect("reply")
                .unwrap();
            assert_eq!(&buffer[..len], payload);
            assert_eq!(
                from,
                HostWithPort::from(destination),
                "a reply names the destination it came from",
            );
        }
        assert_eq!(
            proxy_tasks.proxy.as_ref().unwrap().opened(),
            2,
            "one tunnel per destination",
        );

        relay.send_to(b"again", first).await.unwrap();
        let (len, from) = timeout(DEADLINE, relay.recv_from(&mut buffer))
            .await
            .expect("reply")
            .unwrap();
        assert_eq!(&buffer[..len], b"again");
        assert_eq!(from, HostWithPort::from(first));
        assert_eq!(
            proxy_tasks.proxy.as_ref().unwrap().opened(),
            2,
            "the first destination keeps its tunnel instead of opening a second one",
        );
    })
    .await
    .unwrap();
}

async fn socks5_udp_direct_proxy() -> (SocketAddress, Tasks) {
    let listener = TcpListener::bind_address(SocketAddress::local_ipv4(0), WeakScope::detached())
        .await
        .unwrap();
    let address = listener.local_addr().unwrap().into();
    let acceptor = Socks5Acceptor::new(WeakScope::detached()).with_udp_associator(
        DefaultUdpRelay::default().with_bind_address(SocketAddress::local_ipv4(0)),
    );
    let task = tokio::spawn(async move {
        _ = listener.serve(acceptor).await;
    });
    (address, Tasks::new(vec![task], None))
}

#[tokio::test]
async fn connect_udp_tunnels_egress_over_socks5_udp_associate() {
    timeout(DEADLINE, async {
        for carrier in [Carrier::Http2, Carrier::Http3Datagram] {
            let (target, _echo) = udp_echo().await;
            let (socks5, _socks5) = socks5_udp_direct_proxy().await;
            let socks5_route: ProxyAddress = format!("socks5://{socks5}").parse().unwrap();
            let egress = RouteThroughProxy {
                proxy: socks5_route,
                inner: Socks5UdpAssociateProxyConnector::new(TcpConnector::new()),
            };
            let (proxy, _proxy) = masque_proxy_with_egress(
                WeakScope::detached(),
                None,
                DestinationScopePolicy::allow_private(),
                carrier != Carrier::Http3Capsule,
                ProxyAuth::Anonymous,
                QuicTls::Boring,
                TunnelLimits::new(),
                Some(TunnelBudget::new()),
                egress,
            )
            .await;
            let proxy = proxy_address("h3+udp://", proxy);

            let mut socket = open_tunnel(WeakScope::detached(), &proxy, target, carrier.version())
                .await
                .unwrap_or_else(|error| panic!("{carrier:?}: {error}"));
            for payload in [&b"through both"[..], b"", &[3; 600]] {
                echo(&mut socket, payload).await;
            }
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn http3_runs_through_a_socks5_proxy_over_udp_associate() {
    timeout(DEADLINE, async {
        let (origin, origin_tasks) = h3_origin().await;
        let (socks5, _socks5) = socks5_udp_direct_proxy().await;
        let proxy: ProxyAddress = format!("socks5://{socks5}").parse().unwrap();
        let client = tunneling_client(WeakScope::detached());

        let body = get_through(&client, &origin.to_string(), &proxy).await;
        assert_eq!(body, "HTTP/3.0 origin");
        assert!(
            origin_tasks.requests.load(Ordering::SeqCst) >= 1,
            "the origin served the request",
        );
    })
    .await
    .unwrap();
}
