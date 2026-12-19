use rama::{
    net::ip::io::memory::linked_pair,
    udp::{
        DatagramSenderExt, DatagramSocket, DatagramSocketExt, SendDatagram, UdpPacketSocket,
        userspace::{Path, Policy, Socket, Stack},
    },
};
use std::{net::SocketAddr, time::Duration};

async fn over_udp(local: SocketAddr, peer: SocketAddr, app: impl AsyncFnOnce(Socket, Socket)) {
    let (a, b) = linked_pair(4.try_into().unwrap(), 1500.try_into().unwrap());
    let (left, client_driver) = Stack::new(a, Policy::default()).unwrap();
    let (right, server_driver) = Stack::new(b, Policy::default()).unwrap();
    let client = left.bind(local).unwrap();
    let server = right.bind(peer).unwrap();
    tokio::select! {
        result=client_driver.run()=>panic!("client driver stopped {result:?}"),
        result=server_driver.run()=>panic!("server driver stopped {result:?}"),
        result=tokio::time::timeout(Duration::from_secs(15),app(client,server))=>result.unwrap(),
    }
}

async fn echo<S: DatagramSocket>(mut client: S, mut server: S) -> (u64, u64, S, S) {
    let peer = server.local_addr().unwrap();
    let mut tx = client.create_sender();
    let mut rx = server.create_sender();
    let mut buf = [0; 1500];
    let mut bytes = 0;
    let mut packets = 0;
    for data in [b"".as_slice(), b"hello", &[42; 1200]] {
        tx.send(SendDatagram::new(peer, data)).await.unwrap();
        let m = server.recv(&mut buf).await.unwrap();
        assert_eq!(&buf[..m.len], data);
        assert_eq!(m.local, peer);
        rx.send(SendDatagram::new(m.peer, &buf[..m.len]))
            .await
            .unwrap();
        let m = client.recv(&mut buf).await.unwrap();
        assert_eq!(&buf[..m.len], data);
        assert_eq!(m.peer, peer);
        bytes += m.len as u64;
        packets += 1;
    }
    (packets, bytes, client, server)
}

#[tokio::test]
async fn echo_matches_kernel_datagram_boundaries() {
    let local = SocketAddr::from(([127, 0, 0, 1], 0));
    let (packets, bytes, _, _) = tokio::time::timeout(
        Duration::from_secs(5),
        echo(
            UdpPacketSocket::bind(local).await.unwrap(),
            UdpPacketSocket::bind(local).await.unwrap(),
        ),
    )
    .await
    .unwrap();
    let kernel = (packets, bytes);
    assert_eq!(kernel, (3, 1205));
    over_udp(
        "192.0.2.1:1234".parse().unwrap(),
        "192.0.2.2:443".parse().unwrap(),
        async |client, server| {
            let (_, _, client, server) = echo(client, server).await;
            let source: SocketAddr = "192.0.2.1:1234".parse().unwrap();
            let destination: SocketAddr = "192.0.2.2:443".parse().unwrap();
            for (socket, local, peer) in
                [(client, source, destination), (server, destination, source)]
            {
                let path = socket
                    .path(Path {
                        local,
                        peer,
                        interface: None,
                    })
                    .unwrap();
                assert_eq!((path.sent, path.sent_bytes), kernel);
                assert_eq!((path.received, path.received_bytes), kernel);
            }
        },
    )
    .await;
}

#[cfg(feature = "tcp")]
#[tokio::test]
async fn same_tuple_dispatches_by_transport() {
    use rama::net::ip::{
        IpProtocol, Ipv4Header,
        dispatch::{Dispatcher, Input},
    };
    use rama::tcp::userspace::wire::{Flags, Header, Segment};
    use rama::udp::userspace::wire::{self, Checksum, IpFields};
    let (a, _b) = linked_pair(2.try_into().unwrap(), 1500.try_into().unwrap());
    let (stack, _driver) = Stack::new(a, Policy::default()).unwrap();
    let src = SocketAddr::from(([192, 0, 2, 1], 1234));
    let dst = SocketAddr::from(([192, 0, 2, 2], 443));
    let mut socket = stack.bind(dst).unwrap();
    let mut tcp = [0; 40];
    let ip = Ipv4Header::new(
        [192, 0, 2, 1].into(),
        [192, 0, 2, 2].into(),
        IpProtocol::TCP,
    );
    let payload = ip.encode_header(&[], 20, &mut tcp).unwrap();
    Segment {
        header: Header {
            source: 1234,
            destination: 443,
            flags: Flags::SYN,
            ..Default::default()
        },
        options: &[],
        payload: &[],
    }
    .encode(src.ip(), dst.ip(), payload)
    .unwrap();
    let mut udp = [0; 31];
    wire::Header {
        source: src,
        destination: dst,
        hop_limit: 64,
        traffic_class: 0,
        ip: IpFields::V4 {
            dont_fragment: true,
            identification: 0,
        },
    }
    .encode(b"udp", &[], Checksum::Required, &mut udp)
    .unwrap();
    let mut dispatcher = Dispatcher::default();
    let mut syns = 0;
    for bytes in [&tcp[..], &udp[..], &tcp[..]] {
        dispatcher
            .dispatch(bytes, |protocol, input| match (protocol, input) {
                (IpProtocol::UDP, input) => {
                    assert!(stack.input(input));
                    Some(())
                }
                (IpProtocol::TCP, Input::Packet { packet, payload }) => {
                    let segment =
                        Segment::parse(packet.source(), packet.destination(), payload).unwrap();
                    assert_eq!(segment.header.flags, Flags::SYN);
                    syns += 1;
                    Some(())
                }
                _ => None,
            })
            .unwrap();
    }
    assert_eq!(syns, 2);
    let mut data = [0; 3];
    assert_eq!(socket.recv(&mut data).await.unwrap().peer, src);
    assert_eq!(&data, b"udp");
}

#[cfg(all(
    feature = "quic",
    any(
        feature = "boring",
        all(feature = "rustls", any(feature = "aws-lc", feature = "ring"))
    )
))]
#[tokio::test]
async fn quic_verified_handshake_and_bidirectional_stream() {
    use rama::{
        graceful::WeakScope,
        net::{stream::Socket as _, tls::ApplicationProtocol},
        quic::{ClientConfig, Endpoint, ServerConfig, tls::TlsOptions},
        tls::{
            client::TlsClientConfig,
            server::{ServerAuthData, TlsServerConfig},
        },
    };
    use rama_crypto::cert::{
        CertificateAuthorityData, CertificateIdentity, LeafCertRequest, SelfSignedCaConfig,
    };
    async fn transfer(client: impl DatagramSocket, server: impl DatagramSocket, peer: SocketAddr) {
        let ca = CertificateAuthorityData::generate(SelfSignedCaConfig::default()).unwrap();
        let auth = ServerAuthData::new_issued_by(
            &ca,
            LeafCertRequest {
                config: Default::default(),
                identities: vec![CertificateIdentity::Ip(peer.ip())],
            },
        )
        .unwrap();
        let alpn = || {
            [ApplicationProtocol::from(b"rama-echo".as_slice())]
                .into_iter()
                .collect()
        };
        let settings = TlsServerConfig::new()
            .with_server_auth(auth)
            .with_alpn(alpn());
        let config = ServerConfig::try_from_rama_tls(&settings, TlsOptions::default()).unwrap();
        let server = Endpoint::build(WeakScope::detached())
            .with_server_config(config)
            .with_datagram_socket(server)
            .unwrap();
        let settings = TlsClientConfig::new()
            .try_with_server_trust_anchors([ca.certificate_chain()[0].clone()])
            .unwrap()
            .with_alpn(alpn());
        let config = ClientConfig::try_from_rama_tls(&settings, TlsOptions::default()).unwrap();
        let client = Endpoint::build(WeakScope::detached())
            .with_datagram_socket(client)
            .unwrap();
        let connecting = client
            .connect_with(config, peer, &peer.ip().to_string())
            .unwrap();
        let (outgoing, incoming) = tokio::join!(connecting, async {
            server
                .accept()
                .await
                .unwrap()
                .accept()
                .unwrap()
                .await
                .unwrap()
        });
        let outgoing = outgoing.unwrap();
        let data: Vec<_> = (0..32768).map(|i| (i % 251) as u8).collect();
        let (mut send, mut receive) = outgoing.open_bi().await.unwrap();
        send.write_all(&data).await.unwrap();
        send.finish().unwrap();
        let (mut response, mut request) = incoming.accept_bi().await.unwrap();
        assert_eq!(request.read_to_end(data.len()).await.unwrap(), data);
        response.write_all(b"verified").await.unwrap();
        response.finish().unwrap();
        assert_eq!(receive.read_to_end(8).await.unwrap(), b"verified");
        outgoing.close(0u32, b"done");
        tokio::join!(client.shutdown(), server.shutdown());
    }

    let local = SocketAddr::from(([127, 0, 0, 1], 0));
    let client = UdpPacketSocket::bind(local).await.unwrap();
    let server = UdpPacketSocket::bind(local).await.unwrap();
    let peer = server.local_addr().unwrap().into();
    tokio::time::timeout(Duration::from_secs(15), transfer(client, server, peer))
        .await
        .unwrap();
    for (a, b) in [
        ("192.0.2.1:1234", "192.0.2.2:443"),
        ("[2001:db8::1]:1234", "[2001:db8::2]:443"),
    ] {
        let peer: SocketAddr = b.parse().unwrap();
        over_udp(a.parse().unwrap(), peer, async |client, server| {
            transfer(client, server, peer).await
        })
        .await;
    }
}
