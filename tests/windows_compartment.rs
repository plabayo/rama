//! Run with `cargo test --locked -p rama --features udp,tcp --test windows_compartment -- --ignored --nocapture`.
//! Set `RAMA_TEST_WIN_COMPARTMENT` to select this fixture, then supply
//! `RAMA_TEST_WIN_HOME_IP` and `RAMA_TEST_WIN_FOREIGN_IP`.
//! Supply the same-family `RAMA_TEST_WIN_ROUTE_INDEX` and `RAMA_TEST_WIN_HOME_INDEX`, with the latter
//! assigned only in the home compartment. Set `RAMA_TEST_WIN_UDP_PEER` and `RAMA_TEST_WIN_TCP_PEER` to
//! echo endpoints reachable only over the foreign adapter. Confirm source and egress at the peer.
//! Use non-link-local fixture addresses here. The rama-net round trip covers IPv6 scope IDs.

#![cfg(all(windows, feature = "tcp", feature = "udp"))]

use rama::{
    error::{BoxError, BoxErrorExt as _, ErrorContext as _},
    net::{address::SocketAddress, socket::SocketOptions, stream::Socket as _},
    tcp::client::TcpStreamConnector as _,
    udp::{
        DatagramFeature, DatagramSenderExt as _, DatagramSocket as _, DatagramSocketExt as _,
        SendDatagram, UdpSocketConfig, UdpSocketFactory,
    },
};
use std::{
    env,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket},
    num::NonZeroU32,
    str::FromStr,
    sync::Arc,
    thread,
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt as _, AsyncWriteExt as _},
    runtime::Builder,
    time::timeout,
};

const LIMIT: Duration = Duration::from_secs(5);
const PAYLOAD: &[u8] = b"rama compartment";

fn fixture<T: FromStr>(name: &str) -> Result<T, BoxError> {
    env::var(name)
        .ok()
        .and_then(|value| value.parse().ok())
        .ok_or_else(|| BoxError::from_static_str("missing or invalid fixture value"))
        .context_field("variable", name.to_owned())
}

async fn tcp_echo(options: SocketOptions, peer: SocketAddr) -> Result<IpAddr, BoxError> {
    let mut stream = Arc::new(options).connect(peer).await?;
    let mut reply = [0; PAYLOAD.len()];
    stream.write_all(PAYLOAD).await?;
    stream.read_exact(&mut reply).await?;
    assert_eq!(&reply, PAYLOAD);
    Ok(stream.local_addr()?.ip_addr())
}

async fn udp_echo(
    options: SocketOptions,
    bind: SocketAddr,
    peer: SocketAddr,
) -> Result<(IpAddr, Option<u32>), BoxError> {
    let factory = UdpSocketFactory::new(
        UdpSocketConfig::new()
            .with_socket_options(options)
            .with_required_feature(DatagramFeature::ReceiveLocalIp),
    );
    let mut socket = factory.bind(bind).await?;
    socket
        .create_sender()
        .send(SendDatagram::new(peer, PAYLOAD))
        .await?;
    let mut reply = [0; PAYLOAD.len()];
    let received = socket.recv(&mut reply).await?;
    assert_eq!(&reply[..received.len], PAYLOAD);
    assert_eq!(received.peer, SocketAddress::from(peer));
    Ok((received.local.ip_addr(), received.interface_index))
}

#[test]
#[ignore = "requires a foreign Windows compartment and route-specific echo peers"]
fn foreign_compartment_connectors_reach_exclusive_peers() -> Result<(), BoxError> {
    if env::var_os("RAMA_TEST_WIN_COMPARTMENT").is_none() {
        eprintln!("set RAMA_TEST_WIN_COMPARTMENT and the peer fixture settings to run this test");
        return Ok(());
    }
    let compartment = fixture::<NonZeroU32>("RAMA_TEST_WIN_COMPARTMENT")?;
    let home = fixture::<IpAddr>("RAMA_TEST_WIN_HOME_IP")?;
    let foreign = fixture::<IpAddr>("RAMA_TEST_WIN_FOREIGN_IP")?;
    let home_index = fixture::<NonZeroU32>("RAMA_TEST_WIN_HOME_INDEX")?;
    let foreign_index = fixture::<NonZeroU32>("RAMA_TEST_WIN_ROUTE_INDEX")?;
    let tcp_peer = fixture::<SocketAddr>("RAMA_TEST_WIN_TCP_PEER")?;
    let udp_peer = fixture::<SocketAddr>("RAMA_TEST_WIN_UDP_PEER")?;
    assert_ne!(home_index, foreign_index);
    assert_ne!(home, foreign);
    for ip in [home, tcp_peer.ip(), udp_peer.ip()] {
        assert_eq!(
            ip.is_ipv4(),
            foreign.is_ipv4(),
            "fixture families must match"
        );
    }
    let wildcard = if foreign.is_ipv4() {
        IpAddr::V4(Ipv4Addr::UNSPECIFIED)
    } else {
        IpAddr::V6(Ipv6Addr::UNSPECIFIED)
    };
    let foreign_address = SocketAddr::new(foreign, 0);
    let wildcard_address = SocketAddr::new(wildcard, 0);
    let domain = foreign_address.into();

    thread::spawn(move || {
        Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(async {
                let home_udp = SocketOptions {
                    address: Some((home, 0).into()),
                    interface_index: Some(home_index),
                    ..SocketOptions::default_udp()
                };
                home_udp.try_build_socket(domain).unwrap();
                UdpSocket::bind((home, 0)).unwrap();
                UdpSocket::bind(foreign_address).unwrap_err();
                assert!(
                    !matches!(
                        timeout(LIMIT, tcp_echo(SocketOptions::default_tcp(), tcp_peer)).await,
                        Ok(Ok(_))
                    ),
                    "TCP peer is reachable from home"
                );
                assert!(
                    !matches!(
                        timeout(
                            LIMIT,
                            udp_echo(home_udp.clone(), wildcard_address, udp_peer)
                        )
                        .await,
                        Ok(Ok(_))
                    ),
                    "UDP peer is reachable on the home interface"
                );

                let wrong_index = SocketOptions {
                    compartment: Some(compartment),
                    ..home_udp
                };
                let result =
                    timeout(LIMIT, udp_echo(wrong_index, wildcard_address, udp_peer)).await;
                assert!(
                    !matches!(result, Ok(Ok(_))),
                    "foreign UDP reached the peer with the home interface index"
                );
                eprintln!("foreign UDP with home interface index: {result:?}");

                for interface_index in [None, Some(foreign_index)] {
                    for address in [
                        None,
                        Some(wildcard_address.into()),
                        Some(foreign_address.into()),
                    ] {
                        let options = SocketOptions {
                            address,
                            compartment: Some(compartment),
                            interface_index,
                            ..SocketOptions::default_tcp()
                        };
                        let source = timeout(LIMIT, tcp_echo(options, tcp_peer))
                            .await
                            .unwrap()
                            .unwrap();
                        assert_eq!(source, foreign);
                        eprintln!("TCP bind {address:?}, index {interface_index:?}: source {source}");
                    }
                    for bind in [wildcard_address, foreign_address] {
                        let options = SocketOptions {
                            compartment: Some(compartment),
                            interface_index,
                            ..SocketOptions::default_udp()
                        };
                        let (local, index) = timeout(LIMIT, udp_echo(options, bind, udp_peer))
                            .await
                            .unwrap()
                            .unwrap();
                        assert_eq!(local, foreign);
                        assert_eq!(index, Some(foreign_index.get()));
                        eprintln!("UDP bind {bind}, index {interface_index:?}: local {local}, received on {index:?}");
                    }
                    UdpSocket::bind((home, 0)).unwrap();
                    UdpSocket::bind(foreign_address).unwrap_err();
                }
            });
    })
    .join()
    .unwrap();
    Ok(())
}
