//! For the two-adapter fixture, set `RAMA_TEST_WIN_ROUTE_BIND` (local IP, including a
//! wildcard), `RAMA_TEST_WIN_ROUTE_PEER` (UDP echo socket address, with IPv6 scope if
//! needed), and `RAMA_TEST_WIN_ROUTE_INDEX` (family-specific interface index).
//! Use a peer reachable only through the intended adapter or verify egress with a capture.
//! `RAMA_TEST_WIN_ROUTE_SOURCE` can pin the expected source for wildcard binds.
//! `RAMA_TEST_WIN_ROUTE_PREBIND_OK` and `RAMA_TEST_WIN_ROUTE_POSTBIND_OK` default to
//! `true`. Run with `--ignored --nocapture` for prebind and postbind diagnostics.

use super::super::fixture_var;
use super::*;
use crate::{address::SocketAddress, socket::SocketOptions};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;
use tokio::{net::UdpSocket, time::timeout};
use windows_sys::Win32::{
    NetworkManagement::IpHelper::GetBestInterfaceEx, Networking::WinSock::getsockopt,
};

fn route_index(address: SocketAddr) -> NonZeroU32 {
    let address: socket2::SockAddr = address.into();
    let mut index = 0;
    // SAFETY: address contains a live sockaddr and index is writable.
    let status = unsafe { GetBestInterfaceEx(address.as_ptr().cast(), &raw mut index) };
    assert_eq!(status, 0, "could not query the loopback route");
    NonZeroU32::new(index).unwrap()
}

fn read_index(socket: &Socket, domain: Domain, index: NonZeroU32) -> u32 {
    let interface = UnicastInterface::new(domain, index).unwrap();
    let mut value = 0u32;
    let mut len = size_of::<u32>() as i32;
    // SAFETY: Winsock can write a DWORD and its length into the supplied buffers.
    let status = unsafe {
        getsockopt(
            socket.as_raw_socket() as _,
            interface.level,
            interface.option,
            (&raw mut value).cast(),
            &raw mut len,
        )
    };
    assert_eq!(status, 0);
    assert_eq!(len as usize, size_of::<u32>());
    value
}

#[test]
fn encodes_family_specific_index_and_scopes_only_unzoned_link_local() {
    let index = NonZeroU32::new(0x0012_3456).unwrap();
    let ipv4 = UnicastInterface::new(Domain::IPv4, index).unwrap();
    assert_eq!(ipv4.value.to_ne_bytes(), [0, 0x12, 0x34, 0x56]);
    let ipv6 = UnicastInterface::new(Domain::IPv6, index).unwrap();
    assert_eq!(ipv6.value, index.get());

    let options = SocketOptions {
        interface_index: Some(index),
        ..SocketOptions::default_udp()
    };
    for (input, expected) in [
        ("[fe90::1]:81", "[fe90::1%1193046]:81"),
        ("[fe80::1%2]:81", "[fe80::1%2]:81"),
        ("[2001:db8::1]:81", "[2001:db8::1]:81"),
        ("127.0.0.1:81", "127.0.0.1:81"),
    ] {
        let address = options
            .resolve_interface_zone(input.parse().unwrap())
            .unwrap();
        assert!(address.eq_exact(&expected.parse().unwrap()));
    }
}

fn indexed_udp_socket(address: SocketAddr, index: NonZeroU32, prebind: bool) -> io::Result<Socket> {
    let domain = address.into();
    let mut options = SocketOptions::default_udp();
    if prebind {
        options.address = Some(address.into());
        options.interface_index = Some(index);
        options.try_build_socket(domain)
    } else {
        let socket = options.try_build_socket(domain)?;
        options.interface_index = Some(index);
        let address = options.resolve_interface_zone(address.into())?;
        socket.bind(&address.into())?;
        UnicastInterface::new(domain, index)?.apply(&socket)?;
        Ok(socket)
    }
}

async fn route_echo(
    socket: Socket,
    peer: SocketAddr,
    expected_source: Option<IpAddr>,
    payload: &[u8],
) -> io::Result<()> {
    socket.set_nonblocking(true)?;
    let socket = UdpSocket::from_std(socket.into())?;
    socket.connect(peer).await?;
    if let Some(ip) = expected_source {
        assert_eq!(socket.local_addr()?.ip(), ip);
    }
    socket.send(payload).await?;
    let mut bytes = [0; 16];
    let len = socket.recv(&mut bytes).await?;
    assert_eq!(&bytes[..len], payload);
    Ok(())
}

#[tokio::test]
async fn windows_unicast_interface_v4_v6() {
    for ip in [
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        IpAddr::V6(Ipv6Addr::LOCALHOST),
    ] {
        let address = SocketAddr::new(ip, 0);
        let domain = address.into();
        let index = route_index(address);
        let receiver = UdpSocket::bind(address).await.unwrap();
        let target = receiver.local_addr().unwrap();
        let wildcard = if ip.is_ipv4() {
            Ipv4Addr::UNSPECIFIED.into()
        } else {
            Ipv6Addr::UNSPECIFIED.into()
        };
        for bind in [ip, wildcard] {
            for prebind in [true, false] {
                let socket = indexed_udp_socket(SocketAddr::new(bind, 0), index, prebind).unwrap();
                assert_eq!(read_index(&socket, domain, index), index.get());
                let port = socket.local_addr().unwrap().as_socket().unwrap().port();
                let expected_source = (!bind.is_unspecified()).then_some(ip);
                let echo = async {
                    let mut bytes = [0; 8];
                    let (len, peer) = receiver.recv_from(&mut bytes).await?;
                    assert_eq!(peer, SocketAddr::new(ip, port));
                    assert_eq!(&bytes[..len], b"hello");
                    receiver.send_to(&bytes[..len], peer).await?;
                    Ok(())
                };
                timeout(Duration::from_secs(3), async {
                    tokio::try_join!(route_echo(socket, target, expected_source, b"hello"), echo)
                })
                .await
                .unwrap()
                .unwrap();
            }
        }

        let listener = std::net::TcpListener::bind(address).unwrap();
        let mut options = SocketOptions::default_tcp();
        options.address = Some(SocketAddress::new(ip, 0));
        options.interface_index = Some(index);
        let client = options.try_build_socket(domain).unwrap();
        assert_eq!(read_index(&client, domain, index), index.get());
        client
            .connect_timeout(
                &listener.local_addr().unwrap().into(),
                Duration::from_secs(3),
            )
            .unwrap();
        assert_eq!(
            listener.accept().unwrap().1,
            client.local_addr().unwrap().as_socket().unwrap()
        );
    }
}

#[tokio::test]
#[ignore = "requires two Windows adapters and a route-specific UDP echo peer"]
async fn two_adapter_interface_index_route() {
    let (Some(bind), Some(peer), Some(index)) = (
        fixture_var::<IpAddr>("RAMA_TEST_WIN_ROUTE_BIND"),
        fixture_var::<SocketAddr>("RAMA_TEST_WIN_ROUTE_PEER"),
        fixture_var::<NonZeroU32>("RAMA_TEST_WIN_ROUTE_INDEX"),
    ) else {
        eprintln!(
            "skipping two-adapter fixture: set RAMA_TEST_WIN_ROUTE_BIND, RAMA_TEST_WIN_ROUTE_PEER and RAMA_TEST_WIN_ROUTE_INDEX"
        );
        return;
    };
    assert_eq!(
        bind.is_ipv4(),
        peer.is_ipv4(),
        "fixture families must match"
    );
    let expected_source = fixture_var("RAMA_TEST_WIN_ROUTE_SOURCE")
        .or_else(|| (!bind.is_unspecified()).then_some(bind));
    for (prebind, label, expected) in [
        (
            true,
            "prebind",
            fixture_var("RAMA_TEST_WIN_ROUTE_PREBIND_OK"),
        ),
        (
            false,
            "postbind",
            fixture_var("RAMA_TEST_WIN_ROUTE_POSTBIND_OK"),
        ),
    ] {
        let result = timeout(Duration::from_secs(5), async {
            let socket = indexed_udp_socket(SocketAddr::new(bind, 0), index, prebind)?;
            route_echo(socket, peer, expected_source, label.as_bytes()).await
        })
        .await;
        eprintln!("{label} UDP echo: {result:?}");
        assert_eq!(
            matches!(result, Ok(Ok(()))),
            expected.unwrap_or(true),
            "{label} echo outcome"
        );
    }
}

#[test]
fn rejects_invalid_index_domain_and_effective_dual_stack() {
    let mut options = SocketOptions::default_udp();
    options.interface_index = NonZeroU32::new(0x0100_0000);
    for domain in [Domain::IPv4, Domain::Unix] {
        assert_eq!(
            options.try_build_socket(domain).unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
    }

    options.interface_index = Some(route_index("[::1]:0".parse().unwrap()));
    options.only_v6_best_effort = Some(false);
    assert_eq!(
        options.try_build_socket(Domain::IPv6).unwrap_err().kind(),
        io::ErrorKind::InvalidInput
    );
    options.only_v6 = Some(true);
    assert!(
        options
            .try_build_socket(Domain::IPv6)
            .unwrap()
            .only_v6()
            .unwrap()
    );

    options.interface_index = NonZeroU32::new(u32::MAX);
    assert!(
        options
            .try_build_socket(Domain::IPv6)
            .unwrap_err()
            .raw_os_error()
            .is_some()
    );
}
