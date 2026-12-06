use super::*;
use crate::{address::SocketAddress, socket::SocketOptions};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, UdpSocket};
use std::time::Duration;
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

    for (input, expected) in [
        ("[fe90::1]:81", "[fe90::1%1193046]:81"),
        ("[fe80::1%2]:81", "[fe80::1%2]:81"),
        ("[2001:db8::1]:81", "[2001:db8::1]:81"),
        ("127.0.0.1:81", "127.0.0.1:81"),
    ] {
        assert_eq!(
            scope_link_local(input.parse().unwrap(), Some(index)),
            expected.parse::<SocketAddr>().unwrap()
        );
    }
}

#[test]
fn windows_unicast_interface_v4_v6() {
    for ip in [
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        IpAddr::V6(Ipv6Addr::LOCALHOST),
    ] {
        let address = SocketAddr::new(ip, 0);
        let domain = address.into();
        let index = route_index(address);
        let mut options = SocketOptions::default_udp();
        options.address = Some(SocketAddress::new(ip, 0));
        options.interface_index = Some(index);
        let socket = options.try_build_socket(domain).unwrap();
        assert_eq!(read_index(&socket, domain, index), index.get());

        let receiver = UdpSocket::bind(address).unwrap();
        receiver
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        let sender: UdpSocket = socket.into();
        sender
            .send_to(b"hello", receiver.local_addr().unwrap())
            .unwrap();
        let mut bytes = [0; 8];
        let (len, peer) = receiver.recv_from(&mut bytes).unwrap();
        assert_eq!(&bytes[..len], b"hello");
        assert_eq!(peer, sender.local_addr().unwrap());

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
