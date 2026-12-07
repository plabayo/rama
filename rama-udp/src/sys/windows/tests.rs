use super::*;

use std::{cell::RefCell, net::UdpSocket};

use windows_sys::Win32::System::IO::OVERLAPPED;

#[test]
fn discard_does_not_require_address_or_control_data_with_uro_enabled() {
    for address in ["127.0.0.1:0", "[::1]:0"] {
        let socket = UdpSocket::bind(address).unwrap();
        socket
            .set_read_timeout(Some(std::time::Duration::from_secs(2)))
            .unwrap();
        let source = UdpSocket::bind(address).unwrap();
        let state =
            UdpSocketState::new((&socket).into(), crate::sys::SocketSetup::default()).unwrap();
        set_socket_option(
            &socket,
            WinSock::IPPROTO_UDP,
            WinSock::UDP_RECV_MAX_COALESCED_SIZE,
            65_507,
        )
        .unwrap();
        let destination = socket.local_addr().unwrap();
        source.send_to(&[1; 1400], destination).unwrap();
        // SAFETY: `state` belongs to the socket borrowed for this call.
        let discarded = unsafe { state.discard(&(&socket).into()) }.unwrap();
        assert_eq!(discarded, 1);
        source.send_to(b"next", destination).unwrap();
        let mut next = [0; 8];
        let (len, _) = socket.recv_from(&mut next).unwrap();
        assert_eq!(&next[..len], b"next");
    }
}

thread_local! {
    /// Whether each call of a fake `WSASendMsg` on this thread named a destination.
    static NAMED: RefCell<Vec<bool>> = const { RefCell::new(Vec::new()) };
}

/// A `WSASendMsg` that refuses a named destination with `WSAEISCONN`, as a provider
/// that refuses one on a connected socket would, and sends unnamed.
///
/// # Safety
///
/// `msg` must point to a `WSAMSG` valid for reads.
unsafe extern "system" fn refuse_named(
    _: WinSock::SOCKET,
    msg: *const WinSock::WSAMSG,
    _: u32,
    _: *mut u32,
    _: *mut OVERLAPPED,
    _: WinSock::LPWSAOVERLAPPED_COMPLETION_ROUTINE,
) -> i32 {
    // SAFETY: this function's contract makes `msg` valid for reads.
    let named = !unsafe { (*msg).name }.is_null();
    fake_send(named, named)
}

/// A `WSASendMsg` that refuses every send with `WSAEISCONN`.
///
/// # Safety
///
/// `msg` must point to a `WSAMSG` valid for reads.
unsafe extern "system" fn refuse_all(
    _: WinSock::SOCKET,
    msg: *const WinSock::WSAMSG,
    _: u32,
    _: *mut u32,
    _: *mut OVERLAPPED,
    _: WinSock::LPWSAOVERLAPPED_COMPLETION_ROUTINE,
) -> i32 {
    // SAFETY: this function's contract makes `msg` valid for reads.
    let named = !unsafe { (*msg).name }.is_null();
    fake_send(named, true)
}

fn fake_send(named: bool, refuse: bool) -> i32 {
    NAMED.with_borrow_mut(|calls| calls.push(named));
    if !refuse {
        return 0;
    }
    // SAFETY: `WSASetLastError` has no preconditions; it sets the calling thread's last
    // error, which `send` reads right after this returns.
    unsafe { WinSock::WSASetLastError(WinSock::WSAEISCONN) };
    WinSock::SOCKET_ERROR
}

/// What `send` through `fake` returns, and whether each call it made named a destination.
fn send_through(
    socket: &UdpSocket,
    destination: std::net::SocketAddr,
    fake: WinSock::LPFN_WSASENDMSG,
) -> (Result<(), Option<i32>>, Vec<bool>) {
    NAMED.with_borrow_mut(Vec::clear);
    let transmit = Transmit {
        destination,
        ecn: None,
        contents: b"datagram",
        segment_size: None,
        src_ip: None,
        src_interface: None,
    };
    // SAFETY: `send` needs `fake` sound to call as `WSASendMsg` on the open `socket`: it
    // reads only the `WSAMSG` that `send` passes (valid for reads, as `WSASendMsg`
    // requires) and returns right away.
    let result = unsafe { send(&UdpSockRef::from(socket), &transmit, fake, false, false) };
    (
        result.map_err(|error| error.raw_os_error()),
        NAMED.with_borrow_mut(mem::take),
    )
}

/// A send refused with `WSAEISCONN` is retried once without a name, and only when its
/// destination is the peer the socket is connected to.
#[test]
fn refused_named_send_retries_unnamed_only_to_the_peer() {
    let peer = UdpSocket::bind("127.0.0.1:0").unwrap();
    let peer_addr = peer.local_addr().unwrap();
    let connected = UdpSocket::bind("127.0.0.1:0").unwrap();
    connected.connect(peer_addr).unwrap();
    let unconnected = UdpSocket::bind("127.0.0.1:0").unwrap();
    let elsewhere = std::net::SocketAddr::from((Ipv4Addr::LOCALHOST, 9));
    let mapped_peer = std::net::SocketAddr::new(
        IpAddr::V6(Ipv4Addr::LOCALHOST.to_ipv6_mapped()),
        peer_addr.port(),
    );
    let refused = Err(Some(WinSock::WSAEISCONN));

    for destination in [peer_addr, mapped_peer] {
        assert_eq!(
            send_through(&connected, destination, Some(refuse_named)),
            (Ok(()), vec![true, false]),
            "{destination}"
        );
    }
    assert_eq!(
        send_through(&connected, elsewhere, Some(refuse_named)),
        (refused, vec![true])
    );
    assert_eq!(
        send_through(&unconnected, peer_addr, Some(refuse_named)),
        (refused, vec![true])
    );
    assert_eq!(
        send_through(&connected, peer_addr, Some(refuse_all)),
        (refused, vec![true, false])
    );
}

/// A closed loopback port: one a socket was bound to and released.
fn closed_port() -> std::net::SocketAddr {
    UdpSocket::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
}

/// Receive one datagram on `socket` through `state`, blocking for at most five seconds.
///
/// # Safety
///
/// The caller must ensure that `state` was created for `socket`.
unsafe fn receive_blocking(
    state: &UdpSocketState,
    socket: &UdpSocket,
    buffer: &mut [u8],
) -> io::Result<RecvMeta> {
    socket.set_nonblocking(false).unwrap();
    socket
        .set_read_timeout(Some(std::time::Duration::from_secs(5)))
        .unwrap();
    let mut bufs = [IoSliceMut::new(buffer)];
    let mut meta = [RecvMeta::default()];
    // SAFETY: `recv` needs the open socket `state` was created for: `socket` is open for
    // its borrow, and this function's contract makes it that socket.
    unsafe { state.recv(&UdpSockRef::from(socket), &mut bufs, &mut meta) }?;
    Ok(meta[0])
}

/// A port-unreachable reply to an earlier send leaves the next receive of an unconnected
/// socket to the datagram waiting for it.
#[test]
fn an_unconnected_receive_is_not_failed_by_an_earlier_unreachable_send() {
    let receiver = UdpSocket::bind("127.0.0.1:0").unwrap();
    let state =
        UdpSocketState::new((&receiver).into(), crate::sys::SocketSetup::default()).unwrap();
    let closed = closed_port();
    receiver.send_to(b"void", closed).unwrap();

    // Loopback replies arrive in order: once the witness sees its own, the receiver's is in.
    let witness = UdpSocket::bind("127.0.0.1:0").unwrap();
    witness
        .set_read_timeout(Some(std::time::Duration::from_secs(5)))
        .unwrap();
    witness.send_to(b"void", closed).unwrap();
    let error = witness.recv_from(&mut [0; 8]).unwrap_err();
    assert_eq!(
        error.kind(),
        io::ErrorKind::ConnectionReset,
        "Winsock reports a port-unreachable on loopback: {error}"
    );

    let peer = UdpSocket::bind("127.0.0.1:0").unwrap();
    peer.send_to(b"hello", receiver.local_addr().unwrap())
        .unwrap();
    let mut buffer = [0; 16];
    // SAFETY: `state` was created for `receiver` above.
    let meta = unsafe { receive_blocking(&state, &receiver, &mut buffer) }
        .expect("the receive returns the waiting datagram");
    assert_eq!(&buffer[..meta.len], b"hello");
    assert_eq!(meta.addr, peer.local_addr().unwrap());
}

/// A connected socket keeps reporting its peer's closed port, as Unix does.
#[test]
fn a_connected_receive_reports_the_peer_port_closed() {
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    socket.connect(closed_port()).unwrap();
    let state = UdpSocketState::new((&socket).into(), crate::sys::SocketSetup::default()).unwrap();
    socket.send(b"void").unwrap();
    // SAFETY: `state` was created for `socket` above.
    let error = unsafe { receive_blocking(&state, &socket, &mut [0; 8]) }.unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::ConnectionReset, "{error}");
}

/// A plain socket connected after binding still reports its peer's closed port: only
/// packet sockets turn port-unreachable reports off.
#[test]
fn a_plain_socket_connected_after_binding_reports_the_peer_port_closed() {
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    stop_time_exceeded_reports(&socket);
    socket.connect(closed_port()).unwrap();
    socket
        .set_read_timeout(Some(std::time::Duration::from_secs(5)))
        .unwrap();
    socket.send(b"void").unwrap();
    let error = socket.recv(&mut [0; 8]).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::ConnectionReset, "{error}");
}

#[test]
fn per_datagram_icmp_errors_read_as_resets() {
    for code in [WinSock::WSAECONNRESET, WinSock::WSAENETRESET] {
        let error = receive_failure(io::Error::from_raw_os_error(code)).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::ConnectionReset, "{code}");
    }
    receive_failure(io::Error::from_raw_os_error(WinSock::WSAEMSGSIZE)).unwrap();
    let error = receive_failure(io::Error::from_raw_os_error(WinSock::WSAENOTSOCK)).unwrap_err();
    assert_ne!(error.kind(), io::ErrorKind::ConnectionReset);
}

/// Payload and control truncation both mark the datagram, so it is dropped
/// without failing the socket.
#[test]
fn receive_flags_mark_payload_and_control_truncation() {
    assert!(!datagram_truncated(0));
    for flags in [
        WinSock::MSG_TRUNC,
        WinSock::MSG_PARTIAL,
        WinSock::MSG_CTRUNC,
        WinSock::MSG_CTRUNC | WinSock::MSG_TRUNC,
        WinSock::MSG_CTRUNC | WinSock::MSG_PARTIAL,
    ] {
        assert!(datagram_truncated(flags), "{flags:#x}");
    }
}
