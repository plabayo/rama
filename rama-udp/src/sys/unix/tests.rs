use std::net::UdpSocket;

use super::*;
use rama_core::error::CauseExt as _;

/// RFC 9298 §3 and QUIC's path-MTU discovery need the kernel to set DF on IPv4; the
/// capability flag only says the option was accepted, so read back what it holds.
#[cfg(any(
    target_os = "linux",
    target_os = "android",
    target_os = "freebsd",
    target_vendor = "apple"
))]
#[test]
fn ipv4_sockets_never_fragment_in_the_kernel() {
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    let state = UdpSocketState::new((&socket).into(), crate::sys::SocketSetup::default()).unwrap();
    assert!(!state.may_fragment());
    #[cfg(any(target_os = "linux", target_os = "android"))]
    assert_eq!(
        get_socket_option(&socket, libc::IPPROTO_IP, libc::IP_MTU_DISCOVER).unwrap(),
        libc::IP_PMTUDISC_PROBE
    );
    #[cfg(any(target_os = "freebsd", target_vendor = "apple"))]
    assert_eq!(
        get_socket_option(&socket, libc::IPPROTO_IP, libc::IP_DONTFRAG).unwrap(),
        1
    );
}

/// A wildcard socket must send from the requested IPv4 source, not the route's default.
#[cfg(target_vendor = "apple")]
#[test]
fn ipv4_source_address_override() {
    let Some(src_ip) = rama_net::socket::interfaces()
        .unwrap()
        .iter()
        .filter(|interface| interface.is_up())
        .flat_map(|interface| interface.addresses())
        .find_map(|address| match address.address() {
            IpAddr::V4(ip)
                if !ip.is_loopback()
                    && !ip.is_unspecified()
                    && !ip.is_multicast()
                    && !ip.is_broadcast() =>
            {
                Some(ip)
            }
            _ => None,
        })
    else {
        eprintln!("skipping source override test: no alternate assigned IPv4 address");
        return;
    };

    let send = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).unwrap();
    let recv = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    recv.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    let state = UdpSocketState::new((&send).into(), crate::sys::SocketSetup::default()).unwrap();
    send.set_nonblocking(false).unwrap();

    let contents = b"hello";
    state
        .try_send(
            &(&send).into(),
            &Transmit {
                destination: recv.local_addr().unwrap(),
                ecn: None,
                contents,
                segment_size: None,
                src_ip: Some(src_ip.into()),
                src_interface: None,
            },
        )
        .unwrap();

    let mut buf = [0; 32];
    let (received, source) = recv.recv_from(&mut buf).unwrap();
    assert_eq!(&buf[..received], contents);
    assert_eq!(source.ip(), src_ip);
}

#[cfg(any(target_vendor = "apple", target_os = "linux"))]
#[test]
fn interrupted_single_receive_restores_all_buffer_capacities() {
    let mut bytes = [0_u8; 8];
    let mut bufs = [IoSliceMut::new(&mut bytes)];
    let mut meta = [RecvMeta::default()];
    let mut attempts = 0;
    let receive = |hdr: &mut libc::msghdr| {
        attempts += 1;
        assert_eq!(
            hdr.msg_namelen as usize,
            size_of::<libc::sockaddr_storage>()
        );
        assert_eq!(cmsg::MsgHdr::control_len(hdr), cmsg::LEN);
        assert_eq!(hdr.msg_flags, 0);
        assert_eq!(hdr.msg_iovlen, 1);
        if attempts == 1 {
            hdr.msg_namelen = 0;
            hdr.msg_controllen = 0;
            hdr.msg_flags = libc::MSG_TRUNC;
            hdr.msg_iovlen = 0;
            #[cfg(target_vendor = "apple")]
            // SAFETY: the platform exposes a live thread-local errno slot.
            let errno = unsafe { libc::__error() };
            #[cfg(target_os = "linux")]
            // SAFETY: the platform exposes a live thread-local errno slot.
            let errno = unsafe { libc::__errno_location() };
            // SAFETY: the slot returned by libc belongs to the current thread.
            unsafe { *errno = libc::EINTR };
            return -1;
        }
        assert_eq!(attempts, 2);
        // SAFETY: `write` needs `msg_name` aligned and valid for writes of one
        // `sockaddr_storage`: `recv_single_with` documents that `prepare_recv` set it up,
        // which points it at that much exclusively borrowed storage.
        unsafe {
            hdr.msg_name
                .cast::<libc::sockaddr_storage>()
                .write(storage_v4(Ipv4Addr::LOCALHOST, 1234));
        }
        hdr.msg_controllen = 0;
        1
    };
    // SAFETY: on success `receive` writes a zero-initialized `sockaddr_storage` with its
    // fields set through `msg_name`, leaves the control pointer alone and reports no
    // control bytes, as a successful `recvmsg` may.
    let result = unsafe { recv_single_with(&mut bufs, &mut meta, receive) }.unwrap();
    assert_eq!(result, 1);
    assert_eq!(attempts, 2);
    assert_eq!(meta[0].len, 1);
    assert!(!meta[0].truncated);
}

#[test]
fn single_receive_reports_truncation_then_would_block() {
    let receiver = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let sender = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    receiver
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    sender
        .send_to(&[7; 32], receiver.local_addr().unwrap())
        .unwrap();
    let mut bytes = [0; 8];
    let mut bufs = [IoSliceMut::new(&mut bytes)];
    let mut meta = [RecvMeta::default()];
    let socket = SockRef::from(&receiver);
    assert_eq!(recv_single(&socket, &mut bufs, &mut meta).unwrap(), 1);
    assert_eq!(meta[0].len, 8);
    assert!(meta[0].truncated);
    assert_eq!(&*bufs[0], &[7; 8]);
    receiver.set_nonblocking(true).unwrap();
    assert_eq!(
        recv_single(&socket, &mut bufs, &mut meta)
            .unwrap_err()
            .kind(),
        io::ErrorKind::WouldBlock
    );
    receiver.set_nonblocking(false).unwrap();
    sender
        .send_to(&[9; 3], receiver.local_addr().unwrap())
        .unwrap();
    assert_eq!(recv_single(&socket, &mut bufs, &mut meta).unwrap(), 1);
    assert_eq!(meta[0].len, 3);
    assert!(!meta[0].truncated);
    assert_eq!(&bufs[0][..3], &[9; 3]);
}

/// Native storage for one address family, written through the same layout
/// the kernel uses when it fills `msg_name`.
pub(super) fn storage_v4(addr: Ipv4Addr, port: u16) -> libc::sockaddr_storage {
    // SAFETY: all-zero is a valid `sockaddr_storage`, whose fields are
    // integers and address bytes.
    let mut storage: libc::sockaddr_storage = unsafe { mem::zeroed() };
    // SAFETY: `sockaddr_storage` is defined to be large enough and
    // sufficiently aligned for any address family, `sockaddr_in` included.
    let sin = unsafe { &mut *(&raw mut storage).cast::<libc::sockaddr_in>() };
    sin.sin_family = libc::AF_INET as _;
    sin.sin_port = port.to_be();
    sin.sin_addr.s_addr = u32::from_ne_bytes(addr.octets());
    storage
}

pub(super) fn storage_v6(
    addr: Ipv6Addr,
    port: u16,
    flowinfo: u32,
    scope_id: u32,
) -> libc::sockaddr_storage {
    // SAFETY: as in `storage_v4`.
    let mut storage: libc::sockaddr_storage = unsafe { mem::zeroed() };
    // SAFETY: `sockaddr_storage` is also aligned and sized for
    // `sockaddr_in6`.
    let sin6 = unsafe { &mut *(&raw mut storage).cast::<libc::sockaddr_in6>() };
    sin6.sin6_family = libc::AF_INET6 as _;
    sin6.sin6_port = port.to_be();
    sin6.sin6_addr.s6_addr = addr.octets();
    sin6.sin6_flowinfo = flowinfo;
    sin6.sin6_scope_id = scope_id;
    storage
}

/// Encode control messages into `control` and decode them the way a receive
/// does, so the platform's own `cmsghdr` layout and chain walk are what is
/// under test rather than a hand-rolled stand-in.
pub(super) fn decode_with(
    control: &mut cmsg::Aligned<[u8; cmsg::LEN]>,
    name: libc::sockaddr_storage,
    len: usize,
    original_len: usize,
    push: impl FnOnce(&mut cmsg::Encoder<'_, libc::msghdr>),
) -> io::Result<RecvMeta> {
    decode_with_flags(control, name, len, original_len, 0, push)
}

/// [`decode_with`], for a receive that reported `flags`.
pub(super) fn decode_with_flags(
    control: &mut cmsg::Aligned<[u8; cmsg::LEN]>,
    name: libc::sockaddr_storage,
    len: usize,
    original_len: usize,
    flags: libc::c_int,
    push: impl FnOnce(&mut cmsg::Encoder<'_, libc::msghdr>),
) -> io::Result<RecvMeta> {
    // SAFETY: all-zero is a valid empty `msghdr`; the control pointer and
    // length written below describe `control`, which outlives this call.
    let mut hdr: libc::msghdr = unsafe { mem::zeroed() };
    hdr.msg_control = control.0.as_mut_ptr().cast();
    hdr.msg_controllen = cmsg::LEN as _;
    {
        // SAFETY: `hdr`'s control buffer is `control`: aligned for `cmsghdr`
        // (`cmsg::Aligned`), `cmsg::LEN` initialized bytes, and reached only through
        // the encoder while it lives.
        let mut encoder = unsafe { cmsg::Encoder::new(&mut hdr) };
        push(&mut encoder);
    }
    let name = MaybeUninit::new(name);
    // SAFETY: the fixture initializes the family and matching address, and `control` is aligned, initialized and stable.
    unsafe {
        decode_recv(
            &name,
            &hdr,
            size_of::<libc::sockaddr_storage>(),
            len,
            original_len,
            flags,
        )
    }
}

/// Decode `storage`, built by [`storage_v4`] or [`storage_v6`] or zeroed.
fn decode_storage(storage: libc::sockaddr_storage) -> io::Result<SocketAddr> {
    let storage = MaybeUninit::new(storage);
    // SAFETY: the fixture initializes the family and any matching IP address.
    unsafe { decode_socket_addr(&storage, size_of::<libc::sockaddr_storage>()) }
}

/// Control messages the kernel cut short describe the datagram only in part, so the entry
/// is reported truncated, and none of them is read: not even a malformed one fails the
/// receive, which would end the socket over one peer's datagram.
#[test]
fn cut_short_control_messages_truncate_the_entry_instead_of_failing() {
    for malformed in [false, true] {
        let push = |encoder: &mut cmsg::Encoder<'_, libc::msghdr>| {
            if malformed {
                encoder
                    .push(libc::IPPROTO_IP, libc::IP_TOS, [2_u8; 3])
                    .unwrap();
            } else {
                encoder.push(libc::IPPROTO_IP, libc::IP_TOS, 2_u8).unwrap();
            }
        };
        let mut control = cmsg::Aligned([0; cmsg::LEN]);
        let complete = decode_with(&mut control, loopback_name(), 100, 100, push);
        assert_eq!(complete.is_err(), malformed);
        let mut control = cmsg::Aligned([0; cmsg::LEN]);
        let meta = decode_with_flags(
            &mut control,
            loopback_name(),
            100,
            100,
            libc::MSG_CTRUNC,
            push,
        )
        .unwrap();
        assert!(meta.truncated, "malformed: {malformed}");
        assert_eq!(meta.ecn, None, "malformed: {malformed}");
    }
}

pub(super) fn loopback_name() -> libc::sockaddr_storage {
    storage_v4(Ipv4Addr::LOCALHOST, 443)
}

/// A port is carried in network order and an address as its four octets, so
/// a peer that is not a palindrome in either would survive a byte-order
/// mistake in only one direction.
#[test]
fn the_peer_address_decodes_from_native_v4_storage() {
    let addr = decode_storage(storage_v4(Ipv4Addr::new(192, 0, 2, 7), 0x1234)).unwrap();
    assert_eq!(
        addr,
        SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 7), 0x1234))
    );
}

#[test]
fn peer_address_decoding_needs_only_the_native_prefix() {
    let peer = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 1234));
    let native = SockAddr::from(peer);
    let mut storage = MaybeUninit::<libc::sockaddr_storage>::uninit();
    // SAFETY: the separate storages hold at least `native.len()` bytes, the IPv4 address length.
    unsafe {
        ptr::copy_nonoverlapping(
            native.as_ptr().cast::<u8>(),
            storage.as_mut_ptr().cast::<u8>(),
            native.len() as usize,
        );
    }
    // SAFETY: the copy initializes the family and native IPv4 address at the start of storage.
    let decoded = unsafe { decode_socket_addr(&storage, native.len() as usize) }.unwrap();
    assert_eq!(decoded, peer);
}

/// The v6 form carries two more fields, and a scope identifier is what makes
/// a link-local reply reach the right interface.
#[test]
fn the_peer_address_decodes_from_native_v6_storage() {
    let ip: Ipv6Addr = "2001:db8::7".parse().unwrap();
    let addr = decode_storage(storage_v6(ip, 0x1234, 7, 9)).unwrap();
    assert_eq!(addr, SocketAddr::V6(SocketAddrV6::new(ip, 0x1234, 7, 9)));
}

#[test]
fn an_address_family_that_is_not_ip_is_rejected() {
    // SAFETY: all-zero is a valid `sockaddr_storage`.
    let mut storage: libc::sockaddr_storage = unsafe { mem::zeroed() };
    storage.ss_family = libc::AF_UNIX as _;
    let error = decode_storage(storage).unwrap_err();
    assert_eq!(
        error
            .get_ref()
            .unwrap()
            .context_value::<libc::c_int>("family"),
        Some(&libc::AF_UNIX)
    );
}

/// Without a segmentation control message the read is one datagram, and
/// every optional piece of metadata stays absent rather than defaulting to
/// a value a caller could mistake for one the kernel reported.
#[test]
fn a_receive_without_control_messages_reports_one_whole_datagram() {
    let mut control = cmsg::Aligned([0; cmsg::LEN]);
    let meta = decode_with(&mut control, loopback_name(), 1200, 1200, |_| {}).unwrap();

    assert_eq!(meta.len, 1200);
    assert_eq!(meta.stride, 1200);
    assert!(!meta.truncated);
    assert_eq!(meta.ecn, None);
    assert_eq!(meta.dst_ip, None);
    assert_eq!(meta.interface_index, None);
    assert_eq!(meta.original_destination, None);
    assert_eq!(meta.timestamp, None);
}

/// Truncation is inferred from the lengths even when the receive call did
/// not flag it, and the stride stays the datagram's original length so a
/// truncated entry is never mistaken for several segments.
#[test]
fn a_datagram_longer_than_the_buffer_is_reported_as_truncated() {
    let mut control = cmsg::Aligned([0; cmsg::LEN]);
    let meta = decode_with(&mut control, loopback_name(), 512, 1200, |_| {}).unwrap();

    assert!(meta.truncated);
    assert_eq!(meta.len, 512);
    assert_eq!(meta.original_len, 1200);
    assert_eq!(meta.stride, 1200);
}

/// BSD kernels can report truncation through the flag alone, with a length
/// that already matches the copied prefix.
#[test]
fn the_truncation_flag_alone_marks_a_datagram_truncated() {
    let mut control = cmsg::Aligned([0; cmsg::LEN]);
    let meta =
        decode_with_flags(&mut control, loopback_name(), 8, 8, libc::MSG_TRUNC, |_| {}).unwrap();

    assert!(meta.truncated);
    assert_eq!(meta.len, 8);
}

/// A control message the kernel could not fit is gone, and with it perhaps
/// the segment size that splits a coalesced read: the whole entry is marked
/// truncated so it is dropped, never handed on as one datagram nor failing
/// the socket.
#[test]
fn a_receive_whose_control_data_was_truncated_is_marked_truncated() {
    let mut control = cmsg::Aligned([0; cmsg::LEN]);
    let meta = decode_with_flags(
        &mut control,
        loopback_name(),
        4000,
        4000,
        libc::MSG_CTRUNC,
        |encoder| {
            encoder
                .push(libc::IPPROTO_IP, libc::IP_TOS, 0b10_u8)
                .unwrap();
        },
    )
    .unwrap();

    assert!(meta.truncated);
    assert_eq!(meta.stride, 4000);
    assert_eq!(
        meta.ecn, None,
        "control data past a truncation is not trusted"
    );
}

/// The single-message receive reports a datagram longer than its buffer
/// as truncated rather than dropping it, and an empty queue afterwards
/// ends the call with `WouldBlock` instead of retrying on stale flags.
#[test]
fn the_single_message_receive_reports_truncation_and_then_would_block() {
    let receiver = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    // Block instead of polling, since loopback delivery can be asynchronous.
    receiver
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let sender = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    sender
        .send_to(&[7; 16], receiver.local_addr().unwrap())
        .unwrap();

    let socket = SockRef::from(&receiver);
    let mut buffer = [0; 8];
    let mut meta = [RecvMeta::default()];
    let received = recv_single(&socket, &mut [IoSliceMut::new(&mut buffer)], &mut meta).unwrap();
    assert_eq!(received, 1);
    assert!(meta[0].truncated);
    assert_eq!(meta[0].len, buffer.len());
    assert_eq!(buffer, [7; 8]);
    assert_eq!(meta[0].addr, sender.local_addr().unwrap());

    receiver.set_nonblocking(true).unwrap();
    let error = recv_single(&socket, &mut [IoSliceMut::new(&mut buffer)], &mut meta).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::WouldBlock);
}

#[test]
fn the_ecn_codepoint_decodes_from_the_v4_traffic_class() {
    let mut control = cmsg::Aligned([0; cmsg::LEN]);
    let meta = decode_with(&mut control, loopback_name(), 1, 1, |encoder| {
        encoder
            .push(libc::IPPROTO_IP, libc::IP_TOS, 0b10_u8)
            .unwrap();
    })
    .unwrap();

    assert_eq!(meta.ecn, Some(EcnCodepoint::Ect0));
}

#[test]
fn a_connected_send_names_a_destination_with_different_flow_information() {
    let peer = SocketAddrV6::new(Ipv6Addr::LOCALHOST, 443, 7, 0).into();
    let destination = SocketAddrV6::new(Ipv6Addr::LOCALHOST, 443, 8, 0).into();
    assert!(super::super::is_connected_peer(Some(peer), peer));
    assert!(!super::super::is_connected_peer(Some(peer), destination));
}

#[test]
fn a_short_v6_peer_is_rejected_at_the_receive_boundary() {
    let mut buffer = [0];
    let mut slots = [IoSliceMut::new(&mut buffer)];
    let mut metadata = [RecvMeta::default()];
    let receive = |hdr: &mut libc::msghdr| {
        // SAFETY: receive supplies writable aligned address storage through the header.
        unsafe {
            hdr.msg_name
                .cast::<libc::sockaddr_storage>()
                .write(storage_v6(Ipv6Addr::LOCALHOST, 443, 7, 3))
        };
        hdr.msg_namelen = (size_of::<libc::sockaddr_in6>() - 1) as _;
        hdr.msg_controllen = 0;
        1
    };
    // SAFETY: the fixture initializes the address storage and supplies the reported length.
    let error = unsafe { recv_single_with(&mut slots, &mut metadata, receive) }.unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::InvalidData);
}
