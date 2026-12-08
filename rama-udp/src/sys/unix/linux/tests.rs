use super::*;
use crate::sys::unix::tests::*;

#[cfg(target_os = "linux")]
#[tokio::test]
async fn send_retries_one_queued_error_only_while_reports_are_active() {
    use crate::{SendDatagram, sys::SocketSetup};

    let socket = tokio::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .unwrap();
    let state = UdpSocketState::new((&socket).into(), SocketSetup::default()).unwrap();
    let destination = socket.local_addr().unwrap();
    let datagram = SendDatagram::new(destination, b"packet");
    let transmit = Transmit::new(destination, &datagram);

    for (reporting, expected_attempts) in [(false, 2), (true, 3)] {
        if reporting {
            state.icmp_reports().acquire(&socket).unwrap();
        }
        let mut attempts = 0;
        let error = send_with_retry(&state, &transmit, || {
            attempts += 1;
            assert!(attempts <= expected_attempts, "unexpected send retry");
            let errno = if attempts == 1 {
                libc::EINTR
            } else {
                libc::ECONNREFUSED
            };
            // SAFETY: libc exposes the live errno slot of this thread.
            let errno_slot = unsafe { libc::__errno_location() };
            // SAFETY: errno_slot points to this thread's writable errno.
            unsafe { *errno_slot = errno };
            -1
        })
        .unwrap_err();
        assert_eq!(error.raw_os_error(), Some(libc::ECONNREFUSED));
        assert_eq!(attempts, expected_attempts);
    }
}

#[cfg(target_os = "linux")]
#[test]
fn interrupted_batch_receive_restores_every_header() {
    let mut first = [0_u8; 8];
    let mut second = [0_u8; 8];
    let mut bufs = [IoSliceMut::new(&mut first), IoSliceMut::new(&mut second)];
    let mut meta = [RecvMeta::default(); 2];
    let mut attempts = 0;
    let receive = |hdrs: &mut [libc::mmsghdr; BATCH_SIZE], count: usize| {
        attempts += 1;
        assert_eq!(count, 2);
        for entry in &mut hdrs[..count] {
            let hdr = &mut entry.msg_hdr;
            assert_eq!(
                hdr.msg_namelen as usize,
                size_of::<libc::sockaddr_storage>()
            );
            assert_eq!(cmsg::MsgHdr::control_len(hdr), cmsg::LEN);
            assert_eq!(hdr.msg_flags, 0);
            assert_eq!(hdr.msg_iovlen, 1);
            assert_eq!(entry.msg_len, 0);
        }
        if attempts == 1 {
            for entry in &mut hdrs[..count] {
                entry.msg_hdr.msg_namelen = 0;
                entry.msg_hdr.msg_controllen = 0;
                entry.msg_hdr.msg_flags = libc::MSG_TRUNC | libc::MSG_CTRUNC;
                entry.msg_hdr.msg_iovlen = 0;
                entry.msg_len = 9_999;
            }
            // SAFETY: the platform exposes a live thread-local errno slot.
            let errno = unsafe { libc::__errno_location() };
            // SAFETY: the slot returned by libc belongs to the current thread.
            unsafe { *errno = libc::EINTR };
            return -1;
        }
        assert_eq!(attempts, 2);
        // SAFETY: `write` needs `msg_name` aligned and valid for writes of one
        // `sockaddr_storage`: `recv_via_recvmmsg_with` documents that `prepare_recv` set
        // up the header, which points it at that much exclusively borrowed storage.
        unsafe {
            hdrs[0]
                .msg_hdr
                .msg_name
                .cast::<libc::sockaddr_storage>()
                .write(storage_v4(Ipv4Addr::LOCALHOST, 1234));
        }
        hdrs[0].msg_hdr.msg_controllen = 0;
        hdrs[0].msg_len = 1;
        1
    };
    // SAFETY: on success `receive` reports one header, into which it writes a
    // zero-initialized `sockaddr_storage` with its fields set through `msg_name`, leaving
    // the control pointer alone and reporting no control bytes, as `recvmmsg` may.
    let result = unsafe { recv_via_recvmmsg_with(&mut bufs, &mut meta, receive) }.unwrap();
    assert_eq!(result, 1);
    assert_eq!(attempts, 2);
    assert_eq!(meta[0].len, 1);
    assert!(!meta[0].truncated);
}

#[cfg(target_os = "linux")]
#[test]
fn mark_cmsg_round_trip_and_bounds() {
    let marks = [0, u32::MAX]
        .into_iter()
        .chain((0..1024u32).map(|n| n.wrapping_mul(0x9e37_79b9)));
    let mut control = cmsg::Aligned([0; cmsg::LEN]);
    for mark in marks {
        let meta = decode_with(&mut control, loopback_name(), 1, 1, |encoder| {
            marks::encode(encoder, mark).unwrap();
        })
        .unwrap();
        assert_eq!(meta.mark, Some(mark));
    }

    let truncated = decode_with_flags(
        &mut control,
        loopback_name(),
        1,
        1,
        libc::MSG_CTRUNC,
        |encoder| marks::encode(encoder, 42).unwrap(),
    )
    .unwrap();
    assert!(truncated.truncated);
    assert_eq!(truncated.mark, None);

    let mut bytes = [[0u8; 8]; 3];
    let mut buffers = bytes.each_mut().map(|bytes| IoSliceMut::new(bytes));
    let mut metadata = [RecvMeta::default(); 3];
    let receive = |hdrs: &mut [libc::mmsghdr; BATCH_SIZE], count: usize| {
        assert_eq!(count, 3);
        for (index, entry) in hdrs[..count].iter_mut().enumerate() {
            let hdr = &mut entry.msg_hdr;
            // SAFETY: the batch helper provided writable storage for each peer address.
            unsafe {
                hdr.msg_name
                    .cast::<libc::sockaddr_storage>()
                    .write(loopback_name());
            };
            // SAFETY: the batch helper initialized each aligned control buffer.
            let mut encoder = unsafe { cmsg::Encoder::new(hdr) };
            match index {
                1 => encoder.push(libc::SOL_SOCKET, libc::SO_MARK, 7u16).unwrap(),
                2 => marks::encode(&mut encoder, 99).unwrap(),
                _ => {}
            }
            encoder.push(libc::IPPROTO_IP, libc::IP_TOS, 2u8).unwrap();
        }
        3
    };
    // SAFETY: `receive` fills the name and control data of each prepared entry and
    // reports exactly their count.
    let count = unsafe { recv_via_recvmmsg_with(&mut buffers, &mut metadata, receive) }.unwrap();
    assert_eq!(count, 3);
    assert_eq!(metadata.map(|meta| meta.ecn), [Some(EcnCodepoint::Ect0); 3]);
    assert_eq!(metadata.map(|meta| meta.mark), [None, None, Some(99)]);
}

#[cfg(target_os = "linux")]
#[test]
fn mapped_receive_control_messages_fit_together_with_marks() {
    use cmsg::CMsgHdr as _;

    // Mapped IPv4 can report both packet-info records. Original destination and
    // traffic class come from IPv4 alone, and timestamp, GRO and mark are socket data.
    let size = [
        size_of::<libc::in6_pktinfo>(),
        size_of::<libc::in_pktinfo>(),
        size_of::<libc::sockaddr_in>(),
        size_of::<u8>(),
        size_of::<libc::timespec>(),
        size_of::<libc::c_int>(),
        size_of::<u32>(),
    ]
    .into_iter()
    .map(libc::cmsghdr::cmsg_space)
    .sum::<usize>();
    assert!(size <= cmsg::LEN, "mapped control data needs {size} bytes");
    let native_v6_size = size
        - libc::cmsghdr::cmsg_space(size_of::<libc::in_pktinfo>())
        - libc::cmsghdr::cmsg_space(size_of::<libc::sockaddr_in>())
        - libc::cmsghdr::cmsg_space(size_of::<u8>())
        + libc::cmsghdr::cmsg_space(size_of::<libc::sockaddr_in6>())
        + libc::cmsghdr::cmsg_space(size_of::<libc::c_int>());
    assert!(native_v6_size <= cmsg::LEN);
}

/// Reinterpret storage written by [`storage_v4`] as the `sockaddr_in`
/// payload the kernel puts in an original-destination control message.
fn sockaddr_in_payload(storage: &libc::sockaddr_storage) -> libc::sockaddr_in {
    // SAFETY: `storage_v4` wrote a complete `sockaddr_in` into storage that
    // is aligned and large enough for one.
    unsafe { *(&raw const *storage).cast::<libc::sockaddr_in>() }
}

fn sockaddr_in6_payload(storage: &libc::sockaddr_storage) -> libc::sockaddr_in6 {
    // SAFETY: as above, for the storage written by `storage_v6`.
    unsafe { *(&raw const *storage).cast::<libc::sockaddr_in6>() }
}

#[test]
fn the_v4_packet_info_control_message_reports_the_local_address_and_interface() {
    let mut control = cmsg::Aligned([0; cmsg::LEN]);
    // SAFETY: all-zero is a valid `in_pktinfo`, whose fields are an index
    // and two addresses.
    let mut pktinfo: libc::in_pktinfo = unsafe { mem::zeroed() };
    pktinfo.ipi_ifindex = 3;
    pktinfo.ipi_addr.s_addr = u32::from_ne_bytes([198, 51, 100, 5]);

    let meta = decode_with(&mut control, loopback_name(), 1, 1, |encoder| {
        encoder
            .push(libc::IPPROTO_IP, libc::IP_PKTINFO, pktinfo)
            .unwrap();
    })
    .unwrap();

    assert_eq!(
        meta.dst_ip,
        Some(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 5)))
    );
    assert_eq!(meta.interface_index, Some(3));
}

#[test]
fn the_v6_packet_info_control_message_reports_the_local_address_and_interface() {
    let mut control = cmsg::Aligned([0; cmsg::LEN]);
    let local: Ipv6Addr = "2001:db8::5".parse().unwrap();
    // SAFETY: all-zero is a valid `in6_pktinfo`.
    let mut pktinfo: libc::in6_pktinfo = unsafe { mem::zeroed() };
    pktinfo.ipi6_addr.s6_addr = local.octets();
    pktinfo.ipi6_ifindex = 4;

    let meta = decode_with(&mut control, loopback_name(), 1, 1, |encoder| {
        encoder
            .push(libc::IPPROTO_IPV6, IPV6_PKTINFO, pktinfo)
            .unwrap();
    })
    .unwrap();

    assert_eq!(meta.dst_ip, Some(IpAddr::V6(local)));
    assert_eq!(meta.interface_index, Some(4));
}

/// The transparent-proxy path: `IP_RECVORIGDSTADDR` is how a redirected
/// datagram still names the address the client aimed at, so both the
/// address and the network-order port have to survive.
#[test]
fn the_v4_original_destination_control_message_decodes_its_address_and_port() {
    let mut control = cmsg::Aligned([0; cmsg::LEN]);
    let original = sockaddr_in_payload(&storage_v4(Ipv4Addr::new(203, 0, 113, 9), 8443));

    let meta = decode_with(&mut control, loopback_name(), 1, 1, |encoder| {
        encoder
            .push(libc::IPPROTO_IP, IP_RECV_ORIGINAL_DESTINATION, original)
            .unwrap();
    })
    .unwrap();

    assert_eq!(
        meta.original_destination,
        Some(SocketAddr::V4(SocketAddrV4::new(
            Ipv4Addr::new(203, 0, 113, 9),
            8443
        )))
    );
}

#[test]
fn the_v6_original_destination_control_message_decodes_its_address_and_port() {
    let mut control = cmsg::Aligned([0; cmsg::LEN]);
    let ip: Ipv6Addr = "2001:db8::9".parse().unwrap();
    let original = sockaddr_in6_payload(&storage_v6(ip, 8443, 3, 5));

    let meta = decode_with(&mut control, loopback_name(), 1, 1, |encoder| {
        encoder
            .push(libc::IPPROTO_IPV6, IPV6_RECV_ORIGINAL_DESTINATION, original)
            .unwrap();
    })
    .unwrap();

    assert_eq!(
        meta.original_destination,
        Some(SocketAddr::V6(SocketAddrV6::new(ip, 8443, 3, 5)))
    );
}

/// A coalesced read carries its segment size in a control message, which is
/// what splits the buffer back into datagrams. Without it the whole read
/// would be handed on as a single oversized datagram.
#[test]
fn a_gro_control_message_reports_the_segment_size_of_a_coalesced_read() {
    let mut control = cmsg::Aligned([0; cmsg::LEN]);
    let meta = decode_with(&mut control, loopback_name(), 4000, 4000, |encoder| {
        encoder
            .push(libc::SOL_UDP, libc::UDP_GRO, 1200 as libc::c_int)
            .unwrap();
    })
    .unwrap();

    assert_eq!(meta.stride, 1200);
    assert_eq!(meta.len, 4000);
    assert!(!meta.truncated);
}

#[test]
fn a_timestamp_control_message_decodes_seconds_and_nanoseconds() {
    let mut control = cmsg::Aligned([0; cmsg::LEN]);
    // SAFETY: all-zero is a valid `timespec`, whose two fields are integers.
    let mut ts: libc::timespec = unsafe { mem::zeroed() };
    ts.tv_sec = 1_700_000_000;
    ts.tv_nsec = 123_456_789;

    let meta = decode_with(&mut control, loopback_name(), 1, 1, |encoder| {
        encoder
            .push(libc::SOL_SOCKET, libc::SCM_TIMESTAMPNS, ts)
            .unwrap();
    })
    .unwrap();

    assert_eq!(
        meta.timestamp,
        Some(Duration::new(1_700_000_000, 123_456_789))
    );
}

/// A kernel puts several control messages in one buffer, and each is found
/// by walking the chain from the one before it. Mixed payload sizes make
/// that walk depend on the platform's own alignment padding, so a single
/// receive carrying all three has to yield all three.
#[test]
fn every_control_message_in_one_chain_is_decoded() {
    let mut control = cmsg::Aligned([0; cmsg::LEN]);
    // SAFETY: all-zero is a valid `in_pktinfo`.
    let mut pktinfo: libc::in_pktinfo = unsafe { mem::zeroed() };
    pktinfo.ipi_ifindex = 11;
    pktinfo.ipi_addr.s_addr = u32::from_ne_bytes([198, 51, 100, 5]);

    let meta = decode_with(&mut control, loopback_name(), 2400, 2400, |encoder| {
        // One byte, then a struct, then an int: each following entry starts
        // at the padded offset the previous one's length rounds up to.
        encoder
            .push(libc::IPPROTO_IP, libc::IP_TOS, 0b11_u8)
            .unwrap();
        encoder
            .push(libc::IPPROTO_IP, libc::IP_PKTINFO, pktinfo)
            .unwrap();
        encoder
            .push(libc::SOL_UDP, libc::UDP_GRO, 1200 as libc::c_int)
            .unwrap();
    })
    .unwrap();

    assert_eq!(meta.ecn, Some(EcnCodepoint::Ce));
    assert_eq!(
        meta.dst_ip,
        Some(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 5)))
    );
    assert_eq!(meta.interface_index, Some(11));
    assert_eq!(meta.stride, 1200);
}

/// A payload too short for the type its level and type name is refused
/// rather than read past its end, and the refusal reaches the caller of the
/// receive instead of yielding partly decoded metadata.
#[test]
fn a_control_message_whose_payload_is_too_short_for_its_type_is_rejected() {
    let mut control = cmsg::Aligned([0; cmsg::LEN]);
    let error = decode_with(&mut control, loopback_name(), 1, 1, |encoder| {
        // `UDP_GRO` carries a `c_int`; one byte must not be read as one.
        encoder.push(libc::SOL_UDP, libc::UDP_GRO, 0_u8).unwrap();
    })
    .unwrap_err();

    assert_eq!(error.kind(), io::ErrorKind::InvalidData);
}

#[cfg(target_os = "linux")]
#[test]
fn plain_send_ignores_only_source_port_and_standalone_interface() {
    use crate::SendDatagram;
    use std::num::NonZeroUsize;

    let destination = SocketAddr::new(Ipv4Addr::LOCALHOST.into(), 443);
    let plain = SendDatagram::new(destination, b"packet")
        .with_source_port(0)
        .with_source_interface(0);

    assert!(!Transmit::new(destination, &plain).needs_control_message());
    for datagram in [
        plain.with_ecn(EcnCodepoint::NotEct),
        plain.with_mark(0),
        plain.with_segment_size(NonZeroUsize::new(4).unwrap()),
        plain.with_source_ip(Ipv4Addr::LOCALHOST.into()),
    ] {
        assert!(Transmit::new(destination, &datagram).needs_control_message());
    }
}

#[test]
fn ipv6_gro_decoding_preserves_ecn_timestamp_and_native_addresses_together() {
    let mut control = cmsg::Aligned([0; cmsg::LEN]);
    let peer = "fe80::1".parse::<Ipv6Addr>().unwrap();
    let original = "fe80::2".parse::<Ipv6Addr>().unwrap();
    let timestamp = libc::timespec {
        tv_sec: 4,
        tv_nsec: 123,
    };
    let decoded = decode_with(
        &mut control,
        storage_v6(peer, 5000, 7, 3),
        9,
        9,
        |encoder| {
            encoder
                .push(libc::SOL_UDP, libc::UDP_GRO, 3 as libc::c_int)
                .unwrap();
            encoder
                .push(libc::IPPROTO_IPV6, libc::IPV6_TCLASS, 0b10 as libc::c_int)
                .unwrap();
            encoder
                .push(libc::SOL_SOCKET, libc::SCM_TIMESTAMPNS, timestamp)
                .unwrap();
            encoder
                .push(
                    libc::IPPROTO_IPV6,
                    IPV6_RECV_ORIGINAL_DESTINATION,
                    sockaddr_in6_payload(&storage_v6(original, 443, 9, 3)),
                )
                .unwrap();
        },
    )
    .unwrap();
    assert_eq!(
        decoded.addr,
        SocketAddr::V6(SocketAddrV6::new(peer, 5000, 7, 3))
    );
    assert_eq!(
        decoded.original_destination,
        Some(SocketAddrV6::new(original, 443, 9, 3).into())
    );
    assert_eq!(decoded.ecn, Some(EcnCodepoint::Ect0));
    assert_eq!(decoded.timestamp, Some(Duration::new(4, 123)));
    assert_eq!(decoded.segment_size().unwrap().get(), 3);
}
