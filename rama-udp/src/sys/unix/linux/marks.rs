use std::{
    io,
    net::{Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket},
    os::fd::{AsFd, AsRawFd},
};

use rama_net::socket::core::{Domain, Protocol, SockAddr, SockRef, Socket, Type};

use crate::sys::cmsg;
use crate::sys::unix::{OPTION_ON, retry_if_interrupted, set_socket_option};

pub(in super::super) fn probe(socket: &impl AsFd, local: &SockAddr, ipv4: bool) -> io::Result<()> {
    let domain = local.domain();
    let sender = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))?;
    // A wrapped socket can belong to a different namespace, with different send permissions.
    if let Some(cookie) = namespace_cookie(socket)?
        && namespace_cookie(&sender)? != Some(cookie)
    {
        return Err(io::Error::other(
            "UDP mark probe is in a different network namespace",
        ));
    }

    if domain == Domain::IPV6 {
        sender.set_only_v6(!ipv4)?;
    }
    if let Some(local) = local.as_socket_ipv6()
        && local.ip().to_ipv4_mapped().is_none()
    {
        let receiver = UdpSocket::bind((Ipv6Addr::LOCALHOST, 0))?;
        send_zero_mark(&sender, receiver.local_addr()?)?;
    }
    if ipv4 {
        let receiver = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))?;
        let address = receiver.local_addr()?;
        let destination = if domain == Domain::IPV6 {
            SocketAddr::new(Ipv4Addr::LOCALHOST.to_ipv6_mapped().into(), address.port())
        } else {
            address
        };
        send_zero_mark(&sender, destination)?;
    }
    Ok(())
}

fn namespace_cookie(socket: &impl AsFd) -> io::Result<Option<u64>> {
    let mut cookie = 0u64;
    let mut len = size_of::<u64>() as libc::socklen_t;
    // SAFETY: the fd is borrowed and the live integer storage is large enough for `len`.
    let rc = unsafe {
        libc::getsockopt(
            socket.as_fd().as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_NETNS_COOKIE,
            (&raw mut cookie).cast(),
            &raw mut len,
        )
    };
    if rc == 0 && len as usize == size_of::<u64>() {
        return Ok(Some(cookie));
    }
    if rc == 0 {
        return Err(io::Error::other(
            "invalid UDP network namespace cookie length",
        ));
    }
    let error = io::Error::last_os_error();
    if error.raw_os_error() == Some(libc::ENOPROTOOPT) {
        Ok(None)
    } else {
        Err(error)
    }
}

fn send_zero_mark(socket: &Socket, destination: SocketAddr) -> io::Result<()> {
    let address = SockAddr::from(destination);
    let mut payload = [0u8];
    let mut iov = libc::iovec {
        iov_base: payload.as_mut_ptr().cast(),
        iov_len: payload.len(),
    };
    const SPACE: usize = {
        // SAFETY: libc only computes the padded length for a u32 payload.
        (unsafe { libc::CMSG_SPACE(size_of::<u32>() as _) }) as usize
    };
    let mut control = cmsg::Aligned([0u8; SPACE]);
    // SAFETY: `msghdr` has only integers and raw pointers, all valid when zeroed.
    let mut hdr: libc::msghdr = unsafe { std::mem::zeroed() };
    hdr.msg_name = address.as_ptr().cast_mut().cast();
    hdr.msg_namelen = address.len();
    hdr.msg_iov = &raw mut iov;
    hdr.msg_iovlen = 1;
    hdr.msg_control = control.0.as_mut_ptr().cast();
    hdr.msg_controllen = SPACE as _;
    // SAFETY: the aligned control buffer is initialized and exclusively available to the encoder.
    encode(&mut unsafe { cmsg::Encoder::new(&mut hdr) }, 0)?;
    // SAFETY: the fd is borrowed, and the header points to live address, iovec and control
    // buffers of the indicated lengths. The encoder has set the final control length.
    retry_if_interrupted(|| unsafe {
        libc::sendmsg(socket.as_raw_fd(), &raw const hdr, libc::MSG_DONTWAIT)
    })?;
    Ok(())
}

#[inline(always)]
pub(in super::super) fn encode(
    encoder: &mut cmsg::Encoder<'_, libc::msghdr>,
    mark: u32,
) -> io::Result<()> {
    encoder.push(libc::SOL_SOCKET, libc::SO_MARK, mark)
}

pub(in super::super) fn configure(
    io: &SockRef<'_>,
    setup: crate::sys::SocketSetup,
    addr: &SockAddr,
    supports_ipv4: bool,
) -> (bool, bool) {
    (
        setup.receive_mark
            && set_socket_option(&**io, libc::SOL_SOCKET, libc::SO_RCVMARK, OPTION_ON).is_ok(),
        setup.send_mark && probe(&**io, addr, supports_ipv4).is_ok(),
    )
}
