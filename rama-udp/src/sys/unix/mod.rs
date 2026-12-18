use std::{
    io::{self, IoSliceMut},
    mem::{self, MaybeUninit, offset_of},
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6},
    os::fd::{AsFd, AsRawFd},
    ptr,
    sync::atomic::{AtomicUsize, Ordering},
    time::Duration,
};

use rama_net::socket::core::{SockAddr, SockRef};

use rama_core::error::{BoxError, BoxErrorExt as _, ErrorExt as _};

use super::{EcnCodepoint, RecvMeta, Transmit, UdpSockRef, cmsg};

#[cfg(not(any(target_os = "redox", target_os = "fuchsia")))]
use libc::IPV6_DONTFRAG;
#[cfg(not(any(target_os = "redox", target_os = "hurd", target_os = "fuchsia")))]
use libc::IPV6_PKTINFO;

// Fuchsia's <netinet/in.h> defines these socket options, but libc omits their names.
#[cfg(target_os = "fuchsia")]
const IPV6_PKTINFO: libc::c_int = 50;
#[cfg(target_os = "fuchsia")]
const IPV6_DONTFRAG: libc::c_int = 62;

#[cfg(any(target_os = "linux", target_os = "android"))]
pub(super) mod linux;
#[cfg(any(target_os = "linux", target_os = "android"))]
use linux::gso;

#[cfg(target_vendor = "apple")]
mod apple;
#[cfg(target_vendor = "apple")]
pub(super) use apple::discard;

/// Tokio-compatible UDP socket with some useful specializations
///
/// Unlike a standard tokio UDP socket, this allows ECN bits to be read and written on some
/// platforms.
#[derive(Debug)]
pub(crate) struct UdpSocketState {
    max_gso_segments: AtomicUsize,
    gro_segments: usize,
    may_fragment: bool,
    send_ecn: bool,
    receive_ecn: bool,
    send_source_ip: bool,
    receive_local_ip: bool,
    receive_interface: bool,
    receive_original_destination: bool,
    receive_mark: bool,
    send_mark: bool,
    receive_timestamp: bool,
    send_dscp_v4: u8,
    send_dscp_v6: u8,
    /// The peer whose address may be omitted on send. Linux requires a Rama-owned connection.
    connected_peer: Option<SocketAddr>,
    #[cfg(any(target_os = "linux", target_os = "android"))]
    has_default_gso: bool,

    /// Cached `SO_SNDBUF`.
    #[cfg(target_vendor = "apple")]
    send_buffer_size: AtomicUsize,

    /// The error queue, on while an ICMP error receiver holds it.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    icmp_reports: linux::errqueue::IcmpReports,
}

impl UdpSocketState {
    pub(crate) fn new(sock: UdpSockRef<'_>, _setup: super::SocketSetup) -> io::Result<Self> {
        let io = sock.0;
        let mut cmsg_platform_space = 0;
        #[cfg(not(any(target_os = "redox", target_os = "hurd")))]
        if cfg!(target_os = "linux")
            || cfg!(any(
                target_os = "freebsd",
                target_os = "openbsd",
                target_os = "netbsd"
            ))
            || cfg!(target_vendor = "apple")
            || cfg!(target_os = "android")
            || cfg!(any(target_os = "solaris", target_os = "illumos"))
        {
            cmsg_platform_space +=
                <libc::cmsghdr as cmsg::CMsgHdr>::cmsg_space(size_of::<libc::in6_pktinfo>());
        }

        if cmsg::LEN
            < <libc::cmsghdr as cmsg::CMsgHdr>::cmsg_space(size_of::<libc::c_int>())
                + cmsg_platform_space
            || align_of::<libc::cmsghdr>() > align_of::<cmsg::Aligned<[u8; 0]>>()
        {
            return Err(io::Error::other(
                "invalid UDP control-message buffer layout",
            ));
        }

        io.set_nonblocking(true)?;

        let addr = io.local_addr()?;
        let is_ipv4 = addr.family() == libc::AF_INET as libc::sa_family_t;
        let only_v6 = !is_ipv4 && io.only_v6()?;
        let supports_ipv4 = is_ipv4 || !only_v6;
        let supports_ipv6 = !is_ipv4;
        let send_dscp_v4 = if supports_ipv4 {
            get_socket_option(&*io, libc::IPPROTO_IP, libc::IP_TOS).unwrap_or_default() as u8
                & !0b11
        } else {
            0
        };
        #[cfg(not(any(target_os = "redox", target_os = "hurd")))]
        let send_dscp_v6 = if supports_ipv6 {
            get_socket_option(&*io, libc::IPPROTO_IPV6, libc::IPV6_TCLASS).unwrap_or_default() as u8
                & !0b11
        } else {
            0
        };
        #[cfg(any(target_os = "redox", target_os = "hurd"))]
        let send_dscp_v6 = 0;

        let mut ecn_v4 = !supports_ipv4;
        let mut ecn_v6 = !supports_ipv6;
        #[cfg_attr(
            target_os = "fuchsia",
            expect(unused_mut, reason = "no IPv4 packet-info backend")
        )]
        let mut local_ip_v4 = !supports_ipv4;
        let mut local_ip_v6 = !supports_ipv6;
        let mut interface_v6 = !supports_ipv6;
        // mac and ios do not support IP_RECVTOS on dual-stack sockets :(
        // older macos versions also don't have the flag and will error out if we don't ignore it
        #[cfg(not(any(
            target_os = "openbsd",
            target_os = "netbsd",
            target_os = "dragonfly",
            target_os = "hurd",
            target_os = "solaris",
            target_os = "illumos"
        )))]
        if supports_ipv4 {
            ecn_v4 = set_socket_option(&*io, libc::IPPROTO_IP, libc::IP_RECVTOS, OPTION_ON).is_ok();
        }

        let mut may_fragment = cfg!(not(any(
            target_os = "linux",
            target_os = "android",
            target_os = "freebsd",
            target_vendor = "apple"
        )));
        #[cfg(any(target_os = "linux", target_os = "android"))]
        let (gro_segments, timestamp) = linux::configure_receive(
            &io,
            _setup,
            supports_ipv4,
            supports_ipv6,
            &mut local_ip_v4,
            &mut may_fragment,
        )?;
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        let (gro_segments, timestamp) = (1, false);
        #[cfg(any(target_os = "freebsd", target_vendor = "apple"))]
        {
            if supports_ipv4 {
                // Set `may_fragment` to `true` if this option is not supported on the platform.
                may_fragment |= !set_socket_option_supported(
                    &*io,
                    libc::IPPROTO_IP,
                    libc::IP_DONTFRAG,
                    OPTION_ON,
                );
            }
        }
        #[cfg(any(
            target_os = "freebsd",
            target_os = "openbsd",
            target_os = "netbsd",
            target_vendor = "apple",
            target_os = "solaris",
            target_os = "illumos"
        ))]
        // IP_RECVDSTADDR == IP_SENDSRCADDR on FreeBSD
        // macOS uses only IP_RECVDSTADDR, no IP_SENDSRCADDR on macOS (the same on Solaris)
        // macOS also supports IP_PKTINFO
        {
            if supports_ipv4 {
                local_ip_v4 =
                    set_socket_option(&*io, libc::IPPROTO_IP, libc::IP_RECVDSTADDR, OPTION_ON)
                        .is_ok();
            }
        }

        // Options standardized in RFC 3542
        #[cfg(not(target_os = "redox"))]
        if supports_ipv6 {
            let pktinfo =
                set_socket_option(&*io, libc::IPPROTO_IPV6, libc::IPV6_RECVPKTINFO, OPTION_ON)
                    .is_ok();
            local_ip_v6 = pktinfo;
            interface_v6 = pktinfo;
            ecn_v6 = set_socket_option(&*io, libc::IPPROTO_IPV6, libc::IPV6_RECVTCLASS, OPTION_ON)
                .is_ok();
            // Linux's IP_PMTUDISC_PROBE allows us to operate under interface MTU rather than the
            // kernel's path MTU guess, but actually disabling fragmentation requires this too. See
            // __ip6_append_data in ip6_output.c.
            // Set `may_fragment` to `true` if this option is not supported on the platform.
            may_fragment |=
                !set_socket_option_supported(&*io, libc::IPPROTO_IPV6, IPV6_DONTFRAG, OPTION_ON);
        }

        // Enlarge SO_SNDBUF to a safe minimum.
        #[cfg(target_vendor = "apple")]
        if io
            .send_buffer_size()
            .is_ok_and(|cur| cur < Self::MIN_SAFE_SNDBUF)
        {
            drop(io.set_send_buffer_size(Self::MIN_SAFE_SNDBUF));
        }

        let interface_v4 = if cfg!(any(target_os = "linux", target_os = "android")) {
            local_ip_v4
        } else {
            !supports_ipv4
        };
        #[cfg(any(target_os = "linux", target_os = "android"))]
        let original_destination =
            linux::enable_original_destination(&io, _setup, supports_ipv4, supports_ipv6);
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        let original_destination = false;

        #[cfg(target_os = "linux")]
        let (receive_mark, send_mark) = linux::marks::configure(&io, _setup, &addr, supports_ipv4);
        #[cfg(not(target_os = "linux"))]
        let (receive_mark, send_mark) = (false, false);

        #[cfg(any(target_os = "linux", target_os = "android"))]
        let (max_gso_segments, has_default_gso) = gso::probe(&*io);
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        let max_gso_segments = gso::max_gso_segments(&*io)?;
        Ok(Self {
            max_gso_segments: AtomicUsize::new(max_gso_segments),
            gro_segments,
            may_fragment,
            send_ecn: cfg!(not(any(
                target_os = "hurd",
                target_os = "netbsd",
                target_os = "redox"
            ))),
            receive_ecn: ecn_v4 && ecn_v6,
            send_source_ip: cfg!(any(
                target_os = "linux",
                target_os = "android",
                target_os = "freebsd",
                target_os = "openbsd",
                target_os = "netbsd",
                target_vendor = "apple",
                target_os = "solaris",
                target_os = "illumos"
            )),
            receive_local_ip: local_ip_v4 && local_ip_v6,
            receive_interface: interface_v4 && interface_v6,
            receive_original_destination: original_destination,
            receive_mark,
            send_mark,
            receive_timestamp: timestamp,
            send_dscp_v4,
            send_dscp_v6,
            #[cfg(target_os = "linux")]
            connected_peer: _setup.fixed_peer,
            #[cfg(not(target_os = "linux"))]
            connected_peer: io.peer_addr().ok().and_then(|address| address.as_socket()),
            #[cfg(any(target_os = "linux", target_os = "android"))]
            has_default_gso,
            #[cfg(target_vendor = "apple")]
            send_buffer_size: AtomicUsize::new(io.send_buffer_size().unwrap_or(usize::MAX)),
            #[cfg(any(target_os = "linux", target_os = "android"))]
            icmp_reports: Default::default(),
        })
    }

    /// Sends a [`Transmit`] on the given socket without any additional error handling
    pub(crate) fn try_send(
        &self,
        socket: &UdpSockRef<'_>,
        transmit: &Transmit<'_>,
    ) -> io::Result<()> {
        send(self, &socket.0, transmit)
    }

    #[cfg(not(any(
        target_vendor = "apple",
        target_os = "linux",
        target_os = "android",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly",
        target_os = "fuchsia",
        target_os = "redox",
        target_os = "hurd",
        target_os = "solaris",
        target_os = "illumos"
    )))]
    pub(crate) fn recv(
        &self,
        socket: &UdpSockRef<'_>,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> io::Result<usize> {
        let _ = self.gro_segments;
        let recv = if bufs.len() == 1 {
            recv_single
        } else {
            recv_via_recvmmsg
        };
        recv(&socket.0, bufs, meta)
    }

    #[cfg(any(
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly",
        target_os = "fuchsia",
        target_os = "redox",
        target_os = "hurd",
        target_os = "solaris",
        target_os = "illumos",
        target_vendor = "apple"
    ))]
    pub(crate) fn recv(
        &self,
        socket: &UdpSockRef<'_>,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> io::Result<usize> {
        let _ = self.gro_segments;
        // As in apple::discard, a zero-byte Darwin recvmsg can report
        // success without consuming a datagram or writing a peer address.
        #[cfg(target_vendor = "apple")]
        if bufs[0].is_empty() {
            let mut scratch = [0];
            let count = recv_single(&socket.0, &mut [IoSliceMut::new(&mut scratch)], meta)?;
            meta[0].truncated |= meta[0].len != 0;
            meta[0].len = 0;
            return Ok(count);
        }
        recv_single(&socket.0, bufs, meta)
    }

    /// Maximum number of segments to transmit if Generic Send Offload (GSO) is enabled
    ///
    /// This is 1 if the platform doesn't support GSO.
    ///
    /// Subject to change if errors are detected while using GSO.
    #[inline]
    pub(crate) fn max_gso_segments(&self) -> usize {
        self.max_gso_segments.load(Ordering::Relaxed)
    }

    /// The number of segments to read when GRO is enabled
    ///
    /// Used as a factor to compute the receive buffer size.
    ///
    /// Returns 1 if the platform doesn't support GRO.
    #[inline]
    pub(crate) fn gro_segments(&self) -> usize {
        self.gro_segments
    }

    /// Whether transmitted datagrams might get fragmented by the IP layer
    ///
    /// Returns `false` on targets which employ e.g. the `IPV6_DONTFRAG` socket option.
    #[inline]
    pub(crate) fn may_fragment(&self) -> bool {
        self.may_fragment
    }

    #[inline(always)]
    pub(crate) fn capabilities(&self) -> super::SocketCapabilities {
        super::SocketCapabilities {
            send_ecn: self.send_ecn,
            receive_ecn: self.receive_ecn,
            send_source_ip: self.send_source_ip,
            receive_local_ip: self.receive_local_ip,
            receive_interface: self.receive_interface,
            receive_original_destination: self.receive_original_destination,
            receive_mark: self.receive_mark,
            send_mark: self.send_mark,
            receive_timestamp: self.receive_timestamp,
            receive_truncation: true,
        }
    }
}

#[cfg(not(any(target_vendor = "apple", target_os = "openbsd", target_os = "netbsd")))]
fn send(state: &UdpSocketState, io: &SockRef<'_>, transmit: &Transmit<'_>) -> io::Result<()> {
    let _ = state;
    #[cfg(target_os = "freebsd")]
    let encode_src_ip = {
        let addr = io.local_addr()?;
        let is_ipv4 = addr.family() == libc::AF_INET as libc::sa_family_t;
        if is_ipv4 {
            match addr.as_socket_ipv4() {
                Some(socket) if socket.ip() != &Ipv4Addr::UNSPECIFIED => {
                    if transmit
                        .src_ip
                        .is_some_and(|source| source != IpAddr::V4(*socket.ip()))
                    {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidInput,
                            "selected source IP differs from the bound FreeBSD address",
                        ));
                    }
                    false
                }
                _ => true,
            }
        } else {
            true
        }
    };
    #[cfg(not(target_os = "freebsd"))]
    let encode_src_ip = true;

    #[cfg(target_os = "linux")]
    if !(transmit.needs_control_message() | state.has_default_gso) {
        return linux::send::send_plain(state, io, transmit);
    }

    let dst_addr = SockAddr::from(transmit.destination);
    // SAFETY: `mem::zeroed` needs all-zero bytes to be a valid `msghdr`: its fields are
    // integers and raw pointers (null), plus padding.
    let mut msg_hdr: libc::msghdr = unsafe { mem::zeroed() };
    // SAFETY: as above, for `iovec`: a raw pointer and an integer.
    let mut iovec: libc::iovec = unsafe { mem::zeroed() };
    let mut cmsgs = cmsg::Aligned([0u8; cmsg::LEN]);
    prepare_msg(
        state,
        transmit,
        &dst_addr,
        &mut msg_hdr,
        &mut iovec,
        &mut cmsgs,
        encode_src_ip,
    )?;

    let syscall = || {
        // SAFETY: `sendmsg(2)` reads the name, iovec array, payload and control bytes that
        // `msg_hdr` describes. `prepare_msg` returned `Ok`, so by its safety-usable invariant
        // each pointer refers to `dst_addr`, `iovec`, `transmit.contents` or `cmsgs` with a
        // matching length; all are live locals or borrows not written during the call. The
        // descriptor is borrowed from `io` for the call.
        unsafe { libc::sendmsg(io.as_raw_fd(), &raw const msg_hdr, 0) }
    };
    #[cfg(any(target_os = "linux", target_os = "android"))]
    return linux::send_with_retry(state, transmit, syscall);
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    retry_if_interrupted(syscall).map(|_| ())
}

// NOTE: Apple provides private `sendmsg_x` and `recvmsg_x` batching APIs.
// We leave them disabled because their private ABI can change; revisit if
// they can be used with acceptable compatibility risk.
#[cfg(any(target_os = "openbsd", target_os = "netbsd", target_vendor = "apple"))]
fn send(state: &UdpSocketState, io: &SockRef<'_>, transmit: &Transmit<'_>) -> io::Result<()> {
    send_single(state, io, transmit)
}

#[cfg(any(target_os = "openbsd", target_os = "netbsd", target_vendor = "apple"))]
pub(crate) fn send_single(
    state: &UdpSocketState,
    io: &SockRef<'_>,
    transmit: &Transmit<'_>,
) -> io::Result<()> {
    // SAFETY: `mem::zeroed` needs all-zero bytes to be a valid `msghdr`: its fields are
    // integers and raw pointers (null), plus padding.
    let mut hdr: libc::msghdr = unsafe { mem::zeroed() };
    // SAFETY: as above, for `iovec`: a raw pointer and an integer.
    let mut iov: libc::iovec = unsafe { mem::zeroed() };
    let mut ctrl = cmsg::Aligned([0u8; cmsg::LEN]);
    let addr = SockAddr::from(transmit.destination);
    prepare_msg(
        state,
        transmit,
        &addr,
        &mut hdr,
        &mut iov,
        &mut ctrl,
        cfg!(target_vendor = "apple") || cfg!(target_os = "openbsd") || cfg!(target_os = "netbsd"),
    )?;
    #[cfg(target_vendor = "apple")]
    state.check_send_buffer_limit(transmit.contents.len(), &hdr)?;
    // SAFETY: `sendmsg(2)` reads the name, iovec array, payload and control bytes that `hdr`
    // describes. `prepare_msg` returned `Ok`, so by its safety-usable invariant each pointer
    // refers to `addr`, `iov`, `transmit.contents` or `ctrl` with a matching length; all are
    // live locals or borrows not written during the call. The descriptor is borrowed from
    // `io` for the call.
    retry_if_interrupted(|| unsafe { libc::sendmsg(io.as_raw_fd(), &raw const hdr, 0) })?;
    Ok(())
}

/// Receive using the batched `recvmmsg` syscall
#[cfg(not(any(
    target_vendor = "apple",
    target_os = "openbsd",
    target_os = "netbsd",
    target_os = "dragonfly",
    target_os = "fuchsia",
    target_os = "redox",
    target_os = "hurd",
    target_os = "solaris",
    target_os = "illumos"
)))]
fn recv_via_recvmmsg(
    io: &SockRef<'_>,
    bufs: &mut [IoSliceMut<'_>],
    meta: &mut [RecvMeta],
) -> io::Result<usize> {
    let receive = |hdrs: &mut [libc::mmsghdr; BATCH_SIZE], count: usize| {
        let count = count.min(hdrs.len());
        // SAFETY: `recvmmsg(2)` writes into the `count` headers at `hdrs` and into the
        // name, payload and control buffers each describes, for the lengths it gives. `count`
        // is within `hdrs`. By `recv_via_recvmmsg_with`'s `# Safety` each of those headers was
        // just set up by `prepare_recv`, whose safety-usable invariant points it at live,
        // exclusively borrowed storage of those lengths. A null timeout supplies no deadline.
        // The borrowed descriptor is nonblocking, so the syscall does not wait for datagrams.
        unsafe {
            libc::recvmmsg(
                io.as_raw_fd(),
                hdrs.as_mut_ptr(),
                count as _,
                RECV_FLAGS as _,
                ptr::null_mut::<libc::timespec>(),
            ) as isize
        }
    };
    // SAFETY: `recv_via_recvmmsg_with` needs `receive` to return at most `count` and to leave
    // each reported header as a successful `recvmmsg(2)` does, which it does by being that
    // call: per recvmmsg(2) and recvmsg(2) it returns how many headers it filled, and in each
    // writes only received bytes through `msg_name` and the control pointer and sets
    // `msg_controllen` to at most the supplied length, leaving the pointers unchanged.
    unsafe { recv_via_recvmmsg_with(bufs, meta, receive) }
}

#[cfg(not(any(
    target_vendor = "apple",
    target_os = "openbsd",
    target_os = "netbsd",
    target_os = "dragonfly",
    target_os = "fuchsia",
    target_os = "redox",
    target_os = "hurd",
    target_os = "solaris",
    target_os = "illumos"
)))]
/// Receive a batch through `receive`, retrying on `EINTR`, and decode what it reports.
///
/// # Safety
///
/// Every call, including one returning an error, must preserve initialization of the
/// backing buffers, access only the supplied storage within its bounds, and finish using
/// it before returning. A successful call must report at most `count` and leave each
/// reported header as `recvmmsg(2)` does, with its control pointer unchanged and
/// `msg_controllen` at most its prepared value.
///
/// Each call of `receive` gets `count <= BATCH_SIZE`, and the first `count` headers, with
/// `msg_len` zeroed, are set up by [`prepare_recv`] for the buffer of the same index right
/// before it.
unsafe fn recv_via_recvmmsg_with(
    bufs: &mut [IoSliceMut<'_>],
    meta: &mut [RecvMeta],
    mut receive: impl FnMut(&mut [libc::mmsghdr; BATCH_SIZE], usize) -> isize,
) -> io::Result<usize> {
    let max_msg_count = bufs.len().min(BATCH_SIZE);
    let mut names = [MaybeUninit::<libc::sockaddr_storage>::uninit(); BATCH_SIZE];
    let mut ctrls = [cmsg::Aligned(MaybeUninit::<[u8; cmsg::LEN]>::uninit()); BATCH_SIZE];
    // The kernel can leave control alignment padding unwritten.
    ctrls[..max_msg_count].fill(cmsg::Aligned(MaybeUninit::zeroed()));
    // SAFETY: `mem::zeroed` needs all-zero bytes to be a valid `[mmsghdr; BATCH_SIZE]`: each
    // `mmsghdr` holds a `msghdr` (integers and null raw pointers, plus padding) and an integer.
    let mut hdrs = unsafe { mem::zeroed::<[libc::mmsghdr; BATCH_SIZE]>() };
    // Every attempt submits freshly prepared headers: an interrupted call may have left any
    // field, so nothing from it carries over.
    let msg_count = retry_if_interrupted(|| {
        for i in 0..max_msg_count {
            prepare_recv(
                &mut bufs[i],
                &mut names[i],
                &mut ctrls[i],
                &mut hdrs[i].msg_hdr,
            );
            hdrs[i].msg_len = 0;
        }
        receive(&mut hdrs, max_msg_count)
    })?;
    for i in 0..(msg_count as usize) {
        let original_len = hdrs[i].msg_len as usize;
        let copied_len = original_len.min(bufs[i].len());
        // `recvmmsg` has already consumed the whole batch. If kernel metadata
        // is malformed, fail the call instead of silently returning a prefix.
        // SAFETY: the name and control buffer start zeroed, so padding the kernel leaves unwritten
        // is initialized, and `receive` keeps the live, aligned control bounds.
        meta[i] = unsafe {
            decode_recv(
                &names[i],
                &hdrs[i].msg_hdr,
                hdrs[i].msg_hdr.msg_namelen as usize,
                copied_len,
                original_len,
                hdrs[i].msg_hdr.msg_flags,
            )
        }?;
    }
    Ok(msg_count as usize)
}

fn recv_single(
    io: &SockRef<'_>,
    bufs: &mut [IoSliceMut<'_>],
    meta: &mut [RecvMeta],
) -> io::Result<usize> {
    let receive = |hdr: &mut libc::msghdr| {
        // SAFETY: `recvmsg(2)` writes into the name, payload and control buffers `hdr`
        // describes, for the lengths it gives. By `recv_single_with`'s `# Safety` `hdr` was
        // just set up by `prepare_recv`, whose safety-usable invariant points it at live,
        // exclusively borrowed storage of those lengths. The descriptor is borrowed from `io`
        // for the call.
        unsafe { libc::recvmsg(io.as_raw_fd(), hdr, RECV_FLAGS) }
    };
    // SAFETY: `recv_single_with` needs `receive` to leave `hdr` as a successful `recvmsg(2)`
    // does whenever it returns `n >= 0`, which it does by being that call: per recvmsg(2) it
    // writes only received bytes through `msg_name` and the control pointer and sets
    // `msg_controllen` to at most the supplied length, leaving the pointers unchanged.
    unsafe { recv_single_with(bufs, meta, receive) }
}

/// Receive one datagram through `receive`, retrying on `EINTR`, and decode what it reports.
///
/// # Safety
///
/// Every call, including one returning an error, must preserve initialization of the
/// backing buffers, access only the supplied storage within its bounds, and finish using
/// it before returning. A successful call must leave the header as `recvmsg(2)` does,
/// with its control pointer unchanged and `msg_controllen` at most its prepared value.
///
/// Each call of `receive` gets a header set up by [`prepare_recv`] for `bufs[0]` right
/// before it.
unsafe fn recv_single_with(
    bufs: &mut [IoSliceMut<'_>],
    meta: &mut [RecvMeta],
    mut receive: impl FnMut(&mut libc::msghdr) -> isize,
) -> io::Result<usize> {
    let mut name = MaybeUninit::uninit();
    // Zeroed: `msg_controllen` also counts alignment padding the kernel does not write.
    let mut ctrl = cmsg::Aligned(MaybeUninit::<[u8; cmsg::LEN]>::zeroed());
    // SAFETY: `mem::zeroed` needs all-zero bytes to be a valid `msghdr`: its fields are
    // integers and raw pointers (null), plus padding.
    let mut hdr = unsafe { mem::zeroed::<libc::msghdr>() };
    let n = retry_if_interrupted(|| {
        prepare_recv(&mut bufs[0], &mut name, &mut ctrl, &mut hdr);
        receive(&mut hdr)
    })?;
    let original_len = n as usize;
    // SAFETY: the name and control buffer start zeroed, so padding the kernel leaves unwritten
    // is initialized, and `receive` keeps the live, aligned control bounds.
    meta[0] = unsafe {
        decode_recv(
            &name,
            &hdr,
            hdr.msg_namelen as usize,
            original_len.min(bufs[0].len()),
            original_len,
            hdr.msg_flags,
        )
    }?;
    Ok(1)
}

/// Describe `transmit` in `hdr` for `sendmsg(2)`.
///
/// # Safety-usable invariant
///
/// On `Ok`, `hdr`'s name is null with length 0 or `dst_addr` with its length, its iovec
/// array is `iov` (one entry, describing `transmit.contents`), and its control buffer is null
/// with length 0 or `ctrl` with a length of at most `cmsg::LEN`.
fn prepare_msg(
    state: &UdpSocketState,
    transmit: &Transmit<'_>,
    dst_addr: &SockAddr,
    hdr: &mut libc::msghdr,
    iov: &mut libc::iovec,
    ctrl: &mut cmsg::Aligned<[u8; cmsg::LEN]>,
    encode_src_ip: bool,
) -> io::Result<()> {
    let _ = encode_src_ip;
    iov.iov_base = transmit.contents.as_ptr().cast_mut().cast();
    iov.iov_len = transmit.contents.len();

    if super::is_connected_peer(state.connected_peer, transmit.destination) {
        hdr.msg_name = ptr::null_mut();
        hdr.msg_namelen = 0;
    } else {
        // POSIX declares this pointer mutable even though sendmsg does not modify it.
        hdr.msg_name = dst_addr.as_ptr().cast_mut().cast();
        hdr.msg_namelen = dst_addr.len();
    }
    hdr.msg_iov = iov;
    hdr.msg_iovlen = 1;

    hdr.msg_control = ctrl.0.as_mut_ptr().cast();
    hdr.msg_controllen = cmsg::LEN as _;
    // SAFETY: `Encoder::new` needs the control pointer aligned for `cmsghdr` and valid for
    // reads and writes of `msg_controllen` initialized bytes reachable only through the
    // encoder. It is `ctrl`: `cmsg::Aligned`, `cmsg::LEN` initialized bytes, exclusively
    // borrowed by this function and not otherwise touched while the encoder lives.
    let mut encoder = unsafe { cmsg::Encoder::new(hdr) };
    // True for IPv4 or IPv4-Mapped IPv6
    let is_ipv4 = transmit.destination.is_ipv4()
        || matches!(transmit.destination.ip(), IpAddr::V6(addr) if addr.to_ipv4_mapped().is_some());
    if let Some(ecn) = transmit.ecn {
        if is_ipv4 {
            #[cfg(not(target_os = "netbsd"))]
            {
                let traffic_class = state.send_dscp_v4 | ecn.bits();
                encoder.push(libc::IPPROTO_IP, libc::IP_TOS, traffic_class as IpTosTy)?;
            }
        } else {
            #[cfg(not(target_os = "redox"))]
            {
                let traffic_class = state.send_dscp_v6 | ecn.bits();
                encoder.push(
                    libc::IPPROTO_IPV6,
                    libc::IPV6_TCLASS,
                    libc::c_int::from(traffic_class),
                )?;
            }
        }
    }

    #[cfg(target_os = "linux")]
    if let Some(mark) = transmit.mark {
        linux::marks::encode(&mut encoder, mark)?;
    }

    let segment_size = transmit.effective_segment_size();
    #[cfg(any(target_os = "linux", target_os = "android"))]
    // A per-message zero preserves datagram boundaries even with inherited socket GSO.
    let segment_size = segment_size.or(state.has_default_gso.then_some(0));
    if let Some(segment_size) = segment_size {
        gso::set_segment_size(&mut encoder, segment_size as u16)?;
    }

    if let Some(ip) = &transmit.src_ip {
        match ip {
            #[cfg(target_os = "fuchsia")]
            IpAddr::V4(_) => {}
            #[cfg(not(target_os = "fuchsia"))]
            IpAddr::V4(v4) => {
                // Darwin ignores `IP_RECVDSTADDR` as an outgoing source override.
                #[cfg(any(target_os = "linux", target_os = "android", target_vendor = "apple"))]
                {
                    let pktinfo = libc::in_pktinfo {
                        ipi_ifindex: 0,
                        ipi_spec_dst: libc::in_addr {
                            s_addr: u32::from_ne_bytes(v4.octets()),
                        },
                        ipi_addr: libc::in_addr { s_addr: 0 },
                    };
                    encoder.push(libc::IPPROTO_IP, libc::IP_PKTINFO, pktinfo)?;
                }
                #[cfg(any(
                    target_os = "freebsd",
                    target_os = "openbsd",
                    target_os = "netbsd",
                    target_os = "solaris",
                    target_os = "illumos"
                ))]
                {
                    if encode_src_ip {
                        let addr = libc::in_addr {
                            s_addr: u32::from_ne_bytes(v4.octets()),
                        };
                        encoder.push(libc::IPPROTO_IP, libc::IP_RECVDSTADDR, addr)?;
                    }
                }
            }
            #[cfg(any(target_os = "redox", target_os = "hurd"))]
            IpAddr::V6(_) => {}
            #[cfg(not(any(target_os = "redox", target_os = "hurd")))]
            IpAddr::V6(v6) => {
                // Bionic declares the index signed.
                #[cfg(target_os = "android")]
                let ipi6_ifindex = transmit
                    .src_interface
                    .and_then(|index| i32::try_from(index).ok())
                    .unwrap_or(0);
                #[cfg(not(target_os = "android"))]
                let ipi6_ifindex = transmit.src_interface.unwrap_or(0);
                let pktinfo = libc::in6_pktinfo {
                    ipi6_ifindex,
                    ipi6_addr: libc::in6_addr {
                        s6_addr: v6.octets(),
                    },
                };
                encoder.push(libc::IPPROTO_IPV6, IPV6_PKTINFO, pktinfo)?;
            }
        }
    }

    drop(encoder);
    Ok(())
}

fn zero_recv_name(name: &mut MaybeUninit<libc::sockaddr_storage>) {
    // SAFETY: the exclusive borrow permits writing every byte of the storage, including padding.
    unsafe { name.as_mut_ptr().write_bytes(0, 1) };
}

/// Point `hdr` at the storage one receive fills.
///
/// # Safety-usable invariant
///
/// Afterwards `hdr`'s name is `name` (`size_of::<sockaddr_storage>()` bytes), its iovec array
/// is `buf` alone (std guarantees `IoSliceMut` is ABI compatible with `iovec` on Unix), its
/// control buffer is `ctrl` (`cmsg::LEN` bytes), and `msg_flags` is 0. Each pointer is derived
/// from the exclusive borrow passed in.
fn prepare_recv(
    buf: &mut IoSliceMut<'_>,
    name: &mut MaybeUninit<libc::sockaddr_storage>,
    ctrl: &mut cmsg::Aligned<MaybeUninit<[u8; cmsg::LEN]>>,
    hdr: &mut libc::msghdr,
) {
    zero_recv_name(name);
    hdr.msg_name = name.as_mut_ptr().cast();
    hdr.msg_namelen = size_of::<libc::sockaddr_storage>() as _;
    hdr.msg_iov = ptr::from_mut(buf).cast::<libc::iovec>();
    hdr.msg_iovlen = 1;
    hdr.msg_control = ctrl.0.as_mut_ptr().cast();
    hdr.msg_controllen = cmsg::LEN as _;
    hdr.msg_flags = 0;
}

/// Decode the metadata one receive reported.
///
/// # Safety
///
/// The caller must meet [`decode_socket_addr`]'s contract for `name` and
/// [`cmsg::Iter::new`]'s contract for the control buffer.
unsafe fn decode_recv<M: cmsg::MsgHdr<ControlMessage = libc::cmsghdr>>(
    name: &MaybeUninit<libc::sockaddr_storage>,
    hdr: &M,
    name_len: usize,
    len: usize,
    original_len: usize,
    flags: libc::c_int,
) -> io::Result<RecvMeta> {
    // Control data that did not fit may have lost the segment size of a coalesced
    // read, so the entry is reported truncated (and dropped) rather than mis-split.
    let control_truncated = flags & libc::MSG_CTRUNC != 0;
    let mut ctrl = ControlMetadata {
        ecn_bits: None,
        dst_ip: None,
        interface_index: None,
        #[cfg(target_os = "linux")]
        mark: None,
        original_destination: None,
        // In the absence of an explicit UDP_GRO control message this is one
        // datagram, even when `len` is only a truncated prefix.
        stride: original_len,
        timestamp: None,
    };

    if !control_truncated {
        // SAFETY: `Iter::new`'s contract is this function's, and the iterator does not
        // outlive this call.
        let cmsg_iter = unsafe { cmsg::Iter::new(hdr) };
        for cmsg in cmsg_iter {
            ctrl.decode(cmsg)?;
        }
    }

    // SAFETY: this function's contract requires an initialized family and matching address.
    let addr = unsafe { decode_socket_addr(name, name_len) }?;

    Ok(RecvMeta {
        len,
        original_len,
        stride: ctrl.stride,
        addr,
        ecn: ctrl.ecn_bits.map(EcnCodepoint::from_bits),
        dst_ip: ctrl.dst_ip,
        interface_index: ctrl.interface_index,
        #[cfg(target_os = "linux")]
        mark: ctrl.mark,
        original_destination: ctrl.original_destination,
        timestamp: ctrl.timestamp,
        truncated: control_truncated || flags & libc::MSG_TRUNC != 0 || original_len > len,
    })
}

/// Metadata decoded from control messages
struct ControlMetadata {
    ecn_bits: Option<u8>,
    dst_ip: Option<IpAddr>,
    interface_index: Option<u32>,
    #[cfg(target_os = "linux")]
    mark: Option<u32>,
    original_destination: Option<SocketAddr>,
    stride: usize,
    timestamp: Option<Duration>,
}

impl ControlMetadata {
    /// Decodes a control message and updates the metadata state
    fn decode(&mut self, cmsg: cmsg::CMsg<'_, libc::cmsghdr>) -> io::Result<()> {
        match (cmsg.cmsg_level, cmsg.cmsg_type) {
            (libc::IPPROTO_IP, libc::IP_TOS) => {
                // SAFETY: every bit pattern is a valid `u8`.
                self.ecn_bits = Some(unsafe { cmsg.decode::<u8>() }?);
            }
            // FreeBSD uses IP_RECVTOS here, and we can be liberal because cmsgs are opt-in.
            #[cfg(not(any(
                target_os = "openbsd",
                target_os = "netbsd",
                target_os = "dragonfly",
                target_os = "hurd",
                target_os = "solaris",
                target_os = "illumos"
            )))]
            (libc::IPPROTO_IP, libc::IP_RECVTOS) => {
                // SAFETY: every bit pattern is a valid `u8`.
                self.ecn_bits = Some(unsafe { cmsg.decode::<u8>() }?);
            }
            #[cfg(not(target_os = "redox",))]
            (libc::IPPROTO_IPV6, libc::IPV6_TCLASS) => {
                // Temporary hack around broken macos ABI. Remove once upstream fixes it.
                // https://bugreport.apple.com/web/?problemID=48761855
                let byte_sized = cfg!(target_vendor = "apple")
                    && cmsg.len() == <libc::cmsghdr as cmsg::CMsgHdr>::cmsg_len(size_of::<u8>());
                if byte_sized {
                    // SAFETY: every bit pattern is a valid `u8`.
                    self.ecn_bits = Some(unsafe { cmsg.decode::<u8>() }?);
                } else {
                    // SAFETY: every bit pattern is a valid `c_int`.
                    self.ecn_bits = Some(unsafe { cmsg.decode::<libc::c_int>() }? as u8);
                }
            }
            #[cfg(any(
                target_os = "freebsd",
                target_os = "openbsd",
                target_os = "netbsd",
                target_vendor = "apple"
            ))]
            (libc::IPPROTO_IP, libc::IP_RECVDSTADDR) => {
                // SAFETY: `in_addr` holds only integers, valid for any bit pattern.
                let in_addr = unsafe { cmsg.decode::<libc::in_addr>() }?;
                self.dst_ip = Some(IpAddr::V4(Ipv4Addr::from(in_addr.s_addr.to_ne_bytes())));
            }
            #[cfg(not(any(target_os = "redox", target_os = "hurd")))]
            (libc::IPPROTO_IPV6, IPV6_PKTINFO) => {
                // SAFETY: `in6_pktinfo` holds only integers, valid for any bit pattern.
                let pktinfo = unsafe { cmsg.decode::<libc::in6_pktinfo>() }?;
                self.dst_ip = Some(IpAddr::V6(Ipv6Addr::from(pktinfo.ipi6_addr.s6_addr)));
                #[cfg(target_os = "android")]
                {
                    self.interface_index = u32::try_from(pktinfo.ipi6_ifindex).ok();
                }
                #[cfg(not(target_os = "android"))]
                {
                    self.interface_index = Some(pktinfo.ipi6_ifindex);
                }
            }
            #[cfg(any(target_os = "linux", target_os = "android"))]
            _ => linux::decode_control(self, cmsg)?,
            #[cfg(not(any(target_os = "linux", target_os = "android")))]
            _ => {}
        }
        Ok(())
    }
}

// POSIX defines `sockaddr_storage` as large enough and aligned for every supported address
// structure; `decode_socket_addr` reads the two it decodes in place.
const _: () = assert!(
    size_of::<libc::sockaddr_in>() <= size_of::<libc::sockaddr_storage>()
        && align_of::<libc::sockaddr_in>() <= align_of::<libc::sockaddr_storage>()
        && size_of::<libc::sockaddr_in6>() <= size_of::<libc::sockaddr_storage>()
        && align_of::<libc::sockaddr_in6>() <= align_of::<libc::sockaddr_storage>()
);

/// Decodes a `sockaddr_storage` into a `SocketAddr`
///
/// # Safety
///
/// The family field must be initialized. For an IP family, the corresponding native
/// address at the start of `name` must be initialized.
pub(crate) unsafe fn decode_socket_addr(
    name: &MaybeUninit<libc::sockaddr_storage>,
    len: usize,
) -> io::Result<SocketAddr> {
    let short_address = || {
        io::Error::new(
            io::ErrorKind::InvalidData,
            BoxError::from_static_str("short UDP socket address").context_field("length", len),
        )
    };
    if len < offset_of!(libc::sockaddr_storage, ss_family) + size_of::<libc::sa_family_t>() {
        return Err(short_address());
    }
    let storage = name.as_ptr();
    // SAFETY: `name` provides aligned storage and the caller initializes the family field.
    let family = unsafe { (*storage).ss_family };
    match libc::c_int::from(family) {
        libc::AF_INET => {
            if len < size_of::<libc::sockaddr_in>() {
                return Err(short_address());
            }
            // SAFETY: the layout assertion guarantees space and alignment, and the caller initializes the IPv4 address.
            let addr = unsafe { storage.cast::<libc::sockaddr_in>().read() };
            Ok(SocketAddr::V4(SocketAddrV4::new(
                Ipv4Addr::from(addr.sin_addr.s_addr.to_ne_bytes()),
                u16::from_be(addr.sin_port),
            )))
        }
        libc::AF_INET6 => {
            if len < size_of::<libc::sockaddr_in6>() {
                return Err(short_address());
            }
            // SAFETY: the layout assertion guarantees space and alignment, and the caller initializes the IPv6 address.
            let addr = unsafe { storage.cast::<libc::sockaddr_in6>().read() };
            Ok(SocketAddr::V6(SocketAddrV6::new(
                Ipv6Addr::from(addr.sin6_addr.s6_addr),
                u16::from_be(addr.sin6_port),
                addr.sin6_flowinfo,
                addr.sin6_scope_id,
            )))
        }
        family => Err(io::Error::other(
            BoxError::from_static_str("expected AF_INET or AF_INET6")
                .context_field("family", family),
        )),
    }
}

#[cfg(not(target_vendor = "apple"))]
// Chosen somewhat arbitrarily; might benefit from additional tuning.
pub(crate) const BATCH_SIZE: usize = 32;

#[cfg(target_vendor = "apple")]
pub(crate) const BATCH_SIZE: usize = 1;

#[cfg(not(any(target_os = "linux", target_os = "android")))]
mod gso;

#[cfg(target_os = "freebsd")]
type IpTosTy = libc::c_uchar;
#[cfg(not(any(target_os = "freebsd", target_os = "netbsd")))]
pub(crate) type IpTosTy = libc::c_int;

/// Returns whether the given socket option is supported on the current platform
///
/// These controls are optimizations, not socket-construction requirements. Any
/// failure is reflected by the socket capability snapshot instead of making an
/// otherwise usable UDP socket fail to bind.
fn set_socket_option_supported(
    socket: &impl AsFd,
    level: libc::c_int,
    name: libc::c_int,
    value: libc::c_int,
) -> bool {
    set_socket_option(socket, level, name, value).is_ok()
}

pub(crate) fn set_socket_option(
    socket: &impl AsFd,
    level: libc::c_int,
    name: libc::c_int,
    value: libc::c_int,
) -> io::Result<()> {
    // SAFETY: `setsockopt(2)` reads `option_len` bytes at `option_value`: here the live local
    // `value`, with its own size. The descriptor is open for the borrow of `socket`
    // (`BorrowedFd`). An option the kernel rejects for this size fails without access.
    let rc = unsafe {
        libc::setsockopt(
            socket.as_fd().as_raw_fd(),
            level,
            name,
            (&raw const value).cast(),
            size_of_val(&value) as _,
        )
    };

    match rc == 0 {
        true => Ok(()),
        false => Err(io::Error::last_os_error()),
    }
}

pub(crate) fn get_socket_option(
    socket: &impl AsFd,
    level: libc::c_int,
    name: libc::c_int,
) -> io::Result<libc::c_int> {
    let mut value = 0;
    let mut length = size_of_val(&value) as libc::socklen_t;
    // SAFETY: `getsockopt(2)` writes at most `*option_len` bytes at `option_value` and the
    // written size to `option_len`: here the live locals `value` (an integer, valid for any
    // bytes) and `length`, its size. The descriptor is open for the borrow of `socket`
    // (`BorrowedFd`).
    let rc = unsafe {
        libc::getsockopt(
            socket.as_fd().as_raw_fd(),
            level,
            name,
            (&raw mut value).cast(),
            &raw mut length,
        )
    };

    match rc == 0 {
        true => Ok(value),
        false => Err(io::Error::last_os_error()),
    }
}

const OPTION_ON: libc::c_int = 1;

// Linux returns the full datagram length when MSG_TRUNC is supplied. BSD
// implementations instead use the output flag to report truncation and can
// echo an input MSG_TRUNC flag even for a complete datagram.
#[cfg(any(target_os = "linux", target_os = "android"))]
const RECV_FLAGS: libc::c_int = libc::MSG_TRUNC;
#[cfg(not(any(target_os = "linux", target_os = "android")))]
const RECV_FLAGS: libc::c_int = 0;

/// Calls `f` in a loop, retrying on `EINTR`
///
/// Returns the non-negative result or the first non-`EINTR` error.
pub(crate) fn retry_if_interrupted(mut f: impl FnMut() -> isize) -> io::Result<isize> {
    loop {
        let n = f();
        if n >= 0 {
            return Ok(n);
        }
        let e = io::Error::last_os_error();
        if e.kind() != io::ErrorKind::Interrupted {
            return Err(e);
        }
    }
}

#[cfg(test)]
mod tests;
