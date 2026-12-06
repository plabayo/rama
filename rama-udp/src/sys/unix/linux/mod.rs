use super::*;

pub(in crate::sys) mod errqueue;
#[cfg(target_os = "linux")]
pub(super) mod marks;
#[cfg(target_os = "linux")]
pub(super) mod send;

pub(super) mod gso;

const IP_RECV_ORIGINAL_DESTINATION: libc::c_int = 20;
const IPV6_RECV_ORIGINAL_DESTINATION: libc::c_int = 74;

pub(super) fn configure_receive(
    io: &SockRef<'_>,
    setup: super::super::SocketSetup,
    supports_ipv4: bool,
    supports_ipv6: bool,
    local_ip_v4: &mut bool,
    may_fragment: &mut bool,
) -> io::Result<(usize, bool)> {
    let mut gro_segments = 1;
    // Forbid IPv4 fragmentation. Set even for IPv6 to account for IPv6 mapped IPv4 addresses.
    // Set `may_fragment` to `true` if this option is not supported on the platform.
    *may_fragment |= !set_socket_option_supported(
        &**io,
        libc::IPPROTO_IP,
        libc::IP_MTU_DISCOVER,
        libc::IP_PMTUDISC_PROBE,
    );

    if supports_ipv4 {
        let pktinfo =
            set_socket_option(&**io, libc::IPPROTO_IP, libc::IP_PKTINFO, OPTION_ON).is_ok();
        *local_ip_v4 = pktinfo;
    }
    if supports_ipv6 {
        // Set `may_fragment` to `true` if this option is not supported on the platform.
        *may_fragment |= !set_socket_option_supported(
            &**io,
            libc::IPPROTO_IPV6,
            libc::IPV6_MTU_DISCOVER,
            libc::IPV6_PMTUDISC_PROBE,
        );
    }

    let gro = set_socket_option(
        &**io,
        libc::SOL_UDP,
        libc::UDP_GRO,
        libc::c_int::from(setup.receive_gro),
    );
    if setup.receive_gro && gro.is_ok() {
        // As defined in net/ipv4/udp_offload.c
        // #define UDP_GRO_CNT_MAX 64
        //
        // NOTE: this MUST be set to UDP_GRO_CNT_MAX to ensure that the receive buffer size
        // (get_max_udp_payload_size() * gro_segments()) is large enough to hold the largest GRO
        // list the kernel might potentially produce. See
        // https://github.com/quinn-rs/quinn/pull/1354.
        gro_segments = 64;
    } else if !setup.receive_gro
        && let Err(error) = gro
        && error.raw_os_error() != Some(libc::ENOPROTOOPT)
    {
        return Err(error);
    }

    let timestamp =
        set_socket_option(&**io, libc::SOL_SOCKET, libc::SO_TIMESTAMPNS, OPTION_ON).is_ok();
    Ok((gro_segments, timestamp))
}

pub(super) fn enable_original_destination(
    io: &SockRef<'_>,
    setup: super::super::SocketSetup,
    supports_ipv4: bool,
    supports_ipv6: bool,
) -> bool {
    if setup.receive_original_destination {
        let v4 = !supports_ipv4
            || set_socket_option(
                &**io,
                libc::IPPROTO_IP,
                IP_RECV_ORIGINAL_DESTINATION,
                OPTION_ON,
            )
            .is_ok();
        let v6 = !supports_ipv6
            || set_socket_option(
                &**io,
                libc::IPPROTO_IPV6,
                IPV6_RECV_ORIGINAL_DESTINATION,
                OPTION_ON,
            )
            .is_ok();
        v4 && v6
    } else {
        false
    }
}

impl UdpSocketState {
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
        for _ in 0..errqueue::ABSORBED_PER_RECEIVE {
            match recv(&socket.0, bufs, meta) {
                // The queued report carries this error: receive the datagrams behind it.
                Err(error) if self.icmp_reports.active() && errqueue::is_queued_error(&error) => {}
                result => return result,
            }
        }
        Err(io::ErrorKind::Interrupted.into())
    }

    pub(crate) fn discard(&self, socket: &UdpSockRef<'_>, limit: usize) -> io::Result<usize> {
        let discard = || {
            retry_if_interrupted(|| {
                // SAFETY: all fields allow zero, including null pointers for unused storage.
                let mut headers: [libc::mmsghdr; BATCH_SIZE] = unsafe { mem::zeroed() };
                // SAFETY: `recvmmsg` borrows the open descriptor and up to `headers.len()`
                // writable headers. Zero lengths request no address, payload or control data.
                unsafe {
                    libc::recvmmsg(
                        socket.0.as_raw_fd(),
                        headers.as_mut_ptr(),
                        limit.min(headers.len()) as _,
                        // musl takes the flags as `c_uint`, glibc as `c_int`.
                        libc::MSG_TRUNC as _,
                        ptr::null_mut(),
                    ) as isize
                }
            })
            .map(|count| count as usize)
        };
        for _ in 0..errqueue::ABSORBED_PER_RECEIVE {
            match discard() {
                Err(error) if self.icmp_reports.active() && errqueue::is_queued_error(&error) => {}
                result => return result,
            }
        }
        Err(io::ErrorKind::Interrupted.into())
    }

    /// The error queue of the socket this state was created for.
    pub(crate) fn icmp_reports(&self) -> &errqueue::IcmpReports {
        &self.icmp_reports
    }
}

pub(super) fn send_with_retry(
    state: &UdpSocketState,
    transmit: &Transmit<'_>,
    mut send: impl FnMut() -> libc::ssize_t,
) -> io::Result<()> {
    let mut retried = false;
    loop {
        if send() >= 0 {
            return Ok(());
        }

        let e = io::Error::last_os_error();
        match e.kind() {
            // Retry the transmission
            io::ErrorKind::Interrupted => {}
            io::ErrorKind::WouldBlock => return Err(e),
            // An earlier datagram's ICMP error fails this send before it leaves: retry once.
            _ if !retried && state.icmp_reports.active() && errqueue::is_queued_error(&e) => {
                retried = true;
            }
            _ => {
                // Some network adapters and drivers do not support GSO. Unfortunately, Linux
                // offers no easy way for us to detect this short of an EIO or sometimes EINVAL
                // when we try to actually send datagrams using it.
                if transmit.effective_segment_size().is_some()
                    && let Some(libc::EIO | libc::EINVAL) = e.raw_os_error()
                {
                    // Prevent new transmits from being scheduled using GSO. Existing GSO transmits
                    // may already be in the pipeline, so we need to tolerate additional failures.
                    if state.max_gso_segments() > 1 {
                        crate::log::info!(
                            "`libc::sendmsg` failed with {e}; halting segmentation offload"
                        );
                        state.max_gso_segments.store(1, Ordering::Relaxed);
                    }
                }

                return Err(e);
            }
        }
    }
}

pub(super) fn decode_control(
    metadata: &mut ControlMetadata,
    cmsg: cmsg::CMsg<'_, libc::cmsghdr>,
) -> io::Result<()> {
    match (cmsg.cmsg_level, cmsg.cmsg_type) {
        (libc::IPPROTO_IP, libc::IP_PKTINFO) => {
            // SAFETY: `in_pktinfo` holds only integers, valid for any bit pattern.
            let pktinfo = unsafe { cmsg.decode::<libc::in_pktinfo>() }?;
            metadata.dst_ip = Some(IpAddr::V4(Ipv4Addr::from(
                pktinfo.ipi_addr.s_addr.to_ne_bytes(),
            )));
            metadata.interface_index = Some(pktinfo.ipi_ifindex as u32);
        }
        (libc::IPPROTO_IP, IP_RECV_ORIGINAL_DESTINATION) => {
            // SAFETY: `sockaddr_in` holds only integers, valid for any bit pattern.
            let addr = unsafe { cmsg.decode::<libc::sockaddr_in>() }?;
            metadata.original_destination = Some(SocketAddr::V4(SocketAddrV4::new(
                Ipv4Addr::from(addr.sin_addr.s_addr.to_ne_bytes()),
                u16::from_be(addr.sin_port),
            )));
        }
        (libc::IPPROTO_IPV6, IPV6_RECV_ORIGINAL_DESTINATION) => {
            // SAFETY: `sockaddr_in6` holds only integers, valid for any bit pattern.
            let addr = unsafe { cmsg.decode::<libc::sockaddr_in6>() }?;
            metadata.original_destination = Some(SocketAddr::V6(SocketAddrV6::new(
                Ipv6Addr::from(addr.sin6_addr.s6_addr),
                u16::from_be(addr.sin6_port),
                addr.sin6_flowinfo,
                addr.sin6_scope_id,
            )));
        }
        #[cfg(target_os = "linux")]
        (libc::SOL_SOCKET, libc::SO_MARK) => {
            // A bad mark only invalidates this field. Other batch entries are already dequeued.
            // SAFETY: every bit pattern is a valid `u32`.
            metadata.mark = unsafe { cmsg.decode::<u32>() }.ok();
        }
        (libc::SOL_UDP, libc::UDP_GRO) => {
            // SAFETY: every bit pattern is a valid `c_int`.
            metadata.stride = unsafe { cmsg.decode::<libc::c_int>() }? as usize;
        }
        (libc::SOL_SOCKET, libc::SCM_TIMESTAMPNS) => {
            // SAFETY: `timespec` holds only integers, valid for any bit pattern.
            let ts = unsafe { cmsg.decode::<libc::timespec>() }?;
            let secs = u64::try_from(ts.tv_sec).unwrap_or(0);
            let nsecs = u32::try_from(ts.tv_nsec).unwrap_or(0);
            metadata.timestamp = Some(Duration::new(secs, nsecs));
        }
        _ => {}
    }
    Ok(())
}

#[cfg(test)]
mod tests;
