use super::*;

pub(in super::super) fn send_plain(
    state: &UdpSocketState,
    io: &SockRef<'_>,
    transmit: &Transmit<'_>,
    dst_addr: &SockAddr,
) -> io::Result<()> {
    let (addr, addr_len) =
        if crate::sys::is_connected_peer(state.connected_peer, transmit.destination) {
            (ptr::null(), 0)
        } else {
            (dst_addr.as_ptr(), dst_addr.len())
        };
    // SAFETY: the live socket, payload and optional address are borrowed for the call.
    send_with_retry(state, transmit, || unsafe {
        libc::sendto(
            io.as_raw_fd(),
            transmit.contents.as_ptr().cast(),
            transmit.contents.len(),
            0,
            addr.cast(),
            addr_len,
        )
    })
}

impl UdpSocketState {
    pub(crate) fn try_send_batch(
        &self,
        socket: &UdpSockRef<'_>,
        transmits: &[Transmit<'_>],
    ) -> io::Result<usize> {
        let count = transmits.len().min(BATCH_SIZE);
        let mut headers = [const { MaybeUninit::<libc::mmsghdr>::uninit() }; BATCH_SIZE];
        let mut iovecs = [const { MaybeUninit::uninit() }; BATCH_SIZE];
        let mut controls = [const { MaybeUninit::uninit() }; BATCH_SIZE];
        let mut addresses = [const { MaybeUninit::uninit() }; BATCH_SIZE];
        let mut prepared = 0;
        for (index, transmit) in transmits[..count].iter().enumerate() {
            let address = addresses[index].write(SockAddr::from(transmit.destination));
            // SAFETY: all-zero is valid for these C structs of integers and pointers.
            let header = headers[index].write(unsafe { mem::zeroed() });
            let iovec = iovecs[index].write(libc::iovec {
                iov_base: ptr::null_mut(),
                iov_len: 0,
            });
            let control = controls[index].write(cmsg::Aligned([0u8; cmsg::LEN]));
            if let Err(error) = prepare_msg(
                self,
                transmit,
                address,
                &mut header.msg_hdr,
                iovec,
                control,
                true,
            ) {
                if index == 0 {
                    return Err(error);
                }
                break;
            }
            prepared += 1;
        }
        let Some(first) = transmits.first() else {
            return Ok(0);
        };
        // SAFETY: every header in the prepared prefix was initialized above.
        let headers =
            unsafe { std::slice::from_raw_parts_mut(headers.as_mut_ptr().cast(), prepared) };
        self.send_prepared_batch(socket, first, headers)
    }

    fn send_prepared_batch(
        &self,
        socket: &UdpSockRef<'_>,
        first: &Transmit<'_>,
        headers: &mut [libc::mmsghdr],
    ) -> io::Result<usize> {
        loop {
            // SAFETY: prepare_msg initialized all these headers. They refer to storage
            // and payloads that stay live for the call, as does the borrowed socket.
            let sent = unsafe {
                libc::sendmmsg(
                    socket.0.as_raw_fd(),
                    headers.as_mut_ptr(),
                    headers.len() as _,
                    0,
                )
            };
            if sent >= 0 {
                return Ok(sent as usize);
            }
            let error = io::Error::last_os_error();
            match error.kind() {
                io::ErrorKind::Interrupted => {}
                io::ErrorKind::WouldBlock => return Err(error),
                // None were accepted. Reuse the single-send ICMP and GSO handling.
                _ => return self.try_send(socket, first).map(|()| 1),
            }
        }
    }
}
