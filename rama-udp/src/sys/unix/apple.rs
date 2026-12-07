use super::*;

impl UdpSocketState {
    /// Smallest `SO_SNDBUF` that mitigates <https://feedbackassistant.apple.com/feedback/23671230>:
    /// On macOS, a non-blocking SOCK_DGRAM `sendmsg`/`sendmsg_x` call with ancillary data returns
    /// `EWOULDBLOCK` when the payload length is at or just under `SO_SNDBUF`.
    pub(super) const MIN_SAFE_SNDBUF: usize = 65535 + cmsg::LEN;

    /// Safety net returning `EMSGSIZE` for payload sizes in the bug's region.
    pub(crate) fn check_send_buffer_limit(
        &self,
        resid: usize,
        hdr: &impl cmsg::MsgHdr,
    ) -> io::Result<()> {
        let needed = resid.saturating_add(hdr.control_len());
        let sndbuf = self.send_buffer_size.load(Ordering::Relaxed);
        if needed > sndbuf {
            crate::log::debug!("EMSGSIZE for {needed}-byte send: exceeds SO_SNDBUF ({sndbuf})");
            return Err(io::Error::from_raw_os_error(libc::EMSGSIZE));
        }
        Ok(())
    }
}

pub(in super::super) fn discard(socket: &UdpSockRef<'_>) -> io::Result<usize> {
    // Darwin can report a zero-length receive as successful on an empty queue.
    let mut byte = 0_u8;
    retry_if_interrupted(|| {
        // SAFETY: the descriptor is live and the buffer is writable for one byte.
        unsafe { libc::recv(socket.0.as_raw_fd(), (&raw mut byte).cast(), 1, 0) }
    })?;
    Ok(1)
}
