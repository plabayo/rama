use super::AsSocketRef;
use rama_utils::collections::smallvec::SmallVec;
use std::{io, os::fd::AsRawFd as _};

/// Result of reading the IP and TCP headers saved by a Linux listener.
#[derive(Debug)]
pub enum SavedSynHeaders {
    /// The listener did not enable SYN capture.
    Disabled,
    /// No snapshot remains on this connection.
    Unavailable,
    /// The kernel or capture mode cannot supply an IP packet prefix.
    Unsupported,
    /// IP and TCP headers, potentially missing Fast Open payload.
    Headers(SmallVec<u8, 128>),
}

/// Set on the listener before starting the client. Enabling this
/// requests IP and TCP headers without a link-layer prefix.
pub fn set_tcp_save_syn(listener: &impl AsSocketRef, enabled: bool) -> io::Result<()> {
    let enabled: libc::c_int = enabled.into();
    // SAFETY: the live listener owns the descriptor. The option takes
    // exactly one initialized int, borrowed only for this call.
    if unsafe {
        libc::setsockopt(
            listener.as_socket_ref().as_raw_fd(),
            libc::IPPROTO_TCP,
            libc::TCP_SAVE_SYN,
            std::ptr::from_ref(&enabled).cast(),
            size_of_val(&enabled) as libc::socklen_t,
        )
    } < 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Destructive kernel read. Read once per accepted connection.
pub fn take_tcp_saved_syn(stream: &impl AsSocketRef) -> io::Result<SavedSynHeaders> {
    let mut mode: libc::c_int = 0;
    let mut size = size_of_val(&mode) as libc::socklen_t;
    // SAFETY: Linux writes at most size bytes into this live int.
    if unsafe {
        libc::getsockopt(
            stream.as_socket_ref().as_raw_fd(),
            libc::IPPROTO_TCP,
            libc::TCP_SAVE_SYN,
            std::ptr::from_mut(&mut mode).cast(),
            &raw mut size,
        )
    } < 0
    {
        return Err(io::Error::last_os_error());
    }
    match mode {
        0 => return Ok(SavedSynHeaders::Disabled),
        1 => (),
        _ => return Ok(SavedSynHeaders::Unsupported),
    }
    read_saved(|bytes, len| read_headers(stream, bytes, len))
}

fn read_headers(
    stream: &impl AsSocketRef,
    bytes: &mut [u8],
    len: &mut libc::socklen_t,
) -> io::Result<()> {
    *len = bytes.len() as libc::socklen_t;

    // SAFETY: len starts at the slice capacity. Both pointers are
    // writable for the syscall and the borrowed descriptor stays live.
    if unsafe {
        libc::getsockopt(
            stream.as_socket_ref().as_raw_fd(),
            libc::IPPROTO_TCP,
            libc::TCP_SAVED_SYN,
            bytes.as_mut_ptr().cast(),
            len,
        )
    } < 0
    {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

fn read_saved(
    mut read: impl FnMut(&mut [u8], &mut libc::socklen_t) -> io::Result<()>,
) -> io::Result<SavedSynHeaders> {
    // Ordinary IP and TCP headers fit inline, including all IPv4 and TCP options.
    let mut headers = SmallVec::<_, 128>::inline([0u8; 128]);
    let mut len = headers.len() as libc::socklen_t;
    let mut result = read(&mut headers, &mut len);
    // Linux reports the required capacity without consuming the SYN.
    // Retry at most once, bounded by the largest ordinary IPv6 packet.
    if result
        .as_ref()
        .is_err_and(|e| e.raw_os_error() == Some(libc::EINVAL))
        && len as usize > headers.len()
        && len <= 65575
    {
        headers.resize(len as usize, 0);
        result = read(&mut headers, &mut len);
    }
    if let Err(error) = result {
        return match error.raw_os_error() {
            Some(libc::ENOENT) => Ok(SavedSynHeaders::Unavailable),
            Some(libc::ENOPROTOOPT) => Ok(SavedSynHeaders::Unsupported),
            _ => Err(error),
        };
    }
    if len == 0 {
        return Ok(SavedSynHeaders::Unavailable);
    }
    if len as usize > headers.len() {
        return Err(io::ErrorKind::InvalidData.into());
    }
    headers.truncate(len as usize);
    Ok(SavedSynHeaders::Headers(headers))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        address::SocketAddress,
        socket::{SocketOptions, opts::Domain},
    };
    use std::net::{TcpListener, TcpStream};

    #[test]
    fn short_read_preserves_headers() {
        let socket = SocketOptions {
            address: Some(SocketAddress::local_ipv4(0)),
            tcp_save_syn: Some(true),
            ..SocketOptions::default_tcp()
        }
        .try_build_socket(Domain::IPv4)
        .unwrap();
        socket.listen(1).unwrap();
        let listener = TcpListener::from(socket);
        let _client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let stream = listener.accept().unwrap().0;
        // An undersized read reports the required length without consuming
        // the SYN. Compare against the actual packet, not a fixed option set.
        let mut tiny = [0u8; 4];
        let mut required = 0;
        let err = read_headers(&stream, &mut tiny, &mut required).unwrap_err();
        assert_eq!(err.raw_os_error(), Some(libc::EINVAL));
        assert!(required as usize > tiny.len());

        let SavedSynHeaders::Headers(bytes) = take_tcp_saved_syn(&stream).unwrap() else {
            panic!("missing SYN")
        };
        assert_eq!(required as usize, bytes.len());
    }

    #[test]
    fn retries_only_a_reported_buffer_shortage() {
        let mut calls = 0;
        let saved = read_saved(|buf, len| {
            calls += 1;
            *len = 300;
            if calls == 1 {
                return Err(io::Error::from_raw_os_error(libc::EINVAL));
            }
            buf.fill(42);
            Ok(())
        })
        .unwrap();
        assert_eq!(calls, 2);
        assert!(matches!(saved, SavedSynHeaders::Headers(bytes) if bytes.as_slice() == [42; 300]));
        let err = read_saved(|_, _| Err(io::Error::from_raw_os_error(libc::EINVAL))).unwrap_err();
        assert_eq!(err.raw_os_error(), Some(libc::EINVAL));
    }
}
