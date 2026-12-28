//! Connected loopback pairs. Keep both UDP ports exclusive so another
//! local process cannot bind the sender's address and inject path records.
//! Only socket copies cross the authenticated pipe. Routing keys never
//! travel over loopback. TCP EOF supplies bidirectional liveness.

use super::{Datagram, Lifetime};
use rama_net::{
    address::SocketAddress,
    socket::{
        SocketOptions,
        core::{SockRef, Socket},
    },
};
use rand::TryRng as _;
use std::{
    io::{self, IoSlice},
    time::{Duration, Instant},
};

// These synchronous probes run once during endpoint preparation. Each
// wait is bounded so loopback filtering can fail startup before READY.
const SETUP_TIMEOUT: Duration = Duration::from_secs(1);

fn local(options: SocketOptions) -> io::Result<Socket> {
    let addr = SocketAddress::local_ipv4(0);
    SocketOptions {
        address: Some(addr),
        exclusive_address_use: Some(true),
        ..options
    }
    .try_build_socket(addr.into())
}

pub(super) fn datagrams() -> io::Result<(Datagram, Datagram)> {
    connect_datagrams(
        Datagram::from(local(SocketOptions::default_udp())?),
        Datagram::from(local(SocketOptions::default_udp())?),
    )
}

fn connect_datagrams(forward: Datagram, receive: Datagram) -> io::Result<(Datagram, Datagram)> {
    forward.connect(receive.local_addr()?)?;
    receive.connect(forward.local_addr()?)?;

    // Only this direction carries data. Consume anything queued before
    // connect until a fresh local challenge has crossed the actual path.
    let mut challenge = [0; 16];
    rand::rngs::SysRng
        .try_fill_bytes(&mut challenge)
        .map_err(io::Error::other)?;
    forward.set_nonblocking(true)?;
    forward.send(&challenge)?;
    let start = Instant::now();
    let mut buf = [0; 17];
    loop {
        let remaining = SETUP_TIMEOUT.saturating_sub(start.elapsed());
        if remaining.is_zero() {
            return Err(probe_timeout());
        }
        receive.set_read_timeout(Some(remaining))?;
        match receive.recv(&mut buf) {
            Ok(n) if buf[..n] == challenge => break,
            Ok(_) => {}
            Err(e) if rama_udp::is_datagram_too_large(&e) => {}
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                ) =>
            {
                return Err(probe_timeout());
            }
            Err(e) => return Err(e),
        }
    }
    receive.set_read_timeout(None)?;
    Ok((forward, receive))
}

fn probe_timeout() -> io::Error {
    io::Error::new(
        io::ErrorKind::TimedOut,
        "QUIC handoff probe timed out, check UDP loopback filtering",
    )
}

pub(super) fn lifetime() -> io::Result<(Lifetime, Lifetime)> {
    let listener = local(SocketOptions::default_tcp())?;
    listener.listen(8)?;
    connect_lifetime(&listener)
}

fn connect_lifetime(listener: &Socket) -> io::Result<(Lifetime, Lifetime)> {
    let reader = local(SocketOptions::default_tcp())?;
    let addr = listener.local_addr()?;
    let start = Instant::now();
    reader.connect_timeout(&addr, SETUP_TIMEOUT)?;
    let reader = Lifetime::from(reader);
    let expected = reader.local_addr()?;
    listener.set_nonblocking(true)?;
    // The local handshake has completed. Ignore other queued peers instead
    // of letting a single unrelated connection fail the handoff.
    while start.elapsed() < SETUP_TIMEOUT {
        match listener.accept() {
            // Transfer the accepted end. On Windows a copy of the connecting
            // socket can still report WSAENOTCONN after connect_timeout and
            // accept both succeed. Only the local monitor needs that end.
            Ok((owner, peer)) if peer.as_socket() == Some(expected) => {
                // A read error during drain signals reader death. Reject a
                // disconnected or mismatched monitor before reporting READY.
                if addr.as_socket() != Some(reader.peer_addr()?) {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "unexpected QUIC handoff monitor peer",
                    ));
                }
                return Ok((owner.into(), reader));
            }
            Ok(_) => {}
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                std::thread::sleep(Duration::from_millis(1))
            }
            Err(e) => return Err(e),
        }
    }
    Err(io::Error::new(
        io::ErrorKind::TimedOut,
        "QUIC handoff TCP loopback unavailable",
    ))
}

pub(super) fn try_peek(socket: &Lifetime) -> io::Result<usize> {
    socket.peek(&mut [0])
}

pub(super) fn try_send_vectored(socket: &Datagram, parts: &[IoSlice<'_>]) -> io::Result<usize> {
    SockRef::from(socket).send_vectored(parts)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn preconnect_traffic_cannot_become_a_private_frame() -> io::Result<()> {
        let receive = Datagram::from(local(SocketOptions::default_udp())?);
        let other = Datagram::bind("127.0.0.1:0")?;
        other.send_to(b"before connect", receive.local_addr()?)?;
        receive.set_read_timeout(Some(SETUP_TIMEOUT))?;
        receive.peek(&mut [0; 32])?;
        let (forward, receive) = connect_datagrams(
            Datagram::from(local(SocketOptions::default_udp())?),
            receive,
        )?;
        receive.set_read_timeout(Some(SETUP_TIMEOUT))?;
        forward.send(b"private")?;
        let mut buf = [0; 32];
        let n = receive.recv(&mut buf)?;
        assert_eq!(&buf[..n], b"private");
        Ok(())
    }

    #[test]
    fn lifetime_skips_a_stray_connection() -> io::Result<()> {
        let listener = local(SocketOptions::default_tcp())?;
        listener.listen(8)?;
        let addr = listener
            .local_addr()?
            .as_socket()
            .ok_or(io::ErrorKind::InvalidData)?;
        let _stray = Lifetime::connect_timeout(&addr, SETUP_TIMEOUT)?;
        let (owner, reader) = connect_lifetime(&listener)?;
        // A successor must see a connected socket even after the
        // original handle is gone.
        let copy = Lifetime::from(rama_net::socket::handoff::duplicate(&owner)?);
        drop(owner);
        assert_eq!(copy.local_addr()?, addr);
        assert_eq!(copy.peer_addr()?, reader.local_addr()?);
        assert_eq!(copy.local_addr()?, reader.peer_addr()?);
        Ok(())
    }
}
