//! Pass owned copies of descriptors over a private Unix stream.
//!
//! Use a dedicated stream and a single reader. Each transfer includes a
//! one-byte tag. Descriptors share file status flags with the sender.
//! Linux, Android, FreeBSD, OpenBSD, NetBSD, DragonFly and illumos receive
//! descriptors with atomic close-on-exec. Elsewhere, including Apple, serialize
//! receipt with process creation. Use a fresh pair without extra ancillary
//! socket options and only accept descriptors from a trusted process.

use super::core::SockRef;
use std::{
    io::{self, IoSlice},
    mem::{self, MaybeUninit},
    os::{
        fd::{AsFd, AsRawFd, FromRawFd, OwnedFd, RawFd},
        unix::net::{UnixDatagram, UnixStream},
    },
};

/// Send one datagram without blocking, even when another process sharing
/// the descriptor changes its file status flags. The socket must be connected.
pub fn try_send_vectored(socket: &UnixDatagram, bufs: &[IoSlice<'_>]) -> io::Result<usize> {
    SockRef::from(socket).send_vectored_with_flags(bufs, libc::MSG_DONTWAIT)
}

/// Probe a Unix stream without consuming data or changing the shared flags.
/// Returns zero at EOF, one for available data and WouldBlock for an idle peer.
pub fn try_peek(stream: &UnixStream) -> io::Result<usize> {
    SockRef::from(stream).recv_with_flags(
        &mut [MaybeUninit::uninit()],
        libc::MSG_PEEK | libc::MSG_DONTWAIT,
    )
}

/// Maximum number of descriptors per transfer.
pub const MAX_FDS: usize = 16;

const FD_SIZE: usize = size_of::<RawFd>();

// Receive the entire kernel message before enforcing MAX_FDS. Darwin can
// install even descriptors outside a truncated control buffer. XNU bounds
// UIPC_MAX_CMSG_FD at 512, Linux SCM_MAX_FD at 253.
const CONTROL_FDS: usize = 512;

// SAFETY: CMSG_SPACE only computes the size of this bounded buffer.
const SPACE: usize = unsafe { libc::CMSG_SPACE((CONTROL_FDS * FD_SIZE) as _) as usize };

// A zero-length payload gives the offset of the descriptor array.
fn header_len() -> usize {
    // SAFETY: CMSG_LEN computes the size without accessing a message.
    unsafe { libc::CMSG_LEN(0) as usize }
}

// Some platforms require stricter alignment for the data than the header.
#[repr(C)]
struct Control {
    _align: [libc::cmsghdr; 0],
    _word: [usize; 0],
    bytes: [u8; SPACE],
}

impl Control {
    fn new() -> Self {
        Self {
            _align: [],
            _word: [],
            bytes: [0; SPACE],
        }
    }

    /// # Safety-usable invariant
    ///
    /// The returned message points to exactly one supplied iovec and to the
    /// entire initialized byte array at offset zero in this repr(C) buffer.
    /// Moving, dropping or mutably reborrowing either buffer invalidates
    /// its pointer. Shared reads are allowed after the syscall returns,
    /// when the remaining raw pointer accesses are also reads.
    fn message(&mut self, iov: &mut libc::iovec) -> libc::msghdr {
        // SAFETY: All fields are integers or nullable raw pointers. The caller
        // keeps both buffers and the iovec alive until the syscall returns.
        let mut msg: libc::msghdr = unsafe { mem::zeroed() };
        msg.msg_iov = iov;
        msg.msg_iovlen = 1;
        msg.msg_control = self.bytes.as_mut_ptr().cast();
        msg.msg_controllen = SPACE as _;
        msg
    }
}

/// Send a tag and one to [MAX_FDS] descriptors. The sender retains ownership.
pub fn send_fds(stream: &UnixStream, tag: u8, fds: &[impl AsFd]) -> io::Result<()> {
    if !(1..=MAX_FDS).contains(&fds.len()) {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    send(stream, tag, fds)
}

fn send(stream: &UnixStream, mut tag: u8, fds: &[impl AsFd]) -> io::Result<()> {
    if !(1..=CONTROL_FDS).contains(&fds.len()) {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let mut iov = libc::iovec {
        iov_base: (&raw mut tag).cast(),
        iov_len: 1,
    };
    let mut control = Control::new();
    // CMSG_LEN(0) is the payload offset, including header padding.
    // Copy native integer bytes without forming a possibly unaligned fd slice.
    for (fd, slot) in fds.iter().zip(
        control.bytes[header_len()..]
            .as_chunks_mut::<FD_SIZE>()
            .0
            .iter_mut(),
    ) {
        slot.copy_from_slice(&fd.as_fd().as_raw_fd().to_ne_bytes());
    }
    let mut msg = control.message(&mut iov);
    // At most 512 native ints fit in both c_uint and the control array.
    let len = (fds.len() * FD_SIZE) as libc::c_uint;
    // SAFETY: At most CONTROL_FDS integers. CMSG_SPACE(len) fits SPACE by
    // construction and both fit the platform's control length type.
    msg.msg_controllen = unsafe { libc::CMSG_SPACE(len) } as _;
    // SAFETY: Control::message gives exclusive access to SPACE initialized
    // bytes. The leading repr(C) fields put the array at offset zero on a
    // cmsghdr and word boundary. All header fields are integers, valid at
    // zero. The borrow ends before sendmsg reads the message.
    let header = unsafe { &mut *msg.msg_control.cast::<libc::cmsghdr>() };
    // SAFETY: The same bounded payload has CMSG_LEN(len) <= CMSG_SPACE(len).
    header.cmsg_len = unsafe { libc::CMSG_LEN(len) } as _;
    header.cmsg_level = libc::SOL_SOCKET;
    header.cmsg_type = libc::SCM_RIGHTS;

    let flags = core::cfg_select! {
        any(target_os = "linux", target_os = "android", target_vendor = "apple",
            target_os = "freebsd", target_os = "openbsd", target_os = "netbsd",
            target_os = "dragonfly") => { libc::MSG_NOSIGNAL }
        _ => { 0 }
    };

    loop {
        // SAFETY: Control::message points to the still-live iovec covering tag
        // and the initialized control prefix above. No buffer moved or was
        // reborrowed. sendmsg reads both synchronously and retains no pointers.
        // The syscall validates descriptor numbers independently of AsFd impls.
        match unsafe { libc::sendmsg(stream.as_raw_fd(), &raw const msg, flags) } {
            1 => return Ok(()),
            -1 => {
                let error = io::Error::last_os_error();
                if error.kind() != io::ErrorKind::Interrupted {
                    return Err(error);
                }
            }
            _ => return Err(io::ErrorKind::WriteZero.into()),
        }
    }
}

/// Receive one tagged set of close-on-exec descriptors. A truncated set,
/// missing descriptors or other ancillary data invalidates the entire transfer.
///
/// On platforms without atomic close-on-exec (including Apple), callers
/// must serialize this operation with process creation. A concurrent fork
/// or spawn can inherit descriptors between recvmsg and fcntl.
pub fn recv_fds(stream: &UnixStream) -> io::Result<(u8, Vec<OwnedFd>)> {
    receive(stream, SPACE)
}

fn receive(stream: &UnixStream, capacity: usize) -> io::Result<(u8, Vec<OwnedFd>)> {
    let mut tag = 0u8;
    let mut iov = libc::iovec {
        iov_base: (&raw mut tag).cast(),
        iov_len: 1,
    };
    let mut control = Control::new();
    let flags = core::cfg_select! {
        any(target_os = "linux", target_os = "android", target_os = "freebsd",
            target_os = "openbsd", target_os = "netbsd", target_os = "dragonfly",
            target_os = "illumos") => { libc::MSG_CMSG_CLOEXEC }
        _ => { 0 }
    };

    let (n, msg) = loop {
        // Reset output lengths after EINTR. Only Linux tests deliberately
        // supply a shorter buffer. Darwin always needs the full control area.
        let mut msg = control.message(&mut iov);
        msg.msg_controllen = capacity.min(SPACE) as _;
        // SAFETY: Control::message points to our single live iovec covering the
        // writable byte tag and SPACE writable, aligned control bytes. These
        // locals and msg are exclusively accessed by recvmsg for this call.
        // It retains no pointers and returns the copied control length in msg.
        let n = unsafe { libc::recvmsg(stream.as_raw_fd(), &raw mut msg, flags) };
        if n >= 0 {
            break (n, msg);
        }
        let error = io::Error::last_os_error();
        if error.kind() != io::ErrorKind::Interrupted {
            return Err(error);
        }
    };

    let mut invalid = msg.msg_flags & libc::MSG_CTRUNC != 0;
    let mut received = Vec::new();
    let mut cloexec_error = None;
    #[allow(
        clippy::unnecessary_cast,
        clippy::allow_attributes,
        reason = "Unix uses either socklen_t or size_t"
    )]
    let used = msg.msg_controllen as usize;
    // A kernel must never report more control bytes than we provided.
    // Outside that contract the header chain cannot be traversed safely.
    if used > capacity.min(SPACE) {
        return Err(io::ErrorKind::InvalidData.into());
    }

    // Drain every well-formed header before checking the transfer policy,
    // including on MSG_CTRUNC. Dropping the Vec closes all recovered copies.
    // SAFETY: msg still points into the live, aligned Control::message
    // storage. CMSG_FIRSTHDR returns null unless a header fits in used.
    let mut header = unsafe { libc::CMSG_FIRSTHDR(&raw const msg) };
    while !header.is_null() {
        let offset = header.addr() - msg.msg_control.addr();
        let remaining = used.saturating_sub(offset);
        if remaining < header_len() {
            invalid = true;
            break;
        }
        // SAFETY: Both CMSG cursors derive from msg_control. At least
        // CMSG_LEN(0) initialized bytes remain, covering all integer fields
        // of a cmsghdr. This copies the header without borrowing its payload.
        let h = unsafe { header.read_unaligned() };
        #[allow(
            clippy::unnecessary_cast,
            clippy::allow_attributes,
            reason = "Unix uses either socklen_t or size_t"
        )]
        let len = h.cmsg_len as usize;
        if len < header_len() {
            invalid = true;
            break;
        }
        if h.cmsg_level == libc::SOL_SOCKET && h.cmsg_type == libc::SCM_RIGHTS {
            let bytes = &control.bytes[offset + header_len()..offset + len.min(remaining)];
            invalid |= !bytes.len().is_multiple_of(FD_SIZE);
            received.reserve(bytes.len() / FD_SIZE);
            for chunk in bytes.as_chunks::<FD_SIZE>().0 {
                let raw = RawFd::from_ne_bytes(*chunk);
                if raw < 0 {
                    invalid = true;
                    continue;
                }
                // SAFETY: recvmsg without MSG_PEEK installs a new owned fd
                // for each complete SCM_RIGHTS integer (unix(7)). The kernel
                // supplies these numbers. Bound by both cmsg_len (excludes
                // padding) and returned msg_controllen (Darwin truncation).
                // Disjoint complete chunks and advancing headers
                // visit each once. The Vec now closes it even on rejection.
                let fd = unsafe { OwnedFd::from_raw_fd(raw) };
                if flags == 0 {
                    // SAFETY: fd is live. F_SETFD changes descriptor flags
                    // only and takes no pointer arguments. Even on error,
                    // own all remaining descriptors before returning.
                    if unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_SETFD, libc::FD_CLOEXEC) } < 0 {
                        cloexec_error.get_or_insert_with(io::Error::last_os_error);
                    }
                }
                received.push(fd);
            }
        } else {
            invalid = true;
        }
        if len >= remaining {
            invalid |= len > remaining;
            break;
        }
        // SAFETY: The current kernel header and its full declared extent
        // are within the live msg_control allocation. The payload was
        // only read through shared references. CMSG_NXTHDR advances
        // by the platform-aligned length or returns null at the end.
        header = unsafe { libc::CMSG_NXTHDR(&raw const msg, header) };
    }
    if n == 0 {
        return Err(io::ErrorKind::UnexpectedEof.into());
    }
    if invalid || !(1..=MAX_FDS).contains(&received.len()) {
        return Err(io::ErrorKind::InvalidData.into());
    }

    if let Some(error) = cloexec_error {
        return Err(error);
    }
    Ok((tag, received))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read as _, Write as _};

    // A close need not be observable by the peer at the next nonblocking
    // read. Bound the wait for EOF so a leaked descriptor fails the test.
    const EOF_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(2);

    #[test]
    fn copies_are_owned_ordered_and_close_on_exec() {
        for count in [1, 2, MAX_FDS] {
            let (sender, receiver) = UnixStream::pair().unwrap();
            let (mut peers, sockets): (Vec<_>, Vec<_>) =
                (0..count).map(|_| UnixStream::pair().unwrap()).unzip();
            send_fds(&sender, 42, &sockets).unwrap();
            drop(sockets);
            let (tag, copies) = recv_fds(&receiver).unwrap();
            assert_eq!(tag, 42);
            assert_eq!(copies.len(), count);
            for (peer, fd) in peers.iter_mut().zip(copies) {
                // SAFETY: F_GETFD borrows an open descriptor and has no pointer arguments.
                let flags = unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_GETFD) };
                assert!(flags >= 0 && flags & libc::FD_CLOEXEC != 0);
                let mut copy = UnixStream::from(fd);
                peer.set_read_timeout(Some(EOF_TIMEOUT)).unwrap();
                copy.write_all(b"x").unwrap();
                let mut byte = [0];
                peer.read_exact(&mut byte).unwrap();
                assert_eq!(&byte, b"x");
                drop(copy);
                assert_eq!(peer.read(&mut byte).unwrap(), 0);
            }
        }
    }

    #[test]
    fn oversized_transfer_drops_every_copy() {
        let (sender, receiver) = UnixStream::pair().unwrap();
        let (mut peer, socket) = UnixStream::pair().unwrap();
        peer.set_read_timeout(Some(EOF_TIMEOUT)).unwrap();
        send(&sender, 1, &[socket.as_fd(); MAX_FDS + 1]).unwrap();
        drop(socket);
        assert_eq!(
            recv_fds(&receiver).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
        drop(receiver);
        assert_eq!(peer.read(&mut [0]).unwrap(), 0);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn credentials_do_not_hide_later_rights() {
        let (sender, receiver) = UnixStream::pair().unwrap();
        let (mut peer, socket) = UnixStream::pair().unwrap();
        peer.set_read_timeout(Some(EOF_TIMEOUT)).unwrap();
        let enable: libc::c_int = 1;
        // SAFETY: SO_PASSCRED reads one initialized c_int. Its exact byte
        // length fits socklen_t, and the borrowed socket and local option
        // remain live throughout this synchronous call.
        let result = unsafe {
            libc::setsockopt(
                receiver.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_PASSCRED,
                (&raw const enable).cast(),
                size_of_val(&enable) as _,
            )
        };
        assert_eq!(result, 0);
        send_fds(&sender, 1, &[socket]).unwrap();
        assert_eq!(
            recv_fds(&receiver).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
        assert_eq!(peer.read(&mut [0]).unwrap(), 0);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn truncated_control_closes_installed_descriptors() {
        let (sender, receiver) = UnixStream::pair().unwrap();
        let (mut peer, socket) = UnixStream::pair().unwrap();
        peer.set_read_timeout(Some(EOF_TIMEOUT)).unwrap();
        send_fds(&sender, 1, &[socket.as_fd(); MAX_FDS]).unwrap();
        drop(socket);
        assert_eq!(
            receive(&receiver, header_len() + 2 * FD_SIZE)
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidData,
        );
        assert_eq!(peer.read(&mut [0]).unwrap(), 0);
    }

    #[test]
    fn closed_peer_returns_an_error() {
        let (a, b) = UnixStream::pair().unwrap();
        drop(b);
        send_fds(&a, 1, &[a.as_fd()]).unwrap_err();
    }

    #[test]
    fn rejects_missing_or_excess_descriptors() {
        let (mut a, b) = UnixStream::pair().unwrap();
        assert_eq!(
            send_fds(&a, 1, &[] as &[UnixStream]).unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
        assert_eq!(
            send_fds(&a, 1, &[a.as_fd(); MAX_FDS + 1])
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidInput
        );
        a.write_all(b"x").unwrap();
        assert_eq!(recv_fds(&b).unwrap_err().kind(), io::ErrorKind::InvalidData);
        drop(a);
        assert_eq!(
            recv_fds(&b).unwrap_err().kind(),
            io::ErrorKind::UnexpectedEof
        );
    }
}
