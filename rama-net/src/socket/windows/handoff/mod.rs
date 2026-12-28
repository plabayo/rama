//! Windows worker control and Winsock duplication.
//!
//! Use a fresh, trusted command per attempt. No handle inheritance is needed.
//! The parent creates one local pipe instance before spawning, then checks the
//! connecting PID against the live Child before duplicating any sockets. A
//! squatter can fail the attempt but cannot receive an offer. The child checks
//! the server PID and disallows impersonation. Both ends are synchronous and
//! non-waiting, so dropping either never leaves an outstanding overlapped I/O.

mod stdio;
mod worker;
pub use worker::{Child, Command};

use crate::socket::core::{Domain, SockRef, Socket, Type};
use rama_core::rt::windows::WorkerSecurity;
use std::{
    fs::{File, OpenOptions},
    io::{self, Read, Write},
    os::windows::{
        fs::OpenOptionsExt as _,
        io::{AsRawHandle, AsRawSocket, AsSocket, FromRawHandle, FromRawSocket, OwnedSocket},
    },
    process, ptr,
    sync::{
        atomic::{AtomicU64, Ordering},
        mpsc,
    },
    thread,
    time::{Duration, Instant},
};
use windows_sys::Win32::{
    Foundation::{ERROR_NO_DATA, ERROR_PIPE_CONNECTED, ERROR_PIPE_LISTENING, INVALID_HANDLE_VALUE},
    Networking::WinSock::{
        FROM_PROTOCOL_INFO, INVALID_SOCKET, SO_ACCEPTCONN, SOCKET, SOL_SOCKET,
        WSA_FLAG_NO_HANDLE_INHERIT, WSA_FLAG_OVERLAPPED, WSADuplicateSocketW, WSAGetLastError,
        WSAPROTOCOL_INFOW, WSASocketW, getsockopt,
    },
    Storage::FileSystem::{
        FILE_FLAG_FIRST_PIPE_INSTANCE, PIPE_ACCESS_DUPLEX, SECURITY_IDENTIFICATION,
    },
    System::Pipes::{
        ConnectNamedPipe, CreateNamedPipeW, GetNamedPipeClientProcessId,
        GetNamedPipeServerProcessId, PIPE_NOWAIT, PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE,
        PeekNamedPipe, SetNamedPipeHandleState,
    },
};

/// Maximum number of sockets per message.
pub const MAX_SOCKETS: usize = 16;
const BOOTSTRAP: &str = "RAMA_HANDOFF_PIPE_V1";
const DEFAULT_TIMEOUT: Duration = Duration::from_secs(30);

// WSADuplicateSocketW reserves a reference in the target process before
// WSASocketW consumes its record. Reaping a failed child releases unused
// references. For local pairs, queue owned copies so dropping either a
// rejected message or the receiver also closes every unclaimed socket.
enum Transfer {
    Child(u32),
    Parent,
    Send(mpsc::Sender<Vec<OwnedSocket>>),
    Receive(parking_lot::Mutex<mpsc::Receiver<Vec<OwnedSocket>>>),
}

/// One private blocking connection. Use one reader and one writer at a time.
pub struct Control {
    pipe: File,
    transfer: Transfer,
    read_timeout: Duration,
    write_timeout: Duration,
}

fn name(pid: u32, attempt: u64) -> String {
    format!(r"\\.\pipe\rama-handoff-{pid}-{attempt}")
}

fn denied() -> io::Error {
    io::Error::new(io::ErrorKind::PermissionDenied, "unexpected handoff peer")
}

impl Control {
    fn new(pipe: File, transfer: Transfer) -> Self {
        Self {
            pipe,
            transfer,
            read_timeout: DEFAULT_TIMEOUT,
            write_timeout: DEFAULT_TIMEOUT,
        }
    }

    fn listen() -> io::Result<(File, u64)> {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let attempt = NEXT.fetch_add(1, Ordering::Relaxed);
        let path: Vec<_> = name(process::id(), attempt)
            .encode_utf16()
            .chain([0])
            .collect();
        let security = WorkerSecurity::new()?;
        // SAFETY: path is terminated UTF-16. The attributes and descriptor
        // are live and initialized by WorkerSecurity. The synchronous call
        // copies the name and security information and retains no pointers.
        let raw = unsafe {
            CreateNamedPipeW(
                path.as_ptr(),
                PIPE_ACCESS_DUPLEX | FILE_FLAG_FIRST_PIPE_INSTANCE,
                PIPE_TYPE_BYTE | PIPE_NOWAIT | PIPE_REJECT_REMOTE_CLIENTS,
                1,
                128 * 1024,
                4096,
                0,
                security.attributes(),
            )
        };
        if raw == INVALID_HANDLE_VALUE {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: successful CreateNamedPipeW returns a new synchronous
        // handle for CloseHandle. File becomes its sole owner here.
        Ok((unsafe { File::from_raw_handle(raw) }, attempt))
    }

    fn accept(pipe: File, pid: u32, mut check: impl FnMut() -> io::Result<()>) -> io::Result<Self> {
        loop {
            check()?;
            // SAFETY: pipe owns a synchronous server instance. PIPE_NOWAIT
            // and null OVERLAPPED leave no pending access on return.
            if unsafe { ConnectNamedPipe(pipe.as_raw_handle(), ptr::null_mut()) } != 0 {
                // A non-waiting instance may only have entered listening state.
                thread::sleep(Duration::from_millis(1));
                continue;
            }
            let err = io::Error::last_os_error();
            match err.raw_os_error().map(|code| code as u32) {
                Some(ERROR_PIPE_CONNECTED) => break,
                Some(ERROR_PIPE_LISTENING) => thread::sleep(Duration::from_millis(1)),
                _ => return Err(err),
            }
        }
        let mut client = 0;
        // SAFETY: the connected server handle stays owned and the exclusive
        // u32 output is live throughout this synchronous query.
        if unsafe { GetNamedPipeClientProcessId(pipe.as_raw_handle(), &raw mut client) } == 0 {
            return Err(io::Error::last_os_error());
        }
        if client != pid {
            return Err(denied());
        }
        check()?;
        Ok(Self::new(pipe, Transfer::Child(pid)))
    }

    fn open(pid: u32, attempt: u64) -> io::Result<Self> {
        let pipe = OpenOptions::new()
            .read(true)
            .write(true)
            .security_qos_flags(SECURITY_IDENTIFICATION)
            .open(name(pid, attempt))?;
        let mut server = 0;
        // SAFETY: pipe owns the client handle and server is an exclusive
        // u32 output for this call only.
        if unsafe { GetNamedPipeServerProcessId(pipe.as_raw_handle(), &raw mut server) } == 0 {
            return Err(io::Error::last_os_error());
        }
        if server != pid {
            return Err(denied());
        }
        // SAFETY: the client owns the pipe. The mode points to an initialized
        // DWORD for this synchronous call. Both optional parameters are absent.
        if unsafe {
            SetNamedPipeHandleState(pipe.as_raw_handle(), &PIPE_NOWAIT, ptr::null(), ptr::null())
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(Self::new(pipe, Transfer::Parent))
    }

    /// Connect once from the trusted child launched by [Self::spawn].
    /// Installs NUL stdin and restores output for the process. Use only
    /// during startup and before initializing output-dependent services.
    pub fn connect() -> io::Result<Self> {
        let value = std::env::var(BOOTSTRAP).map_err(|_error| denied())?;
        let (pid, attempt) = value.split_once('-').ok_or_else(denied)?;
        let mut control = Self::open(
            pid.parse().map_err(|_error| denied())?,
            attempt.parse().map_err(|_error| denied())?,
        )?;
        stdio::receive(&mut control)?;
        Ok(control)
    }

    /// Create a local (sender, receiver) pair for transfers within this process.
    pub fn pair() -> io::Result<(Self, Self)> {
        let (pipe, attempt) = Self::listen()?;
        let mut client = Self::open(process::id(), attempt)?;
        let mut server = Self::accept(pipe, process::id(), || Ok(()))?;
        let (send, receive) = mpsc::channel();
        server.transfer = Transfer::Send(send);
        client.transfer = Transfer::Receive(parking_lot::Mutex::new(receive));
        Ok((server, client))
    }

    /// Launch with inheritance disabled. Kill and reap on failed rendezvous.
    /// The caller supervises the returned child, including failed offers.
    pub fn spawn(
        command: &mut Command,
        timeout: Duration,
        cancelled: impl Fn() -> bool,
    ) -> io::Result<(Child, Self)> {
        let (pipe, attempt) = Self::listen()?;
        let mut child = command
            .env(BOOTSTRAP, format!("{}-{attempt}", process::id()))
            .spawn()?;
        let start = Instant::now();
        let control = Self::accept(pipe, child.id(), || {
            if cancelled() {
                return Err(io::ErrorKind::Interrupted.into());
            }
            if start.elapsed() >= timeout {
                return Err(io::ErrorKind::TimedOut.into());
            }
            if child.try_wait()?.is_some() {
                return Err(io::ErrorKind::UnexpectedEof.into());
            }
            Ok(())
        })
        .and_then(|mut control| {
            stdio::send(&mut control, &child)?;
            Ok(control)
        });
        match control {
            Ok(control) => Ok((child, control)),
            Err(error) => {
                let _kill = child.kill();
                let _wait = child.wait();
                Err(error)
            }
        }
    }

    /// Write one decision byte without waiting for pipe space. A failed
    /// write queues nothing, so the sender can safely resume serving.
    pub fn try_write_byte(&self, byte: u8) -> io::Result<()> {
        match (&self.pipe).write(&[byte])? {
            1 => Ok(()),
            _ => Err(io::ErrorKind::WouldBlock.into()),
        }
    }

    /// Bound a blocking read.
    pub fn set_read_timeout(&mut self, timeout: Option<Duration>) -> io::Result<()> {
        self.read_timeout = timeout.ok_or(io::ErrorKind::InvalidInput)?;
        Ok(())
    }

    /// Bound a blocking write.
    pub fn set_write_timeout(&mut self, timeout: Option<Duration>) -> io::Result<()> {
        self.write_timeout = timeout.ok_or(io::ErrorKind::InvalidInput)?;
        Ok(())
    }
}

impl Read for &Control {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let start = Instant::now();
        loop {
            match (&self.pipe).read(buf) {
                Ok(0) if !buf.is_empty() => {}
                Err(e) if e.raw_os_error() == Some(ERROR_NO_DATA as i32) => {}
                result => return result,
            }
            // File may translate a non-waiting empty read to EOF. Peek
            // distinguishes an idle peer from a disconnected one.
            let mut available = 0;
            // SAFETY: the live synchronous pipe is only queried. No data
            // buffer is provided, only an exclusive DWORD byte count.
            if unsafe {
                PeekNamedPipe(
                    self.pipe.as_raw_handle(),
                    ptr::null_mut(),
                    0,
                    ptr::null_mut(),
                    &raw mut available,
                    ptr::null_mut(),
                )
            } == 0
            {
                return Err(io::Error::last_os_error());
            }
            if start.elapsed() >= self.read_timeout {
                return Err(io::ErrorKind::TimedOut.into());
            }
            thread::sleep(Duration::from_millis(1));
        }
    }
}

impl Write for &Control {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let start = Instant::now();
        loop {
            match (&self.pipe).write(buf) {
                Ok(0) if !buf.is_empty() => {}
                result => return result,
            }
            if start.elapsed() >= self.write_timeout {
                return Err(io::ErrorKind::TimedOut.into());
            }
            thread::sleep(Duration::from_millis(1));
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        // No userspace buffer. FlushFileBuffers would wait for the peer.
        Ok(())
    }
}

impl Read for Control {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        (&*self).read(buf)
    }
}

impl Write for Control {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        (&*self).write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn last_error() -> io::Error {
    // SAFETY: WSAGetLastError reads only the calling thread's error state.
    io::Error::from_raw_os_error(unsafe { WSAGetLastError() })
}

// WSAPROTOCOL_INFOW is repr(C), exclusively u32/i32, GUID (16 bytes),
// WSAPROTOCOLCHAIN (8 DWORDs) and 256 UTF-16 code units. The sum of field
// widths equals the full size, including the two nested repr(C) records.
const RECORD: usize = 5 * 4 + 16 + 4 + 8 * 4 + 11 * 4 + 256 * 2;
const _: () = assert!(size_of::<WSAPROTOCOL_INFOW>() == RECORD);

/// Send one-use Winsock records for the verified peer. The source keeps its sockets.
pub fn send_sockets(mut stream: &Control, tag: u8, sockets: &[impl AsSocket]) -> io::Result<()> {
    if !(1..=MAX_SOCKETS).contains(&sockets.len()) {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let pid = match &stream.transfer {
        Transfer::Child(pid) => *pid,
        Transfer::Send(tx) => {
            let copies = sockets
                .iter()
                .map(crate::socket::handoff::duplicate)
                .collect::<io::Result<Vec<_>>>()?;
            tx.send(copies)
                .map_err(|_error| io::ErrorKind::BrokenPipe)?;
            return stream.write_all(&[tag, sockets.len() as u8]);
        }
        _ => return Err(denied()),
    };
    stream.write_all(&[tag, sockets.len() as u8])?;
    for socket in sockets {
        let socket = socket.as_socket();
        let mut info = WSAPROTOCOL_INFOW::default();
        // SAFETY: BorrowedSocket keeps the socket live. info is a uniquely
        // borrowed, aligned, full-size record. Winsock writes it synchronously
        // and retains neither pointer nor ownership of the source socket.
        if unsafe { WSADuplicateSocketW(socket.as_raw_socket() as SOCKET, pid, &raw mut info) } != 0
        {
            return Err(last_error());
        }
        // SAFETY: the successful call populated an initialized, padding-free
        // record (RECORD above). Every bit pattern is valid for [u8; RECORD].
        let bytes = unsafe { std::mem::transmute::<WSAPROTOCOL_INFOW, [u8; RECORD]>(info) };
        stream.write_all(&bytes)?;
    }
    Ok(())
}

// A provider can ignore WSA_FLAG_NO_HANDLE_INHERIT when importing a
// duplication record. Clear the handle flag before publishing the copy.
pub(in crate::socket) fn private_copy(socket: OwnedSocket) -> io::Result<OwnedSocket> {
    SockRef::from(&socket).set_no_inherit(true)?;
    Ok(socket)
}

/// Import fresh, non-inheritable sockets from the trusted sender. Consume
/// each provider record exactly once, in its intended process.
pub fn recv_sockets(mut stream: &Control) -> io::Result<(u8, Vec<OwnedSocket>)> {
    let mut header = [0; 2];
    stream.read_exact(&mut header)?;
    let [tag, count] = header;
    if !(1..=MAX_SOCKETS).contains(&usize::from(count)) {
        return Err(io::ErrorKind::InvalidData.into());
    }
    match &stream.transfer {
        Transfer::Parent => {}
        Transfer::Receive(rx) => {
            let sockets = rx
                .lock()
                .try_recv()
                .map_err(|_error| io::ErrorKind::InvalidData)?;
            if sockets.len() != usize::from(count) {
                return Err(io::ErrorKind::InvalidData.into());
            }
            return Ok((tag, sockets));
        }
        _ => return Err(denied()),
    }
    // Initialize Winsock via the standard library even on a cold startup.
    let _init = Socket::new(Domain::IPV4, Type::DGRAM, None)?;
    let mut sockets = Vec::with_capacity(count.into());
    for _ in 0..count {
        let mut bytes = [0; RECORD];
        stream.read_exact(&mut bytes)?;
        // SAFETY: RECORD accounts for every byte. All nested fields are
        // integers or integer arrays accepting every bit pattern. Transmute
        // by value produces an aligned record without borrowing the bytes.
        let info = unsafe { std::mem::transmute::<[u8; RECORD], WSAPROTOCOL_INFOW>(bytes) };
        // SAFETY: info is an initialized, aligned Winsock record with no
        // embedded pointers. WSASocketW reads it synchronously. The three
        // FROM_PROTOCOL_INFO arguments request the provider's recorded tuple.
        let raw = unsafe {
            WSASocketW(
                FROM_PROTOCOL_INFO,
                FROM_PROTOCOL_INFO,
                FROM_PROTOCOL_INFO,
                &raw const info,
                0,
                WSA_FLAG_OVERLAPPED | WSA_FLAG_NO_HANDLE_INHERIT,
            )
        };
        if raw == INVALID_SOCKET {
            return Err(last_error());
        }
        // SAFETY: the verified parent produced the one-use record for this
        // PID using WSADuplicateSocketW. We consume it once. WSASocketW
        // succeeded, transferring the local descriptor and its sole
        // closesocket obligation to the OwnedSocket constructed here.
        let socket = unsafe { OwnedSocket::from_raw_socket(raw as _) };
        sockets.push(private_copy(socket)?);
    }
    Ok((tag, sockets))
}

/// Check SO_ACCEPTCONN without attempting to take a queued connection.
pub fn is_listener(socket: std::os::windows::io::BorrowedSocket<'_>) -> io::Result<bool> {
    let mut value = 0i32;
    let mut len = size_of::<i32>() as i32;
    // SAFETY: the borrowed socket stays live. SO_ACCEPTCONN uses an int
    // output, with its exact byte capacity in the separate in/out length.
    // getsockopt retains neither pointer.
    if unsafe {
        getsockopt(
            socket.as_raw_socket() as SOCKET,
            SOL_SOCKET,
            SO_ACCEPTCONN,
            (&raw mut value).cast(),
            &raw mut len,
        )
    } != 0
    {
        return Err(last_error());
    }
    Ok(len == size_of::<i32>() as i32 && value != 0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unrelated_client_cannot_receive_an_offer() -> io::Result<()> {
        let (pipe, attempt) = Control::listen()?;
        let _client = Control::open(process::id(), attempt)?;
        let result = Control::accept(pipe, process::id().wrapping_add(1), || Ok(()));
        assert!(matches!(result, Err(e) if e.kind() == io::ErrorKind::PermissionDenied));
        Ok(())
    }

    #[test]
    fn abandoned_local_offer_releases_the_port() -> io::Result<()> {
        let (sender, receiver) = Control::pair()?;
        let socket = std::net::UdpSocket::bind("127.0.0.1:0")?;
        let addr = socket.local_addr()?;
        send_sockets(&sender, 1, &[socket])?;
        drop(receiver);
        std::net::UdpSocket::bind(addr)?;
        Ok(())
    }
}
