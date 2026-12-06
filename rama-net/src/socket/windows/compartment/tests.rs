//! Native fixtures use `RAMA_TEST_WIN_COMPARTMENT` (nonzero ID) and
//! `RAMA_TEST_WIN_FOREIGN_IP` (IPv4 or non-link-local IPv6, exclusive to that compartment).
//! Set `RAMA_TEST_WIN_DIRECT_OK` to assert the direct option's expected round-trip result.
//! To check live removal, run the removal test alone with `RAMA_TEST_WIN_REMOVE_COMPARTMENT=true`
//! and remove the fixture externally when prompted. Use `--ignored --nocapture`.

#[cfg(windows)]
use super::super::fixture_var;
use super::*;
use std::sync::atomic::AtomicUsize;
#[cfg(windows)]
use std::{
    net::{IpAddr, SocketAddr},
    os::windows::io::AsRawSocket as _,
};
use tokio::time::{Instant, sleep, timeout};
#[cfg(windows)]
use tokio::{
    io::{AsyncReadExt as _, AsyncWriteExt as _},
    net::{TcpListener, TcpStream, UdpSocket},
};
#[cfg(windows)]
use windows_sys::Win32::Networking::WinSock::{
    SO_COMPARTMENT_ID, SOCKET_ERROR, SOL_SOCKET, WSAEADDRNOTAVAIL, WSAGetLastError, getsockopt,
    setsockopt,
};

const A: NonZeroU32 = NonZeroU32::MIN;
const B: NonZeroU32 = A.saturating_add(1);
const C: NonZeroU32 = B.saturating_add(1);
const LIMIT: Duration = Duration::from_secs(5);

fn options() -> SocketOptions {
    let mut options = SocketOptions::default_udp();
    options.address = Some(([127, 0, 0, 1], 0).into());
    options
}

async fn until(mut condition: impl FnMut() -> bool) {
    timeout(LIMIT, async {
        while !condition() {
            sleep(Duration::from_millis(1)).await;
        }
    })
    .await
    .unwrap();
}

async fn admit<const N: usize>(
    pool: &'static Workers<N>,
    id: NonZeroU32,
) -> oneshot::Receiver<io::Result<Socket>> {
    let deadline = Instant::now() + LIMIT;
    let options = options();
    loop {
        match pool.submit(id, &options, Domain::IPv4) {
            Ok(reply) => return reply,
            Err(error)
                if error.kind() == io::ErrorKind::WouldBlock && Instant::now() < deadline =>
            {
                sleep(Duration::from_millis(1)).await;
            }
            Err(error) => panic!("{error}"),
        }
    }
}

#[tokio::test]
async fn compartment_worker_admission_and_isolation() {
    static POOL: Workers<2> = Workers::new(Duration::from_secs(2), |id| {
        if id == A {
            STARTED.fetch_add(1, Ordering::Relaxed);
            GATE.1
                .wait_while_for(&mut GATE.0.lock(), |ready| !*ready, LIMIT);
        }
        Ok(())
    });
    static STARTED: AtomicUsize = AtomicUsize::new(0);
    static GATE: (Mutex<bool>, Condvar) = (Mutex::new(false), Condvar::new());

    let first = admit(&POOL, A).await;
    until(|| STARTED.load(Ordering::Relaxed) == 1).await;
    let mut waiting = Vec::new();
    for _ in 1..QUEUE_LIMIT {
        waiting.push(admit(&POOL, A).await);
    }
    assert_eq!(
        POOL.submit(A, &options(), Domain::IPv4).unwrap_err().kind(),
        io::ErrorKind::WouldBlock
    );

    let second = admit(&POOL, B).await;
    let socket = timeout(LIMIT, second).await.unwrap().unwrap().unwrap();
    let held_a = POOL.find(A).unwrap().jobs.lock();
    assert_eq!(
        POOL.submit(A, &options(), Domain::IPv4).unwrap_err().kind(),
        io::ErrorKind::WouldBlock
    );
    assert_eq!(
        POOL.submit(C, &options(), Domain::IPv4).unwrap_err().kind(),
        io::ErrorKind::WouldBlock
    );
    let start = Instant::now();
    let next = loop {
        match POOL.submit(B, &options(), Domain::IPv4) {
            Ok(next) => break next,
            Err(error) if error.kind() == io::ErrorKind::WouldBlock && start.elapsed() < LIMIT => {
                thread::yield_now();
            }
            Err(error) => panic!("{error}"),
        }
    };
    drop(held_a);
    timeout(LIMIT, next).await.unwrap().unwrap().unwrap();
    socket.set_nonblocking(true).unwrap();
    let receiver = tokio::net::UdpSocket::from_std(socket.into()).unwrap();
    let sender = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    sender
        .send_to(b"x", receiver.local_addr().unwrap())
        .await
        .unwrap();
    let mut data = [0];
    assert_eq!(
        timeout(LIMIT, receiver.recv(&mut data))
            .await
            .unwrap()
            .unwrap(),
        1
    );
    assert_eq!(&data, b"x");
    assert_eq!(STARTED.load(Ordering::Relaxed), 1);

    drop(waiting.remove(0));
    *GATE.0.lock() = true;
    GATE.1.notify_one();
    for reply in std::iter::once(first).chain(waiting) {
        timeout(LIMIT, reply).await.unwrap().unwrap().unwrap();
    }
}

#[tokio::test]
async fn startup_failure_is_shared_and_releases_capacity() {
    static POOL: Workers<1> = Workers::new(Duration::from_secs(1), |id| {
        if id == A {
            GATE.1
                .wait_while_for(&mut GATE.0.lock(), |ready| !*ready, LIMIT);
            return Err(io::Error::from_raw_os_error(5));
        }
        Ok(())
    });
    static GATE: (Mutex<bool>, Condvar) = (Mutex::new(false), Condvar::new());
    let first = admit(&POOL, A).await;
    let second = admit(&POOL, A).await;
    *GATE.0.lock() = true;
    GATE.1.notify_one();
    for reply in [first, second] {
        let error = timeout(LIMIT, reply).await.unwrap().unwrap().unwrap_err();
        assert_eq!(error.raw_os_error(), Some(5));
    }
    timeout(LIMIT, admit(&POOL, B).await)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn admitted_opens_survive_retirement_races_and_concurrent_startup() {
    static POOL: Workers<1> = Workers::new(Duration::from_millis(2), |_| Ok(()));
    let mut callers = tokio::task::JoinSet::new();
    for _ in 0..8 {
        callers.spawn(async {
            for _ in 0..80 {
                let reply = admit(&POOL, A).await;
                timeout(LIMIT, reply).await.unwrap().unwrap().unwrap();
                sleep(Duration::from_millis(2)).await;
            }
        });
    }
    while let Some(result) = callers.join_next().await {
        result.unwrap();
    }
    until(|| POOL.find(A).is_none()).await;
    timeout(LIMIT, admit(&POOL, B).await)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
}

#[tokio::test]
#[cfg(windows)]
async fn native_current_compartment_is_inline_and_invalid_id_fails_closed() {
    use std::{future::poll_fn, task::Poll};

    let original = current();
    let mut options = options();
    options.compartment = Some(NonZeroU32::new(original).unwrap());
    options.try_build_socket(Domain::IPv4).unwrap();
    let mut build = std::pin::pin!(options.try_build_socket_async(Domain::IPv4));
    poll_fn(|cx| {
        assert!(build.as_mut().poll(cx).is_ready());
        Poll::Ready(())
    })
    .await;

    let mut options = options.clone();
    options.compartment = NonZeroU32::new(u32::MAX);
    let error = options.try_build_socket(Domain::IPv4).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::Unsupported);
    assert!(error.to_string().contains("try_build_socket_async"));
    let error = timeout(LIMIT, options.try_build_socket_async(Domain::IPv4))
        .await
        .unwrap()
        .unwrap_err();
    assert!(error.raw_os_error().is_some());
    assert_eq!(current(), original);
}

#[cfg(windows)]
fn foreign_fixture() -> Option<(NonZeroU32, SocketAddr)> {
    let (Some(id), Some(ip)) = (
        fixture_var::<NonZeroU32>("RAMA_TEST_WIN_COMPARTMENT"),
        fixture_var::<IpAddr>("RAMA_TEST_WIN_FOREIGN_IP"),
    ) else {
        eprintln!(
            "skipping foreign compartment fixture: set RAMA_TEST_WIN_COMPARTMENT and RAMA_TEST_WIN_FOREIGN_IP"
        );
        return None;
    };
    assert_ne!(
        id.get(),
        current(),
        "fixture must be in a foreign compartment"
    );
    let address = SocketAddr::new(ip, 0);
    for options in [SocketOptions::default_udp(), SocketOptions::default_tcp()] {
        let socket = options.try_build_socket(address.into()).unwrap();
        assert_eq!(
            socket.bind(&address.into()).unwrap_err().raw_os_error(),
            Some(WSAEADDRNOTAVAIL),
            "fixture address must be unavailable in the caller's compartment"
        );
    }
    Some((id, address))
}

#[cfg(windows)]
fn select_socket_compartment(socket: &Socket, id: NonZeroU32) -> io::Result<()> {
    let wanted = id.get();
    let mut observed = 0u32;
    let mut len = size_of::<u32>() as i32;
    // SAFETY: socket is live and the input points to an initialized DWORD.
    let status = unsafe {
        setsockopt(
            socket.as_raw_socket() as _,
            SOL_SOCKET,
            SO_COMPARTMENT_ID as i32,
            (&raw const wanted).cast(),
            len,
        )
    };
    let selection = if status == SOCKET_ERROR {
        // SAFETY: this reads the error immediately after a failed Winsock call.
        let error = unsafe { WSAGetLastError() };
        Err(io::Error::from_raw_os_error(error))
    } else {
        Ok(())
    };
    // SAFETY: socket is live and both output buffers are writable.
    let readback = unsafe {
        getsockopt(
            socket.as_raw_socket() as _,
            SOL_SOCKET,
            SO_COMPARTMENT_ID as i32,
            (&raw mut observed).cast(),
            &raw mut len,
        )
    };
    if readback == SOCKET_ERROR {
        // SAFETY: this reads the error from the preceding Winsock call.
        let error = unsafe { WSAGetLastError() };
        eprintln!("SO_COMPARTMENT_ID setter={selection:?}, readback Winsock error={error}");
    } else {
        eprintln!("SO_COMPARTMENT_ID setter={selection:?}, readback={observed} ({len} bytes)");
    }
    selection
}

#[cfg(windows)]
async fn open_foreign(
    mut options: SocketOptions,
    id: NonZeroU32,
    address: SocketAddr,
    direct: bool,
) -> io::Result<Socket> {
    let socket = if direct {
        let socket = options.try_build_socket(address.into())?;
        select_socket_compartment(&socket, id)?;
        socket.bind(&address.into())?;
        socket
    } else {
        options.address = Some(address.into());
        options.compartment = Some(id);
        loop {
            match options.try_build_socket_async(address.into()).await {
                Err(error)
                    if error.raw_os_error().is_none()
                        && error.kind() == io::ErrorKind::WouldBlock =>
                {
                    sleep(Duration::from_millis(1)).await;
                }
                result => break result?,
            }
        }
    };
    socket.set_nonblocking(true)?;
    assert_eq!(socket.local_addr()?.as_socket().unwrap().ip(), address.ip());
    Ok(socket)
}

#[cfg(windows)]
async fn udp_echo(receiver: &UdpSocket, sender: &UdpSocket) -> io::Result<()> {
    sender.send(b"ping").await?;
    let mut data = [0; 8];
    let (len, peer) = receiver.recv_from(&mut data).await?;
    assert_eq!(peer, sender.local_addr()?);
    assert_eq!(&data[..len], b"ping");
    receiver.send_to(b"pong", peer).await?;
    let len = sender.recv(&mut data).await?;
    assert_eq!(&data[..len], b"pong");
    Ok(())
}

#[cfg(windows)]
async fn udp_round_trip(
    id: NonZeroU32,
    address: SocketAddr,
    direct: bool,
) -> io::Result<(UdpSocket, UdpSocket)> {
    let open = || open_foreign(SocketOptions::default_udp(), id, address, direct);
    let receiver = UdpSocket::from_std(open().await?.into())?;
    let sender = UdpSocket::from_std(open().await?.into())?;
    sender.connect(receiver.local_addr()?).await?;
    udp_echo(&receiver, &sender).await?;
    Ok((receiver, sender))
}

#[cfg(windows)]
async fn tcp_round_trip(id: NonZeroU32, address: SocketAddr, direct: bool) -> io::Result<()> {
    let open = || open_foreign(SocketOptions::default_tcp(), id, address, direct);
    let listener = open().await?;
    listener.listen(1)?;
    let listener = TcpListener::from_std(listener.into())?;
    let socket = open().await?;
    match socket.connect(&listener.local_addr()?.into()) {
        Ok(()) => {}
        Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
        Err(error) => return Err(error),
    }
    let mut client = TcpStream::from_std(socket.into())?;
    client.writable().await?;
    if let Some(error) = client.take_error()? {
        return Err(error);
    }
    let (mut server, peer) = listener.accept().await?;
    assert_eq!(peer, client.local_addr()?);
    let mut byte = [0];
    client.write_all(b"a").await?;
    server.read_exact(&mut byte).await?;
    assert_eq!(&byte, b"a");
    server.write_all(b"b").await?;
    client.read_exact(&mut byte).await?;
    assert_eq!(&byte, b"b");
    Ok(())
}

#[cfg(windows)]
#[tokio::test]
#[ignore = "requires a foreign Windows compartment and an exclusive IP"]
async fn foreign_compartment_worker_round_trip() {
    let Some((id, address)) = foreign_fixture() else {
        return;
    };
    let original = current();
    let (receiver, sender) = timeout(LIMIT, udp_round_trip(id, address, false))
        .await
        .unwrap()
        .unwrap();
    timeout(LIMIT, tcp_round_trip(id, address, false))
        .await
        .unwrap()
        .unwrap();
    timeout(WORKERS.timeout + LIMIT, async {
        while WORKERS.find(id).is_some() {
            sleep(Duration::from_millis(100)).await;
        }
    })
    .await
    .expect("foreign compartment worker should retire");
    timeout(LIMIT, udp_echo(&receiver, &sender))
        .await
        .unwrap()
        .unwrap();
    drop(
        timeout(LIMIT, udp_round_trip(id, address, false))
            .await
            .unwrap()
            .unwrap(),
    );
    assert_eq!(current(), original);
}

#[cfg(windows)]
#[tokio::test]
#[ignore = "characterizes SO_COMPARTMENT_ID on a foreign Windows compartment"]
async fn foreign_compartment_direct_round_trip() {
    let Some((id, address)) = foreign_fixture() else {
        return;
    };
    let original = current();
    let udp = timeout(LIMIT, udp_round_trip(id, address, true)).await;
    let tcp = timeout(LIMIT, tcp_round_trip(id, address, true)).await;
    assert_eq!(current(), original);
    eprintln!("direct SO_COMPARTMENT_ID round trips: UDP={udp:?}, TCP={tcp:?}");
    if let Some(expected) = fixture_var::<bool>("RAMA_TEST_WIN_DIRECT_OK") {
        assert_eq!(
            matches!(udp, Ok(Ok(_))) && matches!(tcp, Ok(Ok(()))),
            expected
        );
    }
}

#[cfg(windows)]
#[tokio::test]
#[ignore = "requires external removal of a foreign Windows compartment fixture"]
async fn foreign_compartment_worker_removal() {
    if fixture_var("RAMA_TEST_WIN_REMOVE_COMPARTMENT") != Some(true) {
        eprintln!("skipping removal fixture: set RAMA_TEST_WIN_REMOVE_COMPARTMENT=true");
        return;
    }
    let Some((id, address)) = foreign_fixture() else {
        return;
    };
    let original = current();
    drop(
        timeout(LIMIT, udp_round_trip(id, address, false))
            .await
            .unwrap()
            .unwrap(),
    );
    eprintln!("remove the foreign endpoint and compartment now (within 25 seconds)");
    timeout(Duration::from_secs(25), async {
        loop {
            sleep(Duration::from_millis(200)).await;
            assert!(WORKERS.find(id).is_some(), "worker should still be active");
            if let Err(error) = open_foreign(SocketOptions::default_udp(), id, address, false).await
            {
                assert!(error.raw_os_error().is_some(), "{error}");
                eprintln!("open after removal failed: {error}");
                break;
            }
        }
    })
    .await
    .expect("removal should cause a native socket error");
    assert_eq!(current(), original);
}
