use rama_net::socket::{SocketOptions, core::Socket, opts::Domain};
use std::{
    env, io,
    net::{IpAddr, SocketAddr},
    num::NonZeroU32,
    os::windows::io::AsRawSocket as _,
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncReadExt as _, AsyncWriteExt as _},
    net::{TcpListener, TcpStream, UdpSocket},
    time::{sleep, timeout},
};
use windows_sys::Win32::{
    NetworkManagement::IpHelper::GetCurrentThreadCompartmentId,
    Networking::WinSock::{
        IP_UNICAST_IF, IPPROTO_IP, IPPROTO_IPV6, IPV6_UNICAST_IF, SO_COMPARTMENT_ID, SOCKET_ERROR,
        SOL_SOCKET, WSAEADDRNOTAVAIL, WSAGetLastError, getsockopt, setsockopt,
    },
};

const LIMIT: Duration = Duration::from_secs(5);

pub(super) fn run() -> io::Result<()> {
    let args: Vec<_> = env::args().skip(1).collect();
    if let [mode, params @ ..] = args.as_slice() {
        if mode == "bench" {
            return super::open_bench::run(params);
        }
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?;
        match (mode.as_str(), params) {
            ("direct" | "worker", [target, ip]) => {
                return runtime.block_on(foreign(mode == "worker", parse(target)?, parse(ip)?));
            }
            ("worker-removal", [target, ip]) => {
                return runtime.block_on(removal(parse(target)?, parse(ip)?));
            }
            ("route", [source, peer, before, after, index]) => {
                return runtime.block_on(route(
                    parse(source)?,
                    parse(peer)?,
                    parse(before)?,
                    parse(after)?,
                    parse(index)?,
                ));
            }
            _ => {}
        }
    }
    Err(io::Error::other(concat!(
        "usage: windows_compartment_probe <direct|worker|worker-removal> <compartment> <foreign-ip>\n",
        "       windows_compartment_probe route <source> <peer> <prebind-ok> <postbind-ok> <index>\n",
        "       windows_compartment_probe bench <inline|inline-baseline|spawn-join|worker-cold|worker|direct> ",
        "<compartment> <source-ip> <index> <concurrency> <iterations>"
    )))
}

pub(super) fn parse<T: std::str::FromStr>(input: &str) -> io::Result<T> {
    input.parse().map_err(|_parse_error| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("invalid argument {input}"),
        )
    })
}

pub(super) fn current() -> u32 {
    // SAFETY: this reads the calling thread's compartment ID.
    unsafe { GetCurrentThreadCompartmentId() }
}

pub(super) fn set_dword(socket: &Socket, level: i32, option: i32, value: u32) -> io::Result<()> {
    // SAFETY: socket is live and optlen matches the initialized DWORD.
    if unsafe {
        setsockopt(
            socket.as_raw_socket() as _,
            level,
            option,
            (&raw const value).cast(),
            size_of::<u32>() as i32,
        )
    } == SOCKET_ERROR
    {
        // SAFETY: Winsock returns its error from this thread's preceding call.
        return Err(io::Error::from_raw_os_error(unsafe { WSAGetLastError() }));
    }
    Ok(())
}

pub(super) fn set_unicast(socket: &Socket, ip: IpAddr, index: NonZeroU32) -> io::Result<()> {
    if ip.is_ipv4() {
        set_dword(socket, IPPROTO_IP, IP_UNICAST_IF, index.get().to_be())
    } else {
        set_dword(socket, IPPROTO_IPV6, IPV6_UNICAST_IF, index.get())
    }
}

pub(super) fn set_compartment(socket: &Socket, id: NonZeroU32) -> io::Result<()> {
    set_dword(socket, SOL_SOCKET, SO_COMPARTMENT_ID as i32, id.get())
}

fn report_compartment(socket: &Socket) {
    let mut observed = 0u32;
    let mut len = size_of::<u32>() as i32;
    // SAFETY: socket is live and both output buffers are writable.
    if unsafe {
        getsockopt(
            socket.as_raw_socket() as _,
            SOL_SOCKET,
            SO_COMPARTMENT_ID as i32,
            (&raw mut observed).cast(),
            &raw mut len,
        )
    } == SOCKET_ERROR
    {
        // SAFETY: Winsock returns its error from this thread's preceding call.
        let error = io::Error::from_raw_os_error(unsafe { WSAGetLastError() });
        eprintln!("getsockopt SO_COMPARTMENT_ID: {error}");
    } else {
        eprintln!("SO_COMPARTMENT_ID readback: {observed} ({len} bytes)");
    }
}

async fn foreign(worker: bool, target: NonZeroU32, ip: IpAddr) -> io::Result<()> {
    let original = current();
    if target.get() == original {
        return Err(io::Error::other(
            "the fixture must use a foreign compartment",
        ));
    }
    let address = SocketAddr::new(ip, 0);
    eprintln!("caller compartment {original}, target {target}, source {ip}");
    for options in [SocketOptions::default_udp(), SocketOptions::default_tcp()] {
        let socket = options.try_build_socket(address.into())?;
        match socket.bind(&address.into()) {
            Err(error) if error.raw_os_error() == Some(WSAEADDRNOTAVAIL) => {}
            outcome => {
                return Err(io::Error::other(format!(
                    "fixture address should be unavailable in the caller's compartment: {outcome:?}"
                )));
            }
        }
    }

    let udp = timeout(LIMIT, udp_pair(worker, target, address))
        .await
        .map_err(io::Error::other)
        .and_then(|result| result);
    eprintln!("UDP open/connect/round-trip: {udp:?}");
    let tcp = timeout(LIMIT, tcp_round_trip(worker, target, address))
        .await
        .map_err(io::Error::other)
        .and_then(|result| result);
    eprintln!("TCP listen/connect/round-trip: {tcp:?}");
    let (receiver, sender) = udp?;
    tcp?;
    if worker {
        sleep(Duration::from_secs(32)).await;
        timeout(LIMIT, exchange(&receiver, &sender)).await??;
        eprintln!("Existing UDP sockets still work after the worker idle interval");
        drop(timeout(LIMIT, udp_pair(worker, target, address)).await??);
    }
    assert_eq!(current(), original);
    Ok(())
}

async fn open(
    worker: bool,
    mut options: SocketOptions,
    target: NonZeroU32,
    address: SocketAddr,
) -> io::Result<Socket> {
    let socket = if worker {
        options.address = Some(address.into());
        options.compartment = Some(target);
        options.try_build_socket_async(address.into()).await?
    } else {
        let socket = Socket::new(
            Domain::from(address).into(),
            options.r#type.into(),
            options.protocol.map(Into::into),
        )?;
        let selection = set_compartment(&socket, target);
        eprintln!("setsockopt SO_COMPARTMENT_ID: {selection:?}");
        report_compartment(&socket);
        selection?;
        socket.bind(&address.into())?;
        socket
    };
    socket.set_nonblocking(true)?;
    assert_eq!(
        socket.local_addr()?.as_socket().map(|addr| addr.ip()),
        Some(address.ip())
    );
    Ok(socket)
}

async fn udp_pair(
    worker: bool,
    target: NonZeroU32,
    address: SocketAddr,
) -> io::Result<(UdpSocket, UdpSocket)> {
    let receiver = UdpSocket::from_std(
        open(worker, SocketOptions::default_udp(), target, address)
            .await?
            .into(),
    )?;
    let sender = UdpSocket::from_std(
        open(worker, SocketOptions::default_udp(), target, address)
            .await?
            .into(),
    )?;
    sender.connect(receiver.local_addr()?).await?;
    exchange(&receiver, &sender).await?;
    Ok((receiver, sender))
}

async fn removal(target: NonZeroU32, ip: IpAddr) -> io::Result<()> {
    let original = current();
    if target.get() == original {
        return Err(io::Error::other(
            "the fixture must use a foreign compartment",
        ));
    }
    let address = SocketAddr::new(ip, 0);
    drop(timeout(LIMIT, udp_pair(true, target, address)).await??);
    let start = Instant::now();
    eprintln!(
        "Remove the target endpoint and compartment now, then press Enter within 25 seconds."
    );
    let mut line = String::new();
    if io::stdin().read_line(&mut line)? == 0 || start.elapsed() >= Duration::from_secs(25) {
        return Err(io::Error::other(
            "removal must complete before worker retirement",
        ));
    }
    let result = timeout(
        LIMIT,
        open(true, SocketOptions::default_udp(), target, address),
    )
    .await?;
    assert_eq!(current(), original);
    match result {
        Err(error) if error.raw_os_error().is_some() => {
            eprintln!("opening against the removed compartment failed: {error}");
            Ok(())
        }
        outcome => Err(io::Error::other(format!(
            "expected a native route failure: {outcome:?}"
        ))),
    }
}

async fn exchange(receiver: &UdpSocket, sender: &UdpSocket) -> io::Result<()> {
    sender.send(b"ping").await?;
    let mut bytes = [0; 8];
    let (len, peer) = receiver.recv_from(&mut bytes).await?;
    assert_eq!(peer, sender.local_addr()?);
    assert_eq!(&bytes[..len], b"ping");
    receiver.send_to(b"pong", peer).await?;
    let len = sender.recv(&mut bytes).await?;
    assert_eq!(&bytes[..len], b"pong");
    Ok(())
}

async fn tcp_round_trip(worker: bool, target: NonZeroU32, address: SocketAddr) -> io::Result<()> {
    let listener = open(worker, SocketOptions::default_tcp(), target, address).await?;
    listener.listen(8)?;
    let listener = TcpListener::from_std(listener.into())?;
    let socket = open(worker, SocketOptions::default_tcp(), target, address).await?;
    match socket.connect(&listener.local_addr()?.into()) {
        Ok(()) => {}
        Err(error)
            if matches!(
                error.kind(),
                io::ErrorKind::WouldBlock | io::ErrorKind::AlreadyExists
            ) => {}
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

async fn route(
    source: IpAddr,
    peer: SocketAddr,
    prebind_ok: bool,
    postbind_ok: bool,
    index: NonZeroU32,
) -> io::Result<()> {
    let address = SocketAddr::new(source, 0);
    let mut options = SocketOptions::default_udp();
    options.address = Some(address.into());
    options.interface_index = Some(index);
    let after_address = match address {
        SocketAddr::V6(mut addr) if addr.ip().is_unicast_link_local() => {
            addr.set_scope_id(index.get());
            addr.into()
        }
        _ => address,
    };
    let before = options.try_build_socket(address.into());
    let after = (|| {
        let socket = SocketOptions::default_udp().try_build_socket(address.into())?;
        socket.bind(&after_address.into())?;
        set_unicast(&socket, source, index)?;
        Ok(socket)
    })();
    let mut all_ok = true;
    for (label, outcome, expected) in [
        ("prebind", before, prebind_ok),
        ("postbind", after, postbind_ok),
    ] {
        let result = timeout(LIMIT, async {
            let socket = outcome?;
            socket.set_nonblocking(true)?;
            let socket = UdpSocket::from_std(socket.into())?;
            socket.connect(peer).await?;
            let selected = socket.local_addr()?;
            eprintln!("{label} selected source {selected}");
            if !source.is_unspecified() && selected.ip() != source {
                return Err(io::Error::other("unexpected source IP"));
            }
            socket.send(label.as_bytes()).await?;
            let mut echo = [0; 16];
            let len = socket.recv(&mut echo).await?;
            if &echo[..len] != label.as_bytes() {
                return Err(io::Error::other("unexpected echo"));
            }
            Ok::<_, io::Error>(())
        })
        .await;
        eprintln!(
            "{label} source={source} peer={peer} index={index} expected echo={expected}: {result:?}"
        );
        all_ok &= matches!(result, Ok(Ok(()))) == expected;
    }
    if all_ok {
        Ok(())
    } else {
        Err(io::Error::other("unexpected route outcome"))
    }
}
