//! Native fixtures use `RAMA_TEST_WIN_COMPARTMENT` (nonzero ID) and
//! `RAMA_TEST_WIN_FOREIGN_IP` (IPv4 or IPv6, exclusive to that compartment).
//! Run `foreign_compartment_round_trip --ignored --nocapture`; optionally set
//! `RAMA_TEST_WIN_ROUTE_INDEX` to qualify an indexed TCP and UDP bind. For
//! an IPv6 link-local fixture, the foreign IPv6 index is required.
//! Set `RAMA_TEST_WIN_UDP_PEER` for an external UDP echo endpoint, including
//! its foreign scope ID when it is IPv6 link-local. Confirm egress at the peer.
//! Run `foreign_compartment_restores_thread_and_next_socket --ignored --nocapture`
//! with `RAMA_TEST_WIN_HOME_IP` set to a non-link-local IP exclusive to the caller's
//! compartment. It verifies restoration with each compartment as the caller's starting point.
//! For `foreign_compartment_removal`, set `RAMA_TEST_WIN_REMOVE_COMPARTMENT=true`,
//! or `RAMA_TEST_WIN_REMOVE_ENDPOINT_ONLY=true`; remove the requested fixture when prompted.
//! Run `foreign_compartment_direct_round_trip --ignored --nocapture` to probe
//! `SO_COMPARTMENT_ID`; optionally set `RAMA_TEST_WIN_DIRECT_OK` to assert the outcome.

use super::super::fixture_var;
use super::*;
use crate::{
    address::SocketAddress,
    socket::{SocketOptions, core::Socket},
};
use std::{
    net::{IpAddr, SocketAddr},
    os::windows::io::AsRawSocket as _,
    process::Command,
    thread::sleep,
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncReadExt as _, AsyncWriteExt as _},
    net::{TcpListener, TcpStream, UdpSocket},
    time::timeout,
};
use windows_sys::Win32::Networking::WinSock::{
    SO_COMPARTMENT_ID, SOCKET_ERROR, SOL_SOCKET, WSAEADDRNOTAVAIL, WSAGetLastError, getsockopt,
    setsockopt,
};

const LIMIT: Duration = Duration::from_secs(5);

#[test]
fn current_compartment_opens_and_invalid_id_fails_closed() {
    let original = current();
    let id = NonZeroU32::new(original).unwrap();
    for (domain, address) in [(Domain::IPv4, "127.0.0.1:0"), (Domain::IPv6, "[::1]:0")] {
        for mut options in [SocketOptions::default_tcp(), SocketOptions::default_udp()] {
            options.compartment = Some(id);
            options.address = Some(address.parse().unwrap());
            options.try_build_socket(domain).unwrap();
            assert_eq!(current(), original);

            options.compartment = NonZeroU32::new(u32::MAX);
            let error = options.try_build_socket(domain).unwrap_err();
            assert!(error.raw_os_error().is_some());
            assert_eq!(current(), original);
        }
    }

    let mut options = SocketOptions {
        compartment: NonZeroU32::new(u32::MAX),
        ..SocketOptions::default_udp()
    };
    let error = options.try_build_socket(Domain::Unix).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::InvalidInput);

    options.interface_index = options.compartment;
    let error = options.try_build_socket(Domain::IPv4).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
    options.interface_index = Some(NonZeroU32::MIN);
    options.only_v6 = Some(false);
    let error = options.try_build_socket(Domain::IPv6).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
    assert_eq!(current(), original);
}

fn foreign_fixture() -> Option<(NonZeroU32, SocketAddr)> {
    let (Some(id), Some(ip)) = (
        fixture_var::<NonZeroU32>("RAMA_TEST_WIN_COMPARTMENT"),
        fixture_var::<IpAddr>("RAMA_TEST_WIN_FOREIGN_IP"),
    ) else {
        eprintln!("set RAMA_TEST_WIN_COMPARTMENT and RAMA_TEST_WIN_FOREIGN_IP to run this fixture");
        return None;
    };
    assert_ne!(
        id.get(),
        current(),
        "fixture must be in a foreign compartment"
    );
    let address = SocketAddress::new(ip, 0);
    let scoped = address.is_scope_dependent();
    let address = if scoped {
        let index = fixture_var("RAMA_TEST_WIN_ROUTE_INDEX")
            .expect("set RAMA_TEST_WIN_ROUTE_INDEX to the foreign IPv6 interface index");
        let resolved = SocketOptions {
            interface_index: Some(index),
            ..SocketOptions::default_udp()
        }
        .resolve_interface_zone(address)
        .unwrap();
        assert_eq!(resolved.scope_id(), index.get());
        resolved
    } else {
        address
    }
    .into_std();
    for options in [SocketOptions::default_udp(), SocketOptions::default_tcp()] {
        let socket = options.try_build_socket(address.into()).unwrap();
        let error = socket.bind(&address.into()).unwrap_err();
        if !scoped {
            assert_eq!(error.raw_os_error(), Some(WSAEADDRNOTAVAIL));
        }
        eprintln!("home bind to foreign fixture {address} failed: {error}");
    }
    Some((id, address))
}

fn open_foreign(
    mut options: SocketOptions,
    id: NonZeroU32,
    address: SocketAddr,
) -> io::Result<Socket> {
    options.address = Some(address.into());
    options.compartment = Some(id);
    if let SocketAddr::V6(address) = address {
        options.interface_index = options
            .interface_index
            .or_else(|| NonZeroU32::new(address.scope_id()));
    }
    let original = current();
    let result = options.try_build_socket(address.into());
    assert_eq!(current(), original);
    let socket = result?;
    socket.set_nonblocking(true)?;
    assert_eq!(socket.local_addr()?.as_socket().unwrap().ip(), address.ip());
    Ok(socket)
}

async fn udp_round_trip(
    mut address: SocketAddr,
    open: impl Fn() -> io::Result<Socket>,
) -> io::Result<()> {
    let receiver = UdpSocket::from_std(open()?.into())?;
    let sender = UdpSocket::from_std(open()?.into())?;
    address.set_port(receiver.local_addr()?.port());
    sender.connect(address).await?;
    sender.send(b"ping").await?;
    let mut data = [0; 8];
    let (len, peer) = receiver.recv_from(&mut data).await?;
    assert_eq!(peer.ip(), address.ip());
    assert_eq!(peer.port(), sender.local_addr()?.port());
    assert_eq!(&data[..len], b"ping");
    address.set_port(peer.port());
    receiver.send_to(b"pong", address).await?;
    let len = sender.recv(&mut data).await?;
    assert_eq!(&data[..len], b"pong");
    Ok(())
}

async fn tcp_round_trip(
    mut address: SocketAddr,
    open: impl Fn() -> io::Result<Socket>,
) -> io::Result<()> {
    let listener = open()?;
    listener.listen(1)?;
    let listener = TcpListener::from_std(listener.into())?;
    let socket = open()?;
    address.set_port(listener.local_addr()?.port());
    match socket.connect(&address.into()) {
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
    assert_eq!(peer.ip(), client.local_addr()?.ip());
    assert_eq!(peer.port(), client.local_addr()?.port());
    let mut byte = [0];
    client.write_all(b"a").await?;
    server.read_exact(&mut byte).await?;
    assert_eq!(&byte, b"a");
    server.write_all(b"b").await?;
    client.read_exact(&mut byte).await?;
    assert_eq!(&byte, b"b");
    Ok(())
}

#[tokio::test]
#[ignore = "requires a foreign Windows compartment and an exclusive IP"]
async fn foreign_compartment_round_trip() {
    let Some((id, address)) = foreign_fixture() else {
        return;
    };
    let index = fixture_var("RAMA_TEST_WIN_ROUTE_INDEX");
    let open = |mut options: SocketOptions| {
        options.interface_index = index;
        open_foreign(options, id, address)
    };
    timeout(
        LIMIT,
        udp_round_trip(address, || open(SocketOptions::default_udp())),
    )
    .await
    .unwrap()
    .unwrap();
    timeout(
        LIMIT,
        tcp_round_trip(address, || open(SocketOptions::default_tcp())),
    )
    .await
    .unwrap()
    .unwrap();
    if let Some(peer) = fixture_var::<SocketAddr>("RAMA_TEST_WIN_UDP_PEER") {
        assert_eq!(peer.is_ipv4(), address.is_ipv4());
        timeout(LIMIT, async {
            let socket = UdpSocket::from_std(open(SocketOptions::default_udp())?.into())?;
            socket.connect(peer).await?;
            assert_eq!(socket.local_addr()?.ip(), address.ip());
            socket.send(b"ping").await?;
            let mut data = [0; 8];
            let len = socket.recv(&mut data).await?;
            assert_eq!(&data[..len], b"ping");
            Ok::<_, io::Error>(())
        })
        .await
        .unwrap()
        .unwrap();
    }
}

#[test]
#[ignore = "requires a foreign Windows compartment and an exclusive IP in each compartment"]
fn foreign_compartment_restores_thread_and_next_socket() {
    let Some((id, foreign)) = foreign_fixture() else {
        return;
    };
    let home_ip = fixture_var::<IpAddr>("RAMA_TEST_WIN_HOME_IP")
        .expect("set RAMA_TEST_WIN_HOME_IP to an IP exclusive to the caller's compartment");
    let home = SocketAddr::new(home_ip, 0);
    let original = current();
    assert_eq!(
        open_foreign(SocketOptions::default_udp(), id, home)
            .unwrap_err()
            .raw_os_error(),
        Some(WSAEADDRNOTAVAIL),
        "home IP must be unavailable in the foreign compartment"
    );

    let _foreign_socket = open_foreign(SocketOptions::default_udp(), id, foreign).unwrap();
    let socket = SocketOptions::default_udp()
        .try_build_socket(home.into())
        .unwrap();
    assert_eq!(current(), original);
    socket.bind(&home.into()).unwrap();
    assert_eq!(
        socket.local_addr().unwrap().as_socket().unwrap().ip(),
        home_ip
    );

    set(id.get()).unwrap();
    let result = std::panic::catch_unwind(|| {
        assert_eq!(current(), id.get());
        open_foreign(
            SocketOptions::default_udp(),
            NonZeroU32::new(original).unwrap(),
            home,
        )
        .unwrap();
        assert_eq!(current(), id.get());
        let next = SocketOptions::default_udp()
            .try_build_socket(foreign.into())
            .unwrap();
        next.bind(&foreign.into()).unwrap();
        assert_eq!(current(), id.get());
    });
    set(original).unwrap();
    result.unwrap();
}

fn open_direct(options: &SocketOptions, id: NonZeroU32, address: SocketAddr) -> io::Result<Socket> {
    let socket = options.try_build_socket(address.into())?;
    let id = id.get();
    // SAFETY: socket is borrowed and the setter reads only the initialized UINT32.
    let status = unsafe {
        setsockopt(
            socket.as_raw_socket() as _,
            SOL_SOCKET,
            SO_COMPARTMENT_ID as i32,
            (&raw const id).cast(),
            size_of::<u32>() as i32,
        )
    };
    let selection = if status == SOCKET_ERROR {
        // SAFETY: this reads the error immediately after a failed Winsock call.
        Err(io::Error::from_raw_os_error(unsafe { WSAGetLastError() }))
    } else {
        Ok(())
    };
    let mut observed = 0u32;
    let mut len = size_of::<u32>() as i32;
    // SAFETY: socket is borrowed and len describes the writable UINT32 output.
    let status = unsafe {
        getsockopt(
            socket.as_raw_socket() as _,
            SOL_SOCKET,
            SO_COMPARTMENT_ID as i32,
            (&raw mut observed).cast(),
            &raw mut len,
        )
    };
    let readback = if status == SOCKET_ERROR {
        // SAFETY: this reads the error immediately after a failed Winsock call.
        Err(io::Error::from_raw_os_error(unsafe { WSAGetLastError() }))
    } else {
        Ok((observed, len))
    };
    let bind = socket.bind(&address.into());
    eprintln!(
        "SO_COMPARTMENT_ID setter={selection:?}, readback (ID, bytes)={readback:?}, bind={bind:?}"
    );
    selection?;
    if readback? != (id, size_of::<u32>() as i32) {
        return Err(io::Error::other("unexpected SO_COMPARTMENT_ID readback"));
    }
    bind?;
    socket.set_nonblocking(true)?;
    Ok(socket)
}

#[tokio::test]
#[ignore = "characterizes SO_COMPARTMENT_ID on a foreign Windows compartment"]
async fn foreign_compartment_direct_round_trip() {
    let Some((id, address)) = foreign_fixture() else {
        return;
    };
    let original = current();
    eprintln!("UDP direct option");
    let udp = timeout(
        LIMIT,
        udp_round_trip(address, || {
            open_direct(&SocketOptions::default_udp(), id, address)
        }),
    )
    .await;
    eprintln!("TCP direct option");
    let tcp = timeout(
        LIMIT,
        tcp_round_trip(address, || {
            open_direct(&SocketOptions::default_tcp(), id, address)
        }),
    )
    .await;
    assert_eq!(current(), original);
    eprintln!("direct SO_COMPARTMENT_ID echo: UDP={udp:?}, TCP={tcp:?}");
    if let Some(expected) = fixture_var::<bool>("RAMA_TEST_WIN_DIRECT_OK") {
        assert_eq!(
            matches!(udp, Ok(Ok(()))) && matches!(tcp, Ok(Ok(()))),
            expected
        );
    }
}

fn compartment_inventory() -> Vec<(u32, String)> {
    let output = Command::new("powershell.exe")
        .args([
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            "Get-NetCompartment -ErrorAction Stop | ForEach-Object { '{0} {1}' -f $_.CompartmentId, $_.CompartmentGuid }",
        ])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "Get-NetCompartment failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout)
        .unwrap()
        .lines()
        .map(|line| {
            let (id, guid) = line.trim().split_once(' ').unwrap();
            assert!(!guid.is_empty(), "missing compartment GUID for {id}");
            (id.parse().unwrap(), guid.to_ascii_lowercase())
        })
        .collect()
}

fn probe_foreign_bind(
    id: NonZeroU32,
    address: SocketAddr,
) -> Result<(), (&'static str, io::Error)> {
    let original = current();
    let mut stage = "enter";
    let result = create(
        Some(id),
        address.into(),
        || Ok(()),
        || {
            stage = "create";
            let socket = Socket::new(Domain::from(address).into(), Type::DGRAM, None)?;
            stage = "restore";
            Ok(socket)
        },
    );
    assert_eq!(
        current(),
        original,
        "compartment restore failed: {result:?}"
    );
    let (socket, ()) = result.map_err(|error| (stage, error))?;
    socket
        .bind(&address.into())
        .map_err(|error| ("bind", error))
}

#[test]
#[ignore = "requires external removal of a foreign Windows compartment fixture"]
fn foreign_compartment_removal() {
    let endpoint_only = fixture_var("RAMA_TEST_WIN_REMOVE_ENDPOINT_ONLY") == Some(true);
    let delete_compartment = fixture_var("RAMA_TEST_WIN_REMOVE_COMPARTMENT") == Some(true);
    if !(endpoint_only || delete_compartment) {
        eprintln!(
            "set RAMA_TEST_WIN_REMOVE_COMPARTMENT=true or RAMA_TEST_WIN_REMOVE_ENDPOINT_ONLY=true"
        );
        return;
    }
    assert_ne!(endpoint_only, delete_compartment, "select one removal mode");
    let Some((id, address)) = foreign_fixture() else {
        return;
    };
    probe_foreign_bind(id, address).unwrap();
    let (_, guid) = compartment_inventory()
        .into_iter()
        .find(|(candidate, _)| *candidate == id.get())
        .unwrap();

    let target = if endpoint_only {
        "endpoint IP only"
    } else {
        "whole compartment"
    };
    eprintln!("remove the {target} now (ID {id}, GUID {guid}, within 60 seconds)");
    let deadline = Instant::now() + Duration::from_secs(60);
    let mut reported = None;
    while Instant::now() < deadline {
        if let Err((stage, error)) = probe_foreign_bind(id, address) {
            let failure = (stage, error.raw_os_error());
            if reported != Some(failure) {
                eprintln!("foreign {stage} failed: {error}");
                reported = Some(failure);
            }
            let inventory = compartment_inventory();
            if endpoint_only {
                assert!(
                    inventory.contains(&(id.get(), guid)),
                    "compartment identity changed during endpoint removal"
                );
                assert_eq!(failure, ("bind", Some(WSAEADDRNOTAVAIL)));
                return;
            }
            if !inventory
                .iter()
                .any(|(candidate, observed)| *candidate == id.get() || *observed == guid)
            {
                let (stage, error) = probe_foreign_bind(id, address).unwrap_err();
                assert!(error.raw_os_error().is_some(), "{stage}: {error}");
                eprintln!("confirmed compartment deletion by ID and GUID; {stage} failed: {error}");
                return;
            }
        }
        sleep(Duration::from_millis(200));
    }
    panic!("{target} removal was not confirmed; last failing stage and status: {reported:?}");
}
