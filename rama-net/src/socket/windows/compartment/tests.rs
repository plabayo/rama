//! Native fixtures use `RAMA_TEST_WIN_COMPARTMENT` (nonzero ID) and
//! `RAMA_TEST_WIN_FOREIGN_IP` (IPv4 or non-link-local IPv6, exclusive to that compartment).
//! Run `foreign_compartment_round_trip --ignored --nocapture` to qualify TCP and UDP.
//! Run `foreign_compartment_restores_thread_and_next_socket --ignored --nocapture`
//! with `RAMA_TEST_WIN_HOME_IP` set to an IP exclusive to the caller's compartment.
//! For `foreign_compartment_removal`, also set `RAMA_TEST_WIN_REMOVE_COMPARTMENT=true`.
//! Run it alone with `--ignored --nocapture` and remove the fixture when prompted.

use super::super::fixture_var;
use super::*;
use crate::socket::{SocketOptions, core::Socket};
use std::{
    net::{IpAddr, SocketAddr},
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt as _, AsyncWriteExt as _},
    net::{TcpListener, TcpStream, UdpSocket},
    time::{sleep, timeout},
};
use windows_sys::Win32::Networking::WinSock::WSAEADDRNOTAVAIL;

const LIMIT: Duration = Duration::from_secs(5);

#[test]
fn current_compartment_opens_and_invalid_id_fails_closed() {
    let original = current();
    let mut options = SocketOptions {
        compartment: Some(NonZeroU32::new(original).unwrap()),
        address: Some(([127, 0, 0, 1], 0).into()),
        ..SocketOptions::default_udp()
    };
    options.try_build_socket(Domain::IPv4).unwrap();
    assert_eq!(current(), original);

    let error = options.try_build_socket(Domain::Unix).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::InvalidInput);

    options.compartment = NonZeroU32::new(u32::MAX);
    let error = options.try_build_socket(Domain::IPv4).unwrap_err();
    assert!(error.raw_os_error().is_some());
    assert_eq!(current(), original);
}

fn foreign_fixture() -> (NonZeroU32, SocketAddr) {
    let id = fixture_var::<NonZeroU32>("RAMA_TEST_WIN_COMPARTMENT")
        .expect("set RAMA_TEST_WIN_COMPARTMENT for the foreign compartment fixture");
    let ip = fixture_var::<IpAddr>("RAMA_TEST_WIN_FOREIGN_IP")
        .expect("set RAMA_TEST_WIN_FOREIGN_IP for the foreign compartment fixture");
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
    (id, address)
}

fn open_foreign(
    mut options: SocketOptions,
    id: NonZeroU32,
    address: SocketAddr,
) -> io::Result<Socket> {
    options.address = Some(address.into());
    options.compartment = Some(id);
    let original = current();
    let result = options.try_build_socket(address.into());
    assert_eq!(current(), original);
    let socket = result?;
    socket.set_nonblocking(true)?;
    assert_eq!(socket.local_addr()?.as_socket().unwrap().ip(), address.ip());
    Ok(socket)
}

async fn udp_round_trip(id: NonZeroU32, address: SocketAddr) -> io::Result<()> {
    let open = || open_foreign(SocketOptions::default_udp(), id, address);
    let receiver = UdpSocket::from_std(open()?.into())?;
    let sender = UdpSocket::from_std(open()?.into())?;
    sender.connect(receiver.local_addr()?).await?;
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

async fn tcp_round_trip(id: NonZeroU32, address: SocketAddr) -> io::Result<()> {
    let open = || open_foreign(SocketOptions::default_tcp(), id, address);
    let listener = open()?;
    listener.listen(1)?;
    let listener = TcpListener::from_std(listener.into())?;
    let socket = open()?;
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

#[tokio::test]
#[ignore = "requires a foreign Windows compartment and an exclusive IP"]
async fn foreign_compartment_round_trip() {
    let (id, address) = foreign_fixture();
    timeout(LIMIT, udp_round_trip(id, address))
        .await
        .unwrap()
        .unwrap();
    timeout(LIMIT, tcp_round_trip(id, address))
        .await
        .unwrap()
        .unwrap();
}

#[test]
#[ignore = "requires a foreign Windows compartment and an exclusive IP in each compartment"]
fn foreign_compartment_restores_thread_and_next_socket() {
    let (id, foreign) = foreign_fixture();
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
}

#[tokio::test]
#[ignore = "requires external removal of a foreign Windows compartment fixture"]
async fn foreign_compartment_removal() {
    if fixture_var("RAMA_TEST_WIN_REMOVE_COMPARTMENT") != Some(true) {
        eprintln!("skipping removal fixture: set RAMA_TEST_WIN_REMOVE_COMPARTMENT=true");
        return;
    }
    let (id, address) = foreign_fixture();
    timeout(LIMIT, udp_round_trip(id, address))
        .await
        .unwrap()
        .unwrap();

    eprintln!("remove the foreign endpoint and compartment now (within 25 seconds)");
    timeout(Duration::from_secs(25), async {
        loop {
            sleep(Duration::from_millis(200)).await;
            if let Err(error) = open_foreign(SocketOptions::default_udp(), id, address) {
                assert!(error.raw_os_error().is_some(), "{error}");
                eprintln!("open after removal failed: {error}");
                break;
            }
        }
    })
    .await
    .expect("removal should cause a native socket error");
}
