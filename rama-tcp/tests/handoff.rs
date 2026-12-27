//! Native Winsock and process-lifetime checks in an isolated test process.
#![cfg(windows)]
#![expect(clippy::unwrap_used, reason = "assert all child and socket operations")]

use rama_core::graceful::Scope;
use rama_net::socket::handoff::Command;
use rama_tcp::server::{
    TcpListener,
    handoff::{Inventory, Pending},
};
use std::{io, os::windows::io::AsRawSocket as _, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpStream, UdpSocket},
    time::timeout,
};
use windows_sys::Win32::{
    Foundation::{GetHandleInformation, HANDLE_FLAG_INHERIT, SetHandleInformation},
    System::Threading::{GetCurrentProcess, GetProcessHandleCount},
};

const MODE: &str = "RAMA_TCP_TEST_CHILD";
const WAIT: Duration = Duration::from_secs(10);

fn handles() -> u32 {
    let mut count = 0;
    // SAFETY: this parameterless query returns a borrowed pseudo-handle.
    let process = unsafe { GetCurrentProcess() };
    // SAFETY: the current process pseudo-handle is valid for this query
    // and the live, exclusive DWORD receives the count synchronously.
    let ok = unsafe { GetProcessHandleCount(process, &raw mut count) };
    assert_ne!(ok, 0);
    count
}

async fn successor(mode: &str) {
    let scope = Scope::new();
    let (pending, sockets) =
        Pending::receive(Pending::control().unwrap(), WAIT, &scope.clone_weak()).unwrap();
    assert_eq!((sockets.tcp.len(), sockets.udp.len()), (1, 1));
    let copy = rama_net::socket::handoff::duplicate(&sockets.tcp[0]).unwrap();
    for raw in [
        copy.as_raw_socket(),
        sockets.tcp[0].as_raw_socket(),
        sockets.udp[0].as_raw_socket(),
    ] {
        let mut flags = 0;
        // SAFETY: all owned sockets remain live for the loop. The exclusive
        // DWORD receives their flags and no pointer escapes this query.
        let ok = unsafe { GetHandleInformation(raw as _, &raw mut flags) };
        assert_ne!(ok, 0);
        assert_eq!(flags & HANDLE_FLAG_INHERIT, 0);
    }
    if mode == "fail" {
        return;
    }
    if mode == "stall" {
        std::thread::sleep(WAIT);
        return;
    }
    pending.ready().unwrap();
    let (mut stream, _) = sockets.tcp[0].accept().await.unwrap();
    let mut bytes = [0; 1024];
    stream.read_exact(&mut bytes).await.unwrap();
    stream.write_all(&bytes).await.unwrap();
    let (n, peer) = sockets.udp[0].recv_from(&mut bytes).await.unwrap();
    sockets.udp[0].send_to(&bytes[..n], peer).await.unwrap();
    if mode == "kill" {
        std::thread::sleep(WAIT);
    }
}

fn command(mode: &str) -> Command {
    let mut cmd = Command::new(std::env::current_exe().unwrap());
    cmd.env(MODE, mode).args(["--exact", "windows_replacement"]);
    cmd
}

#[tokio::test]
async fn windows_replacement() {
    if let Ok(mode) = std::env::var(MODE) {
        return successor(&mode).await;
    }
    for (bind, mode) in [("127.0.0.1:0", "clean"), ("[::1]:0", "kill")] {
        let scope = Scope::new();
        let listener = TcpListener::bind_address(bind, scope.clone_weak())
            .await
            .unwrap();
        let udp = UdpSocket::bind(bind).await.unwrap();
        let tcp_addr = listener.local_addr().unwrap();
        let udp_addr = udp.local_addr().unwrap();
        let mut inventory = Inventory::capture(&[&listener], scope.clone_weak()).unwrap();
        inventory.track_datagram(&udp).unwrap();

        // Warm up process creation before comparing process-wide counts.
        inventory.replace(&mut command("fail"), WAIT).unwrap_err();
        let before = handles();
        for _ in 0..12 {
            inventory.replace(&mut command("fail"), WAIT).unwrap_err();
        }
        let err = inventory
            .replace(&mut command("stall"), Duration::from_millis(500))
            .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);
        assert!(
            handles() <= before + 2,
            "handle count grew from {before} to {}",
            handles()
        );
        assert!(!scope.is_cancelled());
        let client = TcpStream::connect(tcp_addr).await.unwrap();
        let accepted = listener.accept().await.unwrap();
        drop(client);
        drop(accepted);

        // A deliberately inheritable socket unrelated to the inventory
        // must be released while the successor is still alive.
        let unrelated = std::net::UdpSocket::bind(bind).unwrap();
        let address = unrelated.local_addr().unwrap();
        // SAFETY: unrelated owns this live Winsock handle throughout the
        // call. Only its inheritance flag changes, never ownership.
        let ok = unsafe {
            SetHandleInformation(
                unrelated.as_raw_socket() as _,
                HANDLE_FLAG_INHERIT,
                HANDLE_FLAG_INHERIT,
            )
        };
        assert_ne!(ok, 0);
        // Prime both readiness registrations. Neither pending future may
        // consume data after the inventory commits.
        let mut byte = [0];
        let mut accept = std::pin::pin!(listener.accept());
        let mut receive = std::pin::pin!(udp.recv_from(&mut byte));
        timeout(Duration::from_millis(10), &mut accept)
            .await
            .unwrap_err();
        timeout(Duration::from_millis(10), &mut receive)
            .await
            .unwrap_err();
        let mut child = inventory.replace(&mut command(mode), WAIT).unwrap();
        assert!(scope.is_cancelled());
        drop(unrelated);
        std::net::UdpSocket::bind(address).unwrap();

        let sent: [u8; 1024] = std::array::from_fn(|i| i as u8);
        timeout(WAIT, async {
            let mut stream = TcpStream::connect(tcp_addr).await.unwrap();
            stream.write_all(&sent).await.unwrap();
            let mut reply = [0; 1024];
            stream.read_exact(&mut reply).await.unwrap();
            assert_eq!(reply, sent);
            stream.shutdown().await.unwrap();
            let peer = UdpSocket::bind(bind).await.unwrap();
            peer.send_to(&sent, udp_addr).await.unwrap();
            reply.fill(0);
            assert_eq!(
                peer.recv_from(&mut reply).await.unwrap(),
                (sent.len(), udp_addr)
            );
            assert_eq!(reply, sent);
        })
        .await
        .unwrap();
        if mode == "kill" {
            child.kill().unwrap();
        }
        assert_eq!(child.wait().unwrap().success(), mode == "clean");
        scope.join().await.unwrap();
    }
}
