#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::allow_attributes,
    reason = "integration test harness reports failures with panics"
)]

mod catalog;
mod examples;
mod handoff;
mod limits;
mod proxy;
mod public;
mod sockstat;
mod startup;
mod tls;

#[cfg(not(target_os = "freebsd"))]
use rama::net::process::listening_sockets;

#[cfg(target_os = "freebsd")]
use sockstat::listening_sockets;

use parking_lot::{Mutex, MutexGuard};
use rama::{
    net::{process::ProcessSocket, transport::TransportProtocol},
    utils::fs::TempDir,
};
use std::{
    fs,
    io::{Read, Write},
    net::{SocketAddr, TcpListener, TcpStream},
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    thread,
    time::{Duration, Instant},
};

const CLI: &str = env!("CARGO_BIN_EXE_rama");

const WAIT: Duration = Duration::from_secs(15);

fn fixtures() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/roto")
}

fn docs(topic: &str) -> String {
    let output = Command::new(CLI)
        .args(["roto", "docs", topic])
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    String::from_utf8(output.stdout).unwrap()
}

struct Server {
    child: Child,
    dir: TempDir,
    addr: SocketAddr,
}

impl Drop for Server {
    fn drop(&mut self) {
        let _kill = self.child.kill();
        let _wait = self.child.wait();
    }
}

// On macOS creating a socket and setting close-on-exec are separate calls.
// A worker spawned between them could inherit another fixture's listener.
// Keep the setup guard through replacement readiness when reusing a reserved port.
fn socket_setup() -> MutexGuard<'static, ()> {
    static SETUP: Mutex<()> = Mutex::new(());

    SETUP.lock()
}

fn local() -> TcpListener {
    let _guard = socket_setup();
    TcpListener::bind("127.0.0.1:0").unwrap()
}

impl Server {
    fn start(name: &str, changes: &[(&str, SocketAddr)]) -> Self {
        let dir = rama::utils::fs::tempdir().unwrap();
        fs::create_dir(dir.path().join("public")).unwrap();
        fs::write(dir.path().join("public/test.txt"), "served by Rama").unwrap();
        fs::copy(
            fixtures().join("blocked.cidr"),
            dir.path().join("blocked.cidr"),
        )
        .unwrap();
        let mut src = fs::read_to_string(fixtures().join(format!("{name}.roto")))
            .unwrap()
            .replace("127.0.0.1:8080", "127.0.0.1:0")
            .replace("[::1]:8080", "[::1]:0")
            .replace(
                "http.listen(\"127.0.0.1:8081\")",
                "http.listen(\"[::1]:0\")",
            );
        for (from, to) in changes {
            src = src.replace(from, &to.to_string());
        }
        let path = dir.path().join("main.roto");
        fs::write(&path, src).unwrap();
        Self::launch(dir)
    }

    fn endpoint(&mut self, ipv6: bool, parent: &[ProcessSocket]) -> SocketAddr {
        let start = Instant::now();
        loop {
            assert!(
                start.elapsed() < WAIT && self.child.try_wait().unwrap().is_none(),
                "listener startup failed"
            );
            if let Some(socket) = listening_sockets(self.child.id())
                .unwrap_or_default()
                .into_iter()
                .find(|s| {
                    s.protocol == TransportProtocol::Tcp
                        && s.local_addr.ip().is_loopback()
                        && s.local_addr.is_ipv6() == ipv6
                        && !parent.contains(s)
                })
            {
                return socket.local_addr;
            }
            thread::sleep(Duration::from_millis(20));
        }
    }

    fn connect(&mut self, addr: SocketAddr) -> TcpStream {
        let start = Instant::now();
        loop {
            if let Ok(stream) = TcpStream::connect_timeout(&addr, Duration::from_secs(1)) {
                stream.set_read_timeout(Some(WAIT)).unwrap();
                return stream;
            }
            assert!(
                start.elapsed() < WAIT && self.child.try_wait().unwrap().is_none(),
                "could not connect to {addr}"
            );
            thread::sleep(Duration::from_millis(20));
        }
    }

    fn get(&mut self, path: &str) -> String {
        self.get_with_headers(path, "")
    }

    fn get_with_headers(&mut self, path: &str, headers: &str) -> String {
        String::from_utf8(self.get_bytes(path, headers)).unwrap()
    }

    fn get_bytes(&mut self, path: &str, headers: &str) -> Vec<u8> {
        let mut stream = self.connect(self.addr);
        stream
            .write_all(
                format!(
                    "GET {path} HTTP/1.1\r\nHost: localhost\r\n{headers}Connection: close\r\n\r\n"
                )
                .as_bytes(),
            )
            .unwrap();
        let mut out = Vec::new();
        stream.read_to_end(&mut out).unwrap();
        out
    }
}

impl Server {
    fn program(source: &str, files: &[(&str, &str)]) -> Self {
        let dir = rama::utils::fs::tempdir().unwrap();
        for (name, value) in files {
            fs::write(dir.path().join(name), value).unwrap();
        }
        let path = dir.path().join("main.roto");
        fs::write(&path, source).unwrap();
        Self::launch(dir)
    }

    fn launch(dir: TempDir) -> Self {
        let guard = socket_setup();
        let parent = listening_sockets(std::process::id()).unwrap();
        let child = Command::new(CLI)
            .args(["serve", "-f"])
            .arg(dir.path().join("main.roto"))
            .stdout(Stdio::null())
            .spawn()
            .unwrap();
        drop(guard);
        let mut server = Self {
            child,
            dir,
            addr: "127.0.0.1:0".parse().unwrap(),
        };
        server.addr = server.endpoint(false, &parent);
        server
    }
}

fn accept_until(listener: &TcpListener) -> TcpStream {
    listener.set_nonblocking(true).unwrap();
    let start = Instant::now();
    loop {
        if let Ok((stream, _)) = listener.accept() {
            stream.set_nonblocking(false).unwrap();
            stream.set_read_timeout(Some(WAIT)).unwrap();
            return stream;
        }
        assert!(start.elapsed() < WAIT, "origin was never contacted");
        thread::sleep(Duration::from_millis(10));
    }
}

fn read_head(stream: &mut TcpStream) -> String {
    let mut bytes = Vec::new();
    while !bytes.ends_with(b"\r\n\r\n") {
        let mut byte = [0];
        stream.read_exact(&mut byte).unwrap();
        bytes.push(byte[0]);
    }
    String::from_utf8(bytes).unwrap()
}
