//! Replace a real CLI worker while keeping a stream open on its predecessor.
#![cfg(any(unix, windows))]
#![expect(clippy::unwrap_used, reason = "loopback test harness")]

use super::{TransportProtocol, listening_sockets, local, socket_setup};
use std::{
    fs,
    io::{Read, Write},
    net::{SocketAddr, TcpStream, UdpSocket},
    path::Path,
    process::{Child, Command},
    thread,
    time::{Duration, Instant},
};

#[cfg(unix)]
use std::os::unix::process::CommandExt;
#[cfg(windows)]
mod windows;

fn command() -> Command {
    #[cfg(unix)]
    {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_rama"));
        cmd.process_group(0);
        cmd
    }
    #[cfg(windows)]
    Command::new(env!("CARGO_BIN_EXE_rama"))
}

fn upgrade(pid: u32) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        assert!(
            Command::new("kill")
                .args(["-USR2", &pid.to_string()])
                .status()?
                .success()
        );
        Ok(())
    }
    #[cfg(windows)]
    rama::graceful::windows::Request::Handoff.send(pid)
}

const WAIT: Duration = Duration::from_secs(30);

struct WorkerLog<'a>(&'a Path);

impl Drop for WorkerLog<'_> {
    fn drop(&mut self) {
        if thread::panicking()
            && let Ok(log) = fs::read_to_string(self.0)
        {
            eprintln!("handoff worker log:\n{log}");
        }
    }
}

struct Workers(Child, #[cfg(windows)] std::os::windows::io::OwnedHandle);

impl Workers {
    fn new(child: Child) -> Self {
        #[cfg(windows)]
        let job = match windows::contain(&child) {
            Ok(job) => job,
            Err(error) => {
                let mut child = child;
                let _kill = child.kill();
                let _wait = child.wait();
                panic!("could not supervise worker: {error}");
            }
        };
        Self(
            child,
            #[cfg(windows)]
            job,
        )
    }

    fn wait_for_sockets(&mut self, tcp: &[SocketAddr], udp: &[SocketAddr]) {
        // A parallel test can occupy a released port before this worker binds it.
        // A successful connect alone cannot identify the listener we will exercise.
        wait_until(|| {
            assert!(
                self.0.try_wait().unwrap().is_none(),
                "worker exited during startup"
            );
            listening_sockets(self.0.id()).is_ok_and(|sockets| {
                [(TransportProtocol::Tcp, tcp), (TransportProtocol::Udp, udp)]
                    .into_iter()
                    .all(|(protocol, addresses)| {
                        addresses.iter().all(|addr| {
                            sockets.iter().any(|socket| {
                                socket.protocol == protocol && socket.local_addr == *addr
                            })
                        })
                    })
            })
        });
    }
}

impl Drop for Workers {
    fn drop(&mut self) {
        #[cfg(unix)]
        {
            // Only this test's private process group, including any successors.
            let mut stop = Command::new("kill");
            stop.arg("-TERM");

            #[cfg(target_os = "linux")]
            stop.arg("--");

            let _stop = stop.arg(format!("-{}", self.0.id())).status();
        }
        #[cfg(windows)]
        let _job = &self.1;
        let _kill = self.0.kill();
        let _wait = self.0.wait();
    }
}

fn udp() -> UdpSocket {
    let _guard = socket_setup();
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    socket.set_read_timeout(Some(WAIT)).unwrap();
    socket
}

fn relay_packet(public: SocketAddr, private: SocketAddr, backend: &UdpSocket, packet: &[u8]) {
    use rama::proxy::haproxy::datagram::{
        MAX_PROXY_V2_DATAGRAM_SIZE, decode_proxy_v2_datagram, encode_proxy_v2_datagram,
    };

    let client = udp();
    client.send_to(packet, public).unwrap();
    let mut buf = [0; MAX_PROXY_V2_DATAGRAM_SIZE];
    let (n, from) = backend.recv_from(&mut buf).unwrap();
    assert_eq!(from, private);
    let peer = client.local_addr().unwrap();
    assert_eq!(
        decode_proxy_v2_datagram(&buf[..n]),
        Some((peer, public, packet))
    );
    let reply = encode_proxy_v2_datagram(&mut buf, public, peer, b"reply").unwrap();
    backend.send_to(reply, private).unwrap();
    let (n, from) = client.recv_from(&mut buf).unwrap();
    assert_eq!(from, public);
    assert_eq!(&buf[..n], b"reply");
}

fn wait_until(mut done: impl FnMut() -> bool) {
    let start = Instant::now();
    while !done() {
        assert!(start.elapsed() < WAIT, "worker did not make progress");
        thread::sleep(Duration::from_millis(10));
    }
}

#[track_caller]
fn status(addr: SocketAddr) -> u16 {
    let mut stream = TcpStream::connect_timeout(&addr, WAIT).unwrap();
    stream.set_read_timeout(Some(WAIT)).unwrap();
    stream
        .write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .unwrap();
    let mut head = [0; 12];
    stream.read_exact(&mut head).unwrap();
    std::str::from_utf8(&head[9..]).unwrap().parse().unwrap()
}

fn echo(stream: &mut TcpStream) {
    stream.write_all(b"ping").unwrap();
    let mut bytes = [0; 4];
    stream.read_exact(&mut bytes).unwrap();
    assert_eq!(&bytes, b"ping");
}

#[test]
fn first_request_and_tls_handshake_drain_on_the_old_worker() {
    use rama::tls::boring::core::ssl::{HandshakeError, SslConnector, SslMethod, SslVerifyMode};

    // Stop after ClientHello. Peeking a byte of the server flight proves
    // the old worker has accepted the socket and started TLS negotiation.
    #[derive(Debug)]
    struct PauseHandshake {
        stream: TcpStream,
        pause: bool,
    }

    impl Read for PauseHandshake {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            if self.pause {
                assert_eq!(self.stream.peek(&mut [0])?, 1);
                self.pause = false;
                return Err(std::io::ErrorKind::WouldBlock.into());
            }

            self.stream.read(buf)
        }
    }

    impl Write for PauseHandshake {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.stream.write(buf)
        }

        fn flush(&mut self) -> std::io::Result<()> {
            self.stream.flush()
        }
    }

    let dir = rama::utils::fs::tempdir().unwrap();
    let file = dir.path().join("drain.roto");
    fs::write(
        dir.path().join("cert.pem"),
        include_bytes!("../cli/utils/example_tls.crt"),
    )
    .unwrap();
    fs::write(
        dir.path().join("key.pem"),
        include_bytes!("../cli/utils/example_tls.key"),
    )
    .unwrap();

    let sockets = [local(), local()];
    let [http, https] = sockets.each_ref().map(|s| s.local_addr().unwrap());
    let configure = |code| {
        let script = format!(
            r#"
fn main() {{
    http.listen("{http}").serve(http.status({code}));

    http.listen("{https}")
        .tls("cert.pem", "key.pem")
        .serve(http.status({code}));
}}
"#
        );
        fs::write(&file, script).unwrap();
    };

    configure(204);
    let guard = socket_setup();
    drop(sockets);
    let mut workers = Workers::new(
        command()
            .args(["serve", "--handoff", "--graceful", "10", "-f"])
            .arg(&file)
            .spawn()
            .unwrap(),
    );
    workers.wait_for_sockets(&[http, https], &[]);
    drop(guard);

    let connect = |addr| {
        let stream = TcpStream::connect_timeout(&addr, WAIT).unwrap();
        stream.set_read_timeout(Some(WAIT)).unwrap();
        stream.set_write_timeout(Some(WAIT)).unwrap();
        stream
    };

    // The automatic HTTP server cannot distinguish a POST from an HTTP/2
    // preface after just the first byte. Also exercise a socket still
    // waiting for its first byte, and a partially parsed HTTP/1 head.
    let mut fresh = connect(http);
    let mut detecting = connect(http);
    detecting.write_all(b"P").unwrap();

    let mut partial = connect(http);
    partial.write_all(b"GET / HTTP/1.1\r\nHost: loc").unwrap();

    let mut idle = connect(http);
    idle.write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n")
        .unwrap();
    let mut headers = Vec::new();
    while !headers.ends_with(b"\r\n\r\n") {
        let mut byte = [0];
        idle.read_exact(&mut byte).unwrap();
        headers.push(byte[0]);
    }
    assert!(headers.starts_with(b"HTTP/1.1 204"));

    let mut connector = SslConnector::builder(SslMethod::tls()).unwrap();
    connector.set_verify(SslVerifyMode::NONE);
    let connector = connector.build();
    let handshake = connector.connect(
        Some("localhost"),
        PauseHandshake {
            stream: connect(https),
            pause: true,
        },
    );
    let Err(HandshakeError::WouldBlock(pending)) = handshake else {
        panic!("expected TLS handshake to pause at the first server flight");
    };

    configure(202);
    upgrade(workers.0.id()).unwrap();
    wait_until(|| status(http) == 202);

    // Idle keep-alives close at drain. Keep active sockets paused
    // beyond the former one-second cutoff, within the configured grace.
    assert_eq!(idle.read(&mut [0]).unwrap(), 0);
    thread::sleep(Duration::from_millis(1250));

    let mut tls = pending.handshake().unwrap();
    tls.write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n")
        .unwrap();
    partial.write_all(b"alhost\r\n\r\n").unwrap();

    let mut head = [0; 12];
    tls.read_exact(&mut head).unwrap();
    assert_eq!(&head, b"HTTP/1.1 204");
    partial.read_exact(&mut head).unwrap();
    assert_eq!(&head, b"HTTP/1.1 204");

    detecting
        .write_all(b"OST / HTTP/1.1\r\nHost: localhost\r\nContent-Length: 0\r\n\r\n")
        .unwrap();
    detecting.read_exact(&mut head).unwrap();
    assert_eq!(&head, b"HTTP/1.1 204");

    fresh
        .write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n")
        .unwrap();
    fresh.read_exact(&mut head).unwrap();
    assert_eq!(&head, b"HTTP/1.1 204");

    // No client requested Connection: close. The worker must finish
    // draining while the clients still hold their ends of the connection.
    wait_until(|| workers.0.try_wait().unwrap().is_some_and(|s| s.success()));
    assert_eq!(status(http), 202);
}

#[test]
fn rollback_then_replace_under_load() {
    let dir = rama::utils::fs::tempdir().unwrap();
    let file = dir.path().join("gateway.roto");
    let log = dir.path().join("log");
    let _diagnostics = WorkerLog(&log);
    let output = fs::File::create(&log).unwrap();
    use rama::quic::{ConnectionIdGenerator, proxy::backend::RoutedConnectionIdGenerator};

    let reserved = [(); 3].map(|()| local());
    let [base, old, new] = reserved.each_ref().map(|l| l.local_addr().unwrap());
    let sockets = [udp(), udp()];
    let [public, private] = sockets.each_ref().map(|s| s.local_addr().unwrap());
    let backends = [udp(), udp()];
    let [a, b] = backends.each_ref().map(|s| s.local_addr().unwrap());
    let cid = RoutedConnectionIdGenerator::from_key(&[7; 32]).generate_cid();
    let packet = [&[0x40][..], &cid[..], &[1; 32]].concat();
    let config = |code, other| {
        format!(
            r#"
fn main() {{
    http.listen("{base}").serve(http.status({code}));

    serve.echo().bind("{other}").mode("tcp").start();

    quic.listen("{public}", "{private}")
        .upload(net.bandwidth(4096, time.seconds(1)).burst(128))
        .download(net.bandwidth(4096, time.seconds(1)))
        .backend("{a}", "TEST_KEY_A")
        .backend("{b}", "TEST_KEY_B")
        .start();
}}
"#
        )
    };
    fs::write(&file, config(204, old)).unwrap();
    let [base_socket, old_socket, next_socket] = reserved;
    let guard = socket_setup();
    drop((sockets, base_socket, old_socket));
    let mut workers = Workers::new(
        command()
            .args(["serve", "--handoff", "--graceful", "15", "-f"])
            .arg(&file)
            .env("TEST_KEY_A", "03".repeat(32))
            .env("TEST_KEY_B", "07".repeat(32))
            .stdout(output.try_clone().unwrap())
            .stderr(output)
            .spawn()
            .unwrap(),
    );
    // A queued HTTP connection can be reset if a later bind fails. Wait for
    // every listener before sending the first request.
    workers.wait_for_sockets(&[base, old], &[public, private]);
    drop(guard);

    assert_eq!(status(base), 204);
    // A packet larger than the burst must be dropped, not fragmented or queued.
    let oversized = [&packet[..], &[0; 128]].concat();
    udp().send_to(&oversized, public).unwrap();
    backends[1]
        .set_read_timeout(Some(Duration::from_millis(100)))
        .unwrap();
    assert!(
        matches!(backends[1].recv_from(&mut [0; 1024]), Err(err) if matches!(err.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut))
    );
    backends[1].set_read_timeout(Some(WAIT)).unwrap();
    relay_packet(public, private, &backends[1], &packet);
    let mut retained = TcpStream::connect(old).unwrap();
    retained.set_read_timeout(Some(WAIT)).unwrap();
    echo(&mut retained);

    let pid = workers.0.id();
    let request = || upgrade(pid).unwrap();
    let busy = local();
    fs::write(&file, config(201, busy.local_addr().unwrap())).unwrap();
    request();
    wait_until(|| {
        assert_eq!(status(base), 204);
        fs::read_to_string(&log)
            .unwrap()
            .contains("successor failed")
    });
    echo(&mut retained);

    // A valid script with an unreachable required backend must roll back too.
    let unavailable = {
        let _guard = socket_setup();
        let socket = tokio::net::TcpSocket::new_v4().unwrap();
        socket.bind("127.0.0.1:0".parse().unwrap()).unwrap();
        socket
    };
    let target = unavailable.local_addr().unwrap();
    fs::write(
        &file,
        format!(
            r#"
fn main() {{
    let api = tcp.pool(["{target}"])
        .http()
        .health_check("/ready")
        .health_check_interval(time.millis(100))
        .reverse_proxy();

    http.listen("{base}").serve(api);
}}
"#
        ),
    )
    .unwrap();
    request();
    wait_until(|| {
        assert_eq!(status(base), 204);
        thread::sleep(Duration::from_millis(60));
        fs::read_to_string(&log)
            .unwrap()
            .matches("successor failed")
            .count()
            >= 2
    });
    assert!(
        fs::read_to_string(&log)
            .unwrap()
            .contains("insufficient healthy backends")
    );
    echo(&mut retained);

    let mut pending = TcpStream::connect(base).unwrap();
    pending.set_read_timeout(Some(WAIT)).unwrap();
    pending.write_all(b"GET / HTTP/1.1\r\nHost: local").unwrap();
    // Complete a second request to ensure the preceding socket has been admitted.
    assert_eq!(status(base), 204);
    let guard = socket_setup();
    fs::write(&file, config(202, new)).unwrap();
    drop(next_socket);
    request();
    let start = Instant::now();
    loop {
        assert!(
            start.elapsed() < WAIT,
            "{}",
            fs::read_to_string(&log).unwrap()
        );
        match status(base) {
            204 => {}
            202 => break,
            other => panic!("unexpected status {other}"),
        }
    }
    drop(guard);
    echo(&mut retained);
    pending
        .write_all(b"host\r\nConnection: close\r\n\r\n")
        .unwrap();
    let mut head = [0; 12];
    pending.read_exact(&mut head).unwrap();
    assert_eq!(&head, b"HTTP/1.1 204");
    drop(pending);
    drop(retained);
    wait_until(|| workers.0.try_wait().unwrap().is_some_and(|s| s.success()));
    // A client changing its UDP port can still reach the original endpoint
    // using the same server-issued ID after the old relay exits.
    relay_packet(public, private, &backends[1], &packet);
    TcpStream::connect(old).unwrap_err();
    let mut added = TcpStream::connect(new).unwrap();
    added.set_read_timeout(Some(WAIT)).unwrap();
    echo(&mut added);
    for _ in 0..100 {
        assert_eq!(status(base), 202);
    }
    #[cfg(windows)]
    {
        // Only the supervisor owns the job. Closing it must terminate the
        // successor even after the initial worker has exited.
        drop(workers);
        wait_until(|| UdpSocket::bind(public).is_ok() && UdpSocket::bind(private).is_ok());
        let mut byte = [0];
        match added.read(&mut byte) {
            Ok(0) => {}
            Err(error)
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::ConnectionReset | std::io::ErrorKind::ConnectionAborted
                ) => {}
            result => panic!("worker connection survived job close: {result:?}"),
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn live_http3_connection_survives_replacement() -> Result<(), rama::error::BoxError> {
    use rama::{
        graceful::{Cause, Scope, WeakScope},
        http::{
            Body, Request,
            body::util::BodyExt as _,
            core::h3::{client, connection::Config},
            server::HttpServer,
            service::web::IntoEndpointService as _,
        },
        net::address::SocketAddress,
        proxy::haproxy::datagram,
        quic::{
            ClientConfig, Endpoint, EndpointConfig, ServerConfig, TransportConfig,
            proxy::backend::RoutedConnectionIdGenerator, tls::TlsOptions,
        },
        tls::{
            client::TlsClientConfig,
            server::{GeneratedServerAuthConfig, ServerAuthData, TlsServerConfig},
        },
        udp::UdpSocketConfig,
    };
    use std::sync::Arc;

    let scope = Scope::new();
    let ports = [udp(), udp()];
    let [public, private] = ports.each_ref().map(|s| s.local_addr().unwrap());
    let backend = udp();
    backend.set_nonblocking(true)?;
    let backend = tokio::net::UdpSocket::from_std(backend)?;
    let addr = backend.local_addr()?;
    let auth = ServerAuthData::new_generated(GeneratedServerAuthConfig::default())?;
    let trust = TlsClientConfig::new()
        .try_with_server_trust_anchors([auth.cert_chain.last().unwrap().clone()])?
        .with_alpn([b"h3".as_slice().into()].into_iter().collect());
    let tls = TlsServerConfig::new()
        .with_server_auth(auth)
        .with_alpn([b"h3".as_slice().into()].into_iter().collect());
    let mut transport = TransportConfig::default();
    Config::default().configure_transport(&mut transport)?;
    let transport = Arc::new(transport);
    let mut server = ServerConfig::try_from_rama_tls(&tls, TlsOptions::default())?;
    server.set_transport_config(transport.clone());
    let issuer = RoutedConnectionIdGenerator::from_key(&[5; 32]);
    let mut config = EndpointConfig::try_with_rand_key()?
        .with_cid_generator(Arc::new(move || Box::new(issuer.clone())));
    config.max_udp_payload_size(datagram::MAX_INNER_UDP_PAYLOAD as u16)?;
    let socket = UdpSocketConfig::new()
        .with_receive_gro(false)
        .wrap_tokio(backend)?;
    let endpoint = Endpoint::build(WeakScope::detached())
        .with_config(config)
        .with_server_config(server)
        .with_datagram_socket(datagram::ProxyDatagramSocket::new(
            socket,
            private.into(),
            public.into(),
            datagram::ReplyMode::Paired,
        ))?;
    let h3 = HttpServer::new_http3(scope.clone_weak()).service("alive".into_endpoint_service());
    scope.spawn_task(endpoint.serve(scope.clone_weak(), h3));

    let dir = rama::utils::fs::tempdir()?;
    let file = dir.path().join("relay.roto");
    fs::write(
        &file,
        format!(
            r#"
fn main() {{
    quic.listen("{public}", "{private}")
        .backend("{addr}", "TEST_BACKEND_KEY")
        .start();
}}
"#
        ),
    )?;
    let guard = socket_setup();
    drop(ports);
    let mut worker = Workers::new(
        command()
            .args(["serve", "--handoff", "-f"])
            .arg(&file)
            .env("TEST_BACKEND_KEY", "05".repeat(32))
            .spawn()?,
    );
    worker.wait_for_sockets(&[], &[public, private]);
    drop(guard);

    let mut config = ClientConfig::try_from_rama_tls(&trust, TlsOptions::default())?;
    config.set_transport_config(transport);
    let client = Endpoint::build(WeakScope::detached())
        .bind_client_address(SocketAddress::local_ipv4(0))
        .await?;
    // One handshake, one HTTP/3 sender, no reconnects or application retries.
    let conn =
        tokio::time::timeout(WAIT, client.connect_with(config, public, "localhost")?).await??;
    let (mut sender, driver) =
        client::handshake::<Body, _>(conn, Config::default(), WeakScope::detached())?;
    tokio::spawn(driver.run());
    tokio::time::timeout(WAIT, async {
        let mut signalled = false;
        let mut drained = false;
        let mut after = 0;
        while after < 16 {
            let response = sender
                .send_request(
                    Request::builder()
                        .uri("https://localhost/")
                        .body(Body::empty())?,
                )
                .await?;
            assert_eq!(response.status(), 200);
            assert_eq!(
                &response.into_body().collect().await?.to_bytes()[..],
                b"alive"
            );
            if drained {
                after += 1;
            } else if let Some(exit) = worker.0.try_wait()? {
                assert!(exit.success());
                drained = true;
            } else if !signalled {
                upgrade(worker.0.id())?;
                signalled = true;
            }
        }
        Ok::<_, rama::error::BoxError>(())
    })
    .await??;
    drop(sender);
    scope.cancel(Cause::Owner);
    Ok(())
}

#[test]
fn concurrent_proxy_traffic_survives_replacement_with_unhealthy_origin() {
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    let dir = rama::utils::fs::tempdir().unwrap();
    let reserved = [(); 3].map(|()| local());
    let [base, healthy, unhealthy] = reserved.each_ref().map(|l| l.local_addr().unwrap());
    let [base_socket, healthy_socket, unhealthy_socket] = reserved;
    let launch = |name: &str, src: String| {
        let path = dir.path().join(name);
        fs::write(&path, src).unwrap();
        Workers::new(
            command()
                .args(["serve", "--handoff", "--graceful", "10", "-f"])
                .arg(path)
                .spawn()
                .unwrap(),
        )
    };
    let guard = socket_setup();
    drop((healthy_socket, unhealthy_socket));
    let mut origins = launch(
        "origins.roto",
        format!(
            r#"
fn main() {{
    http.listen("{healthy}").serve(http.status(204));
    http.listen("{unhealthy}").serve(http.status(503));
}}
"#
        ),
    );
    origins.wait_for_sockets(&[healthy, unhealthy], &[]);
    drop(base_socket);
    let mut proxy = launch(
        "proxy.roto",
        format!(
            r#"
fn main() {{
    let origins = tcp.pool(["{healthy}", "{unhealthy}"])
        .balance_policy(net.least_connections())
        .http()
        .health_check_interval(time.seconds(15))
        .health_check_timeout(time.seconds(2))
        .healthy_after(3)
        .health_check("/ready")
        .unhealthy_after(2)
        .minimum_healthy(1)
        .reverse_proxy();

    http.listen("{base}").serve(origins);
}}
"#
        ),
    );
    proxy.wait_for_sockets(&[base], &[]);
    drop(guard);
    wait_until(|| status(base) == 204);
    let done = AtomicBool::new(false);
    let count = AtomicUsize::new(0);
    thread::scope(|scope| {
        for _ in 0..8 {
            scope.spawn(|| {
                let start = Instant::now();
                while !done.load(Ordering::Relaxed) && start.elapsed() < WAIT {
                    assert_eq!(status(base), 204);
                    count.fetch_add(1, Ordering::Relaxed);
                }
            });
        }
        wait_until(|| count.load(Ordering::Relaxed) >= 100);
        upgrade(proxy.0.id()).unwrap();
        wait_until(|| proxy.0.try_wait().unwrap().is_some_and(|s| s.success()));
        let retired = count.load(Ordering::Relaxed);
        wait_until(|| count.load(Ordering::Relaxed) >= retired + 100);
        done.store(true, Ordering::Relaxed);
    });
}

/// Leave the HTTP/2 and HTTP/3 responses blocked on stream credit. The
/// remaining bytes cannot be buffered at the client before either upgrade.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn terminating_http3_and_tcp_streams_span_two_upgrades() -> Result<(), rama::error::BoxError>
{
    terminating_streams("127.0.0.1:0".parse()?).await
}

#[cfg(windows)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ipv6_streams_span_two_upgrades() -> Result<(), rama::error::BoxError> {
    terminating_streams("[::1]:0".parse()?).await
}

async fn terminating_streams(bind: SocketAddr) -> Result<(), rama::error::BoxError> {
    use rama::{
        bytes::Bytes,
        extensions::ExtensionsRef as _,
        graceful::WeakScope,
        http::{
            Body, Request, Version,
            body::util::BodyExt as _,
            core::{
                h2,
                h3::{client, connection::Config},
            },
        },
        net::address::SocketAddress,
        quic::{
            ClientConfig, Endpoint, TransportConfig,
            tls::{BoringTlsProvider, TlsOptions},
        },
        tls::client::{NegotiatedTlsParameters, ServerVerifyMode, TlsClientConfig},
    };
    use std::sync::Arc;
    use tokio::time::timeout;

    let dir = rama::utils::fs::tempdir()?;
    let file = dir.path().join("terminal.roto");
    let log = dir.path().join("workers.log");
    let _diagnostics = WorkerLog(&log);
    let (ports, socket) = {
        let _guard = socket_setup();
        let listener = || std::net::TcpListener::bind(bind);
        (
            [listener()?, listener()?, listener()?],
            UdpSocket::bind(bind)?,
        )
    };
    let [base, tcp, http] = ports.each_ref().map(|s| s.local_addr().unwrap());
    let public = socket.local_addr()?;
    let configure = |code| {
        fs::write(
            &file,
            format!(
                r#"
fn main() {{
    http.listen("{base}").serve(http.status({code}));
    serve.echo().bind("{tcp}").mode("tcp").timeout_grace(time.seconds(90)).start();
    serve.http_test().bind("{http}").http_version("h1,h2").timeout_grace(time.seconds(90)).start();
    serve.http_test().bind("{public}").secure().http_version("h3").timeout_grace(time.seconds(90)).start();
}}
"#
            ),
        )
    };
    configure(200)?;
    let mut group = {
        let _guard = socket_setup();
        drop((ports, socket));
        let mut group = Workers::new(
            command()
                .args(["serve", "--handoff", "--graceful", "90", "-f"])
                .arg(&file)
                .env("RUST_LOG", "info")
                .stderr(fs::File::create(&log)?)
                .spawn()?,
        );
        group.wait_for_sockets(&[tcp, base, http], &[public]);
        group
    };
    assert_eq!(status(base), 200);
    let mut raw = TcpStream::connect(tcp)?;
    raw.set_read_timeout(Some(WAIT))?;
    echo(&mut raw);
    let mut h1 = TcpStream::connect(http)?;
    h1.set_read_timeout(Some(WAIT))?;
    h1.write_all(b"POST /octet-stream HTTP/1.1\r\nHost: localhost\r\nContent-Length: 8\r\nConnection: close\r\n\r\npart")?;

    const SIZE: usize = 2 * 1024 * 1024;
    let uri = format!("https://localhost/bytes?size={SIZE}");
    let io = rama::tcp::TcpStream::from_tokio_tcp_stream(
        tokio::net::TcpStream::connect(http).await?,
        Default::default(),
    );
    let (h2, driver) = h2::client::handshake(io).await?;
    let h2_driver = tokio::spawn(driver);
    let mut h2: h2::client::SendRequest<Bytes> = h2.ready().await?;
    let mut bodies = Vec::new();
    for _ in 0..4 {
        let req = Request::builder()
            .uri(uri.as_str())
            .version(Version::HTTP_2)
            .body(())?;
        let (response, _) = h2.send_request(req, true)?;
        bodies.push(response);
    }
    let mut streams = Vec::new();
    for response in bodies {
        let response = timeout(WAIT, response).await??;
        assert_eq!(response.status(), 200);
        streams.push(response.into_body());
    }

    let trust = TlsClientConfig::new()
        .with_server_verify(ServerVerifyMode::Disable)
        .with_alpn([b"h3".as_slice().into()].into_iter().collect());
    let mut config = ClientConfig::try_from_rama_tls_with_provider(
        &trust,
        TlsOptions::default(),
        &BoringTlsProvider::new(),
    )?;
    let mut transport = TransportConfig::default();
    Config::default().configure_transport(&mut transport)?;
    transport.set_stream_receive_window(32_768u32);
    config.set_transport_config(Arc::new(transport));
    let endpoint = Endpoint::build(WeakScope::detached())
        .bind_client_address(SocketAddress::from(bind))
        .await?;
    let mut pid = group.0.id();
    let mut responses = Vec::new();
    for generation in 0..=2 {
        // The first connection after COMMIT offers a previous worker's
        // ticket. The next one uses this generation's shared TLS context.
        let connect = || async {
            let start = Instant::now();
            let conn = timeout(
                WAIT,
                endpoint.connect_with(config.clone(), public, "localhost")?,
            )
            .await??;
            let resumed = conn
                .extensions()
                .get_ref::<NegotiatedTlsParameters>()
                .unwrap()
                .resumed;
            eprintln!(
                "generation {generation} QUIC handshake {:?} resumed={resumed:?}",
                start.elapsed()
            );
            Ok::<_, rama::error::BoxError>((conn, resumed))
        };
        let (conn, resumed) = connect().await?;
        assert_eq!(resumed, Some(false));
        let (mut sender, driver) =
            client::handshake::<Body, _>(conn, Config::default(), WeakScope::detached())?;
        tokio::spawn(driver.run());
        let response = timeout(
            WAIT,
            sender.send_request(Request::builder().uri(uri.as_str()).body(Body::empty())?),
        )
        .await??;
        assert_eq!(response.status(), 200);
        responses.push((sender, response.into_body()));
        let (warm, resumed) = connect().await?;
        assert_eq!(resumed, Some(true));
        // Await application data to replenish the session cache before the next upgrade.
        let (mut probe, driver) =
            client::handshake::<Body, _>(warm, Config::default(), WeakScope::detached())?;
        tokio::spawn(driver.run());
        let reply = timeout(
            WAIT,
            probe.send_request(
                Request::builder()
                    .uri("https://localhost/bytes?size=1")
                    .body(Body::empty())?,
            ),
        )
        .await??;
        assert_eq!(
            timeout(WAIT, reply.into_body().collect())
                .await??
                .to_bytes()
                .as_ref(),
            &[0]
        );
        if generation == 2 {
            break;
        }

        if generation == 0 {
            // A valid candidate that drops the terminating socket would
            // strand this connection. The old reader must remain active.
            fs::write(
                &file,
                format!(r#"fn main() {{ http.listen("{base}").serve(http.status(203)); }}"#),
            )?;
            upgrade(pid)?;
            wait_until(|| {
                assert_eq!(status(base), 200);
                fs::read_to_string(&log)
                    .unwrap()
                    .contains("successor failed")
            });
            assert!(fs::read_to_string(&log)?.contains("retain terminating QUIC listeners"));
        }
        configure(201 + generation)?;
        upgrade(pid)?;
        wait_until(|| {
            let text = fs::read_to_string(&log).unwrap();
            assert_eq!(text.matches("successor failed").count(), 1, "{text}");
            if let Some(line) = text
                .lines()
                .filter(|l| l.contains("successor ready, draining"))
                .nth(usize::from(generation))
            {
                pid = line
                    .split_once("pid=")
                    .unwrap()
                    .1
                    .split_whitespace()
                    .next()
                    .unwrap()
                    .parse()
                    .unwrap();
                return status(base) == 201 + generation;
            }
            false
        });
        echo(&mut raw);
        assert!(group.0.try_wait()?.is_none());
    }
    // A changed source port must not change the selected generation.
    let rebound = UdpSocket::bind(bind)?;
    rebound.set_nonblocking(true)?;
    endpoint.rebind_std_socket(rebound)?;
    for (_sender, body) in responses {
        let bytes = timeout(WAIT, body.collect()).await??.to_bytes();
        assert_eq!(bytes.len(), SIZE);
        assert!(bytes.iter().all(|&b| b == 0));
    }
    let err = timeout(WAIT, async {
        loop {
            match h2.clone().ready().await {
                Err(error) => break error,
                Ok(_) => tokio::time::sleep(Duration::from_millis(10)).await,
            }
        }
    })
    .await?;
    assert!(err.is_go_away());
    assert_eq!(err.reason(), Some(h2::Reason::NO_ERROR));
    // Streams share connection credit. Read them concurrently so a
    // blocked sibling cannot starve the one we are waiting for.
    timeout(
        WAIT,
        rama::futures::future::join_all(streams.into_iter().map(|mut body| async move {
            let mut size = 0;
            while let Some(bytes) = body.data().await {
                let bytes = bytes.unwrap();
                body.flow_control().release_capacity(bytes.len()).unwrap();
                assert!(bytes.iter().all(|&b| b == 0));
                size += bytes.len();
            }
            assert_eq!(size, SIZE);
        })),
    )
    .await?;
    // The server can close after its last END_STREAM while the client
    // flushes final WINDOW_UPDATEs. Only allow that race after NO_ERROR
    // and after validating every byte and EOF on every stream.
    if let Err(error) = timeout(WAIT, h2_driver).await?? {
        use std::io::ErrorKind;
        let kind = error.get_io().map(std::io::Error::kind);
        assert!(
            matches!(
                kind,
                Some(ErrorKind::BrokenPipe | ErrorKind::ConnectionReset)
            ) || (cfg!(windows) && kind == Some(ErrorKind::ConnectionAborted)),
            "HTTP/2 driver failed: {error}"
        );
    }
    h1.write_all(b"done")?;
    let mut reply = Vec::new();
    h1.read_to_end(&mut reply)?;
    assert!(reply.starts_with(b"HTTP/1.1 200") && reply.ends_with(b"partdone"));
    echo(&mut raw);
    drop(raw);
    wait_until(|| group.0.try_wait().unwrap().is_some_and(|s| s.success()));
    endpoint.shutdown().await;
    Ok(())
}
