use super::*;
use std::panic::{AssertUnwindSafe, catch_unwind};

fn fixture(mode: &str) -> RamaService {
    RamaService::spawn(&mut fixture_command(mode), "127.0.0.1:0".parse().unwrap())
}

fn fixture_command(mode: &str) -> Command {
    let mut command = Command::new(std::env::current_exe().unwrap());
    command
        .args([
            "--exact",
            "utils::startup_tests::child",
            "--ignored",
            "--nocapture",
        ])
        .env("RAMA_TEST_SERVICE_STARTUP", mode)
        .stdin(Stdio::piped())
        .stdout(Stdio::null());
    command
}

#[test]
fn delayed_startup_drains_output_and_keeps_a_bounded_diagnostic_tail() {
    let mut service = fixture("flood");
    service.wait_for_endpoint(TransportProtocol::Tcp);
    assert_ne!(service.port(), 0);
    assert!(service.diagnostics().contains("output drained before bind"));
    assert!(service.diagnostics.lock().len() <= 64 * 1024);
}

#[test]
fn transient_udp_initialization_socket_is_not_service_readiness() {
    let mut service = fixture("transient_udp");
    service.wait_for_diagnostic("initialization socket bound");
    let transient = listening_sockets(service.process.id())
        .unwrap()
        .into_iter()
        .find(|socket| socket.protocol == TransportProtocol::Udp)
        .expect("initialization socket")
        .local_addr;

    let mut input = service.process.stdin.take().unwrap();
    let (ready_tx, ready_rx) = std::sync::mpsc::sync_channel(1);
    let waiter = thread::spawn(move || {
        service.wait_for_udp_service("udp fixture ready");
        ready_tx.send(service).unwrap();
    });
    assert!(matches!(
        ready_rx.recv_timeout(Duration::from_millis(100)),
        Err(std::sync::mpsc::RecvTimeoutError::Timeout)
    ));
    input.write_all(&[1]).unwrap();
    let service = ready_rx.recv_timeout(Duration::from_secs(5)).unwrap();
    waiter.join().unwrap();
    assert_ne!(service.address(), transient);
    assert!(
        listening_sockets(service.process.id())
            .unwrap()
            .iter()
            .any(|socket| {
                socket.protocol == TransportProtocol::Udp && socket.local_addr == service.address()
            })
    );
}

#[test]
fn udp_readiness_still_requires_a_socket_and_a_live_child() {
    for mode in ["exit", "never", "udp_announcement_only"] {
        let mut service = fixture(mode);
        if mode == "udp_announcement_only" {
            service.wait_for_diagnostic("udp fixture ready");
        }
        service.startup_deadline = Instant::now() + Duration::from_millis(500);
        let failure = catch_unwind(AssertUnwindSafe(|| {
            service.wait_for_udp_service("udp fixture ready");
        }));
        let _failure = failure.expect_err("a ready message alone is not service readiness");
    }
}

#[cfg(unix)]
#[test]
fn inherited_parent_listener_is_not_child_readiness() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let inherited_addr = listener.local_addr().unwrap();
    let mut command = fixture_command("inherited");
    command.stdin(Stdio::from(std::os::fd::OwnedFd::from(
        listener.try_clone().unwrap(),
    )));

    let mut service = RamaService::spawn(&mut command, "127.0.0.1:0".parse().unwrap());
    service.wait_for_endpoint(TransportProtocol::Tcp);
    assert_ne!(service.address(), inherited_addr);
}

#[test]
fn transient_inspection_errors_require_a_later_owned_listener() {
    for kind in [io::ErrorKind::PermissionDenied, io::ErrorKind::NotFound] {
        let mut service = fixture("flood");
        service.wait_for_diagnostic("output drained before bind");
        let mut attempts = 0;
        let endpoint = service.find_endpoint_with(TransportProtocol::Tcp, None, 0, |pid| {
            attempts += 1;
            if attempts == 1 {
                Err(io::Error::from(kind))
            } else {
                listening_sockets(pid)
            }
        });
        assert!(attempts > 1);
        assert_ne!(endpoint.port(), 0);
        assert!(service.process_is_running());
    }
}

#[test]
fn persistent_inspection_errors_fail_within_the_startup_budget() {
    for kind in [io::ErrorKind::PermissionDenied, io::ErrorKind::NotFound] {
        let mut service = fixture("never");
        let started = Instant::now();
        service.startup_deadline = started + Duration::from_millis(100);
        let mut attempts = 0;
        let failure = catch_unwind(AssertUnwindSafe(|| {
            service.find_endpoint_with(TransportProtocol::Tcp, None, 0, |_pid| {
                attempts += 1;
                Err(io::Error::new(kind, "persistent inspection failure"))
            })
        }))
        .expect_err("inspection failure must not establish readiness");
        let message = failure.downcast_ref::<String>().unwrap();
        assert!(message.contains("persistent inspection failure"));
        assert!(attempts > 1);
        assert!(started.elapsed() < Duration::from_secs(2));
        assert!(service.process_is_running());
    }
}

#[test]
fn inspection_error_during_exit_still_reports_and_reaps_the_child() {
    let mut service = fixture("wait_exit");
    service.wait_for_diagnostic("waiting to exit");
    let mut input = service.process.stdin.take();
    let failure = catch_unwind(AssertUnwindSafe(|| {
        service.find_endpoint_with(TransportProtocol::Tcp, None, 0, |_pid| {
            // Release the child only after the first liveness check, then
            // reproduce the inspection error observed during Linux teardown.
            drop(input.take());
            Err(io::Error::from(io::ErrorKind::PermissionDenied))
        })
    }))
    .expect_err("an exiting child must fail startup");
    let message = failure.downcast_ref::<String>().unwrap();
    assert!(message.contains("exited during startup"));
    assert!(message.contains("deliberate startup failure"));
    assert!(service.process.try_wait().unwrap().is_some());
}

#[test]
fn early_exit_and_absent_listener_fail_within_the_startup_budget() {
    for mode in ["exit", "never"] {
        let started = Instant::now();
        let mut service = fixture(mode);
        service.startup_deadline = started
            + if mode == "exit" {
                Duration::from_secs(2)
            } else {
                Duration::from_millis(500)
            };
        let failure = catch_unwind(AssertUnwindSafe(|| {
            service.wait_for_endpoint(TransportProtocol::Tcp)
        }));
        let _failure = failure.expect_err("startup must fail discovery");
        if mode == "exit" {
            assert!(service.diagnostics().contains("deliberate startup failure"));
            assert!(service.process.try_wait().unwrap().is_some());
        }
        // Drop must kill and reap an alive child, and also tolerate the child
        // already reaped by check_running. Neither path may panic.
        drop(service);
        assert!(started.elapsed() < Duration::from_secs(5));
    }
}

#[test]
fn multiple_tcp_listeners_require_an_explicit_role() {
    let mut service = fixture("multiple");

    // The marker only synchronizes this fixture's two binds. Addresses still
    // come from the child's native socket snapshot, never from its output.
    while !service.diagnostics().contains("both listeners bound") {
        service.check_running();
        assert!(Instant::now() < service.startup_deadline);
        thread::sleep(Duration::from_millis(10));
    }

    let failure = catch_unwind(AssertUnwindSafe(|| {
        service.wait_for_endpoint(TransportProtocol::Tcp)
    }))
    .expect_err("two listeners must not be selected arbitrarily");
    assert!(
        failure
            .downcast_ref::<String>()
            .unwrap()
            .contains("ambiguous")
    );

    let sockets = listening_sockets(service.process.id()).unwrap();
    assert_eq!(sockets.len(), 2);
    service.wait_for_endpoint_except(TransportProtocol::Tcp, Some(sockets[0].local_addr));
    assert_eq!(service.address(), sockets[1].local_addr);
}

#[test]
#[ignore = "subprocess fixture for startup_tests"]
fn child() {
    let Ok(mode) = std::env::var("RAMA_TEST_SERVICE_STARTUP") else {
        return;
    };
    if mode == "wait_exit" {
        eprintln!("waiting to exit");
        let _eof = io::stdin().read(&mut [0]).unwrap();
    }
    if mode == "exit" || mode == "wait_exit" {
        eprintln!("deliberate startup failure");
        return;
    }
    if mode == "transient_udp" {
        // Make Mio's Windows initialization bind observable on every platform.
        let transient = UdpSocket::bind("127.0.0.1:0").unwrap();
        eprintln!("initialization socket bound");
        // The parent checks discovery while this is the child's only socket.
        io::stdin().read_exact(&mut [0]).unwrap();
        // Keep the old socket bound until the real one has a different port.
        let _listener = UdpSocket::bind("127.0.0.1:0").unwrap();
        drop(transient);
        eprintln!("udp fixture ready");
        let _eof = io::stdin().read(&mut [0]).unwrap();
        return;
    }
    if mode == "udp_announcement_only" {
        eprintln!("udp fixture ready");
    }
    let mut listeners = Vec::new();
    if mode == "flood" {
        io::stderr().write_all(&vec![b'x'; 256 * 1024]).unwrap();
        eprintln!("output drained before bind");
        thread::sleep(Duration::from_millis(100));
        listeners.push(std::net::TcpListener::bind("127.0.0.1:0").unwrap());
    } else if mode == "multiple" {
        listeners.push(std::net::TcpListener::bind("127.0.0.1:0").unwrap());
        listeners.push(std::net::TcpListener::bind("127.0.0.1:0").unwrap());
        eprintln!("both listeners bound");
    } else if mode == "inherited" {
        thread::sleep(Duration::from_millis(100));
        listeners.push(std::net::TcpListener::bind("127.0.0.1:0").unwrap());
        // Stdin is the inherited listener, so keep both sockets alive until
        // the parent kills and reaps this fixture through its owning guard.
        loop {
            thread::park();
        }
    }

    let _eof = io::stdin().read(&mut [0]).unwrap();
}

#[cfg(unix)]
#[test]
#[ignore = "spawns rama processes"]
fn idle_ech_reload_does_not_hold_graceful_shutdown() {
    let directory = rama::utils::fs::TempDir::new_sync().unwrap();
    let keys = directory.path().join("ech-keys.json");
    // Fixed test keys, shared with the TLS backend fixtures; never production keys.
    std::fs::write(&keys, include_bytes!("../../fixtures/ech-keys.json")).unwrap();
    let mut command = rama_command();
    command
        .args([
            "serve",
            "--graceful",
            "30",
            "echo",
            "--mode",
            "tls",
            "--bind",
            "127.0.0.1:0",
        ])
        .env("RAMA_TLS_ECH_KEYS_FILE", keys)
        .env(
            "RAMA_TLS_CRT",
            base64::engine::general_purpose::STANDARD.encode(include_bytes!("example_tls.crt")),
        )
        .env(
            "RAMA_TLS_KEY",
            base64::engine::general_purpose::STANDARD.encode(include_bytes!("example_tls.key")),
        )
        .env("RUST_LOG", "info");
    let mut service = RamaService::spawn(&mut command, "127.0.0.1:0".parse().unwrap());
    service.wait_for_endpoint(TransportProtocol::Tcp);
    assert!(
        Command::new("kill")
            .args(["-HUP", &service.process.id().to_string()])
            .status()
            .unwrap()
            .success()
    );
    // This also proves the cancellable reload task has polled the shutdown
    // signal, rather than racing SIGTERM against signal-handler registration.
    service.wait_for_diagnostic("reloaded ECH server keys");
    assert!(
        Command::new("kill")
            .args(["-TERM", &service.process.id().to_string()])
            .status()
            .unwrap()
            .success()
    );
    let deadline = Instant::now() + Duration::from_secs(5);
    let status = loop {
        if let Some(status) = service.process.try_wait().unwrap() {
            break status;
        }
        assert!(
            Instant::now() < deadline,
            "idle ECH reload held shutdown open: {}",
            service.diagnostics()
        );
        thread::sleep(Duration::from_millis(10));
    };
    let _drained = service.stderr_drained.recv_timeout(Duration::from_secs(1));
    assert!(status.success(), "{status}: {}", service.diagnostics());
    assert!(
        service.diagnostics().contains("graceful shutdown complete"),
        "{}",
        service.diagnostics()
    );
}
