use super::*;
use rama_core::graceful::Scope;
use std::net::TcpStream as StdStream;
#[cfg(target_vendor = "apple")]
use std::os::fd::AsRawFd as _;
#[cfg(windows)]
use std::{env, mem, task::Poll, thread};
#[cfg(windows)]
use tokio::{net::TcpStream, time::timeout};

const WAIT: Duration = Duration::from_secs(3);

// From fork until exec the child temporarily holds all our listeners.
// Wait for that window to close before testing an immediate rebind.
#[cfg(target_vendor = "apple")]
static FORK: Mutex<()> = Mutex::new(());

#[cfg(target_vendor = "apple")]
#[test]
fn successor_excludes_inheritable_sockets_and_reports_exec_failure() -> io::Result<()> {
    let _guard = FORK.lock();
    let (socket, _peer) = Control::pair()?;
    let fd = socket.as_raw_fd();
    assert!(fd > 2);

    for isolated in [false, true] {
        let mut child = Command::new("/bin/sh");
        child.args(["-c", r#"test -e "/dev/fd/$1""#, "probe", &fd.to_string()]);

        let make_inheritable = move || {
            // SAFETY: the socket lives through spawn. F_SETFD takes an
            // int flag. Only the child's descriptor table is modified.
            if unsafe { libc::fcntl(fd, libc::F_SETFD, 0) } == -1 {
                return Err(io::Error::last_os_error());
            }

            Ok(())
        };

        // SAFETY: the closure captures an integer by value and calls
        // only async-signal-safe fcntl and errno access before exec.
        unsafe { child.pre_exec(make_inheritable) };

        if isolated {
            isolate_successor(&mut child)?;
        }

        assert_eq!(child.status()?.success(), !isolated);
    }

    let mut missing = Command::new("/dev/null/no-such-program");
    isolate_successor(&mut missing)?;
    assert_eq!(
        missing.spawn().unwrap_err().raw_os_error(),
        Some(libc::ENOTDIR)
    );
    Ok(())
}

#[derive(Default)]
struct AppState {
    quiesced: bool,
    committed: bool,
    disconnect: Option<Control>,
    cancel: Option<WeakScope>,
    incomplete: bool,
}

impl Handoff for AppState {
    fn send(&self, mut control: &Control) -> io::Result<()> {
        control.write_all(b"test")
    }

    fn receive(mut control: &Control) -> io::Result<Self> {
        let mut buf = [0; 4];
        control.read_exact(&mut buf)?;
        assert_eq!(&buf, b"test");
        Ok(Self::default())
    }

    fn check_ready(&self) -> io::Result<()> {
        if self.incomplete {
            return Err(invalid());
        }
        Ok(())
    }

    fn activate(&mut self) {
        self.committed = true;
    }

    fn quiesce(&mut self) {
        self.quiesced = true;
        drop(self.disconnect.take());
        if let Some(scope) = self.cancel.take() {
            scope.cancel(Cause::Owner);
        }
    }

    fn commit(&mut self) {
        assert!(self.quiesced && !self.committed);
        self.committed = true;
    }

    fn rollback(&mut self) {
        assert!(self.quiesced);
        self.quiesced = false;
    }
}

#[tokio::test]
async fn extended_transfer_requires_explicit_support_and_quiesces_only_after_ready() {
    let old = Scope::new();
    let new = Scope::new();
    let listener = TcpListener::bind_address("127.0.0.1:0", old.clone_weak())
        .await
        .unwrap();
    let mut inventory = Inventory::capture(&[&listener], old.clone_weak()).unwrap();
    for (supported, complete) in [(false, false), (true, false), (true, true)] {
        let (a, b) = Control::pair().unwrap();
        let offer = tokio::task::spawn_blocking(move || {
            let mut app = AppState::default();
            let result = inventory.offer_with(a, WAIT, &mut app);
            (inventory, result, app)
        });
        if supported {
            let (mut pending, sockets) =
                Pending::receive_with::<AppState>(b, WAIT, &new.clone_weak()).unwrap();
            assert!(pending.is_successor());
            assert_eq!(sockets.tcp.len(), 1);
            pending.state_mut().incomplete = !complete;
            if complete {
                assert!(pending.ready().unwrap().committed);
            } else {
                assert!(pending.ready().is_err());
            }
        } else {
            assert!(Pending::receive(b, WAIT, &new.clone_weak()).is_err());
        }
        let (retained, result, app) = offer.await.unwrap();
        inventory = retained;
        assert_eq!(result.is_ok(), complete);
        assert_eq!(old.is_cancelled(), complete);
        assert_eq!(app.quiesced, complete);
        assert_eq!(app.committed, complete);
    }
    new.cancel(Cause::Owner);
    new.join().await.unwrap();
    old.join().await.unwrap();
}

#[tokio::test]
async fn peer_lost_after_ready_keeps_the_inventory() {
    let old = Scope::new();
    let listener = TcpListener::bind_address("127.0.0.1:0", old.clone_weak())
        .await
        .unwrap();
    let inventory = Inventory::capture(&[&listener], old.clone_weak()).unwrap();
    let (sender, mut peer) = Control::pair().unwrap();
    tokio::task::spawn_blocking(move || {
        // Close after READY and before the COMMIT write, with no timing race.
        peer.write_all(&[Message::Ready as u8]).unwrap();
        let mut app = AppState {
            disconnect: Some(peer),
            ..AppState::default()
        };
        let result = inventory.transfer(sender, WAIT, Some(&mut app));
        assert!(result.is_err());
        assert!(app.disconnect.is_none());
        assert!(!app.quiesced);
        assert!(!app.committed);
        assert_eq!(inventory.listeners.lock().len(), 1);
    })
    .await
    .unwrap();
    assert!(!old.is_cancelled());
    old.cancel(Cause::Owner);
    old.join().await.unwrap();
}

#[cfg(windows)]
#[tokio::test]
async fn retired_accept_and_relay_cannot_consume_queued_traffic() {
    let old = Scope::new();
    let new = Scope::new();
    let listener = TcpListener::bind_address("127.0.0.1:0", old.clone_weak())
        .await
        .unwrap();
    let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mut inventory = Inventory::capture(&[&listener], old.clone_weak()).unwrap();
    inventory.track_datagram(&udp).unwrap();
    let readers = inventory.readers();
    let (parent, child) = Control::pair().unwrap();
    let offer = tokio::task::spawn_blocking(move || inventory.offer(parent, WAIT));
    let (pending, sockets) = Pending::receive(child, WAIT, &new.clone_weak()).unwrap();
    pending.ready().unwrap();
    offer.await.unwrap().unwrap();

    // Deliberately poll the cancelled generation first, before the new
    // worker has a chance to take either item from the kernel queues.
    let client = TcpStream::connect(listener.local_addr().unwrap())
        .await
        .unwrap();
    let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    peer.send_to(b"new", udp.local_addr().unwrap())
        .await
        .unwrap();
    let mut buf = [0; 3];
    let brief = Duration::from_millis(20);
    timeout(brief, listener.accept()).await.unwrap_err();
    timeout(brief, readers.run(udp.recv_from(&mut buf)))
        .await
        .unwrap_err();
    let (_, remote) = timeout(WAIT, sockets.tcp[0].accept())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(remote.into_std(), client.local_addr().unwrap());
    let len = timeout(WAIT, sockets.udp[0].recv(&mut buf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&buf[..len], b"new");
    new.cancel(Cause::Owner);
    new.join().await.unwrap();
    old.join().await.unwrap();
}

#[cfg(windows)]
#[tokio::test]
async fn busy_reader_times_out_without_retiring_the_inventory() {
    let old = Scope::new();
    let listener = TcpListener::bind_address("127.0.0.1:0", old.clone_weak())
        .await
        .unwrap();
    let mut inventory = Inventory::capture(&[&listener], old.clone_weak()).unwrap();
    let (sender, mut peer) = Control::pair().unwrap();
    tokio::task::spawn_blocking(move || {
        peer.write_all(&[Message::Ready as u8]).unwrap();
        let readers = inventory.readers();
        let mut app = AppState::default();
        let result = readers.poll(|| {
            Poll::Ready(inventory.offer_with(sender, Duration::from_millis(100), &mut app))
        });
        assert!(matches!(result, Poll::Ready(Err(err)) if err.kind() == io::ErrorKind::TimedOut));
        assert!(readers.poll(|| Poll::Ready(())).is_ready());
        assert!(!app.quiesced && !app.committed);
        assert!(!inventory.is_empty());
    })
    .await
    .unwrap();
    assert!(!old.is_cancelled());
    old.cancel(Cause::Owner);
    old.join().await.unwrap();
}

#[tokio::test]
async fn cancellation_during_quiesce_rolls_back_once() {
    let old = Scope::new();
    let listener = TcpListener::bind_address("127.0.0.1:0", old.clone_weak())
        .await
        .unwrap();
    let mut inventory = Inventory::capture(&[&listener], old.clone_weak()).unwrap();
    let (sender, mut peer) = Control::pair().unwrap();
    let scope = old.clone_weak();
    tokio::task::spawn_blocking(move || {
        peer.write_all(&[Message::Ready as u8]).unwrap();
        let mut app = AppState {
            cancel: Some(scope),
            ..AppState::default()
        };
        let err = inventory.offer_with(sender, WAIT, &mut app).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::Interrupted);
        assert!(app.cancel.is_none());
        assert!(!app.quiesced);
        assert!(!app.committed);
    })
    .await
    .unwrap();
    assert!(old.is_cancelled());
    old.join().await.unwrap();
}

#[tokio::test]
async fn unresponsive_child_is_reaped_without_releasing_inventory() {
    let old = Scope::new();
    let listener = TcpListener::bind_address("127.0.0.1:0", old.clone_weak())
        .await
        .unwrap();
    let mut inventory = Inventory::capture(&[&listener], old.clone_weak()).unwrap();
    let started = Instant::now();
    let result = tokio::task::spawn_blocking(move || {
        #[cfg(unix)]
        let mut child = Command::new("sleep");
        #[cfg(unix)]
        child.arg("30");
        #[cfg(windows)]
        let mut child = Command::new(env::current_exe().unwrap());
        #[cfg(windows)]
        child
            .args(["--exact", "server::handoff::tests::sleeping_child"])
            .env("RAMA_TEST_STALL", "1");
        let result = inventory.replace(&mut child, Duration::from_millis(100));
        assert_eq!(inventory.listeners.lock().len(), 1);
        result
    })
    .await
    .unwrap();
    assert_eq!(result.unwrap_err().kind(), io::ErrorKind::TimedOut);
    assert!(started.elapsed() < WAIT);
    assert!(!old.is_cancelled());
    old.cancel(Cause::Owner);
    old.join().await.unwrap();
}

#[tokio::test]
async fn stalled_successor_observes_deadline_and_cancellation() {
    for cancel in [true, false] {
        let old = Scope::new();
        let listener = TcpListener::bind_address("127.0.0.1:0", old.clone_weak())
            .await
            .unwrap();
        let mut inventory = Inventory::capture(&[&listener], old.clone_weak()).unwrap();
        let (local, remote) = Control::pair().unwrap();
        let timeout = if cancel {
            Duration::from_secs(30)
        } else {
            Duration::from_millis(50)
        };
        let task = tokio::task::spawn_blocking(move || inventory.offer(local, timeout));
        let new = Scope::new();
        let next = new.clone_weak();
        let pending = tokio::task::spawn_blocking(move || {
            Pending::receive(remote, Duration::from_secs(3), &next)
        })
        .await
        .unwrap()
        .unwrap();
        if cancel {
            old.cancel(Cause::Owner);
        }
        let err = tokio::time::timeout(Duration::from_secs(3), task)
            .await
            .unwrap()
            .unwrap()
            .unwrap_err();
        assert_eq!(
            err.kind(),
            if cancel {
                io::ErrorKind::Interrupted
            } else {
                io::ErrorKind::TimedOut
            }
        );
        assert_eq!(old.is_cancelled(), cancel);
        drop(pending);
        old.cancel(Cause::Owner);
        new.cancel(Cause::Owner);
        old.join().await.unwrap();
        new.join().await.unwrap();
    }
}

#[tokio::test]
async fn rejects_invalid_version_blocking_and_connected_sockets() {
    let scope = Scope::new();
    let listener = StdListener::bind("127.0.0.1:0").unwrap();
    let client = StdStream::connect(listener.local_addr().unwrap()).unwrap();
    client.set_nonblocking(true).unwrap();
    #[cfg(unix)]
    let invalid = [listener.as_fd(), client.as_fd()];
    #[cfg(windows)]
    let invalid = [client.as_socket()];
    for socket in invalid {
        let (mut a, b) = Control::pair().unwrap();
        send_sockets(&a, InventoryVersion::V1 as u8, &[socket]).unwrap();
        a.write_all(&[Message::Sockets as u8]).unwrap();
        assert!(
            matches!(Pending::receive(b, WAIT, &scope.clone_weak()), Err(e) if e.kind() == io::ErrorKind::InvalidData)
        );
    }
    listener.set_nonblocking(true).unwrap();
    let (a, b) = Control::pair().unwrap();
    send_sockets(&a, u8::MAX, &[&listener]).unwrap();
    let (mut foreign, read) = Control::pair().unwrap();
    send_sockets(&foreign, InventoryVersion::V1 as u8, &[listener]).unwrap();
    foreign.write_all(&[u8::MAX]).unwrap();
    assert!(
        matches!(Pending::receive(read, WAIT, &scope.clone_weak()), Err(e) if e.kind() == io::ErrorKind::InvalidData)
    );
    assert!(
        matches!(Pending::receive(b, WAIT, &scope.clone_weak()), Err(e) if e.kind() == io::ErrorKind::InvalidData)
    );
    scope.cancel(Cause::Owner);
    scope.join().await.unwrap();
}

#[tokio::test]
async fn cancellation_releases_copies() {
    let scope = Scope::new();
    let listener = TcpListener::bind_address("127.0.0.1:0", scope.clone_weak())
        .await
        .unwrap();
    let addr = listener.local_addr().unwrap();
    let inventory = Inventory::capture(&[&listener], scope.clone_weak()).unwrap();
    drop(listener);
    scope.cancel(Cause::Owner);
    scope.join().await.unwrap();

    assert!(inventory.listeners.lock().is_empty());
    #[cfg(target_vendor = "apple")]
    let _guard = FORK.lock();
    StdListener::bind(addr).unwrap();
}

#[tokio::test]
async fn invalid_inventory_aborts_before_cancel() {
    let old = Scope::new();
    let new = Scope::new();
    let listener = TcpListener::bind_address("127.0.0.1:0", old.clone_weak())
        .await
        .unwrap();
    let mut inventory = Inventory::capture(&[&listener], old.clone_weak()).unwrap();
    let (a, b) = Control::pair().unwrap();
    let send = tokio::task::spawn_blocking(move || inventory.offer(a, WAIT));
    let bad = "127.0.0.1:0".parse().unwrap();
    let (pending, mut incoming) = Pending::receive(b, WAIT, &new.clone_weak()).unwrap();
    assert!(incoming.take_tcp(bad).is_none());
    assert!(incoming.take_tcp(listener.local_addr().unwrap()).is_some());
    assert!(incoming.take_tcp(listener.local_addr().unwrap()).is_none());
    drop(pending);
    send.await.unwrap().unwrap_err();
    assert!(!old.is_cancelled());
    old.cancel(Cause::Owner);
    old.join().await.unwrap();
}

#[tokio::test]
async fn stalled_successor_cannot_commit_late() {
    let old = Scope::new();
    let new = Scope::new();
    let listener = TcpListener::bind_address("127.0.0.1:0", old.clone_weak())
        .await
        .unwrap();
    let mut inventory = Inventory::capture(&[&listener], old.clone_weak()).unwrap();
    let (a, b) = Control::pair().unwrap();
    let send = tokio::task::spawn_blocking(move || inventory.offer(a, Duration::from_millis(100)));
    let (pending, staged) = Pending::receive(b, WAIT, &new.clone_weak()).unwrap();
    send.await.unwrap().unwrap_err();
    pending.ready().unwrap_err();
    drop(staged);
    assert!(!old.is_cancelled());
    old.cancel(Cause::Owner);
    old.join().await.unwrap();
}

#[cfg(windows)]
#[test]
fn sleeping_child() {
    if env::var_os("RAMA_TEST_STALL").is_some() {
        thread::sleep(Duration::from_secs(30));
    }
}

#[cfg(windows)]
#[tokio::test]
async fn parent_exit_before_commit_releases_the_staged_bind() {
    const ROLE: &str = "RAMA_HANDOFF_PROCESS_ROLE";
    const PORT: &str = "RAMA_HANDOFF_REPORT_PORT";
    let command = |role: &str| {
        let mut cmd = Command::new(env::current_exe().unwrap());
        // The intermediate test parent must use the same isolation as
        // Control::spawn, including during concurrent socket duplication.
        cmd.env(ROLE, role).args([
            "--exact",
            "server::handoff::tests::parent_exit_before_commit_releases_the_staged_bind",
        ]);
        cmd
    };
    match env::var(ROLE).as_deref() {
        Ok("child") => {
            let scope = Scope::new();
            let (pending, sockets) =
                Pending::receive(Pending::control().unwrap(), WAIT, &scope.clone_weak()).unwrap();
            let addr = sockets.udp[0].local_addr().unwrap();
            pending.ready().unwrap_err();
            drop(sockets);
            let port: u16 = env::var(PORT).unwrap().parse().unwrap();
            StdUdpSocket::bind("127.0.0.1:0")
                .unwrap()
                .send_to(&addr.port().to_be_bytes(), ("127.0.0.1", port))
                .unwrap();
        }
        Ok("parent") => {
            let (_child, mut control) =
                Control::spawn(&mut command("child"), WAIT, || false).unwrap();
            let udp = StdUdpSocket::bind("127.0.0.1:0").unwrap();
            udp.set_nonblocking(true).unwrap();
            send_sockets(&control, InventoryVersion::V1 as u8, &[udp]).unwrap();
            control.write_all(&[Message::Sockets as u8]).unwrap();
            let mut ready = [0];
            control.read_exact(&mut ready).unwrap();
            assert_eq!(ready, [Message::Ready as u8]);
            // Only process exit closes the parent end. No COMMIT is sent.
            #[expect(clippy::mem_forget, reason = "exercise OS cleanup on parent death")]
            mem::forget(control);
        }
        _ => {
            let report = StdUdpSocket::bind("127.0.0.1:0").unwrap();
            report.set_read_timeout(Some(WAIT)).unwrap();
            let status = command("parent")
                .env(PORT, report.local_addr().unwrap().port().to_string())
                .spawn()
                .unwrap()
                .wait()
                .unwrap();
            assert!(status.success());
            let mut port = [0; 2];
            assert_eq!(report.recv(&mut port).unwrap(), 2);
            StdUdpSocket::bind(("127.0.0.1", u16::from_be_bytes(port))).unwrap();
        }
    }
}

#[cfg(windows)]
#[tokio::test]
async fn failed_tracking_never_retires_an_untransferred_listener() {
    let old = Scope::new();
    let new = Scope::new();
    let independent = Scope::new();
    let mut inventory = Inventory::new(old.clone_weak()).unwrap();
    let mut kept = Vec::new();
    for _ in 0..MAX {
        let listener = TcpListener::bind_address("127.0.0.1:0", old.clone_weak())
            .await
            .unwrap();
        inventory.track(&listener).unwrap();
        kept.push(listener);
    }
    let rejected = TcpListener::bind_address("127.0.0.1:0", independent.clone_weak())
        .await
        .unwrap();
    inventory.track(&rejected).unwrap_err();
    let other = Inventory::capture(&[&rejected], independent.clone_weak()).unwrap();
    other.track(&rejected).unwrap_err();
    drop(other);
    let _retry = Inventory::capture(&[&rejected], independent.clone_weak()).unwrap();
    let (parent, child) = Control::pair().unwrap();
    let offer = tokio::task::spawn_blocking(move || inventory.offer(parent, WAIT));
    let (pending, sockets) = Pending::receive(child, WAIT, &new.clone_weak()).unwrap();
    assert_eq!(sockets.tcp.len(), MAX);
    pending.ready().unwrap();
    offer.await.unwrap().unwrap();
    assert!(!independent.is_cancelled());
    let _client = TcpStream::connect(rejected.local_addr().unwrap())
        .await
        .unwrap();
    tokio::time::timeout(WAIT, rejected.accept())
        .await
        .unwrap()
        .unwrap();
    new.cancel(Cause::Owner);
    independent.cancel(Cause::Owner);
}

#[cfg(windows)]
#[tokio::test]
async fn cancelling_the_latest_accept_preserves_earlier_waiters() {
    let scope = Scope::new();
    let listener = Arc::new(
        TcpListener::bind_address("127.0.0.1:0", scope.clone_weak())
            .await
            .unwrap(),
    );
    let _inventory = Inventory::capture(&[&listener], scope.clone_weak()).unwrap();
    let start = || {
        let listener = listener.clone();
        let (polled, ready) = tokio::sync::oneshot::channel();
        let task = tokio::spawn(async move {
            let _sent = polled.send(());
            listener.accept().await
        });
        (task, ready)
    };
    // This current-thread runtime cannot resume the test until each task
    // has polled accept to Pending.
    let (first, ready) = start();
    ready.await.unwrap();
    let (last, ready) = start();
    ready.await.unwrap();
    last.abort();
    assert!(last.await.unwrap_err().is_cancelled());
    let _client = TcpStream::connect(listener.local_addr().unwrap())
        .await
        .unwrap();
    tokio::time::timeout(WAIT, first)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    scope.cancel(Cause::Owner);
}
