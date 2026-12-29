//! Exercise the private hop across a process boundary using real QUIC streams.
//!
//! Run the measurements serially on an idle host. On Linux, repeat with
//! `taskset -c <cpu>` before `cargo` to put the client and both workers on one CPU.
//!
//! ```sh
//! cargo test --release -p rama-quic --features boring --test handoff -- --ignored --nocapture --test-threads=1
//! ```
//!
//! Compare direct and forwarded echoes on the same connection. The independent
//! client wakes the server for both paths. The bulk test also measures traffic
//! handled by the new worker while the old worker is idle.

#![cfg(all(
    any(unix, windows),
    any(
        feature = "boring",
        all(feature = "rustls", any(feature = "aws-lc", feature = "ring"))
    )
))]
#![expect(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "a failed transfer must fail the test"
)]
#![expect(
    clippy::print_stdout,
    reason = "report the release measurements to the runner"
)]

mod runtime;

use rama_core::graceful::WeakScope;
use rama_net::{
    address::SocketAddress,
    proxy::backend::BackendId,
    socket::handoff::{Child, Command, Control, Handoff, recv_sockets, send_sockets},
};
use rama_quic::{
    Connection, ConnectionIdGenerator as _, Endpoint, RecvStream, SendStream,
    handoff::Listeners,
    proxy::backend::{QuicBackendRouter, RoutedConnectionIdGenerator},
};
use rama_utils::octets;
use runtime::Identities;
use std::{
    env,
    hint::black_box,
    io::{Read, Write},
    net::UdpSocket as StdUdpSocket,
    time::{Duration, Instant},
};

#[cfg(unix)]
use std::{
    io::stdin,
    os::fd::{AsFd, OwnedFd},
    process::Stdio,
};
use tokio::net::UdpSocket;

const CHILD: &str = "RAMA_QUIC_TEST_READER";
const TIMEOUT: Duration = Duration::from_secs(90);
const BLOCK: usize = octets::kib(16);
// Keep the full measurement in release. Debug CI exercises all four paths
// under load, where the 288 MiB release workload can outlast the watchdog.
const MIB: usize = if cfg!(debug_assertions) { 4 } else { 32 };

async fn connect(server: &Endpoint, identities: &Identities) -> (Endpoint, Connection, Connection) {
    let client = Endpoint::build(WeakScope::detached())
        .bind_client_address(if server.local_addr().unwrap().is_ipv6() {
            SocketAddress::local_ipv6(0)
        } else {
            SocketAddress::local_ipv4(0)
        })
        .await
        .unwrap();
    let (peer, owner) = tokio::join!(
        runtime::connect(&client, identities, server.local_addr().unwrap()),
        async { server.accept().await.unwrap().await.unwrap() }
    );
    (client, peer, owner)
}

// Time to verified delivery. Run both halves concurrently so flow control
// can advance. Vary the pattern per block to check ordering as well.
async fn bulk(send: &mut SendStream, recv: &mut RecvStream, mib: usize) -> f64 {
    let blocks = octets::mib(mib) / BLOCK;
    let mut tx = vec![0; BLOCK];
    let mut buf = vec![0; BLOCK];
    let start = Instant::now();
    tokio::join!(
        async {
            for i in 0..blocks {
                tx.fill(i as u8);
                send.write_all(&tx).await.unwrap();
            }
        },
        async {
            for i in 0..blocks {
                recv.read_exact(&mut buf).await.unwrap();
                assert!(buf.iter().all(|&b| b == i as u8));
            }
        },
    );
    mib as f64 / start.elapsed().as_secs_f64()
}

async fn measure(label: &str, peer: &Connection, owner: &Connection, full: bool) {
    let (mut upload, mut reply) = peer.open_bi().await.unwrap();
    upload.write_all(b"start").await.unwrap();
    let (mut download, mut incoming) = owner.accept_bi().await.unwrap();
    let mut tag = [0; 5];
    incoming.read_exact(&mut tag).await.unwrap();
    assert_eq!(&tag, b"start");
    if full {
        // Every configuration, including the already established connection,
        // gets the same untimed warmup for MTU discovery and congestion control.
        bulk(&mut upload, &mut incoming, MIB / 8).await;
        bulk(&mut download, &mut reply, MIB / 8).await;
    }
    let mut samples = Vec::new();
    let n = if full { 2100 } else { 10 };
    for i in 0..n {
        let start = Instant::now();
        let data = [i as u8; 64];
        upload.write_all(&data).await.unwrap();
        let mut buf = [0; 64];
        incoming.read_exact(&mut buf).await.unwrap();
        download.write_all(&buf).await.unwrap();
        reply.read_exact(&mut buf).await.unwrap();
        assert_eq!(buf, data);
        if i >= 100 {
            samples.push(start.elapsed());
        }
    }
    if full {
        samples.sort_unstable();
        let rtt = owner.rtt();
        let before = owner.stats().udp_rx.datagrams;
        let up = bulk(&mut upload, &mut incoming, MIB).await;
        let middle = owner.stats().udp_rx.datagrams;
        let down = bulk(&mut download, &mut reply, MIB).await;
        let after = owner.stats().udp_rx.datagrams;
        println!(
            "{label} p50={:?} p99={:?} rtt={rtt:?} upload={up:.2} download={down:.2} MiB/s rx_up={} rx_down={}",
            samples[999],
            samples[1979],
            middle - before,
            after - middle
        );
    }
    upload.finish().unwrap();
    download.finish().unwrap();
}

fn expect(control: &mut Control, expected: u8) {
    let mut byte = [0];
    control.read_exact(&mut byte).unwrap();
    assert_eq!(byte, [expected]);
}

// The current-thread runtime drives the reader. Linux accounts this thread
// separately from the blocking control task, the owner and the client.
#[cfg(target_os = "linux")]
fn thread_cpu_ns() -> Option<u64> {
    std::fs::read_to_string("/proc/thread-self/schedstat")
        .ok()?
        .split_whitespace()
        .next()?
        .parse()
        .ok()
}

#[cfg(target_os = "linux")]
fn switches() -> Option<(u64, u64)> {
    let status = std::fs::read_to_string("/proc/thread-self/status").ok()?;
    let count = |key| {
        status
            .lines()
            .find_map(|line| line.strip_prefix(key))?
            .trim()
            .parse::<u64>()
            .ok()
    };
    Some((
        count("voluntary_ctxt_switches:")?,
        count("nonvoluntary_ctxt_switches:")?,
    ))
}

#[cfg(target_os = "linux")]
fn report_switches(phase: &str, before: Option<(u64, u64)>) {
    if let (Some((v, i)), Some((voluntary, involuntary))) = (before, switches()) {
        let n = (WARM + ECHOES) as f64;
        println!(
            "{phase} voluntary_per_echo={:.3} involuntary_per_echo={:.3}",
            (voluntary - v) as f64 / n,
            (involuntary - i) as f64 / n,
        );
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Run {
    Check,
    #[cfg(windows)]
    Kill,
    Bulk,
    Echo,
}

async fn reader(run: Run) {
    #[cfg(windows)]
    let mut control = Control::connect().unwrap();
    #[cfg(unix)]
    let mut control = Control::from(stdin().as_fd().try_clone_to_owned().unwrap());
    control.set_read_timeout(Some(TIMEOUT)).unwrap();
    let (tag, mut sockets) = recv_sockets(&control).unwrap();
    assert_eq!(tag, b'U');
    let mut listeners = Listeners::receive(&control).unwrap();
    assert!(listeners.check_ready().is_err());
    let identities = Identities::new();
    let endpoint = listeners
        .prepare(
            UdpSocket::from_std(sockets.pop().unwrap().into()).unwrap(),
            Endpoint::build(WeakScope::detached()).with_server_config(identities.server_config()),
        )
        .unwrap();
    listeners.check_ready().unwrap();
    control.write_all(b"R").unwrap();
    expect(&mut control, b'C');
    #[cfg(target_os = "linux")]
    let before = switches();
    #[cfg(target_os = "linux")]
    let start = thread_cpu_ns();
    listeners.activate();

    // Leave the runtime free to forward the parent's traffic.
    let mut control = tokio::task::spawn_blocking(move || {
        expect(&mut control, b'D');
        control
    })
    .await
    .unwrap();
    #[cfg(target_os = "linux")]
    let end = thread_cpu_ns();
    #[cfg(target_os = "linux")]
    if run == Run::Echo {
        report_switches("reader-forwarded", before);
    }
    let (_, stats) = listeners.stats().next().unwrap();
    assert!((1..=stats.forwarded).contains(&stats.forwarded_frames));
    println!(
        "reader forwarded={} dropped={} retired={} frames={}",
        stats.forwarded, stats.dropped, stats.retired, stats.forwarded_frames
    );
    #[cfg(target_os = "linux")]
    if run != Run::Check {
        if let (Some(start), Some(end)) = (start, end)
            && end > start
        {
            let cpu = (end - start) as f64;
            println!(
                "reader_cpu_ns_per_datagram={:.1} reader_cpu_ns_per_frame={:.1} datagrams_per_frame={:.2}",
                cpu / stats.forwarded as f64,
                cpu / stats.forwarded_frames as f64,
                stats.forwarded as f64 / stats.forwarded_frames as f64,
            );
        } else {
            println!("reader CPU unavailable");
        }
    }
    assert_eq!(stats.retired, 0);
    if run != Run::Bulk {
        assert_eq!(stats.dropped, 0);
    }
    if run != Run::Echo {
        let (_client, peer, owner) = connect(&endpoint, &identities).await;
        measure("local-overlap", &peer, &owner, run == Run::Bulk).await;
        #[cfg(target_os = "linux")]
        if run == Run::Bulk {
            println!("local-overlap rx_total={}", owner.stats().udp_rx.datagrams);
        }
    }
    control.write_all(b"F").unwrap();
}

struct ReaderProcess(Child);

impl Drop for ReaderProcess {
    fn drop(&mut self) {
        // Also reap the reader when a payload assertion or timeout fires.
        let _killed = self.0.kill();
        let _reaped = self.0.wait();
    }
}

async fn run(run: Run) {
    let full = run == Run::Bulk;
    if env::var_os(CHILD).is_some() {
        return reader(run).await;
    }

    let identities = Identities::new();
    let builder =
        Endpoint::build(WeakScope::detached()).with_server_config(identities.server_config());
    if full {
        let reference = builder
            .clone()
            .bind_address(SocketAddress::local_ipv4(0))
            .await
            .unwrap();
        let (_client, peer, owner) = connect(&reference, &identities).await;
        measure("plain", &peer, &owner, true).await;
    }
    let bind = match run {
        #[cfg(windows)]
        Run::Kill => "[::1]:0",
        _ => "127.0.0.1:0",
    };
    let public = StdUdpSocket::bind(bind).unwrap();
    public.set_nonblocking(true).unwrap();
    let mut listeners = Listeners::default();
    let server = listeners
        .prepare(
            UdpSocket::from_std(public.try_clone().unwrap()).unwrap(),
            builder,
        )
        .unwrap();
    listeners.activate();
    if run == Run::Echo {
        return independent_echo(identities, server, listeners, public).await;
    }
    let (_client, peer, owner) = connect(&server, &identities).await;
    measure("direct", &peer, &owner, full).await;
    let child = replace(run, listeners, public);
    measure("forwarded", &peer, &owner, full).await;
    #[cfg(windows)]
    if run == Run::Kill {
        let addr = server.local_addr().unwrap();
        let (mut child, _control) = child;
        child.0.kill().unwrap();
        assert!(!child.0.wait().unwrap().success());
        tokio::time::timeout(Duration::from_secs(5), async {
            while !server.is_closed() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            server.shutdown().await;
            StdUdpSocket::bind(addr).unwrap();
        })
        .await
        .unwrap();
        return;
    }
    // Keep the draining runtime alive while the reader serves its own
    // connection. Blocking this thread would hide spurious UDP wakeups.
    #[cfg(target_os = "linux")]
    let before = (thread_cpu_ns(), switches());
    tokio::task::spawn_blocking(move || finish(child))
        .await
        .unwrap();
    #[cfg(target_os = "linux")]
    if full
        && let ((Some(cpu), Some((v, i))), Some(end), Some((voluntary, involuntary))) =
            (before, thread_cpu_ns(), switches())
    {
        println!(
            "idle-owner cpu_ns={} voluntary={} involuntary={}",
            end - cpu,
            voluntary - v,
            involuntary - i
        );
    }
}

fn replace(run: Run, mut listeners: Listeners, public: StdUdpSocket) -> (ReaderProcess, Control) {
    let mut process = Command::new(env::current_exe().unwrap());
    process.env(CHILD, "1").args(["--nocapture", "--exact"]);
    match run {
        Run::Check => process.arg("forwarding_survives_replacement"),
        #[cfg(windows)]
        Run::Kill => process.arg("reader_death_releases_the_public_bind"),
        Run::Bulk => process.args(["--ignored", "forwarding_cost"]),
        Run::Echo => process.args(["--ignored", "independent_echo_cost"]),
    };
    #[cfg(unix)]
    let (child, mut control) = {
        let (control, remote) = Control::pair().unwrap();
        let child = process
            .stdin(Stdio::from(OwnedFd::from(remote)))
            .spawn()
            .unwrap();
        (child, control)
    };
    #[cfg(windows)]
    let (child, mut control) = Control::spawn(&mut process, TIMEOUT, || false).unwrap();
    let child = ReaderProcess(child);
    control.set_read_timeout(Some(TIMEOUT)).unwrap();
    drop(process);
    send_sockets(&control, b'U', &[public]).unwrap();
    listeners.send(&control).unwrap();
    expect(&mut control, b'R');
    listeners.quiesce();
    control.write_all(b"C").unwrap();
    listeners.commit();
    (child, control)
}

fn finish((mut child, mut control): (ReaderProcess, Control)) {
    control.write_all(b"D").unwrap();
    expect(&mut control, b'F');
    assert!(child.0.wait().unwrap().success());
}

#[cfg(windows)]
#[tokio::test]
async fn reader_death_releases_the_public_bind() {
    tokio::time::timeout(TIMEOUT, run(Run::Kill)).await.unwrap();
}

#[tokio::test]
async fn forwarding_survives_replacement() {
    tokio::time::timeout(TIMEOUT, run(Run::Check))
        .await
        .unwrap();
}

#[tokio::test]
#[ignore = "release loopback measurement"]
async fn forwarding_cost() {
    tokio::time::timeout(TIMEOUT, run(Run::Bulk)).await.unwrap();
}

// Keep the app and UDP driver of the client on their own runtime. The
// direct case must wake the server too. Synchronize only between phases.
const WARM: usize = 200;
const ECHOES: usize = 5_000;

async fn independent_echo(
    identities: Identities,
    server: Endpoint,
    listeners: Listeners,
    public: StdUdpSocket,
) {
    let addr = server.local_addr().unwrap();
    let client = tokio::task::spawn_blocking(move || {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(async move {
                let endpoint = Endpoint::build(WeakScope::detached())
                    .bind_client_address(SocketAddress::local_ipv4(0))
                    .await
                    .unwrap();
                let peer = runtime::connect(&endpoint, &identities, addr).await;
                let (mut tx, mut rx) = peer.open_bi().await.unwrap();
                for label in ["independent-direct", "independent-forwarded"] {
                    tx.write_all(b"?").await.unwrap();
                    let mut tag = [0];
                    rx.read_exact(&mut tag).await.unwrap();
                    assert_eq!(tag, *b"!");
                    let mut samples = Vec::with_capacity(ECHOES);
                    for i in 0..WARM + ECHOES {
                        let data = [i as u8; 64];
                        let mut reply = [0; 64];
                        let start = Instant::now();
                        tx.write_all(&data).await.unwrap();
                        rx.read_exact(&mut reply).await.unwrap();
                        let elapsed = start.elapsed();
                        assert_eq!(reply, data);
                        if i >= WARM {
                            samples.push(elapsed);
                        }
                    }
                    samples.sort_unstable();
                    println!(
                        "{label} p50={:?} p99={:?}",
                        samples[ECHOES / 2 - 1],
                        samples[ECHOES * 99 / 100 - 1]
                    );
                }
            });
    });
    let owner = server.accept().await.unwrap().await.unwrap();
    let (mut tx, mut rx) = owner.accept_bi().await.unwrap();
    async fn echo(_phase: &str, tx: &mut SendStream, rx: &mut RecvStream) {
        #[cfg(target_os = "linux")]
        let before = switches();
        tx.write_all(b"!").await.unwrap();
        let mut data = [0; 64];
        for _ in 0..WARM + ECHOES {
            rx.read_exact(&mut data).await.unwrap();
            tx.write_all(&data).await.unwrap();
        }
        #[cfg(target_os = "linux")]
        report_switches(_phase, before);
    }
    let mut tag = [0];
    rx.read_exact(&mut tag).await.unwrap();
    assert_eq!(tag, *b"?");
    echo("owner-direct", &mut tx, &mut rx).await;
    rx.read_exact(&mut tag).await.unwrap();
    assert_eq!(tag, *b"?");
    let child = replace(Run::Echo, listeners, public);
    echo("owner-forwarded", &mut tx, &mut rx).await;
    client.await.unwrap();
    finish(child);
}

#[tokio::test]
#[ignore = "release echo latency with independently scheduled client"]
async fn independent_echo_cost() {
    tokio::time::timeout(TIMEOUT, run(Run::Echo)).await.unwrap();
}

/// Isolate the shared destination parser and issued-CID cache on the public
/// router. Established short headers never take its Initial-affinity path.
#[test]
#[ignore = "release issuer cache measurement"]
fn issuer_cache_cost() {
    let mut router = QuicBackendRouter::new(1024, Duration::ZERO);
    let mut issuers = Vec::new();
    for backend in 0..4 {
        let id = BackendId {
            backend,
            incarnation: 1,
        };
        let issuer = RoutedConnectionIdGenerator::try_new().unwrap();
        assert!(router.register(id, issuer.clone()));
        issuers.push((id, issuer));
    }
    let now = tokio::time::Instant::now();
    for (id, mut issuer) in [issuers[0].clone(), issuers[3].clone()] {
        for size in [1, 8192] {
            let packets: Vec<_> = (0..size)
                .map(|_| {
                    let mut packet = [0x40; 40];
                    let cid = issuer.generate_cid();
                    packet[1..=cid.len()].copy_from_slice(&cid);
                    packet
                })
                .collect();
            let start = Instant::now();
            let count = 262_144;
            for packet in packets.iter().cycle().take(count) {
                assert_eq!(router.route(black_box(packet), now, || None), Some(id));
            }
            println!(
                "key={} ids={size} ns_per_packet={:.1}",
                id.backend + 1,
                start.elapsed().as_nanos() as f64 / count as f64
            );
        }
    }
}
