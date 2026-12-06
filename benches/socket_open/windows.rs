//! For a foreign, non-link-local source use `RAMA_SOCKET_OPEN_LATENCY=1` and
//! `RAMA_SOCKET_OPEN_WIN=worker|worker-cold|spawn-join`. Set `RAMA_TEST_WIN_COMPARTMENT`,
//! `RAMA_TEST_WIN_FOREIGN_IP` and the family-specific `RAMA_SOCKET_OPEN_WIN_INDEX`.
//! `RAMA_SOCKET_OPEN_WIN_CALLERS` defaults to 1 and also accepts 8 or 32.
//! Each worker-cold process measures its first batch, with one attempt per caller.

#![expect(
    clippy::expect_used,
    clippy::panic,
    reason = "invalid benchmark setup must fail"
)]

use super::{LOOPBACK, socket_open};
use divan::{Bencher, black_box};
use rama::net::socket::{SocketOptions, core::Socket, opts::Domain};
use std::{
    env, io,
    net::{IpAddr, SocketAddr, UdpSocket},
    num::NonZeroU32,
    os::windows::io::AsRawSocket as _,
    sync::Barrier,
    thread,
    time::Instant,
};
use tokio::runtime::Builder;
use windows_sys::Win32::{
    NetworkManagement::IpHelper::{
        GetBestInterfaceEx, GetCurrentThreadCompartmentId, SetCurrentThreadCompartmentId,
    },
    Networking::WinSock::{
        IP_UNICAST_IF, IPPROTO_IP, IPPROTO_IPV6, IPV6_UNICAST_IF, SOCKET_ERROR, WSAGetLastError,
        setsockopt,
    },
};

fn compartment() -> u32 {
    // SAFETY: this reads the calling thread's compartment ID.
    unsafe { GetCurrentThreadCompartmentId() }
}

fn post_bind(address: SocketAddr, index: NonZeroU32) -> io::Result<Socket> {
    let socket: Socket = UdpSocket::bind(address)?.into();
    let (level, option, index) = if address.is_ipv4() {
        (IPPROTO_IP, IP_UNICAST_IF, index.get().to_be())
    } else {
        (IPPROTO_IPV6, IPV6_UNICAST_IF, index.get())
    };
    // SAFETY: the socket is live and the input points to an initialized DWORD.
    let status = unsafe {
        setsockopt(
            socket.as_raw_socket() as _,
            level,
            option,
            (&raw const index).cast(),
            size_of::<u32>() as i32,
        )
    };
    if status == SOCKET_ERROR {
        // SAFETY: this reads the error immediately after a failed Winsock call.
        let error = unsafe { WSAGetLastError() };
        return Err(io::Error::from_raw_os_error(error));
    }
    socket.set_nonblocking(true)?;
    Ok(socket)
}

fn baseline(address: SocketAddr, index: NonZeroU32, id: NonZeroU32) -> io::Result<Socket> {
    if id.get() == compartment() {
        return post_bind(address, index);
    }
    thread::Builder::new()
        .spawn(move || {
            // SAFETY: this dedicated thread enters the compartment and exits after bind.
            let status = unsafe { SetCurrentThreadCompartmentId(id.get()) };
            if status != 0 {
                return Err(io::Error::from_raw_os_error(status as i32));
            }
            post_bind(address, index)
        })?
        .join()
        .expect("baseline socket thread panicked")
}

fn inline(bencher: Option<Bencher>, prebind: bool, name: &str) {
    let address = SocketAddr::from(LOOPBACK);
    let sockaddr: rama::net::socket::core::SockAddr = address.into();
    let mut index = 0;
    // SAFETY: sockaddr contains a live sockaddr and index is writable.
    let status = unsafe { GetBestInterfaceEx(sockaddr.as_ptr().cast(), &raw mut index) };
    assert_eq!(status, 0, "could not query the loopback route");
    let index = NonZeroU32::new(index).unwrap();
    let id = NonZeroU32::new(compartment()).unwrap();
    let options = SocketOptions {
        compartment: Some(id),
        interface_index: Some(index),
        address: Some(address.into()),
        ..SocketOptions::default_udp()
    };
    let runtime = Builder::new_current_thread().enable_all().build().unwrap();
    socket_open(
        || {
            let socket = runtime
                .block_on(async {
                    if prebind {
                        let socket = options.try_build_socket_async(Domain::IPv4).await?;
                        socket.set_nonblocking(true)?;
                        Ok(socket)
                    } else {
                        baseline(address, index, id)
                    }
                })
                .unwrap();
            drop(black_box(socket));
        },
        bencher,
        name,
    );
}

#[divan::bench]
fn indexed_inline_open(bencher: Bencher) {
    inline(Some(bencher), true, "indexed_inline_open");
}

#[divan::bench]
fn indexed_post_bind_open(bencher: Bencher) {
    inline(Some(bencher), false, "indexed_post_bind_open");
}

pub(super) fn inline_latency() {
    inline(None, true, "indexed_inline_open");
    inline(None, false, "indexed_post_bind_open");
}

pub(super) fn foreign_latency() -> bool {
    let Ok(mode) = env::var("RAMA_SOCKET_OPEN_WIN") else {
        return false;
    };
    let iterations = match mode.as_str() {
        "worker-cold" => 1,
        "worker" | "spawn-join" => 2_000,
        _ => panic!("RAMA_SOCKET_OPEN_WIN must be worker, worker-cold, or spawn-join"),
    };
    let id: NonZeroU32 = read_setting("RAMA_TEST_WIN_COMPARTMENT");
    let index: NonZeroU32 = read_setting("RAMA_SOCKET_OPEN_WIN_INDEX");
    let ip: IpAddr = read_setting("RAMA_TEST_WIN_FOREIGN_IP");
    let address = SocketAddr::new(ip, 0);
    let callers = env::var("RAMA_SOCKET_OPEN_WIN_CALLERS").map_or(1, |value| {
        value.parse::<usize>().expect("invalid caller count")
    });
    assert!(matches!(callers, 1 | 8 | 32));
    assert_ne!(
        id.get(),
        compartment(),
        "fixture must be in a foreign compartment"
    );
    let options = SocketOptions {
        compartment: Some(id),
        interface_index: Some(index),
        address: Some(address.into()),
        ..SocketOptions::default_udp()
    };
    let runtimes: Vec<_> = (0..callers)
        .map(|_| Builder::new_current_thread().enable_all().build().unwrap())
        .collect();
    let worker_mode = mode != "spawn-join";
    let open = |runtime: &tokio::runtime::Runtime| -> io::Result<Socket> {
        runtime.block_on(async {
            if !worker_mode {
                return baseline(address, index, id);
            }
            let socket = options.try_build_socket_async(address.into()).await?;
            socket.set_nonblocking(true)?;
            Ok(socket)
        })
    };
    if iterations > 1 {
        drop(open(&runtimes[0]).unwrap());
    }
    let start = Barrier::new(callers);
    let (mut samples, elapsed) = thread::scope(|scope| {
        let (start, open) = (&start, &open);
        let threads: Vec<_> = runtimes
            .into_iter()
            .map(|runtime| {
                scope.spawn(move || {
                    let mut samples = Vec::with_capacity(iterations);
                    start.wait();
                    let started = Instant::now();
                    for _ in 0..iterations {
                        let start = Instant::now();
                        match open(&runtime) {
                            Ok(socket) => {
                                drop(black_box(socket));
                                samples.push(start.elapsed().as_nanos());
                            }
                            Err(error)
                                if worker_mode
                                    && error.raw_os_error().is_none()
                                    && error.kind() == io::ErrorKind::WouldBlock => {}
                            Err(error) => panic!("foreign socket open failed: {error}"),
                        }
                    }
                    (samples, started, Instant::now())
                })
            })
            .collect();
        let mut results = threads.into_iter().map(|thread| thread.join().unwrap());
        let (mut samples, mut started, mut finished) = results.next().unwrap();
        for (local, local_start, local_end) in results {
            samples.extend(local);
            started = started.min(local_start);
            finished = finished.max(local_end);
        }
        (samples, finished.duration_since(started))
    });
    samples.sort_unstable();
    let completed = samples.len();
    let attempts = callers * iterations;
    assert_ne!(completed, 0, "all {attempts} opens were rejected");
    let percentile = |p: usize| samples[(completed * p).div_ceil(100) - 1];
    eprintln!(
        "{mode} callers={callers} p50={} ns p95={} ns p99={} ns opened/s={:.0} rejected={}/{attempts}",
        percentile(50),
        percentile(95),
        percentile(99),
        completed as f64 / elapsed.as_secs_f64(),
        attempts - completed,
    );
    true
}

fn read_setting<T: std::str::FromStr>(name: &str) -> T {
    env::var(name)
        .unwrap_or_else(|_| panic!("set {name} for the Windows socket benchmark"))
        .parse()
        .unwrap_or_else(|_| panic!("invalid Windows socket benchmark setting {name}"))
}
