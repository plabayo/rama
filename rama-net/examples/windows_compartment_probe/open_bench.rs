use std::{
    alloc::{GlobalAlloc, Layout, System},
    env, io,
    net::{IpAddr, SocketAddr, UdpSocket},
    num::NonZeroU32,
    sync::{
        Barrier,
        atomic::{AtomicBool, AtomicUsize, Ordering::Relaxed},
    },
    thread,
    time::Instant,
};

use rama_net::socket::{SocketOptions, core::Socket};
use tokio::runtime::Builder;
use windows_sys::Win32::NetworkManagement::IpHelper::SetCurrentThreadCompartmentId;

use super::probe::{current, parse, set_compartment, set_unicast};

struct CountingAllocator;

#[global_allocator]
static ALLOCATOR: CountingAllocator = CountingAllocator;
static COUNTING: AtomicBool = AtomicBool::new(false);
static ALLOCS: AtomicUsize = AtomicUsize::new(0);
static BYTES: AtomicUsize = AtomicUsize::new(0);

fn record(ptr: *const u8, size: usize) {
    if !ptr.is_null() && COUNTING.load(Relaxed) {
        ALLOCS.fetch_add(1, Relaxed);
        BYTES.fetch_add(size, Relaxed);
    }
}

// SAFETY: all allocations and deallocations use the system allocator.
unsafe impl GlobalAlloc for CountingAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        // SAFETY: the caller upholds the allocator contract.
        let ptr = unsafe { System.alloc(layout) };
        record(ptr, layout.size());
        ptr
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        // SAFETY: the caller upholds the allocator contract.
        unsafe { System.dealloc(ptr, layout) };
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        // SAFETY: the caller upholds the allocator contract.
        let ptr = unsafe { System.realloc(ptr, layout, new_size) };
        record(ptr, new_size);
        ptr
    }
}

#[derive(Clone, Copy)]
enum Mode {
    Inline,
    InlineBaseline,
    SpawnJoin,
    WorkerCold,
    Worker,
    Direct,
}

#[derive(Clone, Copy)]
struct Bench {
    mode: Mode,
    address: SocketAddr,
    index: NonZeroU32,
    compartment: NonZeroU32,
}

impl Bench {
    fn post_bind(self) -> io::Result<Socket> {
        let address = match self.address {
            SocketAddr::V6(mut addr) if addr.ip().is_unicast_link_local() => {
                addr.set_scope_id(self.index.get());
                addr.into()
            }
            addr => addr,
        };
        let socket: Socket = UdpSocket::bind(address)?.into();
        set_unicast(&socket, address.ip(), self.index)?;
        socket.set_nonblocking(true)?;
        Ok(socket)
    }

    async fn open(self) -> io::Result<Socket> {
        let mut options = SocketOptions::default_udp();
        match self.mode {
            Mode::Inline | Mode::Worker | Mode::WorkerCold => {
                options.address = Some(self.address.into());
                options.interface_index = Some(self.index);
                options.compartment = Some(self.compartment);
                let socket = options.try_build_socket_async(self.address.into()).await?;
                socket.set_nonblocking(true)?;
                Ok(socket)
            }
            Mode::InlineBaseline | Mode::SpawnJoin => {
                if current() == self.compartment.get() {
                    return self.post_bind();
                }
                thread::Builder::new()
                    .spawn(move || {
                        // SAFETY: this dedicated thread enters the compartment and exits after bind.
                        let status =
                            unsafe { SetCurrentThreadCompartmentId(self.compartment.get()) };
                        if status != 0 {
                            return Err(io::Error::from_raw_os_error(status as i32));
                        }
                        self.post_bind()
                    })?
                    .join()
                    .map_err(|_panic| io::Error::other("spawn/join worker panicked"))?
            }
            Mode::Direct => {
                let socket = options.try_build_socket(self.address.into())?;
                set_compartment(&socket, self.compartment)?;
                set_unicast(&socket, self.address.ip(), self.index)?;
                socket.bind(&self.address.into())?;
                socket.set_nonblocking(true)?;
                Ok(socket)
            }
        }
    }
}

pub(super) fn run(args: &[String]) -> io::Result<()> {
    let [mode_name, compartment, ip, index, callers, iterations] = args else {
        return Err(io::Error::other(
            "expected mode, compartment, source IP, index, concurrency and iterations",
        ));
    };
    let mode = match mode_name.as_str() {
        "inline" => Mode::Inline,
        "inline-baseline" => Mode::InlineBaseline,
        "spawn-join" => Mode::SpawnJoin,
        "worker-cold" => Mode::WorkerCold,
        "worker" => Mode::Worker,
        "direct" => Mode::Direct,
        _ => return Err(io::Error::other("unknown benchmark mode")),
    };
    let bench = Bench {
        mode,
        address: SocketAddr::new(parse::<IpAddr>(ip)?, 0),
        compartment: parse(compartment)?,
        index: parse(index)?,
    };
    let callers = parse::<usize>(callers)?;
    let iterations = parse::<usize>(iterations)?;
    if !matches!(callers, 1 | 8 | 32)
        || iterations == 0
        || matches!(mode, Mode::WorkerCold) && iterations != 1
    {
        return Err(io::Error::other(
            "use 1, 8, or 32 callers, and one iteration for worker-cold",
        ));
    }
    if (bench.compartment.get() == current()) != matches!(mode, Mode::Inline | Mode::InlineBaseline)
    {
        return Err(io::Error::other(
            "inline requires the current compartment and other modes require a foreign one",
        ));
    }

    if !matches!(mode, Mode::WorkerCold) {
        let runtime = Builder::new_current_thread().enable_all().build()?;
        runtime.block_on(bench.open())?;
    }
    let runtimes = (0..callers)
        .map(|_| Builder::new_current_thread().enable_all().build())
        .collect::<io::Result<Vec<_>>>()?;
    let barrier = Barrier::new(callers + 1);
    let count = env::var_os("RAMA_COUNT_ALLOC").is_some();
    let (elapsed, responses) = thread::scope(|scope| {
        let threads: Vec<_> = runtimes
            .into_iter()
            .map(|runtime| {
                let barrier = &barrier;
                scope.spawn(move || {
                    let mut samples = Vec::with_capacity(iterations);
                    let mut rejected = 0;
                    let mut unexpected = None;
                    barrier.wait();
                    barrier.wait();
                    for _ in 0..iterations {
                        let start = Instant::now();
                        let result = runtime.block_on(bench.open());
                        match result {
                            Ok(socket) => {
                                drop(socket);
                                samples.push(start.elapsed().as_nanos());
                            }
                            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                                rejected += 1
                            }
                            Err(error) => {
                                unexpected = Some(error);
                                break;
                            }
                        }
                    }
                    barrier.wait();
                    barrier.wait();
                    unexpected.map_or(Ok((samples, rejected)), Err)
                })
            })
            .collect();
        barrier.wait();
        COUNTING.store(count, Relaxed);
        let start = Instant::now();
        barrier.wait();
        barrier.wait();
        let elapsed = start.elapsed();
        COUNTING.store(false, Relaxed);
        barrier.wait();
        let results = threads
            .into_iter()
            .map(|thread| {
                thread
                    .join()
                    .map_err(|_panic| io::Error::other("benchmark client panicked"))?
            })
            .collect::<io::Result<Vec<_>>>();
        (elapsed, results)
    });
    let mut samples = Vec::new();
    let mut rejected = 0;
    for (successful, dropped) in responses? {
        samples.extend(successful);
        rejected += dropped;
    }
    samples.sort_unstable();
    let completed = samples.len();
    let attempts = callers * iterations;
    if completed == 0 {
        return Err(io::Error::other("no socket opened successfully"));
    }
    let percentile = |p: usize| samples[(completed * p).div_ceil(100) - 1];
    eprintln!(
        "{mode_name} callers={callers} p50={}ns p95={}ns p99={}ns opened/s={:.0} rejected={rejected}/{attempts}",
        percentile(50),
        percentile(95),
        percentile(99),
        completed as f64 / elapsed.as_secs_f64()
    );
    if count {
        eprintln!(
            "Rust allocations/attempt={:.3} allocated bytes/attempt={:.3}",
            ALLOCS.load(Relaxed) as f64 / attempts as f64,
            BYTES.load(Relaxed) as f64 / attempts as f64
        );
    }
    Ok(())
}
