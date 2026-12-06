//! Set `RAMA_SOCKET_OPEN_LATENCY=1`, `RAMA_TEST_WIN_COMPARTMENT` and
//! `RAMA_TEST_WIN_FOREIGN_IP` to compare UDP opens across compartments.
//! Set `RAMA_SOCKET_OPEN_WIN_INDEX` to the foreign IP's family-specific interface index.

#![expect(clippy::expect_used, reason = "invalid benchmark setup must fail")]

use super::socket_open;
use divan::black_box;
use rama::net::socket::{SocketOptions, opts::Domain};
use std::{
    env, io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    num::NonZeroU32,
    time::Duration,
};
use tokio::{
    runtime::{Builder, Runtime},
    task::{JoinSet, yield_now},
    time::{Instant, MissedTickBehavior, interval_at},
};

pub(super) fn foreign_latency() -> bool {
    let Some(id) = env::var_os("RAMA_TEST_WIN_COMPARTMENT") else {
        return false;
    };
    let id: NonZeroU32 = id
        .to_str()
        .and_then(|value| value.parse().ok())
        .expect("invalid RAMA_TEST_WIN_COMPARTMENT");
    let ip: IpAddr = env::var("RAMA_TEST_WIN_FOREIGN_IP")
        .ok()
        .and_then(|value| value.parse().ok())
        .expect("set RAMA_TEST_WIN_FOREIGN_IP to an IP exclusive to the foreign compartment");
    let address = SocketAddr::new(ip, 0);
    let domain = Domain::from(address);

    let native = SocketOptions::default_udp();
    let switched = SocketOptions {
        compartment: Some(id),
        ..SocketOptions::default_udp()
    };
    assert_eq!(
        native
            .try_build_socket(domain)
            .unwrap()
            .bind(&address.into())
            .unwrap_err()
            .kind(),
        io::ErrorKind::AddrNotAvailable,
        "fixture address must be unavailable in the caller's compartment"
    );
    switched
        .try_build_socket(domain)
        .unwrap()
        .bind(&address.into())
        .unwrap();

    // Leave out bind to compare the cost of switching with the same socket options.
    for (name, options) in [("native_open", native), ("switched_open", switched)] {
        socket_open(
            || {
                drop(black_box(
                    black_box(&options).try_build_socket(domain).unwrap(),
                ))
            },
            None,
            name,
        );
    }

    let home_ip = if address.is_ipv4() {
        IpAddr::V4(Ipv4Addr::LOCALHOST)
    } else {
        IpAddr::V6(Ipv6Addr::LOCALHOST)
    };
    let home = SocketOptions {
        address: Some(SocketAddr::new(home_ip, 0).into()),
        ..SocketOptions::default_udp()
    };
    let foreign = SocketOptions {
        compartment: Some(id),
        address: Some(address.into()),
        interface_index: env::var_os("RAMA_SOCKET_OPEN_WIN_INDEX").map(|index| {
            index
                .to_str()
                .and_then(|value| value.parse().ok())
                .expect("invalid RAMA_SOCKET_OPEN_WIN_INDEX")
        }),
        ..SocketOptions::default_udp()
    };
    drop(
        foreign
            .try_build_socket(domain)
            .expect("foreign bind preflight"),
    );
    eprintln!(
        "concurrent workload foreign interface index: {:?}",
        foreign.interface_index
    );
    for (name, runtime) in [
        (
            "current-thread",
            Builder::new_current_thread().enable_all().build().unwrap(),
        ),
        (
            "multi-thread",
            Builder::new_multi_thread().enable_all().build().unwrap(),
        ),
    ] {
        for callers in [1, 8, 32] {
            for (workload, second) in [("home", &home), ("mixed", &foreign)] {
                concurrent_binds(
                    &runtime,
                    &format!("{name} {workload}"),
                    callers,
                    domain,
                    [&home, second],
                );
            }
        }
    }
    true
}

fn concurrent_binds(
    runtime: &Runtime,
    name: &str,
    callers: usize,
    domain: Domain,
    options: [&SocketOptions; 2],
) {
    const HEARTBEAT: Duration = Duration::from_millis(5);
    runtime.block_on(async {
        let started = Instant::now();
        let deadline = started + Duration::from_secs(1);
        let heartbeat = tokio::spawn(async move {
            let mut ticks = interval_at(started + HEARTBEAT, HEARTBEAT);
            ticks.set_missed_tick_behavior(MissedTickBehavior::Skip);
            let mut samples = Vec::new();
            loop {
                let tick = ticks.tick().await;
                let now = Instant::now();
                samples.push(now.saturating_duration_since(tick).as_nanos());
                if now >= deadline {
                    return samples;
                }
            }
        });
        let mut tasks = JoinSet::new();
        for caller in 0..callers {
            let options = options.map(Clone::clone);
            tasks.spawn(async move {
                let mut samples = Vec::new();
                let mut errors = 0;
                let mut first_error = None;
                let mut slot = caller % 2;
                while Instant::now() < deadline {
                    let start = Instant::now();
                    match options[slot].try_build_socket(domain) {
                        Ok(socket) => {
                            drop(black_box(socket));
                            samples.push(start.elapsed().as_nanos());
                        }
                        Err(error) => {
                            errors += 1;
                            first_error.get_or_insert(error);
                        }
                    }
                    slot ^= 1;
                    yield_now().await;
                }
                (samples, errors, first_error)
            });
        }
        let mut opens = Vec::new();
        let mut errors = 0;
        let mut first_error = None;
        while let Some(task) = tasks.join_next().await {
            let (mut samples, failures, error) = task.unwrap();
            opens.append(&mut samples);
            errors += failures;
            first_error = first_error.or(error);
        }
        let elapsed = started.elapsed();
        let mut heartbeat = heartbeat.await.unwrap();
        opens.sort_unstable();
        heartbeat.sort_unstable();
        let percentile = |samples: &[u128], p: usize| {
            samples.get((samples.len() * p).div_ceil(100).saturating_sub(1)).copied()
        };
        eprintln!(
            "{name} callers={callers} opened/s={:.0} errors={errors} first_error={first_error:?} open p50/p99={:?}/{:?} ns heartbeat p99={:?} ns ({} ticks)",
            opens.len() as f64 / elapsed.as_secs_f64(),
            percentile(&opens, 50),
            percentile(&opens, 99),
            percentile(&heartbeat, 99),
            heartbeat.len(),
        );
    });
}
