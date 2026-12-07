//! Set `RAMA_SOCKET_OPEN_LATENCY=1` to measure native UDP opens and scheduler latency.
//! Set `RAMA_TEST_WIN_COMPARTMENT` and `RAMA_TEST_WIN_FOREIGN_IP` to add switched opens.
//! Set `RAMA_TEST_WIN_HOME_IP` to use a same-family home IP in place of loopback.
//! Set `RAMA_SOCKET_OPEN_WIN_INDEX` to also measure indexed foreign binds.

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

fn foreign_fixture() -> Option<(NonZeroU32, SocketAddr)> {
    let id = env::var_os("RAMA_TEST_WIN_COMPARTMENT")?;
    let id: NonZeroU32 = id
        .to_str()
        .and_then(|value| value.parse().ok())
        .expect("invalid RAMA_TEST_WIN_COMPARTMENT");
    let ip: IpAddr = env::var("RAMA_TEST_WIN_FOREIGN_IP")
        .ok()
        .and_then(|value| value.parse().ok())
        .expect("set RAMA_TEST_WIN_FOREIGN_IP to an IP exclusive to the foreign compartment");
    Some((id, SocketAddr::new(ip, 0)))
}

pub(super) fn latency() {
    let fixture = foreign_fixture();
    let configured_home = env::var_os("RAMA_TEST_WIN_HOME_IP").map(|ip| {
        ip.to_str()
            .and_then(|value| value.parse().ok())
            .expect("invalid RAMA_TEST_WIN_HOME_IP")
    });
    let fixture_ip = fixture.map(|(_, address)| address.ip()).or(configured_home);
    let (domain, loopback) = if fixture_ip.is_some_and(|ip| ip.is_ipv6()) {
        (Domain::IPv6, IpAddr::V6(Ipv6Addr::LOCALHOST))
    } else {
        (Domain::IPv4, IpAddr::V4(Ipv4Addr::LOCALHOST))
    };
    let native = SocketOptions::default_udp();
    let home_ip = configured_home.unwrap_or(loopback);
    assert_eq!(home_ip.is_ipv6(), domain == Domain::IPv6);
    let home = SocketOptions {
        address: Some(SocketAddr::new(home_ip, 0).into()),
        ..SocketOptions::default_udp()
    };
    drop(
        home.try_build_socket(domain)
            .expect("native bind preflight"),
    );
    let foreign = fixture.map(|(id, address)| {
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
        let switched = SocketOptions {
            compartment: Some(id),
            ..SocketOptions::default_udp()
        };
        let bound = SocketOptions {
            address: Some(address.into()),
            ..switched.clone()
        };
        drop(
            bound
                .try_build_socket(domain)
                .expect("foreign bind preflight"),
        );
        (switched, bound)
    });
    let indexed = foreign.as_ref().and_then(|(_, bound)| {
        let index = env::var_os("RAMA_SOCKET_OPEN_WIN_INDEX")?;
        let index = index
            .to_str()
            .and_then(|value| value.parse().ok())
            .expect("invalid RAMA_SOCKET_OPEN_WIN_INDEX");
        let indexed = SocketOptions {
            interface_index: Some(index),
            ..bound.clone()
        };
        drop(
            indexed
                .try_build_socket(domain)
                .expect("indexed foreign bind preflight"),
        );
        Some(indexed)
    });

    let mut opens = vec![("native_open", &native)];
    let mut binds = vec![("native bind", [&home, &home])];
    if let Some((switched, bound)) = &foreign {
        opens.push(("switched_open", switched));
        binds.extend([
            ("switched bind", [bound, bound]),
            ("mixed bind", [&home, bound]),
        ]);
    } else {
        eprintln!("switched opens require RAMA_TEST_WIN_COMPARTMENT and RAMA_TEST_WIN_FOREIGN_IP");
    }
    if let Some(indexed) = &indexed {
        binds.push(("mixed indexed bind", [&home, indexed]));
    }

    for (name, options) in opens {
        socket_open(
            || {
                drop(black_box(
                    black_box(options).try_build_socket(domain).unwrap(),
                ))
            },
            None,
            name,
        );
    }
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
        concurrent_binds(&runtime, &format!("{name} idle"), 0, domain, [&home, &home]);
        for callers in [1, 8, 32] {
            for (workload, options) in &binds {
                concurrent_binds(
                    &runtime,
                    &format!("{name} {workload}"),
                    callers,
                    domain,
                    *options,
                );
            }
        }
    }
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
            // Count every scheduled tick so a stall contributes all of its missed deadlines.
            ticks.set_missed_tick_behavior(MissedTickBehavior::Burst);
            let mut samples = Vec::new();
            loop {
                let tick = ticks.tick().await;
                let now = Instant::now();
                samples.push(now.saturating_duration_since(tick).as_nanos());
                if tick >= deadline {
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
