//! Set `RAMA_SOCKET_OPEN_LATENCY=1`, `RAMA_TEST_WIN_COMPARTMENT` and
//! `RAMA_TEST_WIN_FOREIGN_IP` to compare unbound UDP opens in the calling and foreign
//! compartments. The foreign IP must be exclusive to its compartment.

#![expect(clippy::expect_used, reason = "invalid benchmark setup must fail")]

use super::socket_open;
use divan::black_box;
use rama::net::socket::{SocketOptions, opts::Domain};
use std::{
    env, io,
    net::{IpAddr, SocketAddr},
    num::NonZeroU32,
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
    true
}
