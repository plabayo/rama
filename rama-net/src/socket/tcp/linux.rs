use std::io;
use std::mem::{offset_of, size_of, size_of_val};
use std::os::fd::AsRawFd as _;
use std::time::Duration;

use crate::socket::core::SockRef;

use super::TcpInfo;

// `libc` lacks `tcp_info` for glibc; regenerate with `just generate-tcp-info-bindings`.
#[allow(
    dead_code,
    non_upper_case_globals,
    non_camel_case_types,
    non_snake_case,
    unreachable_pub,
    clippy::all,
    clippy::pedantic,
    clippy::nursery,
    clippy::restriction
)]
#[path = "linux_bindings.rs"]
mod sys;

pub(super) fn tcp_info(socket: &SockRef<'_>) -> io::Result<TcpInfo> {
    let mut info = sys::tcp_info::default();
    let mut len = size_of::<sys::tcp_info>() as libc::socklen_t;
    // SAFETY: getsockopt(2) writes at most `len` bytes of option value to
    // the buffer and the written length to `len`: `info` is a local of `len`
    // bytes made of integers and byte arrays, so any written bytes are valid.
    // The fd is borrowed through `socket`, so open.
    let rc = unsafe {
        libc::getsockopt(
            socket.as_raw_fd(),
            libc::IPPROTO_TCP,
            libc::TCP_INFO,
            (&raw mut info).cast(),
            &raw mut len,
        )
    };
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }

    // An older kernel fills a shorter prefix and says so in `len`.
    let len = len as usize;
    macro_rules! field {
        ($name:ident) => {
            (len >= offset_of!(sys::tcp_info, $name) + size_of_val(&info.$name))
                .then_some(info.$name)
        };
    }
    let us = |v: u64| Duration::from_micros(v);

    let snd_mss = field!(tcpi_snd_mss);
    Ok(TcpInfo {
        // 0 until the first RTT sample.
        rtt: field!(tcpi_rtt).filter(|&v| v != 0).map(|v| us(v.into())),
        // `~0U` until the first RTT sample.
        min_rtt: field!(tcpi_min_rtt)
            .filter(|&v| v != u32::MAX)
            .map(|v| us(v.into())),
        rto: field!(tcpi_rto).map(|v| us(v.into())),
        snd_mss,
        snd_cwnd: field!(tcpi_snd_cwnd)
            .zip(snd_mss)
            .map(|(cwnd, mss)| u64::from(cwnd) * u64::from(mss)),
        snd_wnd: field!(tcpi_snd_wnd),
        rcv_wnd: field!(tcpi_rcv_wnd),
        rcv_ssthresh: field!(tcpi_rcv_ssthresh),
        notsent_bytes: field!(tcpi_notsent_bytes),
        bytes_sent: field!(tcpi_bytes_sent),
        bytes_received: field!(tcpi_bytes_received),
        bytes_retransmitted: field!(tcpi_bytes_retrans),
        delivery_rate: field!(tcpi_delivery_rate),
        busy_time: field!(tcpi_busy_time).map(us),
        rwnd_limited: field!(tcpi_rwnd_limited).map(us),
        sndbuf_limited: field!(tcpi_sndbuf_limited).map(us),
    })
}
