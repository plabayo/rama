use std::io;
use std::mem::{offset_of, size_of, size_of_val};
use std::os::fd::AsRawFd as _;
use std::time::Duration;

use crate::socket::core::SockRef;

use super::TcpInfo;

// `libc` lacks Apple `TCP_NOTSENT_LOWAT` and misdeclares `tcp_connection_info`;
// regenerate with `just generate-tcp-info-bindings`.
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
#[path = "apple_bindings.rs"]
mod sys;

const TCP_NOTSENT_LOWAT: libc::c_int = sys::TCP_NOTSENT_LOWAT as libc::c_int;

pub(super) fn tcp_info(socket: &SockRef<'_>) -> io::Result<TcpInfo> {
    let mut info = sys::tcp_connection_info::default();
    let mut len = size_of::<sys::tcp_connection_info>() as libc::socklen_t;
    // SAFETY: getsockopt(2) writes at most `len` bytes of option value to
    // the buffer and the written length to `len`: `info` is a local of `len`
    // bytes made of integers and byte arrays, so any written bytes are valid.
    // The fd is borrowed through `socket`, so open.
    let rc = unsafe {
        libc::getsockopt(
            socket.as_raw_fd(),
            libc::IPPROTO_TCP,
            libc::TCP_CONNECTION_INFO,
            (&raw mut info).cast(),
            &raw mut len,
        )
    };
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }

    // An older kernel may fill a shorter prefix and say so in `len`.
    let len = len as usize;
    macro_rules! field {
        ($name:ident) => {
            (len >= offset_of!(sys::tcp_connection_info, $name) + size_of_val(&info.$name))
                .then_some(info.$name)
        };
    }
    let ms = |v: u32| Duration::from_millis(v.into());

    Ok(TcpInfo {
        // 0 until the first RTT sample, and while no retransmit timer runs.
        rtt: field!(tcpi_srtt).filter(|&v| v != 0).map(ms),
        rto: field!(tcpi_rto).filter(|&v| v != 0).map(ms),
        snd_mss: field!(tcpi_maxseg),
        snd_cwnd: field!(tcpi_snd_cwnd).map(Into::into),
        snd_wnd: field!(tcpi_snd_wnd),
        rcv_wnd: field!(tcpi_rcv_wnd),
        bytes_sent: field!(tcpi_txbytes),
        bytes_received: field!(tcpi_rxbytes),
        bytes_retransmitted: field!(tcpi_txretransmitbytes),
        ..TcpInfo::default()
    })
}

pub(super) fn set_tcp_notsent_lowat(socket: &SockRef<'_>, lowat: u32) -> io::Result<()> {
    let value = libc::c_int::try_from(lowat).unwrap_or(libc::c_int::MAX);
    // SAFETY: setsockopt(2) reads `len` bytes of option value from the
    // pointer: `value` is a local `c_int` and `len` its size. The fd is
    // borrowed through `socket`, so open.
    let rc = unsafe {
        libc::setsockopt(
            socket.as_raw_fd(),
            libc::IPPROTO_TCP,
            TCP_NOTSENT_LOWAT,
            (&raw const value).cast(),
            size_of::<libc::c_int>() as libc::socklen_t,
        )
    };
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

pub(super) fn tcp_notsent_lowat(socket: &SockRef<'_>) -> io::Result<u32> {
    let mut value: libc::c_int = 0;
    let mut len = size_of::<libc::c_int>() as libc::socklen_t;
    // SAFETY: getsockopt(2) writes at most `len` bytes of option value to
    // the buffer and the written length to `len`: `value` is a local `c_int`
    // and `len` its size. The fd is borrowed through `socket`, so open.
    let rc = unsafe {
        libc::getsockopt(
            socket.as_raw_fd(),
            libc::IPPROTO_TCP,
            TCP_NOTSENT_LOWAT,
            (&raw mut value).cast(),
            &raw mut len,
        )
    };
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(u32::try_from(value).unwrap_or(0))
}
