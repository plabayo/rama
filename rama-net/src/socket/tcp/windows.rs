use std::io;
use std::mem::{offset_of, size_of};
use std::os::windows::io::AsRawSocket as _;
use std::time::Duration;

use windows_sys::Win32::Networking::WinSock::{
    SIO_TCP_INFO, SOCKET, SOCKET_ERROR, TCP_INFO_v0, WSAIoctl,
};

use crate::socket::core::SockRef;

use super::TcpInfo;

/// `TCP_INFO_v0` with its `BOOLEAN` as `u8`, so any byte the kernel writes is valid.
#[repr(C)]
#[derive(Default)]
struct RawTcpInfoV0 {
    _state: i32,
    mss: u32,
    _connection_time_ms: u64,
    _timestamps_enabled: u8,
    rtt_us: u32,
    min_rtt_us: u32,
    _bytes_in_flight: u32,
    cwnd: u32,
    snd_wnd: u32,
    rcv_wnd: u32,
    _rcv_buf: u32,
    bytes_out: u64,
    bytes_in: u64,
    _bytes_reordered: u32,
    bytes_retrans: u32,
    _fast_retrans: u32,
    _dup_acks_in: u32,
    _timeout_episodes: u32,
    _syn_retrans: u8,
}

// Same layout as the `windows-sys` definition for every field read.
const _: () = {
    assert!(size_of::<RawTcpInfoV0>() == size_of::<TCP_INFO_v0>());
    assert!(offset_of!(RawTcpInfoV0, mss) == offset_of!(TCP_INFO_v0, Mss));
    assert!(offset_of!(RawTcpInfoV0, rtt_us) == offset_of!(TCP_INFO_v0, RttUs));
    assert!(offset_of!(RawTcpInfoV0, min_rtt_us) == offset_of!(TCP_INFO_v0, MinRttUs));
    assert!(offset_of!(RawTcpInfoV0, cwnd) == offset_of!(TCP_INFO_v0, Cwnd));
    assert!(offset_of!(RawTcpInfoV0, snd_wnd) == offset_of!(TCP_INFO_v0, SndWnd));
    assert!(offset_of!(RawTcpInfoV0, rcv_wnd) == offset_of!(TCP_INFO_v0, RcvWnd));
    assert!(offset_of!(RawTcpInfoV0, bytes_out) == offset_of!(TCP_INFO_v0, BytesOut));
    assert!(offset_of!(RawTcpInfoV0, bytes_in) == offset_of!(TCP_INFO_v0, BytesIn));
    assert!(offset_of!(RawTcpInfoV0, bytes_retrans) == offset_of!(TCP_INFO_v0, BytesRetrans));
};

pub(super) fn tcp_info(socket: &SockRef<'_>) -> io::Result<TcpInfo> {
    let version: u32 = 0;
    let mut info = RawTcpInfoV0::default();
    let mut returned = 0;
    // SAFETY: `WSAIoctl(SIO_TCP_INFO)` reads a `u32` version from the input
    // buffer and writes a `TCP_INFO_v0` for version 0 to the output buffer
    // (SIO_TCP_INFO docs): both are locals of exactly the sizes passed, and
    // `info` has only integer fields. The socket is borrowed through
    // `socket`, so open, and with no OVERLAPPED the call completes before it
    // returns.
    let rc = unsafe {
        WSAIoctl(
            socket.as_raw_socket() as SOCKET,
            SIO_TCP_INFO,
            (&raw const version).cast(),
            size_of::<u32>() as u32,
            (&raw mut info).cast(),
            size_of::<RawTcpInfoV0>() as u32,
            &raw mut returned,
            std::ptr::null_mut(),
            None,
        )
    };
    if rc == SOCKET_ERROR {
        return Err(io::Error::last_os_error());
    }
    if (returned as usize) < size_of::<RawTcpInfoV0>() {
        return Err(io::ErrorKind::InvalidData.into());
    }

    let us = |v: u32| Duration::from_micros(v.into());
    Ok(TcpInfo {
        // 0 (and `u32::MAX` for the minimum) until the first RTT sample.
        rtt: (info.rtt_us != 0).then(|| us(info.rtt_us)),
        min_rtt: (info.min_rtt_us != 0 && info.min_rtt_us != u32::MAX).then(|| us(info.min_rtt_us)),
        snd_mss: Some(info.mss),
        snd_cwnd: Some(info.cwnd.into()),
        snd_wnd: Some(info.snd_wnd),
        rcv_wnd: Some(info.rcv_wnd),
        bytes_sent: Some(info.bytes_out),
        bytes_received: Some(info.bytes_in),
        bytes_retransmitted: Some(info.bytes_retrans.into()),
        ..TcpInfo::default()
    })
}
