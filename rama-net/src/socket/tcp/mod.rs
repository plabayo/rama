//! TCP socket state and options that [`socket2`](super::core) does not cover.
//!
//! [`TcpInfo`] reports the kernel’s view of a connection. On Linux, Android,
//! and Apple platforms, callers can also limit how much unsent data is queued.

use std::io;
use std::time::Duration;

#[cfg(any(target_os = "linux", target_os = "android", target_vendor = "apple"))]
use rama_utils::octets::kib_u32;

use super::AsSocketRef;

#[cfg(any(target_os = "linux", target_os = "android"))]
mod linux;

#[cfg(target_vendor = "apple")]
mod apple;

#[cfg(target_os = "windows")]
mod windows;

#[cfg(target_os = "linux")]
mod saved_syn;

#[cfg(target_os = "linux")]
pub use saved_syn::{SavedSynHeaders, set_tcp_save_syn, take_tcp_saved_syn};

#[cfg(test)]
mod tests;

/// Snapshot of the kernel's state of a TCP connection.
///
/// Read with [`TcpInfo::try_from_socket`] (`TCP_INFO` on Linux and Android,
/// `TCP_CONNECTION_INFO` on Apple platforms, `SIO_TCP_INFO` on Windows).
/// A value the platform or kernel version does not report is `None`.
#[derive(Debug, Clone, Default)]
pub struct TcpInfo {
    rtt: Option<Duration>,
    min_rtt: Option<Duration>,
    rto: Option<Duration>,
    snd_mss: Option<u32>,
    snd_cwnd: Option<u64>,
    snd_wnd: Option<u32>,
    rcv_wnd: Option<u32>,
    rcv_ssthresh: Option<u32>,
    notsent_bytes: Option<u32>,
    bytes_sent: Option<u64>,
    bytes_received: Option<u64>,
    bytes_retransmitted: Option<u64>,
    delivery_rate: Option<u64>,
    busy_time: Option<Duration>,
    rwnd_limited: Option<Duration>,
    sndbuf_limited: Option<Duration>,
}

impl TcpInfo {
    /// Read the [`TcpInfo`] of a connected TCP socket.
    ///
    /// Fails with [`io::ErrorKind::Unsupported`] on platforms other than
    /// Linux, Android, Apple platforms and Windows.
    pub fn try_from_socket(socket: &impl AsSocketRef) -> io::Result<Self> {
        core::cfg_select! {
            any(target_os = "linux", target_os = "android") => {
                linux::tcp_info(&socket.as_socket_ref())
            }
            target_vendor = "apple" => apple::tcp_info(&socket.as_socket_ref()),
            target_os = "windows" => windows::tcp_info(&socket.as_socket_ref()),
            _ => {
                let _ = socket;
                Err(io::ErrorKind::Unsupported.into())
            }
        }
    }

    /// Smoothed round-trip time, once sampled.
    #[must_use]
    pub fn rtt(&self) -> Option<Duration> {
        self.rtt
    }

    /// Lowest round-trip time seen (Linux, Android, Windows).
    #[must_use]
    pub fn min_rtt(&self) -> Option<Duration> {
        self.min_rtt
    }

    /// Current retransmission timeout (Linux, Android, Apple; on Apple only
    /// while data is in flight).
    #[must_use]
    pub fn rto(&self) -> Option<Duration> {
        self.rto
    }

    /// Maximum segment size used for sending, in bytes.
    #[must_use]
    pub fn snd_mss(&self) -> Option<u32> {
        self.snd_mss
    }

    /// Congestion window, in bytes.
    #[must_use]
    pub fn snd_cwnd(&self) -> Option<u64> {
        self.snd_cwnd
    }

    /// Receive window the peer advertised, in bytes.
    #[must_use]
    pub fn snd_wnd(&self) -> Option<u32> {
        self.snd_wnd
    }

    /// Receive window this end advertised, in bytes.
    #[must_use]
    pub fn rcv_wnd(&self) -> Option<u32> {
        self.rcv_wnd
    }

    /// Upper bound the receive window may currently grow to, in bytes
    /// (Linux, Android).
    ///
    /// A value stuck near four segments while data flows means the kernel
    /// is holding the window down, e.g. under socket memory pressure.
    #[must_use]
    pub fn rcv_ssthresh(&self) -> Option<u32> {
        self.rcv_ssthresh
    }

    /// Bytes written but not yet sent (Linux, Android).
    #[must_use]
    pub fn notsent_bytes(&self) -> Option<u32> {
        self.notsent_bytes
    }

    /// Payload bytes sent, retransmissions included.
    #[must_use]
    pub fn bytes_sent(&self) -> Option<u64> {
        self.bytes_sent
    }

    /// Payload bytes received.
    #[must_use]
    pub fn bytes_received(&self) -> Option<u64> {
        self.bytes_received
    }

    /// Payload bytes retransmitted.
    #[must_use]
    pub fn bytes_retransmitted(&self) -> Option<u64> {
        self.bytes_retransmitted
    }

    /// Most recent delivery rate estimate, in bytes per second (Linux, Android).
    #[must_use]
    pub fn delivery_rate(&self) -> Option<u64> {
        self.delivery_rate
    }

    /// Time spent with data to send (Linux, Android).
    #[must_use]
    pub fn busy_time(&self) -> Option<Duration> {
        self.busy_time
    }

    /// Part of [`Self::busy_time`] limited by the peer's receive window
    /// (Linux, Android).
    #[must_use]
    pub fn rwnd_limited(&self) -> Option<Duration> {
        self.rwnd_limited
    }

    /// Part of [`Self::busy_time`] limited by this end's send buffer
    /// (Linux, Android).
    #[must_use]
    pub fn sndbuf_limited(&self) -> Option<Duration> {
        self.sndbuf_limited
    }
}

#[cfg(any(target_os = "linux", target_os = "android", target_vendor = "apple"))]
#[cfg_attr(
    docsrs,
    doc(cfg(any(target_os = "linux", target_os = "android", target_vendor = "apple")))
)]
/// `TCP_NOTSENT_LOWAT` that [`SocketOptions::default_tcp`], the TCP listener
/// and the default TCP connector set.
///
/// A relay to a slow reader then keeps this much unsent data in the kernel
/// instead of up to the whole send buffer, yet enough to keep a fast path
/// busy when a loaded runtime is late to write again.
///
/// [`SocketOptions::default_tcp`]: super::SocketOptions::default_tcp
pub const DEFAULT_NOTSENT_LOWAT: u32 = kib_u32(128);

#[cfg(any(target_os = "linux", target_os = "android", target_vendor = "apple"))]
#[cfg_attr(
    docsrs,
    doc(cfg(any(target_os = "linux", target_os = "android", target_vendor = "apple")))
)]
/// Set the `TCP_NOTSENT_LOWAT` option on this socket.
///
/// The socket only reports writable while fewer than `lowat` bytes are
/// written but not yet sent. Data in flight does not count, unlike the
/// send buffer size, so throughput keeps scaling with the congestion window.
/// `0` restores the system default; values above `i32::MAX` set no limit.
pub fn set_tcp_notsent_lowat(socket: &impl AsSocketRef, lowat: u32) -> io::Result<()> {
    let socket = socket.as_socket_ref();
    core::cfg_select! {
        target_vendor = "apple" => apple::set_tcp_notsent_lowat(&socket, lowat),
        _ => socket.set_tcp_notsent_lowat(lowat),
    }
}

#[cfg(any(target_os = "linux", target_os = "android", target_vendor = "apple"))]
#[cfg_attr(
    docsrs,
    doc(cfg(any(target_os = "linux", target_os = "android", target_vendor = "apple")))
)]
/// Get the `TCP_NOTSENT_LOWAT` option of this socket.
///
/// See [`set_tcp_notsent_lowat`].
pub fn tcp_notsent_lowat(socket: &impl AsSocketRef) -> io::Result<u32> {
    let socket = socket.as_socket_ref();
    core::cfg_select! {
        target_vendor = "apple" => apple::tcp_notsent_lowat(&socket),
        _ => socket.tcp_notsent_lowat(),
    }
}
