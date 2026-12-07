//! Operating-system UDP packet I/O.
//!
//! This module uses Unix control messages and Winsock message APIs to exchange
//! per-packet addresses, Explicit Congestion Notification (ECN), interface,
//! timestamp, packet marks, truncation, batching and segmentation data. RFC 768 defines the
//! datagrams, RFC 3168 and RFC 8311 define ECN, and RFC 8085 supplies the UDP
//! usage rules enforced by the public types. The module stays private so
//! platform layouts and feature probes do not become part of Rama's API.

use std::{
    net::{IpAddr, Ipv6Addr, SocketAddr},
    num::NonZeroUsize,
    time::Duration,
};

#[cfg(unix)]
use std::os::fd::AsFd;
#[cfg(windows)]
use std::os::windows::io::AsSocket;

#[cfg(target_os = "linux")]
use crate::SendDatagramOptions;
use crate::{DatagramError, EcnCodepoint, SendDatagram, is_datagram_too_large};

#[cfg(any(unix, windows))]
mod cmsg;

#[cfg(unix)]
mod unix;
#[cfg(unix)]
use unix as imp;

#[cfg(windows)]
mod windows;
#[cfg(windows)]
use windows as imp;

#[cfg(not(any(all(target_family = "wasm", target_os = "unknown"), unix, windows)))]
#[path = "fallback.rs"]
mod imp;

mod paired;
pub(crate) use paired::PairedSocket;

pub(crate) use imp::UdpSocketState;
#[cfg(all(test, target_os = "linux"))]
pub(crate) use imp::get_socket_option;
#[cfg(any(target_os = "linux", target_os = "android"))]
pub(crate) use imp::set_socket_option;
#[cfg(windows)]
pub(crate) use imp::stop_time_exceeded_reports;
pub(crate) const BATCH_SIZE: usize = imp::BATCH_SIZE;

#[derive(Debug, Copy, Clone)]
pub(crate) struct SocketSetup {
    /// Only set when Rama created and connected a socket it exclusively controls.
    #[cfg(target_os = "linux")]
    pub(crate) fixed_peer: Option<SocketAddr>,
    pub(crate) receive_original_destination: bool,
    pub(crate) receive_mark: bool,
    pub(crate) send_mark: bool,
    pub(crate) receive_gro: bool,
}

impl Default for SocketSetup {
    fn default() -> Self {
        Self {
            #[cfg(target_os = "linux")]
            fixed_peer: None,
            receive_original_destination: false,
            receive_mark: false,
            send_mark: false,
            receive_gro: true,
        }
    }
}

#[derive(Debug, Copy, Clone)]
pub(crate) struct SocketCapabilities {
    pub(crate) send_ecn: bool,
    pub(crate) receive_ecn: bool,
    pub(crate) send_source_ip: bool,
    pub(crate) receive_local_ip: bool,
    pub(crate) receive_interface: bool,
    pub(crate) receive_original_destination: bool,
    pub(crate) receive_mark: bool,
    pub(crate) send_mark: bool,
    pub(crate) receive_timestamp: bool,
    pub(crate) receive_truncation: bool,
}

#[derive(Debug, Copy, Clone)]
pub(crate) struct RecvMeta {
    pub(crate) addr: SocketAddr,
    pub(crate) len: usize,
    pub(crate) original_len: usize,
    pub(crate) stride: usize,
    pub(crate) ecn: Option<EcnCodepoint>,
    pub(crate) dst_ip: Option<IpAddr>,
    pub(crate) interface_index: Option<u32>,
    #[cfg(target_os = "linux")]
    pub(crate) mark: Option<u32>,
    pub(crate) original_destination: Option<SocketAddr>,
    pub(crate) timestamp: Option<Duration>,
    pub(crate) truncated: bool,
}

impl RecvMeta {
    #[inline(always)]
    pub(crate) fn segment_size(&self) -> Option<NonZeroUsize> {
        (self.stride < self.original_len)
            .then(|| NonZeroUsize::new(self.stride))
            .flatten()
    }
}

impl Default for RecvMeta {
    fn default() -> Self {
        Self {
            addr: SocketAddr::new(Ipv6Addr::UNSPECIFIED.into(), 0),
            len: 0,
            original_len: 0,
            stride: 0,
            ecn: None,
            dst_ip: None,
            interface_index: None,
            #[cfg(target_os = "linux")]
            mark: None,
            original_destination: None,
            timestamp: None,
            truncated: false,
        }
    }
}

#[derive(Debug, Clone)]
pub(crate) struct Transmit<'a> {
    pub(crate) destination: SocketAddr,
    pub(crate) ecn: Option<EcnCodepoint>,
    #[cfg(target_os = "linux")]
    pub(crate) mark: Option<u32>,
    pub(crate) contents: &'a [u8],
    pub(crate) segment_size: Option<usize>,
    pub(crate) src_ip: Option<IpAddr>,
    /// The IPv6 zone of `src_ip`, as the outgoing interface.
    pub(crate) src_interface: Option<u32>,
    #[cfg(target_os = "linux")]
    options: SendDatagramOptions,
}

impl<'a> Transmit<'a> {
    #[inline(always)]
    pub(crate) fn new(destination: SocketAddr, datagram: &SendDatagram<'a>) -> Self {
        Self {
            destination,
            ecn: datagram.ecn(),
            #[cfg(target_os = "linux")]
            mark: datagram.mark(),
            contents: datagram.payload(),
            segment_size: datagram.segment_size().map(NonZeroUsize::get),
            src_ip: datagram.source_ip(),
            src_interface: datagram.source_interface(),
            #[cfg(target_os = "linux")]
            options: datagram.options(),
        }
    }

    /// Only a selected source IP can produce a source-address control message.
    /// Source port selection has already been resolved against the bound socket.
    #[cfg(target_os = "linux")]
    #[inline(always)]
    fn needs_control_message(&self) -> bool {
        !self
            .options
            .without(SendDatagramOptions::SOURCE_PORT)
            .without(SendDatagramOptions::SOURCE_INTERFACE)
            .is_empty()
    }

    fn effective_segment_size(&self) -> Option<usize> {
        match self.segment_size? {
            size if size >= self.contents.len() => None,
            size => Some(size),
        }
    }
}

pub(crate) struct UdpSockRef<'a>(rama_net::socket::core::SockRef<'a>);

#[cfg(unix)]
impl<'socket, S> From<&'socket S> for UdpSockRef<'socket>
where
    S: AsFd,
{
    fn from(socket: &'socket S) -> Self {
        Self(socket.into())
    }
}

#[cfg(windows)]
impl<'socket, S> From<&'socket S> for UdpSockRef<'socket>
where
    S: AsSocket,
{
    fn from(socket: &'socket S) -> Self {
        Self(socket.into())
    }
}

/// Whether `destination` is the peer a connected socket is fixed to. Such a send names no
/// destination: some platforms refuse an explicit one on a connected socket.
#[inline(always)]
pub(crate) fn is_connected_peer(connected: Option<SocketAddr>, destination: SocketAddr) -> bool {
    let canonical = |address: SocketAddr| match address {
        SocketAddr::V6(v6) => match v6.ip().to_ipv4_mapped() {
            Some(ip) => SocketAddr::new(IpAddr::V4(ip), v6.port()),
            None => address,
        },
        SocketAddr::V4(_) => address,
    };
    connected.is_some_and(|peer| canonical(peer) == canonical(destination))
}

// A receive can report an asynchronous error for an earlier send. Linux sockets
// supplied by callers can have IP_RECVERR even without Rama's ICMP receiver.
#[inline(always)]
pub(crate) fn is_datagram_receive_error(error: &DatagramError) -> bool {
    let DatagramError::Io(io) = error else {
        return false;
    };
    #[cfg(any(target_os = "linux", target_os = "android"))]
    if unix::linux::errqueue::is_queued_error(io) {
        return true;
    }
    error.is_destination_unreachable() || is_datagram_too_large(io)
}
