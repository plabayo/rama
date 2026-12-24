//! Observe incoming IPv4 packets on Linux.
//!
//! Use a raw socket when a diagnostic needs the IP header. A TCP proxy can
//! inspect SYN options, and a UDP relay can compare the traffic class on
//! incoming packets with its socket metadata. For passive observation,
//! call [super::PacketReceiverExt::recv] without creating a sender.
//!
//! The socket receives local traffic for one protocol across **all ports**
//! on the selected address and interface. Filter for the flow of interest.
//! Linux still processes these packets and can send TCP resets or ICMP
//! errors. Give a userspace transport exclusive delivery through a dedicated
//! packet path, such as a routed tunnel. See [raw(7)](https://man7.org/linux/man-pages/man7/raw.7.html)
//! and [RFC 9293 §3.5.2](https://www.rfc-editor.org/rfc/rfc9293.html#section-3.5.2).
//!
//! # Packet boundaries
//!
//! - TCP and UDP receives include the IPv4 header after kernel reassembly.
//!   To capture individual fragments or outbound traffic, use a link-layer
//!   capture such as [packet(7)](https://man7.org/linux/man-pages/man7/packet.7.html).
//! - IPv6 raw sockets deliver upper-layer bytes with separate metadata.
//!   They cannot supply the original packet required by [super::PacketReceiver]
//!   ([RFC 3542 §3](https://www.rfc-editor.org/rfc/rfc3542.html#section-3)).
//! - `IPPROTO_RAW` is send-only. This adapter requires a specific protocol
//!   and `IP_HDRINCL` so [super::PacketSender] accepts complete packets.
//!   Supply the bound source, transport checksum and a shared nonzero ID
//!   for fragments. Linux sets length and IP checksum and may replace a
//!   zero ID. Offload can leave local checksums incomplete.
//! - The socket receives no separate ICMP quotes for TCP or UDP.
//!   `EMSGSIZE` gives only an upper bound on packet size.
//!
//! Use [check] to validate [SocketOptions] without opening a socket.

use crate::socket::SocketOptions;
use std::io;

/// Validate the packet format and bind configuration without checking
/// permissions, interface availability or routing.
pub fn check(options: &SocketOptions) -> io::Result<()> {
    #[cfg(target_os = "linux")]
    {
        linux::selection(options).map(|_| ())
    }

    #[cfg(not(target_os = "linux"))]
    {
        let _ = options;
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "raw IPv4 packet I/O requires Linux",
        ))
    }
}

#[cfg(target_os = "linux")]
mod linux;

#[cfg(target_os = "linux")]
pub use linux::{RawIpv4Sender, RawIpv4Socket, RawIpv4Stats};

#[cfg(all(test, not(target_os = "linux")))]
mod tests {
    use super::*;

    #[test]
    fn raw_ipv4_requires_linux() {
        assert_eq!(
            check(&SocketOptions::default()).unwrap_err().kind(),
            io::ErrorKind::Unsupported
        );
    }
}
