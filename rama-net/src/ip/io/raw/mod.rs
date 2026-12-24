//! Linux IPv4 packet diagnostics for TCP and UDP.
//!
//! **A raw socket shares incoming packets with the kernel.** Binding an
//! interface, local IP and protocol selects which packets Rama sees.
//! It reserves no ports. Linux still processes the same traffic, including
//! packets for other applications on that address.
//!
//! # When to use a raw socket
//!
//! - Diagnose a handshake by inspecting the options and flags of an incoming
//!   SYN. For passive observation, call [super::PacketReceiverExt::recv]
//!   directly on the endpoint. Leave the connection to kernel TCP and
//!   avoid creating a sender or attaching a userspace stack.
//! - Compare a UDP datagram's IP headers with metadata from a kernel socket.
//!   The raw copy includes the IPv4 header after kernel reassembly.
//! - On an isolated test link, send a packet built by Rama and compare it
//!   with a capture at the peer to see which fields Linux filled in.
//!
//! For a proxy or service, use a kernel TCP listener or UDP socket. To run
//! a userspace stack, arrange for its flows to reach it exclusively. Use
//! [an in-memory pair](super::memory::linked_pair) in tests. On a live
//! tunnel, check that its routing keeps those flows out of host TCP and UDP.
//!
//! # What Linux delivers
//!
//! Opening an endpoint requires Linux, `CAP_NET_RAW` and Tokio I/O.
//! [Config::check] can run on any supported platform.
//!
//! | Mode | Result on Linux 7.0.14-linuxkit arm64 |
//! | --- | --- |
//! | IPv4 TCP | Complete packets. Kernel resets on 3/3 active and 3/3 passive attempts. |
//! | IPv4 UDP | Echo in both directions. Bound kernel socket also receives a copy. |
//! | IPv4 fragments | Reassembled by Linux before raw delivery. |
//! | IPv6 raw | Unsupported. The receive path omits the IPv6 base header (RFC 3542 §3). |
//! | Kernel-built headers, IPPROTO_RAW, other protocols | Unsupported for complete packet I/O. |
//!
//! In an isolated veth pair, the client saw a SYN-ACK and could report
//! local success even though the kernel had already sent a reset. On
//! passive open, the kernel replied with RST+ACK before the userspace
//! SYN-ACK. Disabling userspace unknown-flow resets protects unrelated
//! kernel flows. It cannot stop the kernel from resetting userspace flows.
//! See [RFC 9293 §3.5.2](https://www.rfc-editor.org/rfc/rfc9293.html#section-3.5.2).
//!
//! Without a kernel UDP binding, the kernel sent ICMP port unreachable
//! even when the raw UDP exchange succeeded. To see individual fragments
//! or outbound packets, capture at the link layer with
//! [packet(7)](https://man7.org/linux/man-pages/man7/packet.7.html).
//!
//! # Header ownership
//!
//! `IPPROTO_RAW` is transmit-only. `IP_HDRINCL` requires complete IPv4 packets
//! with transport checksums. Linux supplies length and header checksum
//! and can fill a zero source or ID. This endpoint requires the bound
//! source and a shared nonzero ID for fragments. It receives no separate
//! ICMP quotes for TCP or UDP. EMSGSIZE gives only an upper bound on
//! packet size. Other syscall errors can terminate a transport driver.
//! Offload can distort local observations. See
//! [raw(7)](https://man7.org/linux/man-pages/man7/raw.7.html).

use crate::ip::IpProtocol;
use std::{io, net::IpAddr};

/// Select incoming packets by local IP, interface and protocol.
/// The kernel retains its own TCP and UDP processing for every port.
#[derive(Clone, Copy, Debug)]
pub struct Config<'a> {
    /// Concrete local address. Wildcard binds are rejected.
    pub local: IpAddr,
    /// Linux network device name for SO_BINDTODEVICE.
    pub interface: &'a str,
    /// TCP or UDP. There is no wildcard raw receiver.
    pub protocol: IpProtocol,
    /// Caller supplies the complete IPv4 datagram.
    pub header: Header,
}

/// Only caller-built headers can carry a complete wire request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Header {
    /// Supply IP and transport headers, including checksums.
    Caller,
    /// Ask the kernel to prepend IP. Incompatible with complete-packet I/O.
    Kernel,
}

impl Config<'_> {
    /// Structural support only. No privilege, route or interface probes.
    pub fn check(&self) -> io::Result<()> {
        let unsupported = |reason| io::Error::new(io::ErrorKind::Unsupported, reason);
        if !cfg!(target_os = "linux") {
            return Err(unsupported("raw endpoints require Linux"));
        }
        if !self.local.is_ipv4() {
            return Err(unsupported("IPv6 raw receive omits the IP header"));
        }
        if self.header != Header::Caller {
            return Err(unsupported("complete packets require caller-built headers"));
        }
        if !matches!(self.protocol, IpProtocol::TCP | IpProtocol::UDP) {
            return Err(unsupported(
                "only protocol-specific TCP and UDP sockets support this endpoint",
            ));
        }
        if self.local.is_unspecified()
            || self.local.is_multicast()
            || self.interface.is_empty()
            || self.interface.len() >= 16
            || self.interface.contains('\0')
        {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        Ok(())
    }
}

#[cfg(target_os = "linux")]
mod linux;

#[cfg(target_os = "linux")]
pub use linux::{Endpoint, ReceiveStats, Sender};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn header_ownership() {
        let mut c = Config {
            local: IpAddr::from([192, 0, 2, 1]),
            protocol: IpProtocol::TCP,
            interface: "lab0",
            header: Header::Kernel,
        };
        let error = c.check().unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::Unsupported);
        assert!(error.to_string().contains(if cfg!(target_os = "linux") {
            "caller-built"
        } else {
            "Linux"
        }));
        c.header = Header::Caller;
        assert_eq!(c.check().is_ok(), cfg!(target_os = "linux"));
        c.protocol = IpProtocol::from(255);
        let error = c.check().unwrap_err();
        assert!(error.to_string().contains(if cfg!(target_os = "linux") {
            "protocol-specific"
        } else {
            "Linux"
        }));
        c.protocol = IpProtocol::UDP;
        c.local = IpAddr::from([0u16; 8]);
        let error = c.check().unwrap_err();
        assert!(error.to_string().contains(if cfg!(target_os = "linux") {
            "IPv6"
        } else {
            "Linux"
        }));
    }
}
