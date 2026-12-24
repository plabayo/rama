//! Inspect a peer's SYN while kernel TCP handles the connection.
//!
//! On Linux, enable `rama_net::socket::tcp::set_tcp_save_syn` before the
//! handshake and call `record_saved_syn` on the accepted stream. This associates the SYN
//! with the connection without observing every port through a raw socket.
//! Use [syn] when you already have the complete IP packet.
//!
//! If the saved headers omit Fast Open data, [inspect_syn] returns
//! [CaptureError::Truncated]. On loopback or virtual links, checksum offload
//! can leave a complete SYN with a partial checksum. In that case
//! [SavedSyn::checksum_verified] is false.

use super::{
    Observation, Role,
    wire::{Flags, Segment},
};
use rama_net::ip::{
    IpPacketError, IpProtocol,
    dispatch::{Dispatcher, DropReason, Input},
};

use rama_core::extensions::Extension;
#[cfg(target_os = "linux")]
use rama_core::extensions::Extensions;
#[cfg(target_os = "linux")]
use rama_net::socket::{
    AsSocketRef,
    tcp::{SavedSynHeaders, take_tcp_saved_syn},
};
#[cfg(target_os = "linux")]
use std::{io, sync::Arc};

/// Why no complete SYN evidence could be produced.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CaptureError {
    /// TCP_SAVE_SYN was disabled on the listener.
    Disabled,
    /// No snapshot remains, including after a destructive read.
    Unavailable,
    /// The capture or the bounded extension prefix is incomplete.
    Truncated,
    /// Unsupported socket mode, IP extension or fragmented input.
    Unsupported,
    /// Malformed headers, role mismatch or failed strict checksum.
    Invalid,
}

/// Capture a complete inbound SYN or SYN-ACK for the given local role.
pub fn syn(bytes: &[u8], role: Role) -> Result<Observation, CaptureError> {
    decode(bytes, role, false).map(|s| s.observation)
}

/// Captured SYN headers may still have a partial checksum on virtual links.
/// Never use these as verified transport input.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SavedSyn {
    /// Inbound SYN for a passive local endpoint.
    pub observation: Observation,
    /// True only when the captured TCP pseudo-header checksum verified.
    pub checksum_verified: bool,
}

impl Extension for SavedSyn {}

/// Inspect a passive SYN captured via a raw socket or `TCP_SAVE_SYN` mode 1.
/// IPv4 and IPv6 input must include the IP header. A checksum mismatch is
/// reported in [SavedSyn::checksum_verified]. Use [syn] to reject mismatches.
pub fn inspect_syn(bytes: &[u8]) -> Result<SavedSyn, CaptureError> {
    decode(bytes, Role::Passive, true)
}

fn decode(
    bytes: &[u8],
    role: Role,
    allow_partial_checksum: bool,
) -> Result<SavedSyn, CaptureError> {
    Dispatcher::default()
        .dispatch(bytes, |protocol, input| {
            let Input::Packet { packet, payload } = input else {
                return None;
            };
            if protocol != IpProtocol::TCP {
                return None;
            }
            Some((packet, payload))
        })
        .map_err(|e| match e {
            DropReason::Malformed(IpPacketError::Truncated) => CaptureError::Truncated,
            DropReason::Malformed(_) | DropReason::Unhandled(_) => CaptureError::Invalid,
            _ => CaptureError::Unsupported,
        })
        .and_then(|(packet, payload)| {
            if packet.as_bytes().len() != bytes.len() {
                return Err(CaptureError::Invalid);
            }
            let (s, checksum_verified) =
                match Segment::parse(packet.source(), packet.destination(), payload) {
                    Ok(segment) => (segment, true),
                    Err(super::wire::Error::Checksum) if allow_partial_checksum => (
                        Segment::parse_headers(payload).map_err(|_err| CaptureError::Invalid)?,
                        false,
                    ),
                    Err(_) => return Err(CaptureError::Invalid),
                };
            if !s.header.flags.contains(Flags::SYN)
                || s.header.flags.intersects(Flags::RST | Flags::FIN)
                || s.header.flags.contains(Flags::ACK) != (role == Role::Active)
            {
                return Err(CaptureError::Invalid);
            }
            let observation = Observation::capture(role, packet, s);
            if observation.ip_options_len > observation.ip_options_or_extensions().len() {
                return Err(CaptureError::Truncated);
            }
            Ok(SavedSyn {
                observation,
                checksum_verified,
            })
        })
}

#[cfg(target_os = "linux")]
/// Save once at accept time, before handing the stream to other tasks.
/// Use fresh per-connection extensions. Readers use `get_arc::<SavedSyn>()`.
pub fn record_saved_syn(
    stream: &impl AsSocketRef,
    extensions: &mut Extensions,
) -> io::Result<Result<Arc<SavedSyn>, CaptureError>> {
    if let Some(saved) = extensions.self_get_arc::<SavedSyn>() {
        return Ok(Ok(saved));
    }
    Ok(take_saved_syn(stream)?.map(|syn| extensions.insert_arc(syn)))
}

/// Read once from the accepted socket and share the observation.
#[cfg(target_os = "linux")]
pub fn take_saved_syn(
    stream: &impl AsSocketRef,
) -> io::Result<Result<Arc<SavedSyn>, CaptureError>> {
    Ok(match take_tcp_saved_syn(stream)? {
        SavedSynHeaders::Disabled => Err(CaptureError::Disabled),
        SavedSynHeaders::Unavailable => Err(CaptureError::Unavailable),
        SavedSynHeaders::Unsupported => Err(CaptureError::Unsupported),
        SavedSynHeaders::Headers(bytes) => inspect_syn(&bytes).map(Arc::new),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(target_os = "linux")]
    use rama_net::socket::tcp::set_tcp_save_syn;
    #[cfg(target_os = "linux")]
    use std::net::{TcpListener, TcpStream};

    // Linux 7.0.14-linuxkit arm64, live IPv4 and IPv6
    // captures of synthetic traffic on an isolated veth pair. AF_PACKET
    // at peer egress matched local ingress with TX checksum, TSO, GSO
    // and GRO off. Only IP bytes and documentation addresses were kept.
    const SYN4: [u8; 60] = [
        0x45, 0x00, 0x00, 0x3c, 0x0e, 0x4e, 0x40, 0x00, 0x40, 0x06, 0xa8, 0x6a, 0xc0, 0x00, 0x02,
        0x02, 0xc0, 0x00, 0x02, 0x01, 0xca, 0x3b, 0x1b, 0x62, 0x46, 0x26, 0xae, 0xaf, 0x00, 0x00,
        0x00, 0x00, 0xa0, 0x02, 0xfa, 0xf0, 0x3d, 0x7c, 0x00, 0x00, 0x02, 0x04, 0x05, 0xb4, 0x04,
        0x02, 0x08, 0x0a, 0x73, 0x53, 0x3d, 0xc5, 0x00, 0x00, 0x00, 0x00, 0x01, 0x03, 0x03, 0x0a,
    ];

    const SYN6: [u8; 80] = [
        0x60, 0x02, 0x84, 0x61, 0x00, 0x28, 0x06, 0x40, 0x20, 0x01, 0x0d, 0xb8, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x20, 0x01, 0x0d, 0xb8, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0xc2, 0x5b, 0x1b, 0x62, 0xb0,
        0xdc, 0xb9, 0x59, 0x00, 0x00, 0x00, 0x00, 0xa0, 0x02, 0xfd, 0x20, 0xbf, 0x85, 0x00, 0x00,
        0x02, 0x04, 0x05, 0xa0, 0x04, 0x02, 0x08, 0x0a, 0x95, 0xc7, 0x52, 0x3a, 0x00, 0x00, 0x00,
        0x00, 0x01, 0x03, 0x03, 0x0a,
    ];

    #[test]
    fn saved_headers_and_offload() {
        for (packet, port, mss) in [(&SYN4[..], 51771, 1460), (&SYN6[..], 49755, 1440)] {
            let saved = inspect_syn(packet).unwrap();
            assert!(saved.checksum_verified);
            let obs = saved.observation;
            assert_eq!(obs, syn(packet, Role::Passive).unwrap());
            assert_eq!(obs.source.port(), port);
            assert_eq!(obs.packet_len, packet.len());
            assert_eq!((obs.hop_limit, obs.traffic_class), (64, 0));
            if let Some(v4) = obs.ipv4 {
                assert!(v4.dont_fragment);
                assert_eq!((v4.identification, obs.header.window), (0x0e4e, 64240));
            } else {
                assert_eq!((obs.flow_label, obs.header.window), (Some(0x28461), 64800));
            }
            assert_eq!(obs.destination.port(), 7010);
            assert_eq!(obs.options.bytes(), &packet[packet.len() - 20..]);
            assert_eq!(obs.options.offer().mss, Some(mss));
            for n in 0..packet.len() {
                assert_eq!(inspect_syn(&packet[..n]), Err(CaptureError::Truncated));
            }
            // Synthetic saved headers with four omitted Fast Open data bytes.
            let mut prefix = packet.to_vec();
            if packet.len() == 60 {
                prefix[3] += 4;
                prefix[11] -= 4;
            } else {
                prefix[5] += 4;
            }
            assert_eq!(inspect_syn(&prefix), Err(CaptureError::Truncated));
            let mut offload = packet.to_vec();
            offload[packet.len() - 24] ^= 1;
            assert!(!inspect_syn(&offload).unwrap().checksum_verified);
            assert_eq!(syn(&offload, Role::Passive), Err(CaptureError::Invalid));
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn listener_state_and_destructive_read() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let connect = || {
            let _client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
            listener.accept().unwrap().0
        };
        assert_eq!(
            take_saved_syn(&connect()).unwrap(),
            Err(CaptureError::Disabled)
        );
        set_tcp_save_syn(&listener, true).unwrap();
        let stream = connect();
        let mut ext = Extensions::new();
        let snapshot = record_saved_syn(&stream, &mut ext).unwrap().unwrap();
        let other = record_saved_syn(&stream, &mut ext).unwrap().unwrap();
        assert_eq!(
            take_saved_syn(&stream).unwrap(),
            Err(CaptureError::Unavailable)
        );
        assert!(Arc::ptr_eq(&snapshot, &other));
    }
}
