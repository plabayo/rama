//! Inspect a peer's SYN or measure a controlled exchange with [Trace].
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

mod trace;
pub use trace::{PacketShape, Trace};

use super::{
    Observation, Role,
    wire::{Flags, Segment},
};
use rama_net::ip::{
    IpPacket, IpPacketError, IpProtocol,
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
    Observation::from_packet(parse_packet(bytes)?, role)
}

/// Captured SYN headers may still have a partial checksum on virtual links.
/// Never use these as verified transport input.
#[derive(Clone, Debug, PartialEq, Eq, Extension)]
#[extension(scope(connection))]
pub struct SavedSyn {
    /// Inbound SYN for a passive local endpoint.
    pub observation: Observation,
    /// True only when the captured TCP pseudo-header checksum verified.
    pub checksum_verified: bool,
}

/// Inspect a passive SYN captured via a raw socket or `TCP_SAVE_SYN` mode 1.
/// IPv4 and IPv6 input must include the IP header. A checksum mismatch is
/// reported in [SavedSyn::checksum_verified]. Use [syn] to reject mismatches.
pub fn inspect_syn(bytes: &[u8]) -> Result<SavedSyn, CaptureError> {
    decode(parse_packet(bytes)?, Role::Passive, true)
}

impl Observation {
    /// Inspect an inbound SYN or SYN-ACK from a parsed IP packet. Verifies
    /// the TCP checksum and preserves [IpPacket::is_reassembled].
    pub fn from_packet(packet: IpPacket<'_>, role: Role) -> Result<Self, CaptureError> {
        decode(packet, role, false).map(|s| s.observation)
    }
}

fn capture_error(reason: DropReason) -> CaptureError {
    match reason {
        DropReason::Malformed(IpPacketError::Truncated) => CaptureError::Truncated,
        DropReason::Malformed(_) | DropReason::Unhandled(_) => CaptureError::Invalid,
        _ => CaptureError::Unsupported,
    }
}

fn parse_packet(bytes: &[u8]) -> Result<IpPacket<'_>, CaptureError> {
    let packet = IpPacket::parse(bytes).map_err(|e| capture_error(e.into()))?;
    if packet.as_bytes().len() != bytes.len() {
        return Err(CaptureError::Invalid);
    }
    Ok(packet)
}

fn decode(
    packet: IpPacket<'_>,
    role: Role,
    allow_partial_checksum: bool,
) -> Result<SavedSyn, CaptureError> {
    let (s, checksum_verified) = segment(packet, allow_partial_checksum)?;
    if !s.header.is_opening() || s.header.flags.contains(Flags::ACK) != (role == Role::Active) {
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
}

fn segment(
    packet: IpPacket<'_>,
    allow_partial_checksum: bool,
) -> Result<(Segment<'_>, bool), CaptureError> {
    let payload = Dispatcher::default()
        .dispatch_packet(packet, |protocol, input| match input {
            Input::Packet { payload, .. } if protocol == IpProtocol::TCP => Some(payload),
            _ => None,
        })
        .map_err(capture_error)?;
    Ok(
        match Segment::parse(packet.source(), packet.destination(), payload) {
            Ok(segment) => (segment, true),
            Err(super::wire::Error::Checksum) if allow_partial_checksum => (
                Segment::parse_headers(payload).map_err(|_err| CaptureError::Invalid)?,
                false,
            ),
            Err(_) => return Err(CaptureError::Invalid),
        },
    )
}

#[cfg(target_os = "linux")]
/// Save once at accept time, before handing the stream to other tasks.
/// Use fresh per-connection extensions. Readers use `get_connection_ref::<SavedSyn>()`.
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

    use crate::userspace::{
        fixtures::{SYN4, SYN6},
        wire::MAX_WINDOW_SCALE,
    };

    #[test]
    fn saved_headers_and_offload() {
        for (packet, port, mss) in [(&SYN4[..], 51771, 1460), (&SYN6[..], 49755, 1440)] {
            let saved = inspect_syn(packet).unwrap();
            assert!(saved.checksum_verified);
            let obs = saved.observation;
            assert_eq!(obs, syn(packet, Role::Passive).unwrap());
            let ip = IpPacket::parse(packet).unwrap().mark_reassembled();
            let reassembled = Observation::from_packet(ip, Role::Passive).unwrap();
            assert!(reassembled.is_reassembled());
            assert_eq!(reassembled.options, obs.options);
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

    #[test]
    fn raw_options_preserve_values_ignored_or_clamped_by_negotiation() {
        let mut bytes = SYN4;
        bytes[40..].copy_from_slice(&[
            2, 4, 0, 0, 3, 3, 255, 8, 10, 0, 0, 0, 1, 0, 0, 0, 2, 0, 0, 7,
        ]);
        let saved = inspect_syn(&bytes).unwrap();
        let layout = saved.observation.options;
        let ip = IpPacket::parse(&bytes).unwrap();
        let raw = Segment::parse_headers(ip.upper_layer_payload().unwrap()).unwrap();
        assert!(
            raw.iter_options()
                .decoded()
                .eq(layout.iter_options().map(Ok))
        );
        let mut options = layout.iter_options();
        let mss = options.next().unwrap();
        assert_eq!(mss.mss(), Some(0));
        assert_eq!(mss.shape().value, Some(0));
        assert_eq!(mss.bytes(), &bytes[40..44]);
        assert_eq!(options.next().unwrap().window_scale(), Some(255));
        assert_eq!(options.next().unwrap().timestamp(), Some((1, 2)));
        assert_eq!(options.next().unwrap().padding(), Some([0, 7].as_slice()));
        assert!(options.next().is_none());
        let offer = layout.offer();
        assert_eq!(offer.mss, None);
        assert_eq!(offer.scale, Some(MAX_WINDOW_SCALE));
        assert_eq!(offer.timestamp, Some((1, 2)));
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
