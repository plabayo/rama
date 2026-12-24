//! Use [Capture::ancillary] for the path and metadata of a datagram received
//! on a kernel socket. Use [Capture::packet] to inspect a complete IP packet,
//! for example to compare the IP length and UDP checksum with a peer capture.

use super::{
    Observation, ObservationSource, Path, Surplus,
    wire::{self, Options},
};
use crate::{DatagramError, DatagramFeature, DatagramMetadata};
use rama_net::ip::{
    IpPacket, IpProtocol,
    dispatch::{Dispatcher, Input},
};

/// Evidence from one complete IP packet or a kernel datagram receive.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Capture {
    /// Checked transport and IP headers detached from any live binding.
    Packet(Observation),
    /// Socket evidence only. No checksum, IP length, ID or options inferred.
    Ancillary {
        path: Path,
        metadata: DatagramMetadata,
    },
}

/// Reason a kernel receive could not supply one complete datagram path.
#[derive(Debug)]
pub enum CaptureError {
    /// The socket rejected the requested ancillary feature.
    Disabled(DatagramFeature),
    /// The local or peer IP address was unavailable.
    Unavailable,
    /// The datagram was not copied in full.
    Truncated,
    /// Split the coalesced entry before taking a per-datagram snapshot.
    Coalesced,
    /// Length or segmentation metadata is inconsistent.
    Invalid,
    /// The receive failed independently of metadata collection.
    Receive(DatagramError),
}

impl Capture {
    /// Convert one DatagramSocketExt::recv result without inventing fields.
    /// For an individual batch entry pass Ok(metadata).
    pub fn ancillary(entry: Result<DatagramMetadata, DatagramError>) -> Result<Self, CaptureError> {
        let metadata = entry.map_err(|error| match error {
            DatagramError::Unsupported(feature) => CaptureError::Disabled(feature),
            other => CaptureError::Receive(other),
        })?;
        if metadata.truncated || metadata.original_len > metadata.len {
            return Err(CaptureError::Truncated);
        }
        metadata
            .validate(metadata.len)
            .map_err(|_err| CaptureError::Invalid)?;
        if metadata.segment_size.is_some() {
            return Err(CaptureError::Coalesced);
        }
        let path = Path {
            local: metadata.local.into(),
            peer: metadata.peer.into(),
            interface: metadata.interface_index,
        };
        if path.local.ip().is_unspecified() || path.peer.ip().is_unspecified() {
            return Err(CaptureError::Unavailable);
        }
        Ok(Self::Ancillary { path, metadata })
    }

    /// Checked offline ingress. A UDP option fragment needs the stateful driver.
    pub fn packet(bytes: &[u8], interface: Option<u32>) -> Result<Self, wire::Error> {
        let packet = IpPacket::parse(bytes)?;
        if packet.as_bytes().len() != bytes.len() {
            return Err(wire::Error::Length);
        }
        let packet = Dispatcher::default()
            .dispatch_packet(packet, |proto, input| match input {
                Input::Packet { packet, .. } if proto == IpProtocol::UDP => Some(packet),
                _ => None,
            })
            .map_err(|_err| wire::Error::Protocol)?;
        let d = wire::Datagram::parse(packet, wire::Checksum::OmitIpv4, true)?;
        let options = match d.options {
            Options::Absent => Surplus::Absent,
            Options::Disabled => Surplus::Disabled,
            Options::Present(raw) => Surplus::Present(raw.into()),
            Options::Discarded(reason) => Surplus::Discarded(reason),
            Options::Fragment(_) => return Err(wire::Error::Options),
        };
        let (ip_options, next_header) =
            Observation::ip_fields(packet).ok_or(wire::Error::Protocol)?;
        Ok(Self::Packet(Observation {
            source: ObservationSource::Capture,
            ip_options: ip_options.map(Into::into),
            next_header,
            path: Path {
                local: d.header.destination,
                peer: d.header.source,
                interface,
            },
            header: d.header,
            packet_len: bytes.len(),
            udp_len: d.payload.len() + 8,
            checksum: d.checksum,
            options,
            generation: 0,
            binding: 0,
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rama_net::{address::SocketAddress, ip::io::memory::linked_pair};
    use std::io;

    // Linux 7.0.14-linuxkit arm64, live IPv4 and IPv6
    // captures of synthetic traffic on an isolated veth pair. AF_PACKET
    // at peer egress matched local ingress with TX checksum, TSO, GSO
    // and GRO off. Only IP bytes and documentation addresses were kept.
    const UDP4: [u8; 32] = [
        0x45, 0x00, 0x00, 0x20, 0xb8, 0x65, 0x40, 0x00, 0x40, 0x11, 0xfe, 0x63, 0xc0, 0x00, 0x02,
        0x02, 0xc0, 0x00, 0x02, 0x01, 0x1b, 0x58, 0x1b, 0x59, 0x00, 0x0c, 0x77, 0x4e, 0x65, 0x63,
        0x68, 0x6f,
    ];

    const UDP6: [u8; 52] = [
        0x60, 0x04, 0x57, 0xfc, 0x00, 0x0c, 0x11, 0x40, 0x20, 0x01, 0x0d, 0xb8, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x20, 0x01, 0x0d, 0xb8, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x1b, 0x58, 0x1b, 0x59, 0x00,
        0x0c, 0x9f, 0xdd, 0x65, 0x63, 0x68, 0x6f,
    ];

    #[tokio::test]
    async fn detached_capture_cannot_authorize_reply() {
        use crate::{
            DatagramSocket,
            userspace::{Policy, Stack},
        };
        let (endpoint, _peer) = linked_pair(2.try_into().unwrap(), 1500.try_into().unwrap());
        let (stack, _driver) = Stack::new(endpoint, Policy::default()).unwrap();
        let Capture::Packet(obs) = Capture::packet(&UDP4, None).unwrap() else {
            panic!()
        };
        let socket = stack.bind(obs.path.local).unwrap();
        let error = socket
            .create_sender()
            .reply(&obs, b"echo")
            .await
            .unwrap_err();
        assert!(
            matches!(error, DatagramError::Io(e) if e.kind() == io::ErrorKind::AddrNotAvailable)
        );
    }

    #[test]
    fn inspect_offloaded_headers_without_accepting_bad_checksums() {
        for packet in [&UDP4[..], &UDP6[..]] {
            let expected = wire::Header::inspect(IpPacket::parse(packet).unwrap()).unwrap();
            let mut offloaded = packet.to_vec();
            *offloaded.last_mut().unwrap() ^= 1;
            let ip = IpPacket::parse(&offloaded).unwrap();
            assert_eq!(wire::Header::inspect(ip).unwrap(), expected);
            assert_eq!(
                Capture::packet(&offloaded, None).unwrap_err(),
                wire::Error::Checksum
            );
        }
    }

    #[test]
    fn wire_and_ancillary_have_the_same_path() {
        for packet in [&UDP4[..], &UDP6[..]] {
            let Capture::Packet(obs) = Capture::packet(packet, Some(3)).unwrap() else {
                panic!()
            };
            assert_eq!(obs.path.peer.port(), 7000);
            assert_eq!(obs.path.local.port(), 7001);
            assert_eq!(obs.udp_len, 12);
            assert_eq!(obs.packet_len, packet.len());
            assert_eq!((obs.header.hop_limit, obs.header.traffic_class), (64, 0));
            assert_eq!(
                obs.header.ip,
                if obs.path.local.is_ipv4() {
                    wire::IpFields::V4 {
                        dont_fragment: true,
                        identification: 0xb865,
                    }
                } else {
                    wire::IpFields::V6 {
                        flow_label: 0x457fc,
                    }
                }
            );
            assert_eq!(
                obs.checksum,
                if obs.path.local.is_ipv4() {
                    0x774e
                } else {
                    0x9fdd
                }
            );
            let mut m = DatagramMetadata {
                local: obs.path.local.into(),
                peer: obs.path.peer.into(),
                interface_index: Some(3),
                len: 4,
                original_len: 4,
                ..Default::default()
            };
            assert_eq!(
                Capture::ancillary(Ok(m)).unwrap(),
                Capture::Ancillary {
                    path: obs.path,
                    metadata: m
                }
            );
            let mut unknown = m;
            unknown.local = SocketAddress::default_ipv4(7001);
            assert!(matches!(
                Capture::ancillary(Ok(unknown)),
                Err(CaptureError::Unavailable)
            ));
            m.truncated = true;
            assert!(matches!(
                Capture::ancillary(Ok(m)),
                Err(CaptureError::Truncated)
            ));
            for n in 0..packet.len() {
                Capture::packet(&packet[..n], None).unwrap_err();
            }
        }
        let feature = DatagramFeature::ReceiveLocalIp;
        assert!(matches!(
            Capture::ancillary(Err(DatagramError::Unsupported(feature))),
            Err(CaptureError::Disabled(DatagramFeature::ReceiveLocalIp))
        ));
        assert!(matches!(
            Capture::ancillary(Err(DatagramError::Closed)),
            Err(CaptureError::Receive(DatagramError::Closed))
        ));
    }
}
