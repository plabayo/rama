//! Outgoing datagram descriptors.

use std::{net::IpAddr, num::NonZeroUsize};

use crate::{DatagramCapabilities, DatagramError, DatagramFeature, EcnCodepoint};
use rama_net::address::{SocketAddress, ip::IntoCanonicalIpAddr as _};

/// Borrowed description of one outgoing datagram or segmented datagram group.
///
/// This type contains UDP packet metadata only. It has no connection, packet
/// number, retransmission, or upper-protocol semantics.
#[derive(Debug, Copy, Clone)]
#[non_exhaustive]
pub struct SendDatagram<'a> {
    /// Destination address.
    destination: SocketAddress,
    /// Datagram bytes, or concatenated bytes when `segment_size` is set.
    payload: &'a [u8],
    /// ECN codepoint to place in the IP traffic class.
    ecn: Option<EcnCodepoint>,
    mark: Option<u32>,
    /// Source IP to select for this datagram.
    source_ip: Option<IpAddr>,
    /// Source port to select for this datagram.
    source_port: Option<u16>,
    /// Interface of the selected source: the zone of an IPv6 link-local address.
    source_interface: Option<u32>,
    /// Size of each datagram except possibly the last when using segmentation.
    ///
    /// A segmented descriptor must represent at least two datagrams, so this
    /// value must be smaller than the payload length.
    segment_size: Option<NonZeroUsize>,
}

impl<'a> SendDatagram<'a> {
    /// Construct an ordinary unsegmented datagram.
    #[must_use]
    pub fn new(destination: impl Into<SocketAddress>, payload: &'a [u8]) -> Self {
        Self {
            destination: destination.into().into_canonical_ip_addr(),
            payload,
            ecn: None,
            mark: None,
            source_ip: None,
            source_port: None,
            source_interface: None,
            segment_size: None,
        }
    }

    /// Destination address.
    #[must_use]
    pub const fn destination(&self) -> SocketAddress {
        self.destination
    }

    /// Datagram bytes, or concatenated segmented bytes.
    #[must_use]
    pub const fn payload(&self) -> &'a [u8] {
        self.payload
    }

    /// Selected ECN codepoint.
    #[must_use]
    pub const fn ecn(&self) -> Option<EcnCodepoint> {
        self.ecn
    }

    /// Explicit outgoing mark. `None` uses the socket default.
    #[must_use]
    pub const fn mark(&self) -> Option<u32> {
        self.mark
    }

    rama_utils::macros::generate_set_and_with! {
        /// Set or clear the outgoing packet mark, which applies to all segments of this send.
        pub fn mark(mut self, mark: Option<u32>) -> Self {
            self.mark = mark;
            self
        }
    }

    /// Selected source IP.
    #[must_use]
    pub const fn source_ip(&self) -> Option<IpAddr> {
        self.source_ip
    }

    /// Selected source port.
    #[must_use]
    pub const fn source_port(&self) -> Option<u16> {
        self.source_port
    }

    /// Interface of the selected source.
    #[must_use]
    pub const fn source_interface(&self) -> Option<u32> {
        self.source_interface
    }

    /// Configured segment size.
    #[must_use]
    pub const fn segment_size(&self) -> Option<NonZeroUsize> {
        self.segment_size
    }

    rama_utils::macros::generate_set_and_with! {
        /// Set the ECN codepoint, or clear it to retain the socket default.
        pub fn ecn(mut self, ecn: Option<EcnCodepoint>) -> Self {
            self.ecn = ecn;
            self
        }
    }

    rama_utils::macros::generate_set_and_with! {
        /// Select the outgoing source IP.
        pub fn source_ip(mut self, source_ip: Option<IpAddr>) -> Self {
            self.source_ip = source_ip.map(|ip| ip.into_canonical_ip_addr());
            self
        }
    }

    rama_utils::macros::generate_set_and_with! {
        /// Select the outgoing source port.
        pub fn source_port(mut self, source_port: Option<u16>) -> Self {
            self.source_port = source_port;
            self
        }
    }

    rama_utils::macros::generate_set_and_with! {
        /// Select the interface of the source IP: an IPv6 link-local source (or
        /// destination) only means something with its zone. A socket applies it
        /// with an IPv6 source and ignores it otherwise.
        ///
        /// It rides along with the source IP, so without one it is dropped
        /// silently: to reach a link-local destination over a chosen
        /// interface, also select the source IP on it.
        pub fn source_interface(mut self, source_interface: Option<u32>) -> Self {
            self.source_interface = source_interface;
            self
        }
    }

    rama_utils::macros::generate_set_and_with! {
        /// Describe concatenated datagrams for a segmented send.
        ///
        /// The size must be smaller than the payload length. Callers adapting
        /// descriptors from another API must omit a one-segment value equal to
        /// the payload length.
        pub fn segment_size(mut self, segment_size: Option<NonZeroUsize>) -> Self {
            self.segment_size = segment_size;
            self
        }
    }

    /// Number of UDP datagrams represented by this descriptor.
    #[must_use]
    pub fn segment_count(self) -> usize {
        self.segment_size
            .map_or(1, |size| self.payload.len().div_ceil(size.get()).max(1))
    }

    /// Check this descriptor against what a socket with `capabilities` can send.
    pub fn validate(self, capabilities: DatagramCapabilities) -> Result<(), DatagramError> {
        self.validate_with_source_ip(&capabilities, self.source_ip)
    }

    #[inline]
    pub(crate) fn validate_with_source_ip(
        &self,
        capabilities: &DatagramCapabilities,
        source_ip: Option<IpAddr>,
    ) -> Result<(), DatagramError> {
        if self.mark.is_some() && !capabilities.send_mark {
            return Err(DatagramError::Unsupported(DatagramFeature::SendMark));
        }
        if self.ecn.is_some() && !capabilities.send_ecn {
            return Err(DatagramError::Unsupported(DatagramFeature::SendEcn));
        }
        if source_ip.is_some() && !capabilities.send_source_ip {
            return Err(DatagramError::Unsupported(DatagramFeature::SendSourceIp));
        }
        if self.source_port.is_some() && !capabilities.send_source_port {
            return Err(DatagramError::Unsupported(DatagramFeature::SendSourcePort));
        }
        if let Some(source_ip) = source_ip
            && source_ip.is_ipv4() != self.destination.ip_addr.is_ipv4()
        {
            return Err(DatagramError::SourceAddressFamilyMismatch {
                source: source_ip,
                destination: self.destination,
            });
        }
        let max_payload = capabilities.max_payload_for(self.destination);
        let Some(segment_size) = self.segment_size else {
            if self.payload.len() > max_payload {
                return Err(DatagramError::PayloadTooLarge {
                    len: self.payload.len(),
                    max: max_payload,
                });
            }
            return Ok(());
        };

        let segment_size = segment_size.get();
        if self.payload.is_empty()
            || segment_size >= self.payload.len()
            || segment_size > max_payload
        {
            return Err(DatagramError::InvalidSegmentSize {
                payload_len: self.payload.len(),
                segment_size,
            });
        }
        if capabilities.max_send_segments <= 1 {
            return Err(DatagramError::Unsupported(DatagramFeature::Segmentation));
        }

        let count = self.payload.len().div_ceil(segment_size);
        if count > capabilities.max_send_segments {
            return Err(DatagramError::TooManySegments {
                count,
                max: capabilities.max_send_segments,
            });
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::assert_matches;

    #[test]
    fn mark_builders_preserve_zero_and_clear_explicit_marks() {
        let mut datagram = SendDatagram::new(([127, 0, 0, 1], 443), b"");
        assert_eq!(datagram.mark(), None);
        assert_eq!(datagram.set_mark(0).mark(), Some(0));
        assert_eq!(
            datagram.maybe_set_mark(Some(u32::MAX)).mark(),
            Some(u32::MAX)
        );
        assert_eq!(datagram.unset_mark().mark(), None);
        assert_eq!(datagram.with_mark(0).mark(), Some(0));
        assert_eq!(
            datagram.maybe_with_mark(Some(7)).without_mark().mark(),
            None
        );
    }

    #[test]
    fn validates_family_payload_limits() {
        let capabilities = DatagramCapabilities::portable();
        let maximum = vec![0; crate::MAX_UDP_PAYLOAD_IPV4];
        let datagram = SendDatagram::new(([127, 0, 0, 1], 443), &maximum);
        datagram.validate(capabilities).unwrap();

        let payload = vec![0; crate::MAX_UDP_PAYLOAD_IPV4 + 1];
        let datagram = SendDatagram::new(([127, 0, 0, 1], 443), &payload);

        assert_matches!(
            datagram.validate(capabilities),
            Err(DatagramError::PayloadTooLarge { .. }),
        );
    }

    #[test]
    fn rejects_mismatched_source_family() {
        let mut capabilities = DatagramCapabilities::portable();
        capabilities.send_source_ip = true;
        let datagram = SendDatagram::new(([127, 0, 0, 1], 443), b"packet")
            .with_source_ip(IpAddr::V6(std::net::Ipv6Addr::LOCALHOST));

        assert_matches!(
            datagram.validate(capabilities),
            Err(DatagramError::SourceAddressFamilyMismatch { .. }),
        );
    }

    #[test]
    fn rejects_a_source_port_a_socket_cannot_select() {
        let datagram = SendDatagram::new(([127, 0, 0, 1], 443), b"packet").with_source_port(8443);
        assert_matches!(
            datagram.validate(DatagramCapabilities::portable()),
            Err(DatagramError::Unsupported(DatagramFeature::SendSourcePort)),
        );
        let mut capabilities = DatagramCapabilities::portable();
        capabilities.send_source_port = true;
        datagram.validate(capabilities).unwrap();
    }

    #[test]
    fn rejects_invalid_segmentation_and_unsupported_metadata() {
        let destination = SocketAddress::from(([127, 0, 0, 1], 443));
        assert_matches!(
            SendDatagram::new(destination, b"abc")
                .with_segment_size(NonZeroUsize::new(3).unwrap())
                .validate(DatagramCapabilities::portable()),
            Err(DatagramError::InvalidSegmentSize { .. }),
        );
        assert_matches!(
            SendDatagram::new(destination, b"abc")
                .with_ecn(EcnCodepoint::Ect0)
                .validate(DatagramCapabilities::portable()),
            Err(DatagramError::Unsupported(DatagramFeature::SendEcn)),
        );
    }

    #[test]
    fn canonicalizes_ipv4_mapped_addresses() {
        let mapped: SocketAddress = "[::ffff:127.0.0.1]:443".parse().unwrap();
        let datagram = SendDatagram::new(mapped, b"packet")
            .with_source_ip("::ffff:127.0.0.2".parse().unwrap());

        assert_eq!(
            datagram.destination(),
            SocketAddress::from(([127, 0, 0, 1], 443))
        );
        assert_eq!(datagram.source_ip(), Some([127, 0, 0, 2].into()));
    }

    #[test]
    fn enforces_the_segment_count_limit() {
        let mut capabilities = DatagramCapabilities::portable();
        capabilities.max_payload_ipv4 = 2;
        capabilities.max_send_segments = 2;
        let segment_size = NonZeroUsize::new(2).unwrap();

        let accepted =
            SendDatagram::new(([127, 0, 0, 1], 443), b"abcd").with_segment_size(segment_size);
        assert_eq!(accepted.segment_size(), Some(segment_size));
        assert_eq!(accepted.segment_count(), 2);
        accepted.validate(capabilities).unwrap();

        let rejected =
            SendDatagram::new(([127, 0, 0, 1], 443), b"abcde").with_segment_size(segment_size);
        assert_eq!(rejected.segment_count(), 3);
        assert_matches!(
            rejected.validate(capabilities),
            Err(DatagramError::TooManySegments { count: 3, max: 2 }),
        );

        let oversized_segment = SendDatagram::new(([127, 0, 0, 1], 443), b"abcd")
            .with_segment_size(NonZeroUsize::new(3).unwrap());
        assert_matches!(
            oversized_segment.validate(capabilities),
            Err(DatagramError::InvalidSegmentSize {
                payload_len: 4,
                segment_size: 3,
            }),
        );
    }
}
