//! Outgoing datagram descriptors.

use std::{
    io,
    net::{IpAddr, SocketAddr},
    num::NonZeroUsize,
};

use crate::{DatagramCapabilities, DatagramError, DatagramFeature, EcnCodepoint};
use rama_core::error::{BoxError, BoxErrorExt as _, ErrorExt as _};
use rama_net::address::{SocketAddress, ip::IntoCanonicalIpAddr};

#[inline]
pub(crate) fn resolve_destination_zone(
    destination: SocketAddress,
    interface: u32,
) -> Result<SocketAddress, DatagramError> {
    if destination.has_interface_conflict(interface)
        || (interface == 0 && destination.needs_interface_zone())
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            BoxError::from_static_str("missing or conflicting UDP destination zone")
                .context_field("destination", destination)
                .context_field("interface", interface),
        )
        .into());
    }
    Ok(destination.with_interface_zone(interface))
}

/// Per-packet options explicitly set on a [`SendDatagram`].
///
/// An option is present even when its value is zero or a socket would ignore it.
/// For example, a source interface can be set without selecting a source IP.
#[derive(Debug, Default, Copy, Clone, PartialEq, Eq)]
pub struct SendDatagramOptions(u8);

impl SendDatagramOptions {
    /// An ECN codepoint is set.
    pub const ECN: Self = Self(1 << 0);
    /// A packet mark is set.
    pub const MARK: Self = Self(1 << 1);
    /// A source IP is set.
    pub const SOURCE_IP: Self = Self(1 << 2);
    /// A source port is set.
    pub const SOURCE_PORT: Self = Self(1 << 3);
    /// A source interface is set.
    pub const SOURCE_INTERFACE: Self = Self(1 << 4);
    /// The payload describes a segmented send.
    pub const SEGMENTATION: Self = Self(1 << 5);

    const SOURCE_ENDPOINT: Self = Self(Self::SOURCE_IP.0 | Self::SOURCE_PORT.0);

    /// Whether there are no options in the set.
    #[must_use]
    #[inline(always)]
    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }

    /// Whether all of `options` are in the set.
    #[must_use]
    #[inline(always)]
    pub const fn contains(self, options: Self) -> bool {
        self.0 & options.0 == options.0
    }

    /// Remove `options` from the set.
    #[must_use]
    #[inline(always)]
    pub const fn without(self, options: Self) -> Self {
        Self(self.0 & !options.0)
    }

    #[inline(always)]
    fn set(&mut self, option: Self, enabled: bool) {
        self.0 = self.without(option).0 | if enabled { option.0 } else { 0 };
    }
}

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
    options: SendDatagramOptions,
    /// ECN codepoint to place in the IP traffic class.
    ecn: Option<EcnCodepoint>,
    mark: Option<u32>,
    source: SocketAddress,
    source_interface: u32,
    /// Size of each datagram except possibly the last when using segmentation.
    ///
    /// A segmented descriptor must represent at least two datagrams, so this
    /// value must be smaller than the payload length.
    segment_size: Option<NonZeroUsize>,
}

impl<'a> SendDatagram<'a> {
    /// Construct an ordinary unsegmented datagram.
    #[must_use]
    #[inline(always)]
    pub fn new(destination: impl Into<SocketAddress>, payload: &'a [u8]) -> Self {
        Self {
            destination: destination.into().into_canonical_ip_addr(),
            payload,
            options: SendDatagramOptions::default(),
            ecn: None,
            mark: None,
            source: SocketAddress::default_ipv4(0),
            source_interface: 0,
            segment_size: None,
        }
    }

    /// Reborrow the endpoint and all ancillary settings with different storage.
    pub(crate) const fn with_payload<'b>(self, payload: &'b [u8]) -> SendDatagram<'b> {
        SendDatagram { payload, ..self }
    }

    /// Options explicitly set on this descriptor. An empty set is a plain datagram.
    ///
    /// Use [`Self::validate`] to check payload limits and socket capabilities.
    #[must_use]
    #[inline(always)]
    pub const fn options(&self) -> SendDatagramOptions {
        self.options
    }

    /// Whether this descriptor has no per-packet send options.
    #[must_use]
    #[inline(always)]
    pub const fn is_plain(&self) -> bool {
        self.options.is_empty()
    }

    /// Destination address.
    #[must_use]
    #[inline(always)]
    pub const fn destination(&self) -> SocketAddress {
        self.destination
    }

    /// Datagram bytes, or concatenated segmented bytes.
    #[must_use]
    #[inline(always)]
    pub const fn payload(&self) -> &'a [u8] {
        self.payload
    }

    /// Selected ECN codepoint.
    #[must_use]
    #[inline(always)]
    pub const fn ecn(&self) -> Option<EcnCodepoint> {
        self.ecn
    }

    /// Explicit outgoing mark. `None` uses the socket default.
    #[must_use]
    #[inline(always)]
    pub const fn mark(&self) -> Option<u32> {
        self.mark
    }

    rama_utils::macros::generate_set_and_with! {
        /// Set or clear the mark for all segments of this send when the socket reports
        /// [`DatagramCapabilities::send_mark`] support at runtime.
        /// [`rama_net::socket::SocketOptions::mark`](https://docs.rs/rama-net/latest/rama_net/socket/opts/struct.SocketOptions.html#structfield.mark)
        /// is the compile-time-gated socket-wide default used when the datagram has no mark.
        #[inline(always)]
        pub fn mark(mut self, mark: Option<u32>) -> Self {
            self.options.set(SendDatagramOptions::MARK, mark.is_some());
            self.mark = mark;
            self
        }
    }

    /// Selected source IP.
    #[must_use]
    #[inline(always)]
    pub const fn source_ip(&self) -> Option<IpAddr> {
        if self.options.contains(SendDatagramOptions::SOURCE_IP) {
            Some(self.source.ip_addr())
        } else {
            None
        }
    }

    /// Selected source port.
    #[must_use]
    #[inline(always)]
    pub const fn source_port(&self) -> Option<u16> {
        if self.options.contains(SendDatagramOptions::SOURCE_PORT) {
            Some(self.source.port())
        } else {
            None
        }
    }

    /// Interface of the selected source.
    #[must_use]
    #[inline(always)]
    pub const fn source_interface(&self) -> Option<u32> {
        if self.options.contains(SendDatagramOptions::SOURCE_INTERFACE) {
            Some(self.source_interface)
        } else {
            None
        }
    }

    /// The native source address whenever a source IP is selected.
    #[must_use]
    #[inline]
    pub(crate) fn source_address(&self) -> Option<SocketAddress> {
        self.options
            .contains(SendDatagramOptions::SOURCE_IP)
            .then_some(self.source)
    }

    /// The selected source endpoint when both its IP and port are set.
    #[must_use]
    #[inline(always)]
    pub fn source_addr(&self) -> Option<SocketAddr> {
        self.options
            .contains(SendDatagramOptions::SOURCE_ENDPOINT)
            .then(|| {
                self.source
                    .with_interface_zone(self.source_interface().unwrap_or(0))
                    .into_std()
            })
    }

    rama_utils::macros::generate_set_and_with! {
        /// Select the source endpoint and replace the selected interface with its zone.
        #[inline(always)]
        pub fn source_addr(mut self, address: SocketAddr) -> Self {
            let address = SocketAddress::from_std(address).into_canonical_ip_addr();
            self.source = address;
            self.options.set(SendDatagramOptions::SOURCE_ENDPOINT, true);
            self.set_source_interface_from_address();
            self
        }
    }

    #[inline(always)]
    fn set_source_interface_from_address(&mut self) {
        let interface = std::num::NonZeroU32::new(self.source.scope_id());
        self.options
            .set(SendDatagramOptions::SOURCE_INTERFACE, interface.is_some());
        self.source_interface = interface.map_or(0, std::num::NonZeroU32::get);
    }

    /// Configured segment size.
    #[must_use]
    #[inline(always)]
    pub const fn segment_size(&self) -> Option<NonZeroUsize> {
        self.segment_size
    }

    rama_utils::macros::generate_set_and_with! {
        /// Set the ECN codepoint, or clear it to retain the socket default.
        #[inline(always)]
        pub fn ecn(mut self, ecn: Option<EcnCodepoint>) -> Self {
            self.options.set(SendDatagramOptions::ECN, ecn.is_some());
            self.ecn = ecn;
            self
        }
    }

    rama_utils::macros::generate_set_and_with! {
        /// Select the outgoing source IP.
        #[inline(always)]
        pub fn source_ip(mut self, source_ip: Option<IpAddr>) -> Self {
            self.options.set(SendDatagramOptions::SOURCE_IP, source_ip.is_some());
            let ip = source_ip.map(IntoCanonicalIpAddr::into_canonical_ip_addr);
            if ip != Some(self.source.ip_addr()) {
                self.source = match ip {
                    Some(ip) => SocketAddress::new(ip, self.source.port()),
                    None => SocketAddress::default_ipv4(self.source.port()),
                };
            }
            self
        }
    }

    rama_utils::macros::generate_set_and_with! {
        /// Select the outgoing source port.
        #[inline(always)]
        pub fn source_port(mut self, source_port: Option<u16>) -> Self {
            self.options.set(SendDatagramOptions::SOURCE_PORT, source_port.is_some());
            self.source.set_port(source_port.unwrap_or(0));
            self
        }
    }

    rama_utils::macros::generate_set_and_with! {
        /// Select the interface for the IPv6 source address.
        #[inline(always)]
        pub fn source_interface(mut self, source_interface: Option<u32>) -> Self {
            self.options.set(SendDatagramOptions::SOURCE_INTERFACE, source_interface.is_some());
            self.source_interface = source_interface.unwrap_or(0);
            self
        }
    }

    rama_utils::macros::generate_set_and_with! {
        /// Describe concatenated datagrams for a segmented send.
        ///
        /// The size must be smaller than the payload length. Callers adapting
        /// descriptors from another API must omit a one-segment value equal to
        /// the payload length.
        #[inline(always)]
        pub fn segment_size(mut self, segment_size: Option<NonZeroUsize>) -> Self {
            self.options.set(SendDatagramOptions::SEGMENTATION, segment_size.is_some());
            self.segment_size = segment_size;
            self
        }
    }

    /// Number of UDP datagrams represented by this descriptor.
    #[must_use]
    #[inline(always)]
    pub fn segment_count(self) -> usize {
        self.segment_size
            .map_or(1, |size| self.payload.len().div_ceil(size.get()).max(1))
    }

    /// Check this descriptor against what a socket with `capabilities` can send.
    #[inline(always)]
    pub fn validate(self, capabilities: DatagramCapabilities) -> Result<(), DatagramError> {
        self.validate_with_source_ip(&capabilities, self.source_ip())
    }

    #[inline]
    fn source_in_destination_family(&self, source: IpAddr) -> bool {
        source.is_ipv4() == self.destination.is_ipv4()
    }

    #[inline]
    pub(crate) fn validate_with_source_ip(
        &self,
        capabilities: &DatagramCapabilities,
        source_ip: Option<IpAddr>,
    ) -> Result<(), DatagramError> {
        if self.is_plain() && source_ip.is_none() {
            let max = capabilities.max_payload_for(self.destination);
            return if self.payload.len() <= max {
                Ok(())
            } else {
                Err(DatagramError::PayloadTooLarge {
                    len: self.payload.len(),
                    max,
                })
            };
        }
        if self.mark.is_some() && !capabilities.send_mark {
            return Err(DatagramError::Unsupported(DatagramFeature::SendMark));
        }
        if self.ecn.is_some() && !capabilities.send_ecn {
            return Err(DatagramError::Unsupported(DatagramFeature::SendEcn));
        }
        if source_ip.is_some() && !capabilities.send_source_ip {
            return Err(DatagramError::Unsupported(DatagramFeature::SendSourceIp));
        }
        if self.source_port().is_some() && !capabilities.send_source_port {
            return Err(DatagramError::Unsupported(DatagramFeature::SendSourcePort));
        }
        if let Some(source_ip) = source_ip
            && !self.source_in_destination_family(source_ip)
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
mod tests;
