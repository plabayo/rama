//! Private V1 records exchanged by trusted workers. Never decode these on
//! the public UDP socket. All integers use network byte order.
//!
//! The control stream carries a listener address and one record per owner.
//! Each owner supplies a connected datagram socket, so the socket itself
//! identifies the listener and generation. Read exactly one fixed record
//! at a time to avoid consuming the next socket-transfer marker.
//!
//! Each private datagram contains a fixed header followed by the UDP payload.
//! The fixed prefix allows scatter/gather I/O directly into the endpoint's
//! buffers. Its length is independent of the address families and the body
//! length comes from the datagram boundary.
//!
//! A peer can migrate and a wildcard listener needs the actual destination
//! for replies. Preserve both addresses, IPv6 flow and zone, ingress interface
//! and ECN. The public reader splits mixed-CID groups before forwarding.
//! A stride separates packets for one owner. Only the last may be shorter.

use super::{MAX_DRAIN, RoutingKey};
use crate::{
    EndpointConfig,
    driver::MAX_RECEIVE_SEGMENTS,
    proto::address::{decode_ip, encode_ip},
};
use rama_core::bytes::BufMut as _;
use rama_net::address::{SocketAddress, SocketAddressV6};
use rama_quic_proto::coding::{BufExt, BufMutExt as _};
use rama_udp::{DatagramMetadata, EcnCodepoint};
use std::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    num::NonZeroUsize,
    time::Duration,
};

pub(super) const PAYLOAD: usize = EndpointConfig::DEFAULT_MAX_UDP_PAYLOAD as usize;

// Debug builds check that each writer fills its declared record exactly.
// The V1 compatibility tests pin the bytes independently of these widths.
//
// Tagged IP and port, followed on IPv6 by flow information and scope.
// Use the encoded octets, independent of Rust's in-memory IP layout.
const FAMILY: usize = size_of::<u8>();
const PORT: usize = size_of::<u16>();
const IPV4: usize = FAMILY + Ipv4Addr::UNSPECIFIED.octets().len() + PORT;
pub(super) const ADDRESS: usize =
    FAMILY + Ipv6Addr::UNSPECIFIED.octets().len() + PORT + 2 * size_of::<u32>();
const IPV4_PADDING: [u8; ADDRESS - IPV4] = [0; ADDRESS - IPV4];

pub(super) fn encode_address(addr: SocketAddress) -> [u8; ADDRESS] {
    let mut record = [0; ADDRESS];
    let mut dst = record.as_mut_slice();
    encode_ip(&mut dst, addr.ip_addr());
    dst.write(addr.port());
    if let SocketAddress::V6(v6) = addr {
        dst.write(v6.flow_info);
        dst.write(v6.scope_id);
    } else {
        dst.put_slice(&IPV4_PADDING);
    }
    debug_assert!(dst.is_empty());
    record
}

pub(super) fn decode_address(bytes: &[u8; ADDRESS]) -> Option<SocketAddress> {
    let mut record = bytes.as_slice();
    let ip = decode_ip(&mut record)?;
    let port = BufExt::get(&mut record).ok()?;
    match ip {
        IpAddr::V4(_) => (record == IPV4_PADDING).then(|| SocketAddress::new(ip, port)),
        IpAddr::V6(ip) => Some(
            SocketAddressV6::new(
                ip,
                port,
                BufExt::get(&mut record).ok()?,
                BufExt::get(&mut record).ok()?,
            )
            .into(),
        ),
    }
}

// Peer, local destination, interface (0 if unknown), stride (0 for a
// single packet), then the two ECN bits or NO_ECN.
pub(super) const HEADER: usize =
    2 * ADDRESS + size_of::<u32>() + size_of::<u16>() + size_of::<u8>();
const NO_ECN: u8 = u8::MAX;

/// The reader has already bounded each individual segment by PAYLOAD.
pub(super) fn encode_header(meta: &DatagramMetadata) -> [u8; HEADER] {
    const { assert!(PAYLOAD <= u16::MAX as usize) };
    let stride = meta.segment_size.map_or(0, NonZeroUsize::get);
    debug_assert!(stride <= u16::MAX as usize);
    let mut bytes = [0; HEADER];
    let mut dst = bytes.as_mut_slice();
    dst.put_slice(&encode_address(meta.peer));
    dst.put_slice(&encode_address(meta.local));
    dst.write(meta.interface_index.unwrap_or_default());
    dst.write(stride as u16);
    dst.write(meta.ecn.map_or(NO_ECN, EcnCodepoint::bits));
    debug_assert!(dst.is_empty());
    bytes
}

/// The final spare byte in the receive vector detects truncation even on
/// systems that return the stored length instead of the original length.
pub(super) fn decode_header(
    bytes: &[u8; HEADER],
    received: usize,
    capacity: usize,
) -> Option<DatagramMetadata> {
    let len = received.checked_sub(HEADER)?;
    if len == 0 || len > capacity {
        return None;
    }
    let (peer, rest) = bytes.split_first_chunk::<ADDRESS>()?;
    let (local, mut path) = rest.split_first_chunk::<ADDRESS>()?;
    let mut meta = DatagramMetadata::empty();
    meta.peer = decode_address(peer)?;
    meta.local = decode_address(local)?;
    let index = BufExt::get::<u32>(&mut path).ok()?;
    meta.interface_index = (index != 0).then_some(index);
    meta.segment_size = NonZeroUsize::new(BufExt::get::<u16>(&mut path).ok()?.into());
    meta.ecn = match BufExt::get::<u8>(&mut path).ok()? {
        NO_ECN => None,
        bits @ 0..=3 => Some(EcnCodepoint::from_bits(bits)),
        _ => return None,
    };
    debug_assert!(path.is_empty());
    meta.len = len;
    meta.original_len = len;
    meta.validate(capacity).ok()?;
    if meta.segment_size.map_or(len, NonZeroUsize::get) > PAYLOAD
        || meta.segment_count() > MAX_RECEIVE_SEGMENTS
    {
        return None;
    }
    Some(meta)
}

#[derive(Clone, Copy)]
#[repr(u8)]
pub(super) enum FrameVersion {
    V1 = 1,
}

/// An owner's frame version, maximum grouped payload (zero disables
/// grouping), CID routing key and remaining lease in milliseconds.
/// Preserve the original owner's limits across repeated replacements.
/// Reject unsupported formats and limits before signalling READY.
pub(super) const ROUTE: usize =
    size_of::<u8>() + size_of::<u32>() + RoutingKey::SIZE + size_of::<u32>();

pub(super) struct RouteRecord {
    pub(super) format: FrameVersion,
    pub(super) group_limit: usize,
    pub(super) key: RoutingKey,
    pub(super) lease: Duration,
}

impl RouteRecord {
    pub(super) fn encode(&self) -> [u8; ROUTE] {
        const { assert!(PAYLOAD * MAX_RECEIVE_SEGMENTS <= u32::MAX as usize) };
        const { assert!(MAX_DRAIN.as_millis() <= u32::MAX as u128) };
        let mut bytes = [0; ROUTE];
        let mut dst = bytes.as_mut_slice();
        dst.write(self.format as u8);
        dst.write(self.group_limit as u32);
        dst.put_slice(&self.key.0);
        dst.write(self.lease.as_millis() as u32);
        debug_assert!(dst.is_empty());
        bytes
    }

    pub(super) fn decode(bytes: &[u8; ROUTE]) -> Option<Self> {
        let mut src = bytes.as_slice();
        let version = BufExt::get::<u8>(&mut src).ok()?;
        let format = match version {
            v if v == FrameVersion::V1 as u8 => FrameVersion::V1,
            _ => return None,
        };
        let group_limit = BufExt::get::<u32>(&mut src).ok()? as usize;
        let (key, mut rest) = src.split_first_chunk::<{ RoutingKey::SIZE }>()?;
        let lease = Duration::from_millis(BufExt::get::<u32>(&mut rest).ok()?.into());
        debug_assert!(rest.is_empty());
        if group_limit > PAYLOAD * MAX_RECEIVE_SEGMENTS || lease > MAX_DRAIN {
            return None;
        }
        Some(Self {
            format,
            group_limit,
            key: RoutingKey(*key),
            lease,
        })
    }
}
