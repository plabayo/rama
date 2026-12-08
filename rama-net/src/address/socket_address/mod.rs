use core::{
    fmt,
    hash::{Hash, Hasher},
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6},
    num::NonZeroU32,
    str::{FromStr, from_utf8},
};

#[cfg(all(feature = "std", not(windows)))]
use libc::{sockaddr_in as NativeSockAddrV4, sockaddr_in6 as NativeSockAddrV6};
use rama_core::error::{BoxError, BoxErrorExt as _, ErrorContext};
use rama_utils::macros::{generate_set_and_with, serde_str::impl_serde_str};
#[cfg(feature = "std")]
use socket2::SockAddr;
#[cfg(all(feature = "std", windows))]
use windows_sys::Win32::Networking::WinSock::{
    SOCKADDR_IN as NativeSockAddrV4, SOCKADDR_IN6 as NativeSockAddrV6,
};

use crate::{
    address::{Ipv6AddrWithOptZone, ip::private::is_private_ip, parse_utils::split_port_from_str},
    std::{string::String, vec::Vec},
};

mod v4;
mod v6;

pub use self::{v4::SocketAddressV4, v6::SocketAddressV6};

/// An IPv4 or IPv6 endpoint keyed by IP, port and applicable IPv6 scope.
/// Flow information is carried for I/O. Display and serde write the applicable scope.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum SocketAddress {
    V4(SocketAddressV4),
    V6(SocketAddressV6),
}

impl Hash for SocketAddress {
    #[inline]
    fn hash<H: Hasher>(&self, state: &mut H) {
        match self {
            Self::V4(address) => address.hash(state),
            Self::V6(address) => address.hash(state),
        }
    }
}

impl PartialEq<SocketAddr> for SocketAddress {
    #[inline]
    fn eq(&self, other: &SocketAddr) -> bool {
        *self == Self::from_std(*other)
    }
}

impl PartialEq<SocketAddress> for SocketAddr {
    #[inline]
    fn eq(&self, other: &SocketAddress) -> bool {
        other == self
    }
}

impl SocketAddress {
    /// Creates a socket address from an IP and port.
    #[must_use]
    #[inline(always)]
    pub const fn new(ip_addr: IpAddr, port: u16) -> Self {
        match ip_addr {
            IpAddr::V4(ip) => Self::V4(SocketAddressV4::new(ip, port)),
            IpAddr::V6(ip) => Self::V6(SocketAddressV6::new(ip, port, 0, 0)),
        }
    }

    /// Creates an IPv4 loopback address for the given port.
    #[must_use]
    #[inline(always)]
    pub const fn local_ipv4(port: u16) -> Self {
        Self::V4(SocketAddressV4::local(port))
    }

    /// Creates an IPv6 loopback address for the given port.
    #[must_use]
    #[inline(always)]
    pub const fn local_ipv6(port: u16) -> Self {
        Self::V6(SocketAddressV6::local(port))
    }

    /// Creates an unspecified IPv4 address for the given port.
    #[must_use]
    #[inline(always)]
    pub const fn default_ipv4(port: u16) -> Self {
        Self::V4(SocketAddressV4::default(port))
    }

    /// Creates an unspecified IPv6 address for the given port.
    #[must_use]
    #[inline(always)]
    pub const fn default_ipv6(port: u16) -> Self {
        Self::V6(SocketAddressV6::default(port))
    }

    /// Creates an IPv4 broadcast address for the given port.
    #[must_use]
    #[inline(always)]
    pub const fn broadcast_ipv4(port: u16) -> Self {
        Self::V4(SocketAddressV4::broadcast(port))
    }

    #[must_use]
    #[inline(always)]
    pub const fn ip_addr(&self) -> IpAddr {
        match self {
            Self::V4(addr) => IpAddr::V4(addr.ip),
            Self::V6(addr) => IpAddr::V6(addr.ip),
        }
    }

    #[must_use]
    #[inline(always)]
    pub const fn port(&self) -> u16 {
        match self {
            Self::V4(addr) => addr.port,
            Self::V6(addr) => addr.port,
        }
    }

    /// Returns the IPv6 scope ID, or zero for IPv4.
    #[must_use]
    #[inline(always)]
    pub const fn scope_id(&self) -> u32 {
        match self {
            Self::V4(_) => 0,
            Self::V6(addr) => addr.scope_id,
        }
    }

    /// Returns the IPv6 flow information, or zero for IPv4.
    #[must_use]
    #[inline(always)]
    pub const fn flow_info(&self) -> u32 {
        match self {
            Self::V4(_) => 0,
            Self::V6(addr) => addr.flow_info,
        }
    }

    #[must_use]
    #[inline(always)]
    pub const fn is_ipv4(&self) -> bool {
        matches!(self, Self::V4(_))
    }

    #[must_use]
    #[inline(always)]
    pub const fn is_ipv6(&self) -> bool {
        matches!(self, Self::V6(_))
    }

    #[must_use]
    #[inline(always)]
    pub const fn has_scope(&self) -> bool {
        self.scope_id() != 0
    }

    #[must_use]
    #[inline(always)]
    pub const fn is_plain(&self) -> bool {
        match self {
            Self::V4(_) => true,
            Self::V6(address) => address.is_plain(),
        }
    }

    /// Returns whether the IP is link-local unicast or non-global multicast.
    #[must_use]
    #[inline(always)]
    pub const fn is_scope_dependent(&self) -> bool {
        match self {
            Self::V4(_) => false,
            Self::V6(address) => address.is_scope_dependent(),
        }
    }

    /// Returns the scope ID when the address uses an interface zone and has one.
    #[must_use]
    #[inline(always)]
    pub const fn interface_zone(&self) -> Option<u32> {
        if self.has_scope() && self.is_scope_dependent() {
            Some(self.scope_id())
        } else {
            None
        }
    }

    /// Returns whether a selected interface conflicts with the address's zone.
    #[must_use]
    #[inline(always)]
    pub const fn has_interface_conflict(&self, interface: u32) -> bool {
        interface != 0 && matches!(self.interface_zone(), Some(zone) if interface != zone)
    }

    /// Compares IP and port regardless of scope or flow information.
    #[must_use]
    #[inline(always)]
    pub fn eq_ip_port(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::V4(left), Self::V4(right)) => left == right,
            (Self::V6(left), Self::V6(right)) => left.eq_ip_port(right),
            _ => false,
        }
    }

    /// Returns whether both addresses have identical native socket fields.
    #[must_use]
    #[inline(always)]
    pub fn eq_exact(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::V4(left), Self::V4(right)) => left == right,
            (Self::V6(left), Self::V6(right)) => left.eq_exact(right),
            _ => false,
        }
    }

    /// Returns whether the address needs a zone supplied by an interface.
    #[must_use]
    #[inline]
    pub const fn needs_interface_zone(&self) -> bool {
        match self {
            Self::V6(address) => address.needs_interface_zone(),
            Self::V4(_) => false,
        }
    }

    /// Returns whether the IP is specified and the port is nonzero.
    #[must_use]
    #[inline]
    pub const fn is_concrete_endpoint(&self) -> bool {
        self.port() != 0 && !self.ip_addr().is_unspecified()
    }

    /// Returns whether two addresses overlap for a same-family listener bind.
    #[must_use]
    #[inline(always)]
    pub fn overlaps(&self, other: &Self) -> bool {
        self.port() == other.port() && self.overlaps_bind_host(other)
    }

    /// Tests same-family bind overlap, including wildcard hosts.
    #[must_use]
    #[inline]
    pub fn overlaps_bind_host(&self, other: &Self) -> bool {
        self.is_ipv4() == other.is_ipv4() && self.matches_bind_host(other)
    }

    #[inline]
    fn matches_bind_host(&self, other: &Self) -> bool {
        self.ip_addr().is_unspecified()
            || other.ip_addr().is_unspecified()
            || self.with_port(other.port()) == *other
    }

    /// Supplies a missing scope for an IPv6 address that needs an interface.
    #[must_use]
    #[inline(always)]
    pub const fn with_interface_zone(self, interface: u32) -> Self {
        match self {
            Self::V4(_) => self,
            Self::V6(address) => Self::V6(address.with_interface_zone(interface)),
        }
    }

    /// Sets the native IPv6 scope ID on an IPv6 address.
    #[must_use]
    #[inline]
    pub const fn with_ipv6_scope_id(mut self, scope_id: u32) -> Self {
        if let Self::V6(address) = &mut self {
            address.scope_id = scope_id;
        }
        self
    }

    /// Returns whether the IP belongs to a private range.
    #[must_use]
    #[inline(always)]
    pub fn has_private_ip_addr(self) -> bool {
        is_private_ip(self.ip_addr())
    }

    #[must_use]
    #[inline(always)]
    pub const fn from_std(addr: SocketAddr) -> Self {
        match addr {
            SocketAddr::V4(addr) => Self::V4(SocketAddressV4::from_std(addr)),
            SocketAddr::V6(addr) => Self::V6(SocketAddressV6::from_std(addr)),
        }
    }

    #[must_use]
    #[inline(always)]
    /// Converts to a native address, whose equality also compares flow information.
    pub const fn into_std(self) -> SocketAddr {
        match self {
            Self::V4(addr) => SocketAddr::V4(addr.into_std()),
            Self::V6(addr) => SocketAddr::V6(addr.into_std()),
        }
    }

    #[inline(always)]
    fn update_ip(&mut self, ip_addr: IpAddr) {
        match (&mut *self, ip_addr) {
            (Self::V4(addr), IpAddr::V4(ip)) => addr.ip = ip,
            (Self::V6(addr), IpAddr::V6(ip)) => addr.ip = ip,
            _ => *self = Self::new(ip_addr, self.port()),
        }
    }

    generate_set_and_with! {
        /// Sets the IP, retaining IPv6 metadata when the address family is unchanged.
        #[inline(always)]
        pub fn ip(mut self, ip_addr: IpAddr) -> Self {
            self.update_ip(ip_addr);
            self
        }
    }

    generate_set_and_with! {
        /// Sets the IPv4 address.
        #[inline(always)]
        pub fn ipv4(mut self, ip_addr: Ipv4Addr) -> Self {
            self.set_ip(IpAddr::V4(ip_addr));
            self
        }
    }

    generate_set_and_with! {
        /// Sets the IPv6 address.
        #[inline(always)]
        pub fn ipv6(mut self, ip_addr: Ipv6Addr) -> Self {
            self.set_ip(IpAddr::V6(ip_addr));
            self
        }
    }

    #[inline(always)]
    fn update_port(&mut self, port: u16) {
        match self {
            Self::V4(addr) => addr.port = port,
            Self::V6(addr) => addr.port = port,
        }
    }

    generate_set_and_with! {
        /// Sets the port.
        #[inline(always)]
        pub fn port(mut self, port: u16) -> Self {
            self.update_port(port);
            self
        }
    }
}

#[cfg(feature = "std")]
impl From<SocketAddress> for SockAddr {
    #[inline]
    fn from(addr: SocketAddress) -> Self {
        addr.into_std().into()
    }
}

#[cfg(feature = "std")]
impl From<&SocketAddress> for SockAddr {
    #[inline]
    fn from(addr: &SocketAddress) -> Self {
        (*addr).into()
    }
}

#[cfg(feature = "std")]
impl TryFrom<SockAddr> for SocketAddress {
    type Error = BoxError;

    #[inline]
    fn try_from(addr: SockAddr) -> Result<Self, Self::Error> {
        Self::try_from(&addr)
    }
}

#[cfg(feature = "std")]
impl TryFrom<&SockAddr> for SocketAddress {
    type Error = BoxError;

    #[inline]
    fn try_from(addr: &SockAddr) -> Result<Self, Self::Error> {
        let minimum_len = if addr.is_ipv4() {
            size_of::<NativeSockAddrV4>()
        } else if addr.is_ipv6() {
            size_of::<NativeSockAddrV6>()
        } else {
            return Err(BoxError::from_static_str(
                "expected an IPv4 or IPv6 socket address",
            ))
            .context_field("family", addr.family());
        };
        if usize::try_from(addr.len()).map_or(true, |length| length < minimum_len) {
            return Err(BoxError::from_static_str("incomplete IP socket address"))
                .context_field("length", addr.len())
                .context_field("family", addr.family());
        }
        addr.as_socket()
            .map(Self::from_std)
            .ok_or_else(|| BoxError::from_static_str("expected an IPv4 or IPv6 socket address"))
            .context_field("family", addr.family())
    }
}

impl From<&Self> for SocketAddress {
    #[inline]
    fn from(address: &Self) -> Self {
        *address
    }
}

impl From<SocketAddr> for SocketAddress {
    #[inline]
    fn from(addr: SocketAddr) -> Self {
        Self::from_std(addr)
    }
}

impl From<&SocketAddr> for SocketAddress {
    #[inline]
    fn from(addr: &SocketAddr) -> Self {
        Self::from_std(*addr)
    }
}

impl From<SocketAddrV4> for SocketAddress {
    #[inline]
    fn from(addr: SocketAddrV4) -> Self {
        Self::V4(addr.into())
    }
}

impl From<SocketAddrV6> for SocketAddress {
    #[inline]
    fn from(addr: SocketAddrV6) -> Self {
        Self::V6(addr.into())
    }
}

impl From<SocketAddress> for SocketAddr {
    #[inline]
    fn from(addr: SocketAddress) -> Self {
        addr.into_std()
    }
}

impl From<SocketAddressV4> for SocketAddress {
    #[inline]
    fn from(addr: SocketAddressV4) -> Self {
        Self::V4(addr)
    }
}

impl TryFrom<SocketAddress> for SocketAddrV4 {
    type Error = BoxError;

    #[inline]
    fn try_from(addr: SocketAddress) -> Result<Self, Self::Error> {
        SocketAddressV4::try_from(addr).map(Into::into)
    }
}

impl TryFrom<SocketAddress> for SocketAddressV4 {
    type Error = BoxError;

    #[inline]
    fn try_from(addr: SocketAddress) -> Result<Self, Self::Error> {
        match addr {
            SocketAddress::V4(addr) => Ok(addr),
            SocketAddress::V6(_) => {
                Err(BoxError::from_static_str("expected an IPv4 socket address"))
            }
        }
    }
}

impl From<SocketAddressV6> for SocketAddress {
    #[inline]
    fn from(addr: SocketAddressV6) -> Self {
        Self::V6(addr)
    }
}

impl TryFrom<SocketAddress> for SocketAddrV6 {
    type Error = BoxError;

    #[inline]
    fn try_from(addr: SocketAddress) -> Result<Self, Self::Error> {
        SocketAddressV6::try_from(addr).map(Into::into)
    }
}

impl TryFrom<SocketAddress> for SocketAddressV6 {
    type Error = BoxError;

    #[inline]
    fn try_from(addr: SocketAddress) -> Result<Self, Self::Error> {
        match addr {
            SocketAddress::V6(addr) => Ok(addr),
            SocketAddress::V4(_) => {
                Err(BoxError::from_static_str("expected an IPv6 socket address"))
            }
        }
    }
}

impl From<(IpAddr, u16)> for SocketAddress {
    #[inline]
    fn from((ip, port): (IpAddr, u16)) -> Self {
        Self::new(ip, port)
    }
}

impl From<(Ipv4Addr, u16)> for SocketAddress {
    #[inline]
    fn from((ip, port): (Ipv4Addr, u16)) -> Self {
        Self::V4(SocketAddressV4::new(ip, port))
    }
}

impl From<([u8; 4], u16)> for SocketAddress {
    #[inline]
    fn from((ip, port): ([u8; 4], u16)) -> Self {
        (Ipv4Addr::from(ip), port).into()
    }
}

impl From<(Ipv6Addr, u16)> for SocketAddress {
    #[inline]
    fn from((ip, port): (Ipv6Addr, u16)) -> Self {
        Self::V6(SocketAddressV6::new(ip, port, 0, 0))
    }
}

impl From<([u16; 8], u16)> for SocketAddress {
    #[inline]
    fn from((ip, port): ([u16; 8], u16)) -> Self {
        (Ipv6Addr::from(ip), port).into()
    }
}

impl From<([u8; 16], u16)> for SocketAddress {
    #[inline]
    fn from((ip, port): ([u8; 16], u16)) -> Self {
        (Ipv6Addr::from(ip), port).into()
    }
}

impl fmt::Debug for SocketAddress {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if let Self::V6(addr) = self
            && addr.identity_scope() != 0
        {
            return f.debug_tuple("V6").field(addr).finish();
        }
        f.debug_struct("SocketAddress")
            .field("ip_addr", &self.ip_addr())
            .field("port", &self.port())
            .finish()
    }
}

/// Formats the IP, port and applicable IPv6 scope ID.
impl fmt::Display for SocketAddress {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::V4(addr) => fmt::Display::fmt(addr, f),
            Self::V6(addr) => fmt::Display::fmt(addr, f),
        }
    }
}

impl FromStr for SocketAddress {
    type Err = BoxError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::try_from(s)
    }
}

impl TryFrom<String> for SocketAddress {
    type Error = BoxError;

    fn try_from(s: String) -> Result<Self, Self::Error> {
        s.as_str().try_into()
    }
}

impl TryFrom<&String> for SocketAddress {
    type Error = BoxError;

    fn try_from(value: &String) -> Result<Self, Self::Error> {
        value.as_str().try_into()
    }
}

impl TryFrom<&str> for SocketAddress {
    type Error = BoxError;

    #[inline]
    fn try_from(s: &str) -> Result<Self, Self::Error> {
        Self::parse_with_zone_lookup(s, crate::address::reject_named_zone)
    }
}

impl SocketAddress {
    /// Parses like [`FromStr`], asking `lookup` for an IPv6 zone that is not a number.
    ///
    /// See [`Ipv6AddrWithOptZone::parse_with_zone_lookup`].
    pub fn parse_with_zone_lookup<E: Into<BoxError>>(
        s: &str,
        lookup: impl FnOnce(&str) -> Result<NonZeroU32, E>,
    ) -> Result<Self, BoxError> {
        let (host, port) = split_port_from_str(s)?;
        // Only an IPv6 literal is bracketed, and only a bracketed one can carry a zone.
        if let Some(literal) = host.strip_prefix('[') {
            let literal = literal
                .strip_suffix(']')
                .context("parse ip address from socket address")?;
            let address = Ipv6AddrWithOptZone::parse_with_zone_lookup(literal, lookup)
                .context("parse ip address from socket address")?;
            return Ok(Self::V6(address.with_port(port)));
        }
        match host.parse::<IpAddr>() {
            Ok(IpAddr::V4(ip)) => Ok(Self::new(IpAddr::V4(ip), port)),
            Ok(IpAddr::V6(_)) => Err(BoxError::from_static_str(
                "missing brackets for IPv6 address with port",
            )),
            Err(_) => Err(BoxError::from_static_str(
                "parse ip address from socket address",
            )),
        }
    }
}

impl TryFrom<Vec<u8>> for SocketAddress {
    type Error = BoxError;

    fn try_from(bytes: Vec<u8>) -> Result<Self, Self::Error> {
        Self::try_from(bytes.as_slice())
    }
}

impl TryFrom<&[u8]> for SocketAddress {
    type Error = BoxError;

    fn try_from(bytes: &[u8]) -> Result<Self, Self::Error> {
        let s = from_utf8(bytes).context("parse sock address from bytes")?;
        s.try_into()
    }
}

impl_serde_str!(display SocketAddress);

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_hash::hash;
    use ahash::HashSet;
    use serde_json::{from_str as from_json, to_string as to_json};
    use std::collections::BTreeSet;

    #[test]
    fn endpoint_requirements_distinguish_interface_zones_and_wildcards() {
        let link: SocketAddress = "[fe80::1]:443".parse().unwrap();
        let site: SocketAddress = "[ff05::1]:443".parse().unwrap();
        assert!(link.needs_interface_zone());
        assert!(!link.with_ipv6_scope_id(3).needs_interface_zone());
        assert!(site.needs_interface_zone());
        assert!(!SocketAddress::local_ipv4(443).needs_interface_zone());
        assert!(!SocketAddress::local_ipv6(443).needs_interface_zone());
        assert!(SocketAddress::local_ipv6(443).is_concrete_endpoint());
        assert!(!SocketAddress::local_ipv6(0).is_concrete_endpoint());
        assert!(!SocketAddress::default_ipv4(443).is_concrete_endpoint());
    }

    #[cfg(feature = "std")]
    #[test]
    fn rejects_a_shortened_ipv6_sockaddr() {
        let mut address = SockAddr::from(SocketAddress::local_ipv6(443));
        let short = SockAddr::from(SocketAddress::local_ipv4(443)).len();
        // SAFETY: the entire backing address remains initialized.
        unsafe { address.set_length(short) };
        SocketAddress::try_from(&address).unwrap_err();
    }

    #[test]
    fn overlapping_binds_require_the_same_zone() {
        let known: SocketAddress = "[fe80::1%3]:443".parse().unwrap();
        assert!(!known.overlaps(&"[fe80::1]:443".parse().unwrap()));
        assert!(!known.overlaps(&"[fe80::1%4]:443".parse().unwrap()));
        assert!(!known.overlaps(&"[fe80::1%3]:444".parse().unwrap()));
    }

    #[test]
    fn parses_a_numeric_scope_with_a_padded_port() {
        let address: SocketAddress = "[fe80::1%3]:000000080".parse().unwrap();
        assert_eq!(address, "[fe80::1%3]:80".parse::<SocketAddress>().unwrap());
    }

    #[test]
    fn scoped_ipv6_conversions_preserve_the_endpoint() {
        let ip = "fe80::1".parse::<Ipv6Addr>().unwrap();
        let peer = SocketAddrV6::new(ip, 443, 7, 3);
        let std_peer = SocketAddr::V6(peer);
        let variant = SocketAddressV6::from(peer);

        for address in [
            SocketAddress::from(peer),
            std_peer.into(),
            (&std_peer).into(),
            variant.into(),
        ] {
            assert_eq!(address.into_std(), std_peer);
            assert_eq!(SocketAddrV6::try_from(address).unwrap(), peer);
            assert!(
                SocketAddressV6::try_from(address)
                    .unwrap()
                    .eq_exact(&variant)
            );
            assert_eq!(address.scope_id(), peer.scope_id());
            assert_eq!(address.flow_info(), peer.flowinfo());
            let mut changed_port = peer;
            changed_port.set_port(peer.port() + 1);
            assert_eq!(
                address.with_port(changed_port.port()).into_std(),
                SocketAddr::V6(changed_port)
            );
        }
    }

    #[cfg(feature = "std")]
    #[test]
    fn scoped_ipv6_survives_sockaddr_conversion() {
        let peer = SocketAddrV6::new("fe80::1".parse().unwrap(), 443, 7, 3);
        let address = SocketAddress::from(peer);
        for raw in [SockAddr::from(address), SockAddr::from(&address)] {
            assert_eq!(raw.as_socket_ipv6(), Some(peer));
            assert_eq!(
                SocketAddress::try_from(&raw).unwrap().into_std(),
                SocketAddr::V6(peer)
            );
            assert_eq!(
                SocketAddress::try_from(raw).unwrap().into_std(),
                SocketAddr::V6(peer)
            );
        }
    }

    #[test]
    fn ipv6_keys_distinguish_scopes_and_ignore_flow_information() {
        let peer = SocketAddressV6::new("fe80::1".parse().unwrap(), 443, 7, 3);
        let other_link = SocketAddressV6 {
            scope_id: 4,
            ..peer
        };
        let other_flow = SocketAddressV6 {
            flow_info: 8,
            ..peer
        };
        assert_ne!(peer, other_link);
        assert!(peer < other_link);
        assert!(peer.eq_ip_port(&other_link));
        assert_eq!(peer, other_flow);
        assert!(!peer.eq_exact(&other_flow));

        let [peer, other_link, other_flow] =
            [peer, other_link, other_flow].map(SocketAddress::from);
        assert_ne!(peer, other_link);
        assert!(peer.eq_ip_port(&other_link));
        assert_eq!(peer, other_flow);
        assert!(peer.eq_exact(&peer));
        assert!(!peer.eq_exact(&other_link));
        assert!(!peer.eq_exact(&other_flow));

        let addresses = [peer, other_link, other_flow];
        assert_eq!(addresses.into_iter().collect::<HashSet<_>>().len(), 2);
        assert_eq!(
            BTreeSet::from(addresses).into_iter().collect::<Vec<_>>(),
            addresses[..2]
        );
    }

    #[test]
    fn unzoned_ipv6_hash_only_contributes_its_ip_and_port() {
        let ip = "fe80::1".parse().unwrap();
        let port = 443;
        let address = SocketAddressV6::new(ip, port, 7, 0);
        assert_eq!(hash(&address), hash(&(ip, port)));
    }

    #[test]
    fn endpoint_identity_counts_only_applicable_scope_and_preserves_family() {
        for (ip, depends_on_scope) in [
            ("fe80::1", true),
            ("ff01::1", true),
            ("ff02::1", true),
            ("ff05::1", true),
            ("ff18::1", true),
            ("ff00::1", false),
            ("ff0e::1", false),
            ("ff0f::1", false),
            ("2001:db8::1", false),
            ("fc00::1", false),
            ("::", false),
            ("::1", false),
            ("::127.0.0.1", false),
            ("::ffff:127.0.0.1", false),
        ] {
            let ip = ip.parse::<Ipv6Addr>().unwrap();
            let unscoped = SocketAddress::from((ip, 443));
            let scoped = SocketAddress::from(SocketAddressV6::new(ip, 443, 7, 3));
            assert_eq!(scoped.is_scope_dependent(), depends_on_scope);
            assert_eq!(scoped != unscoped, depends_on_scope);
            assert!(scoped.eq_ip_port(&unscoped));
            assert!(!scoped.eq_exact(&unscoped));
            let keys = [scoped, unscoped];
            let count = if depends_on_scope { 2 } else { 1 };
            assert_eq!(keys.into_iter().collect::<HashSet<_>>().len(), count);
            assert_eq!(BTreeSet::from(keys).len(), count);
        }
        let mapped: SocketAddress = "[::ffff:127.0.0.1%3]:443".parse().unwrap();
        let native = SocketAddress::local_ipv4(443);
        assert_ne!(mapped, native);
        assert!(!mapped.eq_ip_port(&native));
        let keys = [mapped, native];
        assert_eq!(keys.into_iter().collect::<HashSet<_>>().len(), 2);
        assert_eq!(BTreeSet::from(keys).len(), 2);
    }

    #[test]
    fn a_site_scope_is_address_identity() {
        let unscoped: SocketAddress = "[ff05::1]:443".parse().unwrap();
        let scoped: SocketAddress = "[ff05::1%3]:443".parse().unwrap();
        assert_ne!(unscoped, scoped);
        assert_eq!(unscoped.with_interface_zone(3), scoped);
        assert_eq!(scoped.interface_zone(), Some(3));
    }

    #[test]
    fn global_ipv6_text_omits_scope_but_native_conversion_retains_it() {
        let native: SocketAddrV6 = "[2001:db8::1%5]:443".parse().unwrap();
        let address = SocketAddressV6::from(native);
        let endpoint = SocketAddress::from(address);
        let plain = "[2001:db8::1]:443";
        assert_eq!(address.to_string(), plain);
        assert_eq!(endpoint.to_string(), plain);
        let json = to_json(plain).unwrap();
        assert_eq!(to_json(&address).unwrap(), json);
        assert_eq!(to_json(&endpoint).unwrap(), json);
        assert!(
            !from_json::<SocketAddress>(&json)
                .unwrap()
                .eq_exact(&endpoint)
        );
        assert_eq!(SocketAddrV6::from(address), native);
        assert_eq!(endpoint.into_std(), SocketAddr::V6(native));
    }

    #[test]
    fn replacing_ip_retains_metadata_only_within_the_ipv6_family() {
        let peer = SocketAddressV6::new("fe80::1".parse().unwrap(), 443, 7, 3);
        let new_ip = "fe80::2".parse().unwrap();
        let mut address = SocketAddress::from(peer);
        address.set_ipv6(new_ip);
        assert_eq!(
            SocketAddrV6::try_from(address).unwrap(),
            SocketAddressV6 { ip: new_ip, ..peer }.into_std(),
        );
        address.set_ipv4(Ipv4Addr::LOCALHOST);
        address.set_ipv6(new_ip);
        assert_eq!(
            SocketAddrV6::try_from(address).unwrap(),
            SocketAddrV6::new(new_ip, peer.port, 0, 0),
        );
    }

    #[cfg(all(feature = "std", unix))]
    #[test]
    fn unix_sockaddrs_cannot_be_converted_to_ip_endpoints() {
        let address = SockAddr::unix("/tmp/rama-address-test.sock").unwrap();
        SocketAddress::try_from(&address).unwrap_err();
        SocketAddress::try_from(address).unwrap_err();
    }

    #[test]
    fn unscoped_display_ignores_width_and_precision() {
        for address in [SocketAddress::local_ipv4(80), SocketAddress::local_ipv6(80)] {
            let expected = match address.ip_addr() {
                IpAddr::V4(ip) => format!("{ip}:{}", address.port()),
                IpAddr::V6(ip) => format!("[{ip}]:{}", address.port()),
            };
            assert_eq!(format!("{address:>25.3}"), expected);
            assert_eq!(
                format!("{address:?}"),
                format!(
                    "SocketAddress {{ ip_addr: {:?}, port: {} }}",
                    address.ip_addr(),
                    address.port()
                ),
            );
        }
    }

    #[test]
    fn ipv4_variant_round_trips_and_parses_legacy_ports() {
        let native = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 80);
        let address = SocketAddressV4::from(native);
        assert_eq!(SocketAddrV4::from(address), native);
        assert_eq!(
            SocketAddressV4::try_from(SocketAddress::from(address)).unwrap(),
            address
        );
        assert_eq!(
            "127.0.0.1:00000080".parse::<SocketAddressV4>().unwrap(),
            address
        );
        "[::1]:80".parse::<SocketAddressV4>().unwrap_err();
        assert_eq!(format!("{address:>25.3}"), native.to_string());
        assert_eq!(
            from_json::<SocketAddressV4>(&to_json(&address).unwrap()).unwrap(),
            address
        );
        assert_eq!(
            SocketAddress::from(SocketAddressV4::default(80)),
            SocketAddress::default_ipv4(80)
        );
        assert_eq!(
            SocketAddress::from(SocketAddressV4::broadcast(80)),
            SocketAddress::broadcast_ipv4(80)
        );
    }

    #[test]
    fn ipv6_variant_and_enum_round_trip_scope_through_text_and_serde() {
        let native = SocketAddrV6::new("fe80::1".parse().unwrap(), 443, 7, 3);
        let address = SocketAddressV6::from(native);
        let endpoint = SocketAddress::from(address);
        assert_eq!(SocketAddrV6::from(address), native);
        assert_eq!(
            SocketAddressV6::try_from(endpoint).unwrap().into_std(),
            native
        );
        "127.0.0.1:80".parse::<SocketAddressV6>().unwrap_err();
        assert_eq!(format!("{address:>25.3}"), native.to_string());
        assert_eq!(
            address.to_string().parse::<SocketAddressV6>().unwrap(),
            address
        );
        let json = to_json(&address).unwrap();
        assert_eq!(json, to_json(&endpoint).unwrap());
        let decoded = from_json::<SocketAddressV6>(&json).unwrap();
        assert_eq!(decoded, address);
        assert_eq!(decoded.flow_info, 0);
        let decoded = from_json::<SocketAddress>(&json).unwrap();
        assert_eq!(decoded, endpoint);
        assert_eq!(decoded.scope_id(), native.scope_id());
        assert_eq!(decoded.flow_info(), 0);
        assert_eq!(
            SocketAddress::from(SocketAddressV6::default(80)),
            SocketAddress::default_ipv6(80)
        );
        assert_eq!(
            "[::1]:00000080".parse::<SocketAddressV6>().unwrap(),
            SocketAddressV6::local(80)
        );
    }

    fn assert_eq(s: &str, sock_address: SocketAddress, ip_addr: &str, port: u16) {
        assert_eq!(sock_address.ip_addr().to_string(), ip_addr, "parsing: {s}");
        assert_eq!(sock_address.port(), port, "parsing: {s}");
    }

    #[test]
    fn test_parse_valid() {
        for (s, (expected_ip_addr, expected_port)) in [
            ("[::1]:80", ("::1", 80)),
            ("127.0.0.1:80", ("127.0.0.1", 80)),
            ("127.0.0.1:00000080", ("127.0.0.1", 80)),
            ("[::1]:00000080", ("::1", 80)),
            (
                "[2001:db8:3333:4444:5555:6666:7777:8888]:80",
                ("2001:db8:3333:4444:5555:6666:7777:8888", 80),
            ),
        ] {
            let msg = format!("parsing '{s}'");

            assert_eq(s, s.parse().expect(&msg), expected_ip_addr, expected_port);
            assert_eq(
                s,
                s.try_into().expect(&msg),
                expected_ip_addr,
                expected_port,
            );
            assert_eq(
                s,
                s.to_owned().try_into().expect(&msg),
                expected_ip_addr,
                expected_port,
            );
            assert_eq(
                s,
                s.as_bytes().try_into().expect(&msg),
                expected_ip_addr,
                expected_port,
            );
            assert_eq(
                s,
                s.as_bytes().to_vec().try_into().expect(&msg),
                expected_ip_addr,
                expected_port,
            );
        }
    }

    #[test]
    fn test_parse_invalid() {
        for s in [
            "",
            "-",
            ".",
            ":",
            ":80",
            "-.",
            ".-",
            "::1",
            "127.0.0.1",
            "[::1]",
            "2001:db8:3333:4444:5555:6666:7777:8888",
            "[2001:db8:3333:4444:5555:6666:7777:8888]",
            "example.com",
            "example.com:",
            "example.com:-1",
            "example.com:999999",
            "example.com:80",
            "example:com",
            "[127.0.0.1]:80",
            "2001:db8:3333:4444:5555:6666:7777:8888:80",
        ] {
            let msg = format!("parsing '{s}'");
            assert!(s.parse::<SocketAddress>().is_err(), "{msg}");
            assert!(SocketAddress::try_from(s).is_err(), "{msg}");
            assert!(SocketAddress::try_from(s.to_owned()).is_err(), "{msg}");
            assert!(SocketAddress::try_from(s.as_bytes()).is_err(), "{msg}");
            assert!(
                SocketAddress::try_from(s.as_bytes().to_vec()).is_err(),
                "{msg}",
            );
        }
    }

    #[test]
    fn test_parse_display() {
        for s in ["[::1]:80", "127.0.0.1:80", "[fe80::1%3]:443"] {
            let msg = format!("parsing '{s}'");
            let socket_address: SocketAddress = s.parse().expect(&msg);
            assert_eq!(
                socket_address.into_std(),
                s.parse::<SocketAddr>().expect(&msg)
            );
            assert_eq!(socket_address.to_string(), s, "{msg}");
            let json = to_json(&socket_address).expect(&msg);
            assert_eq!(json, to_json(s).expect(&msg));
            assert!(
                from_json::<SocketAddress>(&json)
                    .expect(&msg)
                    .eq_exact(&socket_address)
            );
        }
    }
}
