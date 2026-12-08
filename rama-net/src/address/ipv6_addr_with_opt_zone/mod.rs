use core::{
    cmp::Ordering,
    fmt,
    hash::{Hash, Hasher},
    net::{IpAddr, Ipv6Addr, SocketAddrV6},
    num::NonZeroU32,
    str::FromStr,
};

use rama_core::error::{BoxError, BoxErrorExt as _, ErrorContext as _};
use rama_utils::macros::{generate_set_and_with, serde_str::impl_serde_str};

use super::{
    SocketAddress, SocketAddressV6,
    ip::{has_interface_zone, ipv6_scope_dependent},
};

/// Reject a named IPv6 zone without querying the system. Numeric zones bypass this callback.
pub fn reject_named_zone(_: &str) -> Result<NonZeroU32, BoxError> {
    Err(BoxError::from_static_str(
        "named IPv6 zone requires a lookup",
    ))
}

/// An IPv6 address with an optional numeric zone.
/// Stored zones round-trip through text and take part in identity where applicable.
#[derive(Debug, Clone, Copy)]
pub struct Ipv6AddrWithOptZone {
    pub ip: Ipv6Addr,
    /// The numeric zone, with zero indicating an absent zone.
    pub scope_id: u32,
}

impl Ipv6AddrWithOptZone {
    /// Creates an IPv6 address with the given zone.
    #[must_use]
    #[inline]
    pub const fn new(ip: Ipv6Addr, scope_id: u32) -> Self {
        Self { ip, scope_id }
    }

    /// Creates an IPv6 address without a zone.
    #[must_use]
    #[inline]
    pub const fn from_ip(ip: Ipv6Addr) -> Self {
        Self::new(ip, 0)
    }

    /// Returns the IPv6 address.
    #[must_use]
    #[inline]
    pub const fn ip_addr(&self) -> Ipv6Addr {
        self.ip
    }

    /// Returns the stored zone, or zero if it is absent.
    #[must_use]
    #[inline]
    pub const fn scope_id(&self) -> u32 {
        self.scope_id
    }

    /// Returns whether a zone is stored.
    #[must_use]
    #[inline]
    pub const fn has_scope(&self) -> bool {
        self.scope_id != 0
    }

    /// Returns whether the address has no stored zone.
    #[must_use]
    #[inline]
    pub const fn is_plain(&self) -> bool {
        !self.has_scope()
    }

    /// Returns whether the IP is link-local unicast or non-global multicast.
    #[must_use]
    #[inline]
    pub const fn is_scope_dependent(&self) -> bool {
        ipv6_scope_dependent(self.ip)
    }

    generate_set_and_with! {
        /// Sets the numeric zone. Use zero to clear it.
        pub const fn scope_id(mut self, scope_id: u32) -> Self {
            self.scope_id = scope_id;
            self
        }
    }

    /// Compares the IPs regardless of zone.
    #[must_use]
    #[inline]
    pub fn eq_ip(&self, other: &Self) -> bool {
        self.ip == other.ip
    }

    /// Compares the IPs and the stored zones.
    #[must_use]
    #[inline]
    pub fn eq_exact(&self, other: &Self) -> bool {
        self.eq_ip(other) && self.scope_id == other.scope_id
    }

    /// Adds a port to create an IPv6 endpoint with zero flow information.
    #[must_use]
    #[inline]
    pub const fn with_port(self, port: u16) -> SocketAddressV6 {
        SocketAddressV6::new(self.ip, port, 0, self.scope_id)
    }

    /// Adds a port and returns a socket address.
    #[must_use]
    #[inline]
    pub const fn into_socket_address(self, port: u16) -> SocketAddress {
        SocketAddress::V6(self.with_port(port))
    }
}

impl PartialEq for Ipv6AddrWithOptZone {
    #[inline]
    fn eq(&self, other: &Self) -> bool {
        self.eq_ip(other) && (self.scope_id == other.scope_id || !self.is_scope_dependent())
    }
}

impl Eq for Ipv6AddrWithOptZone {}

impl Hash for Ipv6AddrWithOptZone {
    #[inline]
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.ip.hash(state);
        if self.has_scope() && self.is_scope_dependent() {
            self.scope_id.hash(state);
        }
    }
}

impl PartialOrd for Ipv6AddrWithOptZone {
    #[inline]
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for Ipv6AddrWithOptZone {
    #[inline]
    fn cmp(&self, other: &Self) -> Ordering {
        self.ip.cmp(&other.ip).then_with(|| {
            if self.scope_id != other.scope_id && self.is_scope_dependent() {
                self.scope_id.cmp(&other.scope_id)
            } else {
                Ordering::Equal
            }
        })
    }
}

impl From<Ipv6Addr> for Ipv6AddrWithOptZone {
    #[inline]
    fn from(ip: Ipv6Addr) -> Self {
        Self::from_ip(ip)
    }
}

/// Drops the zone and returns the IPv6 address.
impl From<Ipv6AddrWithOptZone> for Ipv6Addr {
    #[inline]
    fn from(addr: Ipv6AddrWithOptZone) -> Self {
        addr.ip
    }
}

/// Keeps the IP and zone, discarding the port and flow information.
impl From<SocketAddressV6> for Ipv6AddrWithOptZone {
    #[inline]
    fn from(addr: SocketAddressV6) -> Self {
        Self::from(&addr)
    }
}

/// Keeps the IP and zone, discarding the port and flow information.
impl From<&SocketAddressV6> for Ipv6AddrWithOptZone {
    #[inline]
    fn from(addr: &SocketAddressV6) -> Self {
        Self::new(addr.ip, addr.scope_id)
    }
}

/// Keeps the IP and zone, discarding the port and flow information.
impl From<SocketAddrV6> for Ipv6AddrWithOptZone {
    #[inline]
    fn from(addr: SocketAddrV6) -> Self {
        Self::new(*addr.ip(), addr.scope_id())
    }
}

impl From<(Ipv6AddrWithOptZone, u16)> for SocketAddressV6 {
    #[inline]
    fn from((addr, port): (Ipv6AddrWithOptZone, u16)) -> Self {
        addr.with_port(port)
    }
}

impl From<(Ipv6AddrWithOptZone, u16)> for SocketAddress {
    #[inline]
    fn from((addr, port): (Ipv6AddrWithOptZone, u16)) -> Self {
        addr.into_socket_address(port)
    }
}

impl fmt::Display for Ipv6AddrWithOptZone {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.has_scope() {
            write!(f, "{}%{}", self.ip, self.scope_id)
        } else {
            self.ip.fmt(f)
        }
    }
}

impl FromStr for Ipv6AddrWithOptZone {
    type Err = BoxError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::try_from(s)
    }
}

impl TryFrom<&str> for Ipv6AddrWithOptZone {
    type Error = BoxError;

    #[inline]
    fn try_from(s: &str) -> Result<Self, Self::Error> {
        Self::parse_with_zone_lookup(s, crate::address::reject_named_zone)
    }
}

impl Ipv6AddrWithOptZone {
    /// Parses like [`FromStr`], asking `lookup` for a zone that is not a number.
    ///
    /// A zone names an interface on the host that wrote it (`fe80::1%eth0`). The lookup is
    /// only consulted for an address whose zone is an interface: link-local unicast, and
    /// interface-local or link-local multicast.
    pub fn parse_with_zone_lookup<E: Into<BoxError>>(
        s: &str,
        lookup: impl FnOnce(&str) -> Result<NonZeroU32, E>,
    ) -> Result<Self, BoxError> {
        let Some((ip, zone)) = s.split_once('%') else {
            return Ok(Self::from_ip(s.parse().context("parse IPv6 address")?));
        };
        let ip: Ipv6Addr = ip.parse().context("parse IPv6 address")?;
        if zone.is_empty() {
            return Err(BoxError::from_static_str("invalid IPv6 zone"));
        }
        if zone.bytes().all(|byte| byte.is_ascii_digit()) {
            let scope_id = zone.parse().context("parse numeric IPv6 zone")?;
            return Ok(Self::new(ip, scope_id));
        }
        if !has_interface_zone(IpAddr::V6(ip)) {
            return Err(BoxError::from_static_str(
                "an interface name is not a zone of this IPv6 address",
            ));
        }
        let scope_id = lookup(zone).map_err(Into::into)?;
        Ok(Self::new(ip, scope_id.get()))
    }
}

impl_serde_str!(display Ipv6AddrWithOptZone);

#[cfg(test)]
mod tests;
