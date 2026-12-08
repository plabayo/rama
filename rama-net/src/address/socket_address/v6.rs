use core::{
    cmp::Ordering,
    fmt,
    hash::{Hash, Hasher},
    net::{Ipv6Addr, SocketAddrV6},
    str::FromStr,
};

use rama_core::error::BoxError;
use rama_utils::macros::serde_str::impl_serde_str;

use super::SocketAddress;
use crate::address::ip::ipv6_scope_dependent;

/// An IPv6 endpoint keyed by IP, port and applicable scope.
/// Flow information is carried for I/O. Display and serde write the applicable scope.
#[derive(Debug, Clone, Copy)]
pub struct SocketAddressV6 {
    pub ip: Ipv6Addr,
    pub port: u16,
    pub flow_info: u32,
    pub scope_id: u32,
}

impl SocketAddressV6 {
    #[must_use]
    #[inline(always)]
    pub const fn new(ip: Ipv6Addr, port: u16, flow_info: u32, scope_id: u32) -> Self {
        Self {
            ip,
            port,
            flow_info,
            scope_id,
        }
    }

    #[must_use]
    #[inline(always)]
    pub const fn local(port: u16) -> Self {
        Self::new(Ipv6Addr::LOCALHOST, port, 0, 0)
    }

    #[must_use]
    #[inline(always)]
    pub const fn default(port: u16) -> Self {
        Self::new(Ipv6Addr::UNSPECIFIED, port, 0, 0)
    }

    #[inline(always)]
    pub(super) const fn from_std(addr: SocketAddrV6) -> Self {
        Self::new(*addr.ip(), addr.port(), addr.flowinfo(), addr.scope_id())
    }

    #[inline(always)]
    pub(super) const fn into_std(self) -> SocketAddrV6 {
        SocketAddrV6::new(self.ip, self.port, self.flow_info, self.scope_id)
    }

    /// Returns whether the IP is link-local unicast or non-global multicast.
    #[must_use]
    #[inline(always)]
    pub const fn is_scope_dependent(&self) -> bool {
        ipv6_scope_dependent(self.ip)
    }

    /// Returns the scope that contributes to endpoint identity.
    #[must_use]
    #[inline]
    pub const fn identity_scope(&self) -> u32 {
        Self::identity_scope_for(self.ip, self.scope_id)
    }

    #[inline]
    const fn identity_scope_for(ip: Ipv6Addr, scope_id: u32) -> u32 {
        if scope_id != 0 && ipv6_scope_dependent(ip) {
            scope_id
        } else {
            0
        }
    }

    /// Returns whether neither native IPv6 field is set.
    #[must_use]
    #[inline]
    pub const fn is_plain(&self) -> bool {
        self.scope_id == 0 && self.flow_info == 0
    }

    #[inline]
    pub(super) const fn needs_interface_zone(&self) -> bool {
        self.scope_id == 0 && self.is_scope_dependent()
    }

    /// Supplies a missing zone for an interface-scoped IPv6 address.
    #[must_use]
    #[inline]
    pub const fn with_interface_zone(mut self, interface: u32) -> Self {
        if interface != 0 && self.needs_interface_zone() {
            self.scope_id = interface;
        }
        self
    }

    /// Compares IP and port regardless of scope or flow information.
    #[must_use]
    #[inline(always)]
    pub fn eq_ip_port(&self, other: &Self) -> bool {
        self.ip == other.ip && self.port == other.port
    }

    /// Compares every native IPv6 socket field, including flow information.
    #[must_use]
    #[inline(always)]
    pub fn eq_exact(&self, other: &Self) -> bool {
        let same_native_fields =
            self.scope_id == other.scope_id && self.flow_info == other.flow_info;
        same_native_fields && self.eq_ip_port(other)
    }
}

impl PartialEq for SocketAddressV6 {
    #[inline]
    fn eq(&self, other: &Self) -> bool {
        self.eq_ip_port(other)
            && (self.scope_id == other.scope_id || self.identity_scope() == other.identity_scope())
    }
}

impl Eq for SocketAddressV6 {}

impl Hash for SocketAddressV6 {
    #[inline]
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.ip.hash(state);
        self.port.hash(state);
        let scope = self.identity_scope();
        if scope != 0 {
            scope.hash(state);
        }
    }
}

impl PartialOrd for SocketAddressV6 {
    #[inline]
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for SocketAddressV6 {
    #[inline]
    fn cmp(&self, other: &Self) -> Ordering {
        (self.ip, self.port)
            .cmp(&(other.ip, other.port))
            .then_with(|| {
                if self.scope_id != other.scope_id {
                    self.identity_scope().cmp(&other.identity_scope())
                } else {
                    Ordering::Equal
                }
            })
    }
}

impl From<Ipv6Addr> for SocketAddressV6 {
    #[inline]
    fn from(ip: Ipv6Addr) -> Self {
        Self::new(ip, 0, 0, 0)
    }
}

impl From<SocketAddrV6> for SocketAddressV6 {
    #[inline]
    fn from(addr: SocketAddrV6) -> Self {
        Self::from_std(addr)
    }
}

impl From<SocketAddressV6> for SocketAddrV6 {
    #[inline]
    fn from(addr: SocketAddressV6) -> Self {
        addr.into_std()
    }
}

/// Formats the IP, port and applicable scope ID.
impl fmt::Display for SocketAddressV6 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.identity_scope() == 0 {
            write!(f, "[{}]:{}", self.ip, self.port)
        } else {
            write!(f, "[{}%{}]:{}", self.ip, self.scope_id, self.port)
        }
    }
}

impl FromStr for SocketAddressV6 {
    type Err = BoxError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        SocketAddress::try_from(s)?.try_into()
    }
}

impl_serde_str!(display SocketAddressV6);
