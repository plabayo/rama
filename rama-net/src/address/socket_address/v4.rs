use core::{
    fmt,
    net::{Ipv4Addr, SocketAddrV4},
    str::FromStr,
};

use rama_core::error::BoxError;
use rama_utils::macros::serde_str::impl_serde_str;

use super::SocketAddress;

/// An IPv4 socket endpoint.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SocketAddressV4 {
    pub ip: Ipv4Addr,
    pub port: u16,
}

impl SocketAddressV4 {
    #[must_use]
    #[inline(always)]
    pub const fn new(ip: Ipv4Addr, port: u16) -> Self {
        Self { ip, port }
    }

    #[must_use]
    #[inline(always)]
    pub const fn local(port: u16) -> Self {
        Self::new(Ipv4Addr::LOCALHOST, port)
    }

    #[must_use]
    #[inline(always)]
    pub const fn default(port: u16) -> Self {
        Self::new(Ipv4Addr::UNSPECIFIED, port)
    }

    #[must_use]
    #[inline(always)]
    pub const fn broadcast(port: u16) -> Self {
        Self::new(Ipv4Addr::BROADCAST, port)
    }

    #[inline(always)]
    pub(super) const fn from_std(addr: SocketAddrV4) -> Self {
        Self::new(*addr.ip(), addr.port())
    }

    #[inline(always)]
    pub(super) const fn into_std(self) -> SocketAddrV4 {
        SocketAddrV4::new(self.ip, self.port)
    }
}

impl From<SocketAddrV4> for SocketAddressV4 {
    #[inline]
    fn from(addr: SocketAddrV4) -> Self {
        Self::from_std(addr)
    }
}

impl From<SocketAddressV4> for SocketAddrV4 {
    #[inline]
    fn from(addr: SocketAddressV4) -> Self {
        addr.into_std()
    }
}

impl fmt::Display for SocketAddressV4 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:{}", self.ip, self.port)
    }
}

impl FromStr for SocketAddressV4 {
    type Err = BoxError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        SocketAddress::try_from(s)?.try_into()
    }
}

impl_serde_str!(display SocketAddressV4);
