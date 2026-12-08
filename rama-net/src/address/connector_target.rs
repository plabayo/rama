use crate::{
    address::{
        Domain, DomainAddress, Host, HostRef, HostWithPort, SocketAddress, SocketAddressV4,
        SocketAddressV6, ip::IntoCanonicalIpAddr as _,
    },
    std::borrow::Cow,
};
use core::{
    fmt,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6},
    num::NonZeroU32,
    str::FromStr,
};
use rama_core::{error::BoxError, extensions::Extension};

#[derive(Debug, Clone, PartialEq, Eq, Hash, Extension)]
#[extension(tags(net))]
/// Target which if found in extensions is to be used by a connector
/// such as a TCPConnector instead of the requested address, unless
/// a proxy is requested in which case a proxy is to be used instead.
pub enum ConnectorTarget {
    /// A name or IP literal with a port, to be resolved where needed.
    Authority(HostWithPort),
    /// An exact socket address, including its IPv6 zone and flow label.
    Socket(SocketAddress),
}

impl ConnectorTarget {
    /// The port to connect to.
    #[must_use]
    #[inline(always)]
    pub const fn port(&self) -> u16 {
        match self {
            Self::Authority(authority) => authority.port,
            Self::Socket(address) => address.port(),
        }
    }

    /// The IP to connect to, when the target is a socket address or an IP literal.
    #[must_use]
    #[inline]
    pub fn ip_addr(&self) -> Option<IpAddr> {
        match self {
            Self::Authority(authority) => authority_ip(authority),
            Self::Socket(address) => Some(address.ip_addr()),
        }
    }

    /// The domain to resolve, when the target is stored as a name.
    ///
    /// A percent-encoded name is not decoded here: resolve it through the authority.
    #[must_use]
    #[inline]
    pub fn domain(&self) -> Option<&Domain> {
        match self {
            Self::Authority(HostWithPort {
                host: Host::Name(domain),
                ..
            }) => Some(domain),
            _ => None,
        }
    }

    /// A borrowed view of the target's host; a socket address gives its IP.
    #[must_use]
    #[inline]
    pub fn host(&self) -> HostRef<'_> {
        match self {
            Self::Authority(authority) => authority.host.view(),
            Self::Socket(address) => HostRef::Address(address.ip_addr()),
        }
    }

    /// The socket address to dial without resolving, when the target is one or an IP literal.
    #[must_use]
    #[inline]
    pub fn socket_address(&self) -> Option<SocketAddress> {
        match self {
            Self::Authority(authority) => {
                authority_ip(authority).map(|ip| SocketAddress::new(ip, authority.port))
            }
            Self::Socket(address) => Some(*address),
        }
    }

    /// The target as host and port, borrowed when it already is one.
    ///
    /// A socket address gives its IP and port, which needs no allocation either.
    #[must_use]
    #[inline]
    pub fn as_authority(&self) -> Cow<'_, HostWithPort> {
        match self {
            Self::Authority(authority) => Cow::Borrowed(authority),
            Self::Socket(address) => Cow::Owned(HostWithPort::from(*address)),
        }
    }

    /// Consume the target as host and port; a socket address gives its IP and port.
    #[must_use]
    #[inline]
    pub fn into_authority(self) -> HostWithPort {
        match self {
            Self::Authority(authority) => authority,
            Self::Socket(address) => HostWithPort::from(address),
        }
    }

    /// The canonical form: an IP literal becomes a socket address, IPv4-mapped IPv6 becomes IPv4.
    #[must_use]
    #[inline]
    pub fn canonicalize(self) -> Self {
        match self {
            Self::Authority(authority) => {
                let authority = authority.canonicalize();
                match authority.host {
                    Host::Address(ip) => Self::Socket(
                        SocketAddress::new(ip, authority.port).into_canonical_ip_addr(),
                    ),
                    _ => Self::Authority(authority),
                }
            }
            Self::Socket(address) => Self::Socket(address.into_canonical_ip_addr()),
        }
    }

    /// The same target on another port.
    #[must_use]
    #[inline]
    pub fn with_port(self, port: u16) -> Self {
        match self {
            Self::Authority(mut authority) => {
                authority.port = port;
                Self::Authority(authority)
            }
            Self::Socket(address) => Self::Socket(address.with_port(port)),
        }
    }
}

/// The IP of an authority without building an error for a name.
#[inline]
fn authority_ip(authority: &HostWithPort) -> Option<IpAddr> {
    match &authority.host {
        Host::Address(ip) => Some(*ip),
        Host::Name(_) => None,
        host => host.try_as_ip().ok(),
    }
}

impl From<HostWithPort> for ConnectorTarget {
    #[inline(always)]
    fn from(authority: HostWithPort) -> Self {
        Self::Authority(authority)
    }
}

impl From<SocketAddress> for ConnectorTarget {
    #[inline(always)]
    fn from(address: SocketAddress) -> Self {
        Self::Socket(address)
    }
}

impl From<SocketAddr> for ConnectorTarget {
    #[inline(always)]
    fn from(address: SocketAddr) -> Self {
        Self::Socket(SocketAddress::from_std(address))
    }
}

macro_rules! impl_connector_target_from {
    ($variant:ident: $($source:ty),+ $(,)?) => {
        $(
            impl From<$source> for ConnectorTarget {
                #[inline(always)]
                fn from(source: $source) -> Self {
                    Self::$variant(source.into())
                }
            }
        )+
    };
}

impl_connector_target_from!(Authority: DomainAddress, (Domain, u16), (Host, u16));
impl_connector_target_from!(Socket:
    &SocketAddress, SocketAddressV4, SocketAddressV6, &SocketAddr, SocketAddrV4, SocketAddrV6,
    (IpAddr, u16), (Ipv4Addr, u16), (Ipv6Addr, u16), ([u8; 4], u16), ([u8; 16], u16),
);

impl From<ConnectorTarget> for HostWithPort {
    #[inline(always)]
    fn from(target: ConnectorTarget) -> Self {
        target.into_authority()
    }
}

impl fmt::Display for ConnectorTarget {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Authority(authority) => authority.fmt(f),
            Self::Socket(address) => address.fmt(f),
        }
    }
}

impl FromStr for ConnectorTarget {
    type Err = BoxError;

    /// Parses `host:port`; an IP literal, zoned or not, gives a socket address.
    #[inline]
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse_with_zone_lookup(s, crate::address::reject_named_zone)
    }
}

impl ConnectorTarget {
    /// Parses like [`FromStr`], asking `lookup` for an IPv6 zone that is not a number.
    ///
    /// See [`SocketAddress::parse_with_zone_lookup`].
    pub fn parse_with_zone_lookup<E: Into<BoxError>>(
        s: &str,
        lookup: impl FnOnce(&str) -> Result<NonZeroU32, E>,
    ) -> Result<Self, BoxError> {
        match s.as_bytes() {
            // A bracketed future-version literal has no socket form and stays an authority.
            [b'[', b'v' | b'V', ..] => s.parse().map(Self::Authority),
            // Only a bracketed IPv6 literal can carry a zone.
            [b'[', ..] => SocketAddress::parse_with_zone_lookup(s, lookup).map(Self::Socket),
            [byte, ..] if byte.is_ascii_digit() => match s.parse::<SocketAddrV4>() {
                Ok(address) => Ok(Self::Socket(SocketAddress::from_std(address.into()))),
                Err(_) => s.parse().map(Self::Authority),
            },
            _ => s.parse().map(Self::Authority),
        }
    }
}

impl TryFrom<&str> for ConnectorTarget {
    type Error = BoxError;

    #[inline(always)]
    fn try_from(s: &str) -> Result<Self, Self::Error> {
        s.parse()
    }
}
