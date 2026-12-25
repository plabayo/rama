use core::{
    fmt,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
};

use rama_core::error::{BoxError, BoxErrorExt as _, ErrorContext};
use rama_utils::macros::generate_set_and_with;

use super::{Domain, DomainAddress, Host, OptPort, SocketAddress, parse_utils};
use crate::{
    Protocol,
    address::HostWithPort,
    std::{borrow::Cow, string::String, vec::Vec},
};

/// A [`Host`] with optionally a port.
///
/// ## Examples
///
/// - `example.com`
/// - `127.0.0.1`
/// - `::`
/// - `example.com:80`
/// - `127.0.0.1:80`
/// - `[::]:80`
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct HostWithOptPort {
    pub host: Host,
    pub port: OptPort,
}

impl HostWithOptPort {
    /// Whether the host denotes an IP address. See [`Host::is_ip`].
    #[must_use]
    #[inline]
    pub fn is_ip(&self) -> bool {
        self.host.is_ip()
    }

    /// Creates a new [`HostWithOptPort`] from a [`Host`].
    #[must_use]
    #[inline(always)]
    pub const fn new(host: Host) -> Self {
        Self {
            host,
            port: OptPort::Unset,
        }
    }

    /// Creates a new [`HostWithOptPort`] from a [`Host`] and port.
    #[must_use]
    #[inline(always)]
    pub const fn new_with_port(host: Host, port: u16) -> Self {
        Self {
            host,
            port: OptPort::Set(port),
        }
    }

    /// Return the canonical presentation of the host and optional port.
    ///
    /// Empty-port wire syntax is collapsed to an absent port. Explicit ports
    /// are preserved because dropping a default requires a protocol; compose
    /// this with [`without_default_port_for`](Self::without_default_port_for)
    /// when one is available.
    #[must_use]
    pub fn canonicalize(self) -> Self {
        Self {
            host: self.host.canonicalize(),
            port: self.port.canonicalize(),
        }
    }

    /// Relaxed view of the port — `Set(n) → Some(n)`, everything else
    /// `None`. Use when the `Unset` vs `Empty` distinction doesn't matter.
    #[must_use]
    #[inline]
    pub const fn port_u16(&self) -> Option<u16> {
        self.port.as_u16()
    }

    /// Resolve into a [`HostWithPort`], falling back to `default_port` when no
    /// explicit port is set.
    #[must_use]
    pub fn into_host_with_port_or(self, default_port: u16) -> HostWithPort {
        let port = self.port.as_u16().unwrap_or(default_port);
        HostWithPort {
            host: self.host,
            port,
        }
    }

    /// Resolve into a [`HostWithPort`] when a port is known — the explicit port
    /// if set, otherwise `fallback`. `None` if neither yields a port.
    #[must_use]
    pub fn into_host_with_port(self, fallback: Option<u16>) -> Option<HostWithPort> {
        let port = self.port.as_u16().or(fallback)?;
        Some(HostWithPort {
            host: self.host,
            port,
        })
    }

    /// Whether this authority's explicit port equals the default port of
    /// `protocol`. Used to decide whether a port needs to be rendered.
    #[must_use]
    pub fn has_default_port_for(&self, protocol: Option<&Protocol>) -> bool {
        protocol.and_then(Protocol::default_port) == self.port.as_u16()
    }

    /// Drop the port when it is `protocol`'s default, so rendering yields a bare
    /// host (e.g. `example.com` instead of `example.com:443` for HTTPS).
    #[must_use]
    pub fn without_default_port_for(self, protocol: Option<&Protocol>) -> Self {
        if self.has_default_port_for(protocol) {
            Self::new(self.host)
        } else {
            self
        }
    }

    /// creates a new local ipv4 [`HostWithOptPort`] without a port.
    ///
    /// # Example
    ///
    /// ```
    /// use rama_net::address::HostWithOptPort;
    ///
    /// let addr = HostWithOptPort::local_ipv4();
    /// assert_eq!("127.0.0.1", addr.to_string());
    /// ```
    #[must_use]
    #[inline(always)]
    pub const fn local_ipv4() -> Self {
        Self::new(Host::LOCALHOST_IPV4)
    }

    /// creates a new local ipv4 [`HostWithOptPort`] with the given port
    ///
    /// # Example
    ///
    /// ```
    /// use rama_net::address::HostWithOptPort;
    ///
    /// let addr = HostWithOptPort::local_ipv4_with_port(8080);
    /// assert_eq!("127.0.0.1:8080", addr.to_string());
    /// ```
    #[must_use]
    #[inline(always)]
    pub const fn local_ipv4_with_port(port: u16) -> Self {
        Self::new_with_port(Host::LOCALHOST_IPV4, port)
    }

    /// creates a new local ipv6 [`HostWithOptPort`] without a port.
    ///
    /// IPv6 addresses always render with `[…]` brackets even with no
    /// port — see the type's `Display` impl for the rationale.
    ///
    /// # Example
    ///
    /// ```
    /// use rama_net::address::HostWithOptPort;
    ///
    /// let addr = HostWithOptPort::local_ipv6();
    /// assert_eq!("[::1]", addr.to_string());
    /// ```
    #[must_use]
    #[inline(always)]
    pub const fn local_ipv6() -> Self {
        Self::new(Host::LOCALHOST_IPV6)
    }

    /// creates a new local ipv6 [`HostWithOptPort`] with the given port.
    ///
    /// # Example
    ///
    /// ```
    /// use rama_net::address::HostWithOptPort;
    ///
    /// let addr = HostWithOptPort::local_ipv6_with_port(8080);
    /// assert_eq!("[::1]:8080", addr.to_string());
    /// ```
    #[must_use]
    #[inline(always)]
    pub const fn local_ipv6_with_port(port: u16) -> Self {
        Self::new_with_port(Host::LOCALHOST_IPV6, port)
    }

    /// creates a default ipv4 [`HostWithOptPort`] without a port
    ///
    /// # Example
    ///
    /// ```
    /// use rama_net::address::HostWithOptPort;
    ///
    /// let addr = HostWithOptPort::default_ipv4_with_port(8080);
    /// assert_eq!("0.0.0.0:8080", addr.to_string());
    /// ```
    #[must_use]
    #[inline(always)]
    pub const fn default_ipv4() -> Self {
        Self::new(Host::DEFAULT_IPV4)
    }

    /// creates a default ipv4 [`HostWithOptPort`] with the given port
    ///
    /// # Example
    ///
    /// ```
    /// use rama_net::address::HostWithOptPort;
    ///
    /// let addr = HostWithOptPort::default_ipv4_with_port(8080);
    /// assert_eq!("0.0.0.0:8080", addr.to_string());
    /// ```
    #[must_use]
    #[inline(always)]
    pub const fn default_ipv4_with_port(port: u16) -> Self {
        Self::new_with_port(Host::DEFAULT_IPV4, port)
    }

    /// creates a new default ipv6 [`HostWithOptPort`] without a port.
    ///
    /// IPv6 addresses always render with `[…]` brackets — see the
    /// type's `Display` impl for the rationale.
    ///
    /// # Example
    ///
    /// ```
    /// use rama_net::address::HostWithOptPort;
    ///
    /// let addr = HostWithOptPort::default_ipv6();
    /// assert_eq!("[::]", addr.to_string());
    /// ```
    #[must_use]
    #[inline(always)]
    pub const fn default_ipv6() -> Self {
        Self::new(Host::DEFAULT_IPV6)
    }

    /// creates a new default ipv6 [`HostWithOptPort`] with the given port.
    ///
    /// # Example
    ///
    /// ```
    /// use rama_net::address::HostWithOptPort;
    ///
    /// let addr = HostWithOptPort::default_ipv6_with_port(8080);
    /// assert_eq!("[::]:8080", addr.to_string());
    /// ```
    #[must_use]
    #[inline(always)]
    pub const fn default_ipv6_with_port(port: u16) -> Self {
        Self::new_with_port(Host::DEFAULT_IPV6, port)
    }

    /// creates a new broadcast ipv4 [`HostWithOptPort`] without a port
    ///
    /// # Example
    ///
    /// ```
    /// use rama_net::address::HostWithOptPort;
    ///
    /// let addr = HostWithOptPort::broadcast_ipv4();
    /// assert_eq!("255.255.255.255", addr.to_string());
    /// ```
    #[must_use]
    #[inline(always)]
    pub const fn broadcast_ipv4() -> Self {
        Self::new(Host::BROADCAST_IPV4)
    }

    /// creates a new broadcast ipv4 [`HostWithOptPort`] with the given port
    ///
    /// # Example
    ///
    /// ```
    /// use rama_net::address::HostWithOptPort;
    ///
    /// let addr = HostWithOptPort::broadcast_ipv4_with_port(8080);
    /// assert_eq!("255.255.255.255:8080", addr.to_string());
    /// ```
    #[must_use]
    #[inline(always)]
    pub const fn broadcast_ipv4_with_port(port: u16) -> Self {
        Self::new_with_port(Host::BROADCAST_IPV4, port)
    }

    /// Creates a new example domain [`HostWithOptPort`] without a port.
    #[must_use]
    #[inline(always)]
    pub const fn example_domain() -> Self {
        Self {
            host: Host::EXAMPLE_NAME,
            port: OptPort::Unset,
        }
    }

    /// Creates a new example domain [`HostWithOptPort`] for the `http` default port.
    #[must_use]
    #[inline(always)]
    pub const fn example_domain_http() -> Self {
        Self::example_domain_with_port(Protocol::HTTP_DEFAULT_PORT)
    }

    /// Creates a new example domain [`HostWithOptPort`] for the `https` default port.
    #[must_use]
    #[inline(always)]
    pub const fn example_domain_https() -> Self {
        Self::example_domain_with_port(Protocol::HTTPS_DEFAULT_PORT)
    }

    /// Creates a new example domain [`HostWithOptPort`] for the given port.
    #[must_use]
    #[inline(always)]
    pub const fn example_domain_with_port(port: u16) -> Self {
        Self {
            host: Host::EXAMPLE_NAME,
            port: OptPort::Set(port),
        }
    }

    /// Creates a new localhost domain [`HostWithOptPort`] without a port.
    #[must_use]
    #[inline(always)]
    pub const fn localhost_domain() -> Self {
        Self {
            host: Host::LOCALHOST_NAME,
            port: OptPort::Unset,
        }
    }

    /// Creates a new localhost domain [`HostWithOptPort`] for the `http` default port.
    #[must_use]
    #[inline(always)]
    pub const fn localhost_domain_http() -> Self {
        Self::localhost_domain_with_port(Protocol::HTTP_DEFAULT_PORT)
    }

    /// Creates a new localhost domain [`HostWithOptPort`] for the `https` default port.
    #[must_use]
    #[inline(always)]
    pub const fn localhost_domain_https() -> Self {
        Self::localhost_domain_with_port(Protocol::HTTPS_DEFAULT_PORT)
    }

    /// Creates a new localhost domain [`HostWithOptPort`] for the given port.
    #[must_use]
    #[inline(always)]
    pub const fn localhost_domain_with_port(port: u16) -> Self {
        Self {
            host: Host::LOCALHOST_NAME,
            port: OptPort::Set(port),
        }
    }

    generate_set_and_with! {
        /// Set [`Host`] of [`HostWithOptPort`]. Accepts any [`Into<Host>`].
        pub fn host(mut self, host: impl Into<Host>) -> Self {
            self.host = host.into();
            self
        }
    }

    generate_set_and_with! {
        /// Set the port. Accepts `u16`, `OptPort`, or `Option<u16>` via
        /// [`Into<OptPort>`]. Pass `OptPort::Unset` to clear.
        pub fn port(mut self, port: impl Into<OptPort>) -> Self {
            self.port = port.into();
            self
        }
    }
}

impl From<(Domain, u16)> for HostWithOptPort {
    #[inline(always)]
    fn from((domain, port): (Domain, u16)) -> Self {
        (Host::Name(domain), port).into()
    }
}

impl From<(IpAddr, u16)> for HostWithOptPort {
    #[inline(always)]
    fn from((ip, port): (IpAddr, u16)) -> Self {
        (Host::Address(ip), port).into()
    }
}

impl From<(Ipv4Addr, u16)> for HostWithOptPort {
    #[inline(always)]
    fn from((ip, port): (Ipv4Addr, u16)) -> Self {
        (Host::Address(IpAddr::V4(ip)), port).into()
    }
}

impl From<([u8; 4], u16)> for HostWithOptPort {
    #[inline(always)]
    fn from((ip, port): ([u8; 4], u16)) -> Self {
        (Host::Address(IpAddr::V4(ip.into())), port).into()
    }
}

impl From<(Ipv6Addr, u16)> for HostWithOptPort {
    #[inline(always)]
    fn from((ip, port): (Ipv6Addr, u16)) -> Self {
        (Host::Address(IpAddr::V6(ip)), port).into()
    }
}

impl From<([u8; 16], u16)> for HostWithOptPort {
    #[inline(always)]
    fn from((ip, port): ([u8; 16], u16)) -> Self {
        (Host::Address(IpAddr::V6(ip.into())), port).into()
    }
}

impl From<Host> for HostWithOptPort {
    #[inline(always)]
    fn from(host: Host) -> Self {
        Self::new(host)
    }
}

impl From<(Host, u16)> for HostWithOptPort {
    #[inline(always)]
    fn from((host, port): (Host, u16)) -> Self {
        Self::new_with_port(host, port)
    }
}

impl From<HostWithOptPort> for Host {
    #[inline(always)]
    fn from(hwop: HostWithOptPort) -> Self {
        hwop.host
    }
}

impl From<SocketAddr> for HostWithOptPort {
    #[inline(always)]
    fn from(addr: SocketAddr) -> Self {
        Self::new_with_port(Host::Address(addr.ip()), addr.port())
    }
}

impl From<&SocketAddr> for HostWithOptPort {
    #[inline(always)]
    fn from(addr: &SocketAddr) -> Self {
        Self::new_with_port(Host::Address(addr.ip()), addr.port())
    }
}

impl From<HostWithPort> for HostWithOptPort {
    #[inline(always)]
    fn from(addr: HostWithPort) -> Self {
        let HostWithPort { host, port } = addr;
        Self::new_with_port(host, port)
    }
}

impl From<SocketAddress> for HostWithOptPort {
    #[inline(always)]
    fn from(addr: SocketAddress) -> Self {
        let (ip_addr, port) = (addr.ip_addr(), addr.port());
        Self::new_with_port(Host::Address(ip_addr), port)
    }
}

impl From<&SocketAddress> for HostWithOptPort {
    #[inline(always)]
    fn from(addr: &SocketAddress) -> Self {
        Self::new_with_port(Host::Address(addr.ip_addr()), addr.port())
    }
}

impl From<DomainAddress> for HostWithOptPort {
    #[inline(always)]
    fn from(addr: DomainAddress) -> Self {
        let DomainAddress { domain, port } = addr;
        Self::from((domain, port))
    }
}

impl fmt::Display for HostWithOptPort {
    /// Renders `host[:port]` with IPv6 addresses **always** bracketed
    /// (`[ip]`), regardless of whether a port follows.
    ///
    /// Without the brackets, IPv6 + port is ambiguous: `::1:8080`
    /// could parse as the IPv6 address `::1` with port `8080`, or as
    /// the IPv6 address `::1:8080` with no port. RFC 3986 §3.2.2
    /// resolves this with the `IP-literal = "[" IPv6address "]"`
    /// rule; we apply it consistently across all `Display` contexts
    /// (URI authority and standalone address spec alike) so callers
    /// never accidentally emit ambiguous bytes.
    ///
    /// `UninterpretedHost`'s own `Display` already brackets IP-literal
    /// forms and renders reg-name bytes verbatim.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.host {
            Host::Address(IpAddr::V6(ip)) => write!(f, "[{ip}]")?,
            Host::Address(IpAddr::V4(ip)) => write_ipv4(f, *ip)?,
            other => other.fmt(f)?,
        }
        // `OptPort::Display` handles all three variants — Unset emits
        // nothing, Empty emits bare `:`, Set(n) emits `:n`.
        self.port.fmt(f)
    }
}

/// Dotted-quad rendering written at once: a request target or `Host` value is rendered per
/// request, and the formatter's per-octet integer path costs several times more.
fn write_ipv4(f: &mut fmt::Formatter<'_>, ip: Ipv4Addr) -> fmt::Result {
    // A 1 KiB table avoids four decimal conversions per authority.
    const OCTETS: [([u8; 3], u8); 256] = {
        let mut table = [([0; 3], 0); 256];
        let mut i = 0;
        while i < 256 {
            let n = i as u8;
            let [hundreds, tens, ones] = [b'0' + n / 100, b'0' + n / 10 % 10, b'0' + n % 10];
            table[i] = match n {
                0..=9 => ([ones, 0, 0], 1),
                10..=99 => ([tens, ones, 0], 2),
                _ => ([hundreds, tens, ones], 3),
            };
            i += 1;
        }
        table
    };
    let mut buf = [0u8; 15];
    let mut len = 0;
    for (i, octet) in ip.octets().into_iter().enumerate() {
        if i > 0 {
            buf[len] = b'.';
            len += 1;
        }
        // The last octet starts at byte 12 at most. The next dot overwrites
        // padding, and only the significant digits reach the formatter.
        let (digits, width) = &OCTETS[usize::from(octet)];
        buf[len..len + 3].copy_from_slice(digits);
        len += usize::from(*width);
    }
    f.write_str(core::str::from_utf8(&buf[..len]).map_err(|_err| fmt::Error)?)
}

impl core::str::FromStr for HostWithOptPort {
    type Err = BoxError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::try_from(s)
    }
}

impl TryFrom<String> for HostWithOptPort {
    type Error = BoxError;

    #[inline(always)]
    fn try_from(s: String) -> Result<Self, Self::Error> {
        try_from_maybe_borrowed_str(s.into())
    }
}

impl TryFrom<&str> for HostWithOptPort {
    type Error = BoxError;

    #[inline(always)]
    fn try_from(s: &str) -> Result<Self, Self::Error> {
        try_from_maybe_borrowed_str(s.into())
    }
}

/// Reg-name fallback for inputs `Domain::try_from` rejects but the
/// URI reg-name grammar accepts. Shares byte-set validation with
/// the URI parser without constructing a `Uri`.
fn try_as_uninterpreted_host(host_str: &str) -> Result<Host, BoxError> {
    let host = super::UninterpretedHost::try_from_reg_name_str(host_str)
        .context("parse host as reg-name")?;
    Ok(Host::Uninterpreted(host))
}

/// Parse a `[IP-literal]` host with an optional `:port` using the URI authority scanner,
/// so eager and borrowed parsers accept the same bracketed forms.
pub(super) fn parse_bracketed_host_with_opt_port(s: &str) -> Result<HostWithOptPort, BoxError> {
    let authority = crate::uri::parser::authority::parse_authority_ref_graceful(s.as_bytes())
        .map_err(BoxError::from)
        .context("parse bracketed IP-literal host")?;
    if authority.userinfo().is_some() {
        return Err(BoxError::from_static_str(
            "bracketed IP-literal host cannot contain userinfo",
        ));
    }
    Ok(HostWithOptPort {
        host: authority.host().into_owned(),
        port: authority.port(),
    })
}

fn try_from_maybe_borrowed_str(maybe_borrowed: Cow<'_, str>) -> Result<HostWithOptPort, BoxError> {
    let s = maybe_borrowed.as_ref();

    if s.is_empty() {
        return Err(BoxError::from_static_str(
            "empty string is invalid host (with opt port)",
        ));
    }

    let host;
    let mut port = OptPort::Unset;

    // Bracketed IP-literal, with or without a port: the URI authority scanner decides.
    if s.starts_with('[') {
        return parse_bracketed_host_with_opt_port(s);
    }

    if let Some(last_colon) = s.as_bytes().iter().rposition(|c| *c == b':') {
        let first_part = &s[..last_colon];
        if first_part.contains(':') {
            // ipv6 (bare or bracketed, possibly with trailing port)
            let (addr, parsed_port) = parse_utils::parse_bracketed_ipv6_with_port(s, last_colon)
                .context("host-with-opt-port: parse ipv6 host")?;
            host = Host::Address(IpAddr::V6(addr));
            port = parsed_port;
        } else {
            // Reject `:port` (empty host before colon). The URI authority
            // parser rejects the same shape — keep the eager paths
            // symmetric.
            if first_part.is_empty() {
                return Err(BoxError::from_static_str(
                    "empty host before ':port' is invalid",
                ));
            }
            let port_str = &s[last_colon + 1..];
            port = if port_str.is_empty() {
                OptPort::Empty
            } else {
                OptPort::Set(
                    parse_utils::parse_port_bytes(port_str.as_bytes()).ok_or_else(|| {
                        BoxError::from_static_str("parse host-with-opt-port's port string as u16")
                    })?,
                )
            };

            // try ipv4 first, domain afterwards, then Uninterpreted via URI parser
            host = if let Some(ipv4) = parse_utils::parse_ipv4_bytes(first_part.as_bytes()) {
                Host::Address(IpAddr::V4(ipv4))
            } else {
                let mut owned_vec = maybe_borrowed.into_owned().into_bytes();
                owned_vec.truncate(last_colon);
                let owned_str = String::from_utf8(owned_vec)
                    .context("interpret host-with-opt-port's host as utf-8 str")?;
                match Domain::try_from(owned_str.as_str()) {
                    Ok(domain) => Host::Name(domain),
                    Err(_) => try_as_uninterpreted_host(&owned_str)?,
                }
            };
        };
    } else {
        // no port, so either IpAddr, Domain, or Uninterpreted fallback
        host = if let Ok(ip) = s.parse::<IpAddr>() {
            Host::Address(ip)
        } else {
            let owned_str = maybe_borrowed.into_owned();
            match Domain::try_from(owned_str.as_str()) {
                Ok(domain) => Host::Name(domain),
                Err(_) => try_as_uninterpreted_host(&owned_str)?,
            }
        };
    }

    Ok(HostWithOptPort { host, port })
}

impl TryFrom<Vec<u8>> for HostWithOptPort {
    type Error = BoxError;

    fn try_from(bytes: Vec<u8>) -> Result<Self, Self::Error> {
        let s = String::from_utf8(bytes).context("parse host-with-opt-port from bytes")?;
        s.try_into()
    }
}

impl TryFrom<&[u8]> for HostWithOptPort {
    type Error = BoxError;

    fn try_from(bytes: &[u8]) -> Result<Self, Self::Error> {
        let s = core::str::from_utf8(bytes).context("parse host-with-opt-port from bytes")?;
        s.try_into()
    }
}

use rama_utils::macros::serde_str::impl_serde_str;

impl_serde_str!(display HostWithOptPort);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ipv4_renders_every_octet_width_and_port_form() {
        let render = |ip: [u8; 4], port| {
            HostWithOptPort {
                host: Host::Address(IpAddr::V4(Ipv4Addr::from(ip))),
                port,
            }
            .to_string()
        };
        for octet in 0..=u8::MAX {
            let ip = [octet; 4];
            assert_eq!(render(ip, OptPort::Unset), Ipv4Addr::from(ip).to_string());
        }
        assert_eq!(render([0, 9, 10, 255], OptPort::Unset), "0.9.10.255");
        assert_eq!(
            render([10, 200, 3, 45], OptPort::Set(65535)),
            "10.200.3.45:65535"
        );
        assert_eq!(render([127, 0, 0, 1], OptPort::Empty), "127.0.0.1:");
    }

    #[test]
    fn canonicalize_normalizes_the_host_and_empty_port() {
        let address: HostWithOptPort = "EXAMPLE.Com:".parse().unwrap();
        assert_eq!(address.canonicalize().to_string(), "example.com");
    }

    #[expect(clippy::needless_pass_by_value)]
    fn assert_eq(s: &str, hwop: HostWithOptPort, host: &str, port: OptPort) {
        assert_eq!(hwop.host, host, "parsing: {s}");
        assert_eq!(hwop.port, port, "parsing: {s}");
    }

    #[test]
    fn test_parse_valid() {
        for (s, (expected_host, expected_port)) in [
            ("example.com", ("example.com", OptPort::Unset)),
            ("example.com:80", ("example.com", OptPort::Set(80))),
            ("example.com:", ("example.com", OptPort::Empty)),
            ("::1", ("::1", OptPort::Unset)),
            // Standalone bracketed IPv6 — typed Address, NOT Uninterpreted.
            ("[::1]", ("::1", OptPort::Unset)),
            ("[2001:db8::1]", ("2001:db8::1", OptPort::Unset)),
            ("[::1]:80", ("::1", OptPort::Set(80))),
            // Standalone bracketed IPvFuture — surfaces as Uninterpreted
            // (matches the URI authority parser). Display brackets it.
            ("[v1.fe80::a]", ("[v1.fe80::a]", OptPort::Unset)),
            ("127.0.0.1", ("127.0.0.1", OptPort::Unset)),
            ("127.0.0.1:80", ("127.0.0.1", OptPort::Set(80))),
            (
                "2001:db8:3333:4444:5555:6666:7777:8888",
                ("2001:db8:3333:4444:5555:6666:7777:8888", OptPort::Unset),
            ),
            (
                "[2001:db8:3333:4444:5555:6666:7777:8888]:80",
                ("2001:db8:3333:4444:5555:6666:7777:8888", OptPort::Set(80)),
            ),
        ] {
            let msg = format!("parsing '{s}'");

            assert_eq(s, s.parse().expect(&msg), expected_host, expected_port);
            assert_eq(s, s.try_into().expect(&msg), expected_host, expected_port);
            assert_eq(
                s,
                s.to_owned().try_into().expect(&msg),
                expected_host,
                expected_port,
            );
            assert_eq(
                s,
                s.as_bytes().try_into().expect(&msg),
                expected_host,
                expected_port,
            );
            assert_eq(
                s,
                s.as_bytes().to_vec().try_into().expect(&msg),
                expected_host,
                expected_port,
            );
        }
    }

    #[test]
    fn test_parse_invalid() {
        for s in [
            "",
            // Empty host with port — eager and lazy paths agree on
            // rejection (the URI authority parser does too).
            ":80",
            // Empty bracketed IP-literal.
            "[]",
            "2001:db8:3333:4444:5555:6666:7777:8888]",
            "[2001:db8:3333:4444:5555:6666:7777:8888",
            "example.com:-1",
            "example.com:+80",
            "127.0.0.1:+80",
            "example.com:999999",
            "example:com",
            "[127.0.0.1]:80",
            "2001:db8:3333:4444:5555:6666:7777:8888:80",
        ] {
            let msg = format!("parsing '{s}'");
            assert!(s.parse::<HostWithOptPort>().is_err(), "{msg}");
            assert!(HostWithOptPort::try_from(s).is_err(), "{msg}");
            assert!(HostWithOptPort::try_from(s.to_owned()).is_err(), "{msg}");
            assert!(HostWithOptPort::try_from(s.as_bytes()).is_err(), "{msg}");
            assert!(
                HostWithOptPort::try_from(s.as_bytes().to_vec()).is_err(),
                "{msg}"
            );
        }
    }

    #[test]
    fn test_parse_display() {
        for (s, expected) in [
            ("example.com", "example.com"),
            ("example.com:80", "example.com:80"),
            ("example.com:", "example.com:"),
            ("[::1]:80", "[::1]:80"),
            // IPv6 always brackets — even with no port — to avoid
            // the `::1:8080` ambiguity. See the `Display` impl above
            // for the single-source-of-truth rationale.
            ("::1", "[::1]"),
            ("127.0.0.1:80", "127.0.0.1:80"),
            ("127.0.0.1", "127.0.0.1"),
        ] {
            let msg = format!("parsing '{s}'");
            let hwop: HostWithOptPort = s.parse().expect(&msg);
            assert_eq!(hwop.to_string(), expected, "{msg}");
        }
    }
}
