//! The proxy methods over a SOCKS5 proxy: CONNECT and UDP ASSOCIATE.

mod connect;
#[doc(inline)]
pub use connect::{Socks5ConnectProxyConnector, Socks5ConnectProxyConnectorLayer};

mod udp_associate;
#[doc(inline)]
pub use udp_associate::{
    Socks5UdpAssociateProxyConnector, Socks5UdpAssociateProxyConnectorLayer,
    Socks5UdpAssociateSender, Socks5UdpAssociateSocket, Socks5UdpAssociateTarget,
};

#[cfg(feature = "dns")]
use rama_core::telemetry::tracing;
#[cfg(feature = "dns")]
use rama_dns::client::resolver::BoxDnsAddressResolver;
use rama_net::address::{HostWithPort, ProxyAddress};
#[cfg(feature = "dns")]
use rama_net::{
    address::{Host, ProxyProtocol},
    mode::DnsResolveIpMode,
};

#[cfg(feature = "dns")]
use crate::dns::race_resolve_dual;

/// `socks5` resolves a name locally when it can, `socks5h` leaves it to the proxy.
#[cfg(feature = "dns")]
pub(super) async fn resolve_handshake_target(
    dns_resolver: Option<&BoxDnsAddressResolver>,
    proxy: &ProxyAddress,
    dns_mode: DnsResolveIpMode,
    target: HostWithPort,
) -> HostWithPort {
    let Some(dns_resolver) = dns_resolver else {
        return target;
    };
    if !matches!(
        proxy.protocol,
        ProxyProtocol::Socks5 {
            remote_dns: false,
            ..
        }
    ) {
        return target;
    }
    let HostWithPort { host, port } = target;
    let Host::Name(domain) = host else {
        return HostWithPort::new(host, port);
    };

    let host =
        if let Some(address) = race_resolve_dual(dns_resolver, domain.clone(), dns_mode).await {
            Host::Address(address.ip_addr())
        } else {
            tracing::debug!("failed to lookup addresses for domain: keep the name");
            Host::Name(domain)
        };

    HostWithPort::new(host, port)
}

#[cfg(not(feature = "dns"))]
pub(super) async fn resolve_handshake_target(
    _proxy: &ProxyAddress,
    target: HostWithPort,
) -> HostWithPort {
    target
}
