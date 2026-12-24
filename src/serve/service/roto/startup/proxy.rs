use crate::error::{BoxError, BoxErrorExt as _};
use crate::net::{
    address::{ProxyAddress, ProxyPathTemplate, ProxyProtocolKind, SocketAddress},
    uri::Uri,
    user::Basic,
};
use crate::{
    http::inspect::mitm_policy::ScopeMode, js::JsBackend, serve::DEFAULT_CONNECTION_GRACE,
    utils::octets,
};
use rama_utils::macros::generate_set_and_with;
use std::{collections::BTreeSet, path::PathBuf, time::Duration};
use std::{fmt, str::FromStr};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum MasqueTunnel {
    Connect,
    ConnectUdp,
}

impl FromStr for MasqueTunnel {
    type Err = BoxError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value {
            "connect" => Ok(Self::Connect),
            "connect-udp" => Ok(Self::ConnectUdp),
            _ => Err(Self::Err::from_static_str("expected connect, connect-udp")),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MitmBindAddress {
    Inherit,
    Explicit(SocketAddress),
}

impl FromStr for MitmBindAddress {
    type Err = String;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        if value == "inherit" {
            Ok(Self::Inherit)
        } else {
            value
                .parse()
                .map(Self::Explicit)
                .map_err(|error| format!("invalid MITM inspector bind address: {error}"))
        }
    }
}

listener_options! {
    /// Run a forward proxy.
    #[derive(Debug, Clone)]
    pub struct Proxy {
        bind: Option<SocketAddress>,
        protocol: Vec<ProxyProtocolKind>,
        http_bind: Vec<SocketAddress>,
        https_bind: Vec<SocketAddress>,
        socks5_bind: Vec<SocketAddress>,
        masque_bind: Vec<SocketAddress>,
        masque_template: Option<ProxyPathTemplate> => borrow,
        masque_tunnels: Vec<MasqueTunnel>,
        masque_allow_private: bool,
        masque_initial_mtu: u16,
        mitm: Option<MitmBindAddress>,
        mitm_ca_cert: Option<PathBuf> => borrow,
        capture_body_limit: u64,
        capture_total_limit: u64,
        capture_connections: usize,
        capture_exchanges: usize,
        capture_websocket_messages: usize,
        body_limit: usize,
        concurrent: usize,
        inspect_export_concurrency: usize,
        timeout: Duration,
        connection_grace: Duration,
        connect_timeout: Duration,
        icap: Option<Uri> => borrow,
        icap_reqmod: bool,
        icap_respmod: bool,
        icap_preview: u64,
        icap_allow_204: bool,
        icap_allow_206: bool,
        icap_connections: usize,
        icap_timeout: Duration,
        icap_idle_timeout: Duration,
        icap_insecure: bool,
        rate: u64,
        throttle: u64,
        lazy_connect: bool,
        proxy_auth: Option<Basic> => borrow,
        upstream_proxy: Option<ProxyAddress> => borrow,
        upstream_proxy_insecure: bool,
        no_upstream_proxy_forward_auth: bool,
        upstream_proxy_tunnel: bool,
        system_proxy: bool,
        pac_backend: JsBackend,
        proxy_bypass: Vec<String>,
        mitm_allow: Vec<String>,
        mitm_deny: Vec<String>,
        mitm_scope: ScopeMode,
        inspect_json: bool,
        intercept: bool,
        tcp_keepalive: bool,
        tcp_keepalive_idle: Duration,
        tcp_keepalive_interval: Duration,
        tcp_keepalive_probes: u32,
        tcp_recv_buffer: usize,
        tcp_send_buffer: usize,
    }
}

impl Default for Proxy {
    fn default() -> Self {
        Self {
            bind: None,
            protocol: vec![ProxyProtocolKind::Http, ProxyProtocolKind::Socks5],
            http_bind: Vec::new(),
            https_bind: Vec::new(),
            socks5_bind: Vec::new(),
            masque_bind: Vec::new(),
            masque_template: None,
            masque_tunnels: vec![MasqueTunnel::Connect, MasqueTunnel::ConnectUdp],
            masque_allow_private: false,
            masque_initial_mtu: 1350,
            mitm: None,
            mitm_ca_cert: None,
            capture_body_limit: octets::mib_u64(8),
            capture_total_limit: octets::mib_u64(512),
            capture_connections: 10000,
            capture_exchanges: 10000,
            capture_websocket_messages: 10000,
            body_limit: 0,
            concurrent: 0,
            inspect_export_concurrency: 0,
            timeout: Duration::from_secs(0),
            connection_grace: DEFAULT_CONNECTION_GRACE,
            connect_timeout: Duration::from_secs(30),
            icap: None,
            icap_reqmod: true,
            icap_respmod: true,
            icap_preview: octets::kib_u64(1),
            icap_allow_204: false,
            icap_allow_206: false,
            icap_connections: 64,
            icap_timeout: Duration::from_secs(30),
            icap_idle_timeout: Duration::from_secs(60),
            icap_insecure: false,
            rate: 0,
            throttle: 0,
            lazy_connect: false,
            proxy_auth: None,
            upstream_proxy: None,
            upstream_proxy_insecure: false,
            no_upstream_proxy_forward_auth: false,
            upstream_proxy_tunnel: false,
            system_proxy: false,
            pac_backend: Default::default(),
            proxy_bypass: Vec::new(),
            mitm_allow: Vec::new(),
            mitm_deny: Vec::new(),
            mitm_scope: Default::default(),
            inspect_json: false,
            intercept: false,
            tcp_keepalive: true,
            tcp_keepalive_idle: Duration::from_secs(15),
            tcp_keepalive_interval: Duration::from_secs(5),
            tcp_keepalive_probes: 3,
            tcp_recv_buffer: 0,
            tcp_send_buffer: 0,
        }
    }
}

/// The proxy cannot negotiate a partial response without support for 204.
#[derive(Debug)]
pub struct IcapRequires204;

impl fmt::Display for IcapRequires204 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ICAP 206 requires ICAP 204")
    }
}

impl std::error::Error for IcapRequires204 {}

impl Proxy {
    /// Validate ICAP pool limits and negotiated response capabilities.
    pub fn validate_icap(&self) -> Result<(), BoxError> {
        if self.icap.is_none() {
            return Ok(());
        }
        if self.icap_timeout.is_zero() {
            return Err(BoxError::from_static_str("ICAP timeout must be positive"));
        }
        if !self.icap_reqmod && !self.icap_respmod {
            return Err(BoxError::from_static_str(
                "at least one of ICAP REQMOD and RESPMOD must be enabled",
            ));
        }
        if self.icap_connections == 0 {
            return Err(BoxError::from_static_str(
                "ICAP connection limit must be greater than zero",
            ));
        }
        if self.icap_connections > tokio::sync::Semaphore::MAX_PERMITS {
            return Err(BoxError::from_static_str(
                "ICAP connection limit exceeds the supported semaphore capacity",
            ));
        }

        if self.icap_allow_206 && !self.icap_allow_204 {
            return Err(IcapRequires204.into());
        }
        Ok(())
    }

    /// Merge protocol selections sharing the same socket address.
    pub fn resolve_listeners(&self) -> Vec<(SocketAddress, BTreeSet<ProxyProtocolKind>)> {
        fn extend(
            listeners: &mut Vec<(SocketAddress, BTreeSet<ProxyProtocolKind>)>,
            address: SocketAddress,
            protocols: impl IntoIterator<Item = ProxyProtocolKind>,
        ) {
            if let Some((_, current)) = listeners
                .iter_mut()
                .find(|(current, _)| *current == address)
            {
                current.extend(protocols);
            } else {
                listeners.push((address, protocols.into_iter().collect()));
            }
        }

        let mut listeners = Vec::new();
        let has_specific = !(self.http_bind.is_empty()
            && self.https_bind.is_empty()
            && self.socks5_bind.is_empty()
            && self.masque_bind.is_empty());
        if self.bind.is_some() || !has_specific {
            let address = self.bind.unwrap_or_else(|| SocketAddress::local_ipv4(8080));
            extend(&mut listeners, address, self.protocol.iter().copied());
        }
        for address in &self.http_bind {
            extend(&mut listeners, *address, [ProxyProtocolKind::Http]);
        }
        for address in &self.https_bind {
            extend(&mut listeners, *address, [ProxyProtocolKind::Https]);
        }
        for address in &self.socks5_bind {
            extend(&mut listeners, *address, [ProxyProtocolKind::Socks5]);
        }
        for address in &self.masque_bind {
            extend(&mut listeners, *address, [ProxyProtocolKind::Masque]);
        }
        listeners
    }
}
