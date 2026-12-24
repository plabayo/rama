use super::{
    ClientIp, ConnectionLimits, Discard, DiscardMode, Echo, EchoMode, EchoServiceBuilder,
    ForwardKind, Http3Options, HttpBind, IpServiceBuilder, Listener, Rate,
};
use crate::error::{BoxError, BoxErrorExt as _};
use crate::http::server::HttpVersions;
use crate::net::address::SocketAddress;

impl Http3Options {
    /// Check the requested transport before binding a TCP or UDP socket.
    pub fn validate(&self, versions: HttpVersions, secure: bool) -> Result<bool, BoxError> {
        let enabled = versions.http3(secure)?;
        if self.requested() && !enabled {
            return Err(BoxError::from_static_str(
                "HTTP/3 options require TLS and HTTP/3",
            ));
        }
        if self.h3_bootstrap_bind.is_some() && versions.tcp().is_some() {
            return Err(BoxError::from_static_str(
                "HTTP/3 bootstrap requires HTTP/3-only serving",
            ));
        }
        if self.h3_mtu_upper_bound.is_some_and(|mtu| mtu < 1200) {
            return Err(BoxError::from_static_str(
                "HTTP/3 MTU must be at least 1200 bytes",
            ));
        }
        Ok(enabled)
    }
}

impl super::HttpTest {
    pub fn validate(&self) -> Result<(), BoxError> {
        self.http3.validate(self.http_version, self.secure)?;
        Ok(())
    }
}

impl super::Fingerprint {
    pub fn validate(&self) -> Result<(), BoxError> {
        if !self.secure && (self.same_site_domain.is_some() || self.cross_site_domain.is_some()) {
            return Err(BoxError::from_static_str("site domains require HTTPS"));
        }
        self.http3.validate(self.http_version, self.secure)?;
        Ok(())
    }
}

#[cfg(all(feature = "inspect", feature = "pac"))]
impl super::Proxy {
    pub fn validate(&self) -> Result<(), BoxError> {
        self.validate_icap()?;
        if self.protocol.is_empty() || self.masque_tunnels.is_empty() {
            return Err(BoxError::from_static_str(
                "expected at least one protocol and tunnel method",
            ));
        }
        if self.upstream_proxy.is_some() && self.system_proxy {
            return Err(BoxError::from_static_str(
                "choose an explicit upstream proxy or the system proxy",
            ));
        }
        if self.upstream_proxy_insecure && self.upstream_proxy.is_none() {
            return Err(BoxError::from_static_str(
                "disabling upstream verification requires an upstream proxy",
            ));
        }
        Ok(())
    }
}

impl EchoMode {
    fn validate_stream(
        http: HttpBind,
        ws: bool,
        forward: Option<&ForwardKind>,
    ) -> Result<(), BoxError> {
        if ws {
            return Err(BoxError::from_static_str(
                "websocket support is only possible in http(s) mode",
            ));
        }
        if http.versions != HttpVersions::AUTO
            || http.http3.requested()
            || http.alternative.is_some()
        {
            return Err(BoxError::from_static_str(
                "http version selection is only possible in http(s) mode",
            ));
        }

        match forward {
            Some(
                ForwardKind::Forwarded
                | ForwardKind::XForwardedFor
                | ForwardKind::XClientIp
                | ForwardKind::ClientIp
                | ForwardKind::XRealIp
                | ForwardKind::CFConnectingIp
                | ForwardKind::TrueClientIp,
            ) => {
                return Err(BoxError::from_static_str(
                    "forward http headers are only possible in http(s) mode",
                ));
            }
            Some(ForwardKind::HaProxy) | None => {}
        };

        Ok(())
    }

    fn validate(
        self,
        http: HttpBind,
        ws: bool,
        forward: Option<&ForwardKind>,
        limits: ConnectionLimits,
    ) -> Result<(), BoxError> {
        if matches!(self, Self::Http | Self::Https) {
            if http.alternative.is_some() && self != Self::Https {
                return Err(BoxError::from_static_str(
                    "an h2 Alt-Svc alternative requires HTTPS",
                ));
            }
            http.http3.validate(http.versions, self == Self::Https)?;
            return Ok(());
        }
        Self::validate_stream(http, ws, forward)?;
        if self == Self::Udp {
            if forward.is_some() {
                return Err(BoxError::from_static_str(
                    "forwarding is unavailable in UDP mode",
                ));
            }
            if limits.timeout.is_some() {
                return Err(BoxError::from_static_str(
                    "connection timeout is not supported for UDP mode",
                ));
            }
            if limits.rate > 0 || limits.throttle > 0 {
                return Err(BoxError::from_static_str(
                    "rate limiting and throttling are unavailable in UDP mode",
                ));
            }
        }
        Ok(())
    }
}

impl DiscardMode {
    fn validate(self, limits: ConnectionLimits) -> Result<(), BoxError> {
        if self == Self::Udp {
            if limits.rate > 0 {
                return Err(BoxError::from_static_str(
                    "rate does not apply to UDP discard mode",
                ));
            }
            if limits.concurrent > 0 {
                return Err(BoxError::from_static_str(
                    "concurrent does not apply to UDP discard mode",
                ));
            }
        }
        Ok(())
    }
}

impl EchoMode {
    /// Resolve transport-specific options into one concrete service builder.
    pub fn listener(
        self,
        address: SocketAddress,
        limits: ConnectionLimits,
        http: HttpBind,
        ws: bool,
        forward: Option<ForwardKind>,
    ) -> Result<Listener<Echo>, BoxError> {
        self.validate(http, ws, forward.as_ref(), limits)?;
        let service = match self {
            Self::Udp => Echo::Udp {
                concurrent: limits.concurrent,
            },
            Self::Tcp | Self::Tls => Echo::Tcp {
                limits,
                proxy_protocol: forward.is_some(),
            },
            Self::Http | Self::Https => Echo::Http {
                bind: http,
                builder: Box::new(
                    EchoServiceBuilder::new()
                        .with_concurrent(limits.concurrent)
                        .maybe_with_rate_limit(Rate::try_per_sec(limits.rate))
                        .maybe_with_throttle(Rate::try_per_sec(limits.throttle))
                        .with_timeout(limits.max_age())
                        .with_timeout_grace(limits.connection_grace)
                        .with_ws_support(ws)
                        .maybe_with_http_version(http.versions.tcp().and_then(Into::into))
                        .maybe_with_forward(forward),
                ),
            },
        };

        Ok(Listener::new(address, service).with_secure(matches!(self, Self::Tls | Self::Https)))
    }
}

impl DiscardMode {
    pub fn listener(
        self,
        address: SocketAddress,
        limits: ConnectionLimits,
    ) -> Result<Listener<Discard>, BoxError> {
        self.validate(limits)?;
        let service = match self {
            Self::Udp => Discard::Udp {
                throttle: limits.throttle,
            },
            Self::Tcp | Self::Tls => Discard::Tcp { limits },
        };
        Ok(Listener::new(address, service).with_secure(self == Self::Tls))
    }
}

impl ClientIp {
    pub fn listener(
        address: SocketAddress,
        limits: ConnectionLimits,
        http: HttpBind,
        transport: bool,
        secure: bool,
        forward: Option<ForwardKind>,
    ) -> Result<Listener<Self>, BoxError> {
        let service = if transport {
            if http.versions != HttpVersions::AUTO || http.http3.requested() {
                return Err(BoxError::from_static_str("HTTP options require HTTP mode"));
            }
            Self::Tcp {
                builder: limits.configure_ip(IpServiceBuilder::tcp(), forward),
            }
        } else {
            http.http3.validate(http.versions, secure)?;
            Self::Http {
                bind: http,
                builder: limits.configure_ip(IpServiceBuilder::http(), forward),
            }
        };

        Ok(Listener::new(address, service).with_secure(secure))
    }
}

impl ConnectionLimits {
    fn configure_ip<M>(
        self,
        builder: IpServiceBuilder<M>,
        forward: Option<ForwardKind>,
    ) -> IpServiceBuilder<M> {
        builder
            .with_concurrent(self.concurrent)
            .maybe_with_rate_limit(Rate::try_per_sec(self.rate))
            .maybe_with_throttle(Rate::try_per_sec(self.throttle))
            .with_timeout(self.max_age())
            .with_timeout_grace(self.connection_grace)
            .maybe_with_forward(forward)
    }
}
