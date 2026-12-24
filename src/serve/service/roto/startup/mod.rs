//! Declarations emitted by `serve.*` scripts. Hosts need the addresses and
//! TLS file paths before binding sockets, including during process handoff.
//! Native services are independent of these declarations.

mod validate;

use crate::serve::{
    ConnectionLimits, ForwardKind,
    service::{
        echo::EchoServiceBuilder,
        ip::{IpServiceBuilder, mode},
    },
};
use crate::{
    error::{BoxError, BoxErrorExt as _},
    http::server::HttpVersions,
    net::address::{Domain, SocketAddress},
};
use rama_utils::{macros::generate_set_and_with, rate::Rate};
use std::path::{Path, PathBuf};
use std::time::Duration;

// Keep startup values private to the serving code. Hosts can inspect the
// resolved policy without cloning credentials, paths or address lists.
macro_rules! listener_options {
    (
        $(#[$attr:meta])*
        pub struct $name:ident {
            $($field:ident: $ty:ident $(<$inner:ty>)? $(=> $view:ident)?,)*
        }
    ) => {
        $(#[$attr])*
        pub struct $name {
            $(pub(in crate::serve) $field: $ty $(<$inner>)?,)*
        }

        impl $name {
            $(
                generate_set_and_with! {
                    pub fn $field(mut self, value: $ty $(<$inner>)?) -> Self {
                        self.$field = value;
                        self
                    }
                }

                listener_options!(@get $field: $ty $(<$inner>)? $(=> $view)?);
            )*
        }
    };

    (@get $field:ident: Option<$inner:ty> => borrow) => {
        pub fn $field(&self) -> Option<&$inner> {
            self.$field.as_ref()
        }
    };

    (@get $field:ident: Vec<$inner:ty>) => {
        pub fn $field(&self) -> &[$inner] {
            &self.$field
        }
    };

    (@get $field:ident: $ty:ty) => {
        pub fn $field(&self) -> $ty {
            self.$field
        }
    };
}

#[cfg(all(feature = "inspect", feature = "pac"))]
mod proxy;

#[cfg(all(feature = "inspect", feature = "pac"))]
pub use proxy::{IcapRequires204, MasqueTunnel, MitmBindAddress, Proxy};

listener_options! {
    /// HTTP/3 listener and session settings.
    #[derive(Debug, Clone, Copy, Default)]
    pub struct Http3Options {
        h3_bind: Option<SocketAddress>,
        h3_mtu_upper_bound: Option<u16>,
        h3_bootstrap_bind: Option<SocketAddress>,
        h3_no_session_resumption: bool,
    }
}

impl Http3Options {
    pub fn requested(&self) -> bool {
        self.h3_bind.is_some()
            || self.h3_mtu_upper_bound.is_some()
            || self.h3_bootstrap_bind.is_some()
            || self.h3_no_session_resumption
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum EchoMode {
    Tcp,
    Udp,
    Tls,
    Http,
    Https,
}

impl std::str::FromStr for EchoMode {
    type Err = BoxError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value {
            "tcp" => Ok(Self::Tcp),
            "udp" => Ok(Self::Udp),
            "tls" => Ok(Self::Tls),
            "http" => Ok(Self::Http),
            "https" => Ok(Self::Https),
            _ => Err(Self::Err::from_static_str(
                "expected tcp, udp, tls, http, https",
            )),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum DiscardMode {
    Tcp,
    Udp,
    Tls,
}

impl std::str::FromStr for DiscardMode {
    type Err = BoxError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value {
            "tcp" => Ok(Self::Tcp),
            "udp" => Ok(Self::Udp),
            "tls" => Ok(Self::Tls),
            _ => Err(Self::Err::from_static_str("expected tcp, udp, tls")),
        }
    }
}

listener_options! {
    /// Collect protocol fingerprints.
    #[derive(Debug, Clone)]
    pub struct Fingerprint {
        bind: SocketAddress,
        limits: ConnectionLimits,
        forward: Option<ForwardKind> => borrow,
        http_version: HttpVersions,
        http3: Http3Options,
        secure: bool,
        same_site_domain: Option<Domain> => borrow,
        cross_site_domain: Option<Domain> => borrow,
    }
}

impl Default for Fingerprint {
    fn default() -> Self {
        Self {
            limits: ConnectionLimits {
                timeout: Some(Duration::from_secs(60)),
                ..ConnectionLimits::default()
            },
            bind: SocketAddress::local_ipv4(8080),
            forward: None,
            http_version: Default::default(),
            http3: Http3Options::default(),
            secure: false,
            same_site_domain: None,
            cross_site_domain: None,
        }
    }
}

listener_options! {
    /// Run HTTP diagnostics.
    #[derive(Debug, Clone)]
    pub struct HttpTest {
        bind: SocketAddress,
        limits: ConnectionLimits,
        http_version: HttpVersions,
        http3: Http3Options,
        secure: bool,
    }
}

impl Default for HttpTest {
    fn default() -> Self {
        Self {
            limits: ConnectionLimits {
                timeout: Some(Duration::from_secs(60)),
                ..ConnectionLimits::default()
            },
            bind: SocketAddress::local_ipv4(8080),
            http_version: Default::default(),
            http3: Http3Options::default(),
            secure: false,
        }
    }
}

/// A service or service builder paired with the address the host will bind.
/// The service itself remains independent of socket ownership.
#[derive(Debug, Clone)]
pub struct Listener<S> {
    bind: SocketAddress,
    service: S,
    secure: bool,
    cert: Option<PathBuf>,
    key: Option<PathBuf>,
}

impl<S> Listener<S> {
    pub fn new(bind: SocketAddress, service: S) -> Self {
        Self {
            bind,
            service,
            secure: false,
            cert: None,
            key: None,
        }
    }

    generate_set_and_with! {
        /// Enable TLS with the host's default credentials.
        pub fn secure(mut self, enabled: bool) -> Self {
            self.secure = enabled;
            self
        }
    }

    generate_set_and_with! {
        /// Use a certificate and key from disk. The host resolves these before binding.
        pub fn identity_files(mut self, cert: Option<PathBuf>, key: Option<PathBuf>) -> Self {
            self.cert = cert;
            self.key = key;
            self
        }
    }

    pub fn is_secure(&self) -> bool {
        self.secure || self.cert.is_some()
    }

    pub fn cert(&self) -> Option<&Path> {
        self.cert.as_deref()
    }

    pub fn key(&self) -> Option<&Path> {
        self.key.as_deref()
    }

    pub fn validate(&self) -> Result<(), BoxError> {
        if self.cert.is_some() != self.key.is_some() {
            return Err(BoxError::from_static_str(
                "cert and key must be provided together",
            ));
        }

        Ok(())
    }

    pub fn address(&self) -> SocketAddress {
        self.bind
    }

    pub fn service(&self) -> &S {
        &self.service
    }

    pub fn into_parts(self) -> (SocketAddress, S) {
        (self.bind, self.service)
    }
}

/// Transport choices for HTTP builders, including optional QUIC binds.
#[derive(Debug, Clone, Copy, Default)]
pub struct HttpBind {
    versions: HttpVersions,
    http3: Http3Options,
    alternative: Option<SocketAddress>,
}

impl HttpBind {
    pub fn new(versions: HttpVersions, http3: Http3Options) -> Self {
        Self {
            versions,
            http3,
            alternative: None,
        }
    }

    generate_set_and_with! {
        pub fn alternative(mut self, address: Option<SocketAddress>) -> Self {
            self.alternative = address;
            self
        }
    }

    pub fn versions(self) -> HttpVersions {
        self.versions
    }

    pub fn http3(self) -> Http3Options {
        self.http3
    }

    pub fn alternative(self) -> Option<SocketAddress> {
        self.alternative
    }
}

/// An echo listener selects a native service based on the transport.
#[derive(Debug, Clone)]
pub enum Echo {
    Http {
        bind: HttpBind,
        builder: Box<EchoServiceBuilder<()>>,
    },
    Tcp {
        limits: ConnectionLimits,
        proxy_protocol: bool,
    },
    Udp {
        concurrent: usize,
    },
}

#[derive(Debug, Clone)]
pub enum Discard {
    Tcp { limits: ConnectionLimits },
    Udp { throttle: u64 },
}

#[derive(Debug, Clone)]
pub enum ClientIp {
    Http {
        bind: HttpBind,
        builder: IpServiceBuilder<mode::Http>,
    },
    Tcp {
        builder: IpServiceBuilder<mode::Transport>,
    },
}
