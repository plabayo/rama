//! Values accumulated while evaluating a standalone declaration. These stay
//! private to the script interface. Hosts receive native builders at start.
use crate::{
    http::{
        server::HttpVersions,
        service::fs::{DirectoryServeMode, ServeDirSymlinkPolicy},
    },
    net::address::SocketAddress,
    serve::{
        ConnectionLimits, ForwardKind,
        service::roto::startup::{DiscardMode, EchoMode, Http3Options},
    },
};
use std::{path::PathBuf, time::Duration};

#[cfg(any(feature = "boring", feature = "rustls"))]
use crate::net::client::ConnectorTarget;

/// Receive and discard bytes over TCP, TLS or UDP.
#[derive(Debug, Clone)]
pub(super) struct Discard {
    pub(super) bind: SocketAddress,
    pub(super) limits: ConnectionLimits,
    pub(super) mode: DiscardMode,
}

impl Default for Discard {
    fn default() -> Self {
        Self {
            limits: ConnectionLimits {
                timeout: Some(Duration::from_secs(300)),
                ..ConnectionLimits::default()
            },
            bind: SocketAddress::local_ipv4(9),
            mode: DiscardMode::Tcp,
        }
    }
}

/// Echo bytes or inspect requests over HTTP and HTTPS.
#[derive(Debug, Clone)]
pub(super) struct Echo {
    pub(super) bind: SocketAddress,
    pub(super) limits: ConnectionLimits,
    pub(super) forward: Option<ForwardKind>,
    pub(super) mode: EchoMode,
    pub(super) http_version: HttpVersions,
    pub(super) http3: Http3Options,
    pub(super) ws: bool,
    pub(super) alt_svc_h2_bind: Option<SocketAddress>,
}

impl Default for Echo {
    fn default() -> Self {
        Self {
            limits: ConnectionLimits::default(),
            bind: SocketAddress::local_ipv4(8080),
            forward: None,
            mode: EchoMode::Http,
            http_version: Default::default(),
            http3: Http3Options::default(),
            ws: false,
            alt_svc_h2_bind: None,
        }
    }
}

/// Serve files or a directory.
#[derive(Debug, Clone)]
pub(super) struct Files {
    pub(super) path: Option<PathBuf>,
    pub(super) bind: SocketAddress,
    pub(super) limits: ConnectionLimits,
    pub(super) forward: Option<ForwardKind>,
    pub(super) secure: bool,
    pub(super) dir_serve: DirectoryServeMode,
    pub(super) html_as_default_extension: bool,
    pub(super) symlink_policy: ServeDirSymlinkPolicy,
}

impl Default for Files {
    fn default() -> Self {
        Self {
            limits: ConnectionLimits {
                timeout: Some(Duration::from_secs(8)),
                ..ConnectionLimits::default()
            },
            path: None,
            bind: SocketAddress::local_ipv4(8080),
            forward: None,
            secure: false,
            dir_serve: DirectoryServeMode::HtmlFileList,
            html_as_default_extension: false,
            symlink_policy: Default::default(),
        }
    }
}

/// Report the client address.
#[derive(Debug, Clone)]
pub(super) struct IpService {
    pub(super) bind: SocketAddress,
    pub(super) limits: ConnectionLimits,
    pub(super) forward: Option<ForwardKind>,
    pub(super) transport: bool,
    pub(super) secure: bool,
    pub(super) http_version: HttpVersions,
    pub(super) http3: Http3Options,
}

impl Default for IpService {
    fn default() -> Self {
        Self {
            limits: ConnectionLimits {
                timeout: Some(Duration::from_secs(300)),
                ..ConnectionLimits::default()
            },
            bind: SocketAddress::local_ipv4(8080),
            forward: None,
            transport: false,
            secure: false,
            http_version: Default::default(),
            http3: Http3Options::default(),
        }
    }
}

#[cfg(feature = "icap")]
/// Echo ICAP requests.
#[derive(Debug, Clone)]
pub(super) struct Icap {
    pub(super) bind: SocketAddress,
    pub(super) limits: ConnectionLimits,
    pub(super) service: IcapEchoService,
    pub(super) secure: bool,
    pub(super) cert: Option<PathBuf>,
    pub(super) key: Option<PathBuf>,
}

#[cfg(feature = "icap")]
impl Default for Icap {
    fn default() -> Self {
        Self {
            limits: ConnectionLimits {
                timeout: Some(Duration::from_secs(300)),
                ..ConnectionLimits::default()
            },
            bind: SocketAddress::local_ipv4(1344),
            service: IcapEchoService::default(),
            secure: false,
            cert: None,
            key: None,
        }
    }
}

#[cfg(any(feature = "boring", feature = "rustls"))]
/// Wrap outgoing TCP streams in TLS.
#[derive(Debug, Clone)]
pub(super) struct StunnelEntry {
    pub(super) bind: SocketAddress,
    pub(super) connect: ConnectorTarget,
    pub(super) cacert: Option<PathBuf>,
    pub(super) insecure: bool,
}

#[cfg(any(feature = "boring", feature = "rustls"))]
impl Default for StunnelEntry {
    fn default() -> Self {
        Self {
            bind: SocketAddress::local_ipv4(8003),
            connect: ConnectorTarget::Socket(SocketAddress::local_ipv4(8002)),
            cacert: None,
            insecure: false,
        }
    }
}

#[cfg(any(feature = "boring", feature = "rustls"))]
/// Terminate TLS and forward the stream.
#[derive(Debug, Clone)]
pub(super) struct StunnelExit {
    pub(super) bind: SocketAddress,
    pub(super) forward: SocketAddress,
    pub(super) cert: Option<PathBuf>,
    pub(super) key: Option<PathBuf>,
}

#[cfg(any(feature = "boring", feature = "rustls"))]
impl Default for StunnelExit {
    fn default() -> Self {
        Self {
            bind: SocketAddress::local_ipv4(8002),
            forward: SocketAddress::local_ipv4(8080),
            cert: None,
            key: None,
        }
    }
}

use crate::{
    error::BoxError,
    serve::{
        service::fs::FsServiceBuilder,
        service::roto::startup::{self, ClientIp, HttpBind, Listener},
    },
};

impl Echo {
    pub(super) fn finish(self) -> Result<Listener<startup::Echo>, BoxError> {
        self.mode.listener(
            self.bind,
            self.limits,
            HttpBind::new(self.http_version, self.http3)
                .maybe_with_alternative(self.alt_svc_h2_bind),
            self.ws,
            self.forward,
        )
    }
}

impl Discard {
    pub(super) fn finish(self) -> Result<Listener<startup::Discard>, BoxError> {
        self.mode.listener(self.bind, self.limits)
    }
}

impl Files {
    pub(super) fn finish(self) -> Listener<FsServiceBuilder<()>> {
        let builder = self
            .limits
            .file_server()
            .maybe_with_forward(self.forward)
            .maybe_with_content_path(self.path)
            .with_directory_serve_mode(self.dir_serve)
            .with_html_as_default_extension(self.html_as_default_extension)
            .with_symlink_policy(self.symlink_policy);
        Listener::new(self.bind, builder).with_secure(self.secure)
    }
}

impl IpService {
    pub(super) fn finish(self) -> Result<Listener<ClientIp>, BoxError> {
        ClientIp::listener(
            self.bind,
            self.limits,
            HttpBind::new(self.http_version, self.http3),
            self.transport,
            self.secure,
            self.forward,
        )
    }
}

#[cfg(feature = "icap")]
use crate::{icap::http::EchoService as IcapEchoService, serve::service::icap::IcapEchoBuilder};

#[cfg(feature = "icap")]
impl Icap {
    pub(super) fn finish(self) -> Result<Listener<IcapEchoBuilder>, BoxError> {
        let listener = Listener::new(
            self.bind,
            IcapEchoBuilder::new(self.service).with_limits(self.limits),
        )
        .with_secure(self.secure)
        .with_identity_files(self.cert, self.key);
        listener.validate()?;
        Ok(listener)
    }
}

#[cfg(any(feature = "boring", feature = "rustls"))]
use crate::serve::service::stunnel;

#[cfg(any(feature = "boring", feature = "rustls"))]
impl StunnelEntry {
    pub(super) fn finish(self) -> Result<Listener<stunnel::StunnelEntryBuilder>, BoxError> {
        let builder = stunnel::StunnelEntryBuilder::new(self.connect)
            .maybe_with_ca_cert(self.cacert)
            .with_insecure(self.insecure);
        builder.validate()?;
        Ok(Listener::new(self.bind, builder))
    }
}

#[cfg(any(feature = "boring", feature = "rustls"))]
impl StunnelExit {
    pub(super) fn finish(self) -> Result<Listener<stunnel::StunnelExitBuilder>, BoxError> {
        let listener = Listener::new(self.bind, stunnel::StunnelExitBuilder::new(self.forward))
            .with_secure(true)
            .with_identity_files(self.cert, self.key);
        listener.validate()?;
        Ok(listener)
    }
}
