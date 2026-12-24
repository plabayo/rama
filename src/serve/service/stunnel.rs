//! TCP forwarding over TLS.

use super::{TlsAcceptorLayer, TlsConnectorLayer};
use crate::{
    Layer, Service,
    dns::client::DnsConnector,
    error::{BoxError, BoxErrorExt as _, ErrorContext as _},
    graceful::WeakScope,
    net::{
        address::SocketAddress,
        client::ConnectorTarget,
        proxy::{IoForwardOutcome, IoForwardService},
    },
    service::BoxService,
    tcp::{TcpStream, client::service::TcpConnector, proxy::IoToProxyBridgeIoLayer},
    telemetry::tracing,
    tls::{
        client::{ServerVerifyMode, TlsClientConfig, TlsServerTrust, TlsServerTrustAnchors},
        server::TlsServerConfig,
    },
};
use rama_utils::macros::generate_set_and_with;
use std::path::PathBuf;

/// Terminate TLS and forward the plaintext stream to a fixed address.
/// Construct with [`StunnelExitBuilder`].
#[derive(Clone, Debug)]
pub struct StunnelExit(BoxService<TcpStream, IoForwardOutcome, BoxError>);

impl Service<TcpStream> for StunnelExit {
    type Output = IoForwardOutcome;

    type Error = BoxError;

    fn serve(
        &self,
        stream: TcpStream,
    ) -> impl Future<Output = Result<Self::Output, Self::Error>> + Send {
        self.0.serve(stream)
    }
}

/// Build a TLS terminator forwarding plaintext to a fixed address.
#[derive(Debug, Clone)]
pub struct StunnelExitBuilder {
    forward: SocketAddress,
}

impl StunnelExitBuilder {
    pub fn new(forward: SocketAddress) -> Self {
        Self { forward }
    }

    pub fn forward(&self) -> SocketAddress {
        self.forward
    }

    /// Terminate TLS before forwarding to the configured target.
    pub fn build(&self, scope: WeakScope, server_config: TlsServerConfig) -> StunnelExit {
        let service = TlsAcceptorLayer::new(server_config).into_layer(
            IoToProxyBridgeIoLayer::new(self.forward)
                .with_connector(DnsConnector::new(TcpConnector::new()))
                .into_layer(IoForwardService::new(scope)),
        );

        StunnelExit(service.boxed())
    }
}

/// Forward a TCP stream through a TLS connection to the upstream.
/// Construct with [`StunnelEntryBuilder`].
#[derive(Clone, Debug)]
pub struct StunnelEntry(BoxService<TcpStream, IoForwardOutcome, BoxError>);

impl Service<TcpStream> for StunnelEntry {
    type Output = IoForwardOutcome;

    type Error = BoxError;

    fn serve(
        &self,
        stream: TcpStream,
    ) -> impl Future<Output = Result<Self::Output, Self::Error>> + Send {
        self.0.serve(stream)
    }
}

/// Build a TCP bridge that establishes TLS on the upstream connection.
#[derive(Debug, Clone)]
pub struct StunnelEntryBuilder {
    connect: ConnectorTarget,
    cacert: Option<PathBuf>,
    insecure: bool,
}

impl StunnelEntryBuilder {
    pub fn new(connect: ConnectorTarget) -> Self {
        Self {
            connect,
            cacert: None,
            insecure: false,
        }
    }

    pub fn target(&self) -> &ConnectorTarget {
        &self.connect
    }

    generate_set_and_with! {
        pub fn ca_cert(mut self, path: Option<PathBuf>) -> Self {
            self.cacert = path;
            self
        }
    }

    generate_set_and_with! {
        /// Disable upstream verification for testing only.
        pub fn insecure(mut self, enabled: bool) -> Self {
            self.insecure = enabled;
            self
        }
    }

    pub fn validate(&self) -> Result<(), BoxError> {
        if self.insecure && self.cacert.is_some() {
            return Err(BoxError::from_static_str(
                "choose a CA certificate or disabled verification",
            ));
        }
        Ok(())
    }

    /// Establish an authenticated TLS connection for each incoming TCP stream.
    pub fn build(&self, scope: WeakScope) -> Result<StunnelEntry, BoxError> {
        self.validate()?;

        let mut tls = TlsClientConfig::new();
        if self.insecure {
            tls.set_server_verify(ServerVerifyMode::Disable);
            tracing::warn!("TLS certificate verification disabled");
        } else if let Some(path) = &self.cacert {
            let anchors =
                TlsServerTrustAnchors::from_pem_file(path).context("load CA certificate bundle")?;
            tls.set_server_trust(TlsServerTrust::custom(anchors));
        }

        let tcp_service = IoToProxyBridgeIoLayer::from(self.connect.clone())
            .with_connector(
                TlsConnectorLayer::secure()
                    .with_base_config(tls)
                    .into_layer(DnsConnector::new(TcpConnector::new())),
            )
            .into_layer(IoForwardService::new(scope));

        Ok(StunnelEntry(tcp_service.boxed()))
    }
}
