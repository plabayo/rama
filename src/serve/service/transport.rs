//! Build common TCP services with the same admission and pacing layers.

use crate::error::BoxError;
use crate::serve::{ConnectionLayers, ConnectionLimits, service::fs::FsServiceBuilder};
use crate::service::BoxService;
use crate::{
    Layer, Service,
    graceful::WeakScope,
    layer::ConsumeErrLayer,
    net::stream::{
        layer::{ThrottleLayer, ThrottledIo},
        service::{DiscardService, EchoService},
    },
    proxy::haproxy::server::HaProxyLayer,
    tcp::TcpStream,
    telemetry::tracing,
};
use rama_utils::rate::Rate;
use std::convert::Infallible;

#[cfg(any(feature = "boring", feature = "rustls"))]
use {super::TlsAcceptorLayer, crate::tls::server::TlsServerConfig};

#[cfg(all(feature = "boring", feature = "acme"))]
use super::acme::TlsAlpn01ChallengeLayer;

#[cfg(all(feature = "boring", feature = "acme"))]
pub type TlsAcceptorLayers = (Option<TlsAlpn01ChallengeLayer>, TlsAcceptorLayer);

#[cfg(all(
    any(feature = "boring", feature = "rustls"),
    not(all(feature = "boring", feature = "acme"))
))]
pub type TlsAcceptorLayers = TlsAcceptorLayer;

/// Accept TCP TLS with the configured challenge handler ahead of the
/// application handshake. QUIC uses the same server configuration directly.
#[cfg(any(feature = "boring", feature = "rustls"))]
pub fn tls_acceptor_layers(config: TlsServerConfig, store_client_hello: bool) -> TlsAcceptorLayers {
    #[cfg(all(feature = "boring", feature = "acme"))]
    let challenge = TlsAlpn01ChallengeLayer::from_config(&config);
    let accept = TlsAcceptorLayer::new(config).with_store_client_hello(store_client_hello);
    #[cfg(all(feature = "boring", feature = "acme"))]
    let accept = (challenge, accept);
    accept
}

// Type-check the common layers once. Inlining them into every protocol stack
// makes the compiler check both branches of every optional layer together.
// Keeping the inner service generic preserves static dispatch.
pub(super) fn with_connection_layers<S, T, E>(
    layers: ConnectionLayers,
    inner: S,
) -> impl Service<TcpStream, Output = T, Error = Infallible>
where
    T: Default + Send + 'static,
    E: Into<BoxError> + Send + 'static,
    S: Service<TcpStream, Output = T, Error = E>
        + Service<ThrottledIo<TcpStream>, Output = T, Error = E>,
{
    (ConsumeErrLayer::trace_as(tracing::Level::DEBUG), layers).into_layer(inner)
}

impl ConnectionLimits {
    /// Compose the TCP echo layers, with an optional TLS acceptor.
    pub fn echo_service(
        &self,
        with_ha_proxy: bool,
        scope: &WeakScope,
        #[cfg(any(feature = "boring", feature = "rustls"))] tls: Option<TlsServerConfig>,
    ) -> BoxService<TcpStream, u64, Infallible> {
        let service = (
            with_ha_proxy.then(|| HaProxyLayer::new().with_peek(true)),
            #[cfg(any(feature = "boring", feature = "rustls"))]
            tls.map(|cfg| tls_acceptor_layers(cfg, false)),
        )
            .into_layer(EchoService::new());

        with_connection_layers(self.stream_layers(scope, ThrottleLayer::symmetric), service).boxed()
    }

    /// Compose the TCP discard layers, with an optional TLS acceptor.
    pub fn discard_service(
        &self,
        scope: &WeakScope,
        #[cfg(any(feature = "boring", feature = "rustls"))] tls: Option<TlsServerConfig>,
    ) -> BoxService<TcpStream, u64, Infallible> {
        let service = DiscardService::new();
        #[cfg(any(feature = "boring", feature = "rustls"))]
        let service = tls.map(TlsAcceptorLayer::new).into_layer(service);

        with_connection_layers(self.stream_layers(scope, ThrottleLayer::read_only), service).boxed()
    }

    /// Apply admission and pacing to a file server before the host adds TLS.
    pub fn file_server(self) -> FsServiceBuilder<()> {
        FsServiceBuilder::new()
            .with_concurrent(self.concurrent)
            .maybe_with_rate_limit(Rate::try_per_sec(self.rate))
            .maybe_with_throttle(Rate::try_per_sec(self.throttle))
            .with_timeout(self.max_age())
            .with_timeout_grace(self.connection_grace)
    }
}
