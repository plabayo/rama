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
            tls.map(TlsAcceptorLayer::new),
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
