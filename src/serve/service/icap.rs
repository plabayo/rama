//! Compose the ICAP echo service with transport layers.

use super::transport::with_connection_layers;
use crate::{
    Layer as _, Service,
    error::BoxError,
    graceful::WeakScope,
    icap::{http::EchoService, server::ServerError},
    layer::MapErrLayer,
    net::stream::layer::ThrottleLayer,
    serve::ConnectionLimits,
    service::BoxService,
    tcp::TcpStream,
};
use std::convert::Infallible;

#[cfg(any(feature = "boring", feature = "rustls"))]
use {super::TlsAcceptorLayer, crate::tls::server::TlsServerConfig};

use rama_utils::macros::generate_set_and_with;

/// A complete ICAP echo stack, including optional TLS and connection limits.
#[derive(Clone, Debug)]
pub struct IcapEchoService(BoxService<TcpStream, (), Infallible>);

impl Service<TcpStream> for IcapEchoService {
    type Output = ();

    type Error = Infallible;

    fn serve(&self, stream: TcpStream) -> impl Future<Output = Result<(), Self::Error>> + Send {
        self.0.serve(stream)
    }
}

/// Wrap a native [`EchoService`] in a TCP service.
#[derive(Debug, Clone, Default)]
pub struct IcapEchoBuilder {
    service: EchoService,
    limits: ConnectionLimits,
}

impl IcapEchoBuilder {
    pub fn new(service: EchoService) -> Self {
        Self {
            service,
            ..Self::default()
        }
    }

    generate_set_and_with! {
        /// Apply connection policy and advertise the same limit to clients.
        pub fn limits(mut self, limits: ConnectionLimits) -> Self {
            self.limits = limits;
            self
        }
    }

    /// Build an ICAP echo service with optional TLS termination.
    pub fn build(
        &self,
        scope: &WeakScope,
        #[cfg(any(feature = "boring", feature = "rustls"))] tls: Option<TlsServerConfig>,
    ) -> Result<IcapEchoService, BoxError> {
        let mut options = self.service;

        // Advertise the same transport limit enforced by the admission layer.
        if self.limits.concurrent > 0 {
            options.max_connections =
                Some(u64::try_from(self.limits.concurrent).unwrap_or(u64::MAX));
        }

        let server = options.into_server()?;
        let server =
            MapErrLayer::new(|error: ServerError| BoxError::from(error)).into_layer(server);
        #[cfg(any(feature = "boring", feature = "rustls"))]
        let server = tls.map(TlsAcceptorLayer::new).into_layer(server);

        let layers = self.limits.stream_layers(scope, ThrottleLayer::symmetric);
        let service = with_connection_layers(layers, server);

        Ok(IcapEchoService(service.boxed()))
    }
}
