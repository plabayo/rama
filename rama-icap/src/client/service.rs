use rama_core::error::BoxError;
use rama_core::{Service, extensions::ExtensionsRef, io::Io};
use rama_net::client::{
    ConnectRequest, ConnectionError, ConnectorService, EstablishedClientConnection,
    pool::{BasicConnId, BasicConnIdentifier, LruDropPool, PooledConnector},
};
use std::time::Duration;

use crate::{client::ClientConnection, io::ConnectionOptions};

/// Wraps an inner connector and produces ICAP client connections.
///
/// The inner stack establishes the transport and can include proxy, TLS, or
/// mTLS layers. Input and connection extensions are preserved.
///
/// # Pooling contract
///
/// Pool raw transports inside `Client`. Do **not** wrap `Client` in a
/// transport pool: its ICAP connection remains leased until response framing
/// completes.
///
/// Do **not** leave `drop_connection_if_no_response` enabled on the inner
/// pool. ICAP reports unusable transports through Rama's shared health
/// watcher.
#[derive(Clone, Debug, ExtensionsRef)]
pub struct Client<S> {
    inner: S,
    options: ConnectionOptions,
}

/// A transport pool for the standard ICAP connection request.
/// Use separate clients or pool partitions for distinct trust or tenant policies.
pub type PooledClient<S> = Client<
    PooledConnector<
        S,
        LruDropPool<<S as ConnectorService<ConnectRequest>>::Connection, BasicConnId>,
        BasicConnIdentifier,
    >,
>;

impl<S> Client<S> {
    /// Pool transports below ICAP framing. The health watcher discards
    /// connections with incomplete transactions. Keep the resulting client
    /// across requests. The wait bound covers pool admission only.
    pub fn pooled(
        inner: S,
        max_active: usize,
        max_total: usize,
        idle: Duration,
        wait: Duration,
    ) -> Result<PooledClient<S>, BoxError>
    where
        S: ConnectorService<ConnectRequest>,
    {
        let pool = LruDropPool::try_new(max_active, max_total)?
            .with_drop_connection_if_no_response(false)
            .with_idle_timeout(idle);
        Ok(Client::new(
            PooledConnector::new(inner, pool, BasicConnIdentifier::new())
                .with_wait_for_pool_timeout(wait),
        ))
    }

    /// Create an ICAP connector over `inner`.
    pub const fn new(inner: S) -> Self {
        Self {
            inner,
            options: ConnectionOptions::new(),
        }
    }

    rama_utils::macros::generate_set_and_with! {
        /// Set the options used by each established ICAP connection.
        pub const fn options(
            mut self,
            options: ConnectionOptions,
        ) -> Self {
            self.options = options;
            self
        }
    }

    /// Return the options used by new ICAP connections.
    #[must_use]
    pub const fn options(&self) -> &ConnectionOptions {
        &self.options
    }

    rama_utils::macros::define_inner_service_accessors!();

    /// Establish an ICAP connection with the inner connector stack.
    pub async fn connect<Input>(
        &self,
        input: Input,
    ) -> Result<EstablishedClientConnection<ClientConnection<S::Connection>, Input>, ConnectionError>
    where
        S: ConnectorService<Input>,
        S::Connection: Io + Unpin + ExtensionsRef,
    {
        let EstablishedClientConnection { input, conn } = self.inner.connect(input).await?;
        Ok(EstablishedClientConnection {
            input,
            conn: ClientConnection::with_options(conn, self.options),
        })
    }
}

impl<S, Input> Service<Input> for Client<S>
where
    S: ConnectorService<Input>,
    S::Connection: Io + Unpin + ExtensionsRef,
    Input: Send + 'static,
{
    type Output = EstablishedClientConnection<ClientConnection<S::Connection>, Input>;
    type Error = ConnectionError;

    async fn serve(&self, input: Input) -> Result<Self::Output, Self::Error> {
        self.connect(input).await
    }
}

#[cfg(test)]
mod tests {
    use core::convert::Infallible;

    use rama_core::{ServiceInput, extensions::Extension, service::service_fn};

    use super::*;

    #[derive(Debug, Eq, PartialEq, Extension)]
    struct Marker(u8);

    #[derive(Debug, Eq, PartialEq, Extension)]
    struct WrappedMarker;

    #[tokio::test]
    async fn preserves_input_options_and_extensions() {
        let connector = service_fn(async |input: usize| {
            let (io, _peer) = tokio::io::duplex(64);
            let io = ServiceInput::new(io);
            io.extensions().insert(Marker(42));
            Ok::<_, Infallible>(EstablishedClientConnection { input, conn: io })
        });
        let options = ConnectionOptions::new().with_read_buffer_bytes(321);
        let client = Client::new(connector).with_options(options);
        assert_eq!(client.options(), &options);

        let established = ConnectorService::connect(&client, 7).await.unwrap();

        assert_eq!(established.input, 7);
        assert_eq!(established.conn.options(), &options);
        assert_eq!(
            established.conn.extensions().get_ref::<Marker>(),
            Some(&Marker(42)),
        );
        established.conn.extensions().insert(WrappedMarker);
        let io = established.conn.into_inner();
        assert_eq!(
            io.extensions().get_ref::<WrappedMarker>(),
            Some(&WrappedMarker),
        );
    }

    #[test]
    fn exposes_inner_connector() {
        let client = Client::new(42);

        assert_eq!(client.get_ref(), &42);
        assert_eq!(client.into_inner(), 42);
    }
}
