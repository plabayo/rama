use crate::{
    ClientConfig, ConnectError, ConnectedPath, Connection, ConnectionError, Endpoint,
    IncomingOutcome, ShutdownOutcome,
};

/// A QUIC endpoint carried by one established datagram association.
/// Routing belongs to the association. An outgoing connection still authenticates
/// its peer using the TLS configuration and the supplied server name.
#[derive(Clone, Debug)]
pub struct ConnectedEndpoint(pub(super) Endpoint);

impl ConnectedEndpoint {
    /// Start a handshake on the association. Setup errors are returned immediately.
    pub fn connect_with(
        &self,
        config: ClientConfig,
        server_name: &str,
    ) -> Result<
        impl Future<Output = Result<Connection<ConnectedPath>, ConnectionError>> + Send + use<>,
        ConnectError,
    > {
        let connecting = self
            .0
            .connect_peer(config, crate::proto::Peer::Connected, server_name)?;
        Ok(async move { connecting.await.map(Connection::into_connected) })
    }

    /// Accept the next handshake, applying the endpoint's Retry policy on this association.
    /// Returns `None` once the endpoint closes.
    pub async fn accept(&self) -> Result<Option<Connection<ConnectedPath>>, ConnectionError> {
        while let Some(incoming) = self.0.accept().await {
            if let IncomingOutcome::Accepted(connection) = incoming.accept_or_retry().await? {
                return Ok(Some(connection.into_connected()));
            }
        }
        Ok(None)
    }

    /// Immediately close all connections on this association with an application reason.
    pub fn close(&self, code: impl Into<rama_quic_proto::VarInt>, reason: &[u8]) {
        self.0.close(code, reason)
    }

    /// Close the endpoint and wait for its connections to drain.
    pub async fn shutdown(&self) -> ShutdownOutcome {
        self.0.shutdown().await
    }
}
