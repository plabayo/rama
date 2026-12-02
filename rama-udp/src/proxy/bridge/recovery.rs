use super::{DatagramBridgeInput, DatagramToProxyBridge, connect_egress};
use crate::DatagramSocket;
use crate::proxy::{DatagramForwardService, DatagramRecovery, Peer};
use rama_core::{
    Fork as _, Service,
    error::BoxError,
    io::{Bridge, DatagramIo},
};
use rama_net::client::{ConnectRequest, ConnectorService};
use std::{future::Future, pin::Pin};

/// An opt-in forwarding bridge which prepares replacement egress sockets through the same
/// connector and original request. Network observations never select a new destination.
#[derive(Debug, Clone)]
pub struct DatagramForwardRecovery<C> {
    bridge: DatagramToProxyBridge<DatagramForwardService, C>,
    recovery: DatagramRecovery,
}

impl<C> DatagramToProxyBridge<DatagramForwardService, C> {
    /// Opt this forwarding bridge into recovery through its original connector and request.
    pub fn with_egress_recovery(self, recovery: DatagramRecovery) -> DatagramForwardRecovery<C> {
        DatagramForwardRecovery {
            bridge: self,
            recovery,
        }
    }
}

impl<Input, C> Service<Input> for DatagramForwardRecovery<C>
where
    Input: DatagramBridgeInput,
    Input::Bridged<C::Connection>:
        Into<Bridge<DatagramIo<Input::Ingress>, DatagramIo<C::Connection>>>,
    C: ConnectorService<ConnectRequest, Connection: DatagramSocket> + Clone,
{
    type Output = ();
    type Error = BoxError;

    fn serve(&self, input: Input) -> impl Future<Output = Result<(), BoxError>> + Send {
        // Erase the association future so closure-based connector projections remain Send
        // on supported compilers; allocate once per association, never per packet.
        let future: Pin<Box<dyn Future<Output = Result<(), BoxError>> + Send + '_>> =
            Box::pin(async move {
                // Subscribe before connecting so a routing change during initial preparation is retained.
                let changes = self.recovery.signal.subscribe();
                let request = self.bridge.connect_request(input.ingress())?;
                let connected = connect_egress(&self.bridge.connector, request.fork()).await?;
                let factory =
                    DatagramReplacementConnector::new(self.bridge.connector.clone(), request);
                let Bridge { ingress, egress } = input.bridge(connected).into();
                let peers = Bridge {
                    ingress: ingress.try_map_inner(Peer::connected)?,
                    egress: egress.try_map_inner(Peer::connected)?,
                };
                self.bridge
                    .inner
                    .forward_recovering(peers, &self.recovery, factory, changes)
                    .await
            });
        future
    }
}

/// Connects a replacement egress through the connector and request of the original one.
///
/// Every attempt forks the request's extensions, so what one attempt records never reaches
/// the next or the original request. The destination is the request's; network observations
/// never select another.
#[derive(Debug, Clone)]
pub struct DatagramReplacementConnector<C> {
    connector: C,
    request: ConnectRequest,
}

impl<C> DatagramReplacementConnector<C> {
    /// Replace egress sockets made by `connector` for `request`.
    pub fn new(connector: C, request: ConnectRequest) -> Self {
        Self { connector, request }
    }
}

impl<C> Service<()> for DatagramReplacementConnector<C>
where
    C: ConnectorService<ConnectRequest, Connection: DatagramSocket>,
{
    type Output = C::Connection;
    type Error = BoxError;

    async fn serve(&self, (): ()) -> Result<Self::Output, BoxError> {
        connect_egress(&self.connector, self.request.fork()).await
    }
}
