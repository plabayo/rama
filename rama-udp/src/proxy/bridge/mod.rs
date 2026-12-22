//! Prepare the egress socket of a datagram association: the datagram counterpart of bridging
//! an accepted stream to its proxy target.

use rama_core::{
    Layer, Service,
    error::{BoxError, BoxErrorExt as _, ErrorContext as _},
    extensions::ExtensionsRef,
    io::{Bridge, DatagramIo},
    telemetry::tracing,
};
use rama_net::{
    ConnectorTargetInputExt as _,
    address::HostWithPort,
    client::{ConnectRequest, ConnectorService, ConnectorTarget, EstablishedClientConnection},
};
use rama_utils::macros::define_inner_service_accessors;

mod recovery;
pub use recovery::{DatagramForwardRecovery, DatagramReplacementConnector};

use crate::{DatagramSocket, UdpPacketSocket, UdpSocketConfig, socket::udp_connect_target};

/// Connects a [`UdpPacketSocket`] to the request's target, configured by its
/// [`UdpSocketConfig`]: its [`ConnectorTarget`] when set, else its authority.
///
/// A named target needs a resolving connector in front: it is refused without the
/// candidates such a connector stamps on the request.
#[derive(Debug, Clone, Default)]
pub struct UdpConnector {
    config: UdpSocketConfig,
}

impl UdpConnector {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    rama_utils::macros::generate_set_and_with! {
        /// The configuration egress sockets are created with, including the features they must
        /// provide.
        pub fn config(mut self, config: UdpSocketConfig) -> Self {
            self.config = config;
            self
        }
    }
}

impl Service<ConnectRequest> for UdpConnector {
    type Output = EstablishedClientConnection<UdpPacketSocket, ConnectRequest>;
    type Error = BoxError;

    async fn serve(&self, request: ConnectRequest) -> Result<Self::Output, Self::Error> {
        let target = request
            .connector_target()
            .unwrap_or_else(|| ConnectorTarget::Authority(request.authority.clone()));
        let peer = udp_connect_target(target, Some(&request.extensions)).await?;
        let conn = self
            .config
            .connect(peer)
            .context("udp connector socket")
            .context_field("peer", peer)?;
        tracing::trace!("udp connector connected to IP address: {peer}");
        Ok(EstablishedClientConnection {
            input: request,
            conn,
        })
    }
}

#[derive(Debug, Clone)]
enum AddressProvider {
    Static(HostWithPort),
    ExtensionConnectorTarget,
}

/// What a [`DatagramToProxyBridge`] bridges: an ingress socket, alone or with what an inspection
/// learned about it, handed on with its egress.
pub trait DatagramBridgeInput: Send + 'static {
    /// The ingress socket.
    type Ingress: DatagramSocket + ExtensionsRef;
    /// This input with its egress socket.
    type Bridged<Egress>: Send + 'static
    where
        Egress: Send + 'static;

    /// The ingress socket the egress is created for.
    fn ingress(&self) -> &Self::Ingress;

    /// This input with `egress` next to its ingress.
    fn bridge<Egress: Send + 'static>(self, egress: Egress) -> Self::Bridged<Egress>;
}

impl<S: DatagramSocket + ExtensionsRef + Send + 'static> DatagramBridgeInput for S {
    type Ingress = S;
    type Bridged<Egress>
        = Bridge<DatagramIo<S>, DatagramIo<Egress>>
    where
        Egress: Send + 'static;

    fn ingress(&self) -> &Self::Ingress {
        self
    }

    fn bridge<Egress: Send + 'static>(self, egress: Egress) -> Self::Bridged<Egress> {
        Bridge::datagrams(self, egress)
    }
}

/// Connects an egress socket for each ingress association, with a pluggable connector, and
/// hands both to the inner service as a [`Bridge`] of two [`DatagramIo`] sides.
///
/// The egress socket is created by the connector, so a platform that must bind or mark it
/// before it connects supplies its own. The target is fixed, or the association's
/// [`ConnectorTarget`] extension; never anything its datagrams carry.
#[derive(Debug, Clone, ExtensionsRef)]
pub struct DatagramToProxyBridge<S, C = UdpConnector> {
    inner: S,
    connector: C,
    address_provider: AddressProvider,
}

impl<S> DatagramToProxyBridge<S> {
    define_inner_service_accessors!();

    /// Bridge every association to `target`.
    pub fn new(inner: S, target: impl Into<HostWithPort>) -> Self {
        Self {
            inner,
            connector: UdpConnector::new(),
            address_provider: AddressProvider::Static(target.into()),
        }
    }

    /// Bridge every association to its [`ConnectorTarget`] extension, failing one without it.
    pub fn extension_connector_target(inner: S) -> Self {
        Self {
            inner,
            connector: UdpConnector::new(),
            address_provider: AddressProvider::ExtensionConnectorTarget,
        }
    }

    /// Create egress sockets with `connector` instead.
    pub fn with_connector<C>(self, connector: C) -> DatagramToProxyBridge<S, C> {
        DatagramToProxyBridge {
            inner: self.inner,
            connector,
            address_provider: self.address_provider,
        }
    }
}

/// A [`Layer`] that produces [`DatagramToProxyBridge`] services.
#[derive(Debug, Clone)]
pub struct DatagramToProxyBridgeLayer<C = UdpConnector> {
    connector: C,
    address_provider: AddressProvider,
}

impl DatagramToProxyBridgeLayer {
    /// See [`DatagramToProxyBridge::new`].
    pub fn new(target: impl Into<HostWithPort>) -> Self {
        Self {
            connector: UdpConnector::new(),
            address_provider: AddressProvider::Static(target.into()),
        }
    }

    /// See [`DatagramToProxyBridge::extension_connector_target`].
    #[must_use]
    pub fn extension_connector_target() -> Self {
        Self {
            connector: UdpConnector::new(),
            address_provider: AddressProvider::ExtensionConnectorTarget,
        }
    }

    /// Create egress sockets with `connector` instead.
    pub fn with_connector<C>(self, connector: C) -> DatagramToProxyBridgeLayer<C> {
        DatagramToProxyBridgeLayer {
            connector,
            address_provider: self.address_provider,
        }
    }
}

impl<S, C: Clone> Layer<S> for DatagramToProxyBridgeLayer<C> {
    type Service = DatagramToProxyBridge<S, C>;

    fn layer(&self, inner: S) -> Self::Service {
        DatagramToProxyBridge {
            inner,
            connector: self.connector.clone(),
            address_provider: self.address_provider.clone(),
        }
    }

    fn into_layer(self, inner: S) -> Self::Service {
        DatagramToProxyBridge {
            inner,
            connector: self.connector,
            address_provider: self.address_provider,
        }
    }
}

impl<S, Input, C> Service<Input> for DatagramToProxyBridge<S, C>
where
    S: Service<Input::Bridged<C::Connection>, Error: Into<BoxError>>,
    Input: DatagramBridgeInput,
    C: ConnectorService<ConnectRequest, Connection: DatagramSocket + Send + 'static>,
{
    type Output = S::Output;
    type Error = BoxError;

    async fn serve(&self, input: Input) -> Result<Self::Output, Self::Error> {
        let request = self.connect_request(input.ingress())?;
        let egress = connect_egress(&self.connector, request).await?;
        self.inner
            .serve(input.bridge(egress))
            .await
            .into_box_error()
    }
}

/// Connect the egress of an association, naming its target on failure.
async fn connect_egress<C>(
    connector: &C,
    request: ConnectRequest,
) -> Result<C::Connection, BoxError>
where
    C: ConnectorService<ConnectRequest>,
{
    let target = request.authority.clone();
    let EstablishedClientConnection { conn, .. } = connector
        .connect(request)
        .await
        .context("connect datagram egress")
        .context_field("target", target)?;
    Ok(conn)
}

impl<S, C> DatagramToProxyBridge<S, C> {
    fn connect_request(&self, ingress: &impl ExtensionsRef) -> Result<ConnectRequest, BoxError> {
        let target = match &self.address_provider {
            AddressProvider::Static(target) => target.clone(),
            AddressProvider::ExtensionConnectorTarget => {
                let Some(target) = ingress.extensions().get_ref::<ConnectorTarget>() else {
                    return Err(BoxError::from_static_str(
                        "datagram bridge needs a ConnectorTarget in the association's extensions",
                    ));
                };
                // The fork inherits the target, so the dial still sees its socket address.
                target.as_authority().into_owned()
            }
        };
        tracing::trace!("connect the egress of a datagram association: target = {target}");
        Ok(ConnectRequest::new_with_extensions(
            target,
            ingress.extensions().fork(),
        ))
    }
}

#[cfg(test)]
mod tests;
