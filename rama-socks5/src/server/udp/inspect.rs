use super::relay::{UdpRelayState, UdpSocketRelay, UnspecifiedClientUdpAddressPolicy};
use crate::server::Error;
use rama_core::bytes::Bytes;
use rama_core::error::ErrorContext as _;
use rama_core::extensions::{Extensions, ExtensionsRef};
use rama_core::telemetry::tracing;
use rama_core::{Service, error::BoxError};
use rama_net::address::{HostWithPort, SocketAddress};
use rama_udp::UdpSocket;

use super::egress::DatagramEgress;

#[expect(clippy::too_many_arguments)]
pub(super) trait UdpPacketProxy<E>: Send + Sync + 'static {
    fn proxy_udp_packets(
        &self,
        extensions: Extensions,
        client_address: SocketAddress,
        ingress: UdpSocket,
        ingress_read_buf_size: usize,
        egress: E,
        egress_read_buf_size: usize,
        unspecified_client_udp_address_policy: UnspecifiedClientUdpAddressPolicy,
        tcp_peer: Option<SocketAddress>,
    ) -> impl Future<Output = Result<(), Error>> + Send;
}

#[derive(Debug, Clone, Default)]
#[non_exhaustive]
/// An UDP Relay which relays the UDP Packets without any inspection.
pub struct DirectUdpRelay;

impl<E: DatagramEgress> UdpPacketProxy<E> for DirectUdpRelay {
    async fn proxy_udp_packets(
        &self,
        _extensions: Extensions,
        client_address: SocketAddress,
        ingress: UdpSocket,
        ingress_read_buf_size: usize,
        egress: E,
        egress_read_buf_size: usize,
        unspecified_client_udp_address_policy: UnspecifiedClientUdpAddressPolicy,
        tcp_peer: Option<SocketAddress>,
    ) -> Result<(), Error> {
        let mut relay = UdpSocketRelay::new(
            client_address,
            ingress,
            ingress_read_buf_size,
            egress,
            egress_read_buf_size,
        )
        .with_unspecified_client_address_policy(unspecified_client_udp_address_policy, tcp_peer);

        loop {
            match relay.recv().await.map_err(Error::service)? {
                Some(UdpRelayState::ReadIngress(destination)) => {
                    tracing::trace!(%destination, "relay: ingress -> egress");
                    relay
                        .send_to_egress(None, destination)
                        .await
                        .map_err(Error::service)?
                }
                Some(UdpRelayState::ReadEgress(destination)) => {
                    tracing::trace!(%destination, "relay: egress -> ingress");
                    relay
                        .send_to_ingress(None, destination)
                        .await
                        .map_err(Error::service)?
                }
                None => {
                    tracing::trace!("ignore dropped packet: nothing to relay");
                }
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
/// Direction in which we relay
pub enum RelayDirection {
    /// From the client to the destination
    IngressToEgress,
    /// From the destination to the client
    EgressToIngress,
}

#[derive(Debug, Clone, ExtensionsRef)]
/// Request to Relay, used by an async UDP inspector [`Service`].
pub struct RelayRequest {
    pub direction: RelayDirection,
    /// The destination as the client named it: a name stays a name when the egress resolves
    /// it.
    pub server_address: HostWithPort,
    pub payload: Bytes,
    pub extensions: Extensions,
}

#[derive(Debug, Clone, ExtensionsRef)]
pub struct RelayResponse {
    pub maybe_payload: Option<Bytes>,
    pub extensions: Extensions,
}

/// Wrapper used for Async udp inspectors.
///
/// Only exposed so you are able to define the type, it is not
/// intended to be created directly by a rama user.
#[derive(Debug, Clone)]
pub struct AsyncUdpInspector<S>(pub(super) S);

impl<S, E> UdpPacketProxy<E> for AsyncUdpInspector<S>
where
    S: Service<RelayRequest, Output = RelayResponse, Error: Into<BoxError>>,
    E: DatagramEgress,
{
    async fn proxy_udp_packets(
        &self,
        mut extensions: Extensions,
        client_address: SocketAddress,
        ingress: UdpSocket,
        ingress_read_buf_size: usize,
        egress: E,
        egress_read_buf_size: usize,
        unspecified_client_udp_address_policy: UnspecifiedClientUdpAddressPolicy,
        tcp_peer: Option<SocketAddress>,
    ) -> Result<(), Error> {
        let mut relay = UdpSocketRelay::new(
            client_address,
            ingress,
            ingress_read_buf_size,
            egress,
            egress_read_buf_size,
        )
        .with_unspecified_client_address_policy(unspecified_client_udp_address_policy, tcp_peer);

        loop {
            match relay.recv().await.map_err(Error::service)? {
                Some(UdpRelayState::ReadIngress(destination)) => {
                    tracing::trace!(%destination, "relay request: ingress -> egress");

                    let request = RelayRequest {
                        direction: RelayDirection::IngressToEgress,
                        server_address: destination.clone(),
                        payload: Bytes::copy_from_slice(relay.ingress_read_buf_slice()),
                        extensions,
                    };

                    let result = self
                        .0
                        .serve(request)
                        .await
                        .into_box_error()
                        .inspect_err(|err| {
                            tracing::debug!(
                                %destination,
                                ?err,
                                "relay request: ingress -> egress: failed"
                            );
                        })
                        .map_err(Error::service)?;

                    let maybe_payload;
                    RelayResponse {
                        extensions,
                        maybe_payload,
                    } = result;

                    match maybe_payload {
                        Some(payload) => relay
                            .send_to_egress(Some(payload), destination)
                            .await
                            .map_err(Error::service)?,
                        None => {
                            tracing::trace!(
                                %destination,
                                "block request: ingress -> egress: inspector blocked"
                            );
                        }
                    }
                }
                Some(UdpRelayState::ReadEgress(destination)) => {
                    tracing::trace!(%destination, "relay request: egress -> ingress");

                    let request = RelayRequest {
                        direction: RelayDirection::EgressToIngress,
                        server_address: destination.clone(),
                        payload: Bytes::copy_from_slice(relay.egress_read_buf_slice()),
                        extensions,
                    };

                    let result = self
                        .0
                        .serve(request)
                        .await
                        .into_box_error()
                        .inspect_err(|err| {
                            tracing::debug!(
                                %destination,
                                ?err,
                                "relay request: egress -> ingress: failed"
                            );
                        })
                        .map_err(Error::service)?;

                    let maybe_payload;

                    RelayResponse {
                        extensions,
                        maybe_payload,
                    } = result;

                    match maybe_payload {
                        Some(payload) => relay
                            .send_to_ingress(Some(payload), destination)
                            .await
                            .map_err(Error::service)?,
                        None => {
                            tracing::trace!(
                                %destination,
                                "block request: egress -> ingress: inspector blocked"
                            );
                        }
                    }
                }
                None => {
                    tracing::trace!("ignore dropped packet: nothing to inspect or relay");
                }
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
/// Action defined by [`UdpInspector`] for an inspected udp packet.
pub enum UdpInspectAction {
    /// Forward the read payload as-is.
    Forward,
    /// Drop the udp packet.
    Block,
    /// Forward the attached bytes instead of the original read payload.
    Modify(Bytes),
}

/// Inspector of relayed udp packets,
/// handling both ingress and egress traffic.
///
/// The destination is what the client named, which can be a name that the egress, or a proxy
/// behind it, resolves later. Filter on IP addresses in the egress or its connector instead:
/// a name can resolve to an address an IP check here would have refused.
pub trait UdpInspector: Send + Sync + 'static {
    type Error: Into<BoxError> + Send + 'static;

    /// Inspect a relayed udp packet respond with a [`UdpInspectAction`].
    fn inspect_packet(
        &self,

        direction: RelayDirection,
        server_address: &HostWithPort,
        payload: &[u8],
    ) -> Result<UdpInspectAction, Self::Error>;
}

impl<F, E> UdpInspector for F
where
    F: Fn(RelayDirection, &HostWithPort, &[u8]) -> Result<UdpInspectAction, E>
        + Send
        + Sync
        + 'static,
    E: Into<BoxError> + Send + 'static,
{
    type Error = E;

    fn inspect_packet(
        &self,

        direction: RelayDirection,
        server_address: &HostWithPort,
        payload: &[u8],
    ) -> Result<UdpInspectAction, Self::Error> {
        (self)(direction, server_address, payload)
    }
}

/// Wrapper used for synchronous udp inspectors.
///
/// Only exposed so you are able to define the type, it is not
/// intended to be created directly by a rama user.
#[derive(Debug, Clone)]
pub struct SyncUdpInspector<S>(pub(super) S);

impl<S, E> UdpPacketProxy<E> for SyncUdpInspector<S>
where
    S: UdpInspector,
    E: DatagramEgress,
{
    async fn proxy_udp_packets(
        &self,
        _extensions: Extensions,
        client_address: SocketAddress,
        ingress: UdpSocket,
        ingress_read_buf_size: usize,
        egress: E,
        egress_read_buf_size: usize,
        unspecified_client_udp_address_policy: UnspecifiedClientUdpAddressPolicy,
        tcp_peer: Option<SocketAddress>,
    ) -> Result<(), Error> {
        let mut relay = UdpSocketRelay::new(
            client_address,
            ingress,
            ingress_read_buf_size,
            egress,
            egress_read_buf_size,
        )
        .with_unspecified_client_address_policy(unspecified_client_udp_address_policy, tcp_peer);

        loop {
            match relay.recv().await.map_err(Error::service)? {
                Some(UdpRelayState::ReadIngress(destination)) => {
                    tracing::trace!(%destination, "relay request: ingress -> egress");

                    let action = self
                        .0
                        .inspect_packet(
                            RelayDirection::IngressToEgress,
                            &destination,
                            relay.ingress_read_buf_slice(),
                        )
                        .into_box_error()
                        .inspect_err(|err| {
                            tracing::debug!(
                                %destination,
                                ?err,
                                "relay request: ingress -> egress: failed"
                            );
                        })
                        .map_err(Error::service)?;

                    match action {
                        UdpInspectAction::Forward => {
                            tracing::trace!(%destination, "relay request: ingress -> egress: forward");
                            relay
                                .send_to_egress(None, destination)
                                .await
                                .map_err(Error::service)?;
                        }
                        UdpInspectAction::Block => {
                            tracing::trace!(
                                %destination,
                                "block request: ingress -> egress: inspector blocked"
                            );
                        }
                        UdpInspectAction::Modify(bytes) => {
                            tracing::trace!(
                                %destination,
                                len = bytes.len(),
                                "relay request: ingress -> egress: forward modified bytes"
                            );
                            relay
                                .send_to_egress(Some(bytes), destination)
                                .await
                                .map_err(Error::service)?;
                        }
                    }
                }
                Some(UdpRelayState::ReadEgress(destination)) => {
                    tracing::trace!(%destination, "relay request: egress -> ingress");

                    let action = self
                        .0
                        .inspect_packet(
                            RelayDirection::EgressToIngress,
                            &destination,
                            relay.egress_read_buf_slice(),
                        )
                        .into_box_error()
                        .inspect_err(|err| {
                            tracing::debug!(
                                %destination,
                                ?err,
                                "relay request: egress -> ingress: failed"
                            );
                        })
                        .map_err(Error::service)?;

                    match action {
                        UdpInspectAction::Forward => {
                            tracing::trace!(%destination, "relay request: egress -> ingress: forward");
                            relay
                                .send_to_ingress(None, destination)
                                .await
                                .map_err(Error::service)?;
                        }
                        UdpInspectAction::Block => {
                            tracing::trace!(
                                %destination,
                                "block request: egress -> ingress: inspector blocked"
                            );
                        }
                        UdpInspectAction::Modify(bytes) => {
                            tracing::trace!(
                                %destination,
                                len = bytes.len(),
                                "relay request: egress -> ingress: forward modified bytes"
                            );
                            relay
                                .send_to_ingress(Some(bytes), destination)
                                .await
                                .map_err(Error::service)?;
                        }
                    }
                }
                None => {
                    tracing::trace!("ignore dropped packet: nothing to inspect or relay");
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proto::udp::encode_datagram;
    use crate::server::udp::test_egress::direct_egress;
    use parking_lot::Mutex;
    use rama_core::bytes::BytesMut;
    use rama_core::error::BoxError;
    use rama_core::service::service_fn;
    use std::sync::Arc;
    use std::time::Duration;

    #[tokio::test]
    async fn an_inspected_direction_names_where_the_datagram_goes() {
        let client = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let client_address: SocketAddress = client.local_addr().unwrap().into();
        let ingress = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let ingress_address = ingress.local_addr().unwrap();
        let egress = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let egress_address = egress.local_addr().unwrap();
        let server = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let server_address: SocketAddress = server.local_addr().unwrap().into();

        let seen = Arc::new(Mutex::new(Vec::new()));
        let inspector = SyncUdpInspector({
            let seen = Arc::clone(&seen);
            move |direction: RelayDirection, _: &HostWithPort, _: &[u8]| {
                seen.lock().push(direction);
                Ok::<_, BoxError>(UdpInspectAction::Forward)
            }
        });

        let relay = inspector.proxy_udp_packets(
            Extensions::new(),
            client_address,
            ingress,
            4096,
            direct_egress(egress),
            4096,
            UnspecifiedClientUdpAddressPolicy::default(),
            None,
        );
        let mut relay = std::pin::pin!(relay);

        let mut datagram = BytesMut::new();
        encode_datagram(&mut datagram, server_address.into(), b"to the server").unwrap();
        client.send_to(&datagram, ingress_address).await.unwrap();

        let mut buf = [0u8; 128];
        tokio::select! {
            _ = &mut relay => panic!("the relay exited before the datagram arrived"),
            result = tokio::time::timeout(Duration::from_millis(500), server.recv_from(&mut buf)) => {
                result.expect("the client datagram never reached the server").unwrap();
            }
        }

        server
            .send_to(b"to the client", egress_address)
            .await
            .unwrap();
        tokio::select! {
            _ = &mut relay => panic!("the relay exited before the reply arrived"),
            result = tokio::time::timeout(Duration::from_millis(500), client.recv_from(&mut buf)) => {
                result.expect("the server reply never reached the client").unwrap();
            }
        }

        assert_eq!(
            &*seen.lock(),
            &[
                RelayDirection::IngressToEgress,
                RelayDirection::EgressToIngress
            ],
        );
    }

    // Regression for Bug 1: AsyncUdpInspector's egress→ingress arm was calling
    // relay.send_to_egress() instead of relay.send_to_ingress(), so server→client
    // traffic was routed back to the server rather than forwarded to the client.
    #[tokio::test]
    async fn test_async_inspector_egress_to_ingress_routes_to_client() {
        // Layout:
        //   server → egress_socket → [relay] → ingress_socket → client_socket
        //
        // We send from server→egress and verify client_socket receives the packet.
        // Before the fix, the packet was sent back to server (egress direction), so
        // client_socket would time out.

        let client_socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let client_addr: std::net::SocketAddr = client_socket.local_addr().unwrap();
        let client_socket_addr: SocketAddress = client_addr.into();

        let ingress = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let egress = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let egress_addr = egress.local_addr().unwrap();

        let server = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();

        // Pass-through inspector: always forwards the payload unchanged
        let inspector = AsyncUdpInspector(service_fn(async move |req: RelayRequest| {
            Ok::<_, BoxError>(RelayResponse {
                maybe_payload: Some(req.payload),
                extensions: req.extensions,
            })
        }));

        let payload = b"egress_to_ingress_regression";
        server.send_to(payload, egress_addr).await.unwrap();

        let mut buf = vec![0u8; 4096];
        let inspect_fut = inspector.proxy_udp_packets(
            Extensions::new(),
            client_socket_addr,
            ingress,
            4096,
            direct_egress(egress),
            4096,
            UnspecifiedClientUdpAddressPolicy::default(),
            None,
        );

        // Run the inspector concurrently with the client recv; the first select arm
        // to complete wins — we expect client_socket to receive the relayed packet.
        tokio::select! {
            _ = inspect_fut => {
                panic!("inspector exited unexpectedly before packet arrived");
            }
            result = tokio::time::timeout(
                std::time::Duration::from_millis(500),
                client_socket.recv_from(&mut buf),
            ) => {
                let (n, _) = result
                    .expect("timed out: egress→ingress packet did not arrive at client (ingress side)")
                    .unwrap();
                let received = &buf[..n];
                assert!(
                    received.ends_with(payload),
                    "egress→ingress: payload must arrive at client (ingress side)"
                );
            }
        }
    }
}
