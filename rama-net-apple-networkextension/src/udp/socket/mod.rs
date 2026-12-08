use std::{
    fmt, io,
    io::IoSliceMut,
    net::{IpAddr, Ipv4Addr, SocketAddrV6},
    num::NonZeroU32,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    task::{Context, Poll},
};

use rama_core::{extensions::ExtensionsRef, telemetry::tracing};
use rama_net::{
    address::{SocketAddress, ip::IntoCanonicalIpAddr as _},
    stream::Socket,
};
use rama_udp::{
    DatagramCapabilities, DatagramError, DatagramMetadata, DatagramSender, DatagramSocket,
    MAX_UDP_PAYLOAD_IPV4, MAX_UDP_PAYLOAD_IPV6, SendDatagram,
};

use super::UdpFlow;
use crate::tproxy::{TransparentProxyFlowMeta, endpoint_on_interface};

/// A [`UdpFlow`] as a rama-udp [`DatagramSocket`], so a datagram demux can split it into one
/// association per destination the app addressed.
///
/// A received datagram's local address (and original destination) is the destination the app
/// sent it to, and its peer is the app. A reply must name its source, IP and port: it reaches
/// the app as sent by that destination (`sentBy`). A datagram the kernel gave no destination
/// cannot be attributed and is dropped and counted; one larger than the receive buffer is
/// reported truncated, as a kernel socket does.
#[derive(ExtensionsRef)]
pub struct UdpFlowSocket {
    #[extensions_ref]
    flow: UdpFlow,
    app: SocketAddress,
    bound_interface: Option<NonZeroU32>,
    dropped_without_destination: Arc<AtomicU64>,
}

impl UdpFlowSocket {
    /// Wrap `flow`, whose app endpoint comes from its [`TransparentProxyFlowMeta`] when known.
    #[must_use]
    pub fn new(flow: UdpFlow) -> Self {
        let meta = flow.extensions().get_ref::<TransparentProxyFlowMeta>();
        let bound_interface = meta.and_then(TransparentProxyFlowMeta::bound_interface_index);
        let app = Self::app_endpoint(meta)
            .with_interface_zone(bound_interface.map_or(0, NonZeroU32::get));
        Self {
            flow,
            app,
            bound_interface,
            dropped_without_destination: Arc::default(),
        }
    }

    fn app_endpoint(meta: Option<&TransparentProxyFlowMeta>) -> SocketAddress {
        meta.and_then(TransparentProxyFlowMeta::local_socket_address)
            .unwrap_or(SocketAddress::default_ipv4(0))
    }

    #[cfg(test)]
    fn with_app(flow: UdpFlow, app: SocketAddress) -> Self {
        Self {
            app,
            ..Self::new(flow)
        }
    }

    /// Datagrams dropped because the kernel gave them no destination.
    #[must_use]
    pub fn dropped_without_destination(&self) -> u64 {
        self.dropped_without_destination.load(Ordering::Relaxed)
    }
}

impl fmt::Debug for UdpFlowSocket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UdpFlowSocket")
            .field("app", &self.app)
            .finish_non_exhaustive()
    }
}

impl Socket for UdpFlowSocket {
    /// Unspecified: a flow answers as whichever destination its app addressed.
    fn local_addr(&self) -> io::Result<SocketAddress> {
        Ok(SocketAddress::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0))
    }

    fn peer_addr(&self) -> io::Result<SocketAddress> {
        Ok(self.app)
    }
}

impl DatagramSocket for UdpFlowSocket {
    type Sender = UdpFlowSender;

    fn create_sender(&self) -> Self::Sender {
        UdpFlowSender {
            outgoing: self.flow.outgoing.clone(),
            app: self.app,
            bound_interface: self.bound_interface,
        }
    }

    fn poll_recv(
        &mut self,
        cx: &mut Context<'_>,
        buffers: &mut [IoSliceMut<'_>],
        metadata: &mut [DatagramMetadata],
    ) -> Poll<Result<usize, DatagramError>> {
        if buffers.len() != metadata.len() {
            return Poll::Ready(Err(DatagramError::ReceiveSlotMismatch {
                buffers: buffers.len(),
                metadata: metadata.len(),
            }));
        }
        let Some(buffer) = buffers.first_mut() else {
            return Poll::Ready(Err(DatagramError::EmptyReceiveBatch));
        };
        let (datagram, destination) = loop {
            let datagram = match self.flow.poll_recv(cx) {
                Poll::Ready(Some(datagram)) => datagram,
                Poll::Ready(None) => return Poll::Ready(Err(DatagramError::Closed)),
                Poll::Pending => return Poll::Pending,
            };
            let Some(destination) = datagram.peer else {
                self.dropped_without_destination
                    .fetch_add(1, Ordering::Relaxed);
                tracing::debug!("NE UDP flow datagram without a destination dropped");
                continue;
            };
            break (
                datagram,
                SocketAddress::from_std(destination)
                    .into_canonical_ip_addr()
                    .with_interface_zone(self.bound_interface.map_or(0, NonZeroU32::get)),
            );
        };
        let original_len = datagram.payload.len();
        let len = original_len.min(buffer.len());
        buffer[..len].copy_from_slice(&datagram.payload[..len]);
        let mut received = DatagramMetadata::empty();
        received.len = len;
        received.original_len = original_len;
        received.peer = self.app;
        received.local = destination;
        received.original_destination = Some(destination);
        received.interface_index = self.bound_interface.map(NonZeroU32::get);
        received.truncated = len < original_len;
        metadata[0] = received;
        Poll::Ready(Ok(1))
    }

    fn capabilities(&self) -> DatagramCapabilities {
        flow_capabilities()
    }
}

/// Writes replies to a [`UdpFlowSocket`]'s app, each as sent by the source it names.
///
/// A contended callback gate returns `WouldBlock`. Successful sends hand off to
/// the reply callback, whose downstream writer controls admission.
#[derive(Clone)]
pub struct UdpFlowSender {
    bound_interface: Option<NonZeroU32>,
    outgoing: super::UdpReplySink,
    app: SocketAddress,
}

impl UdpFlowSender {
    /// A sender writing to `flow`'s app, as [`UdpFlowSocket::create_sender`] would.
    pub(crate) fn for_flow(flow: &UdpFlow) -> Self {
        let meta = flow.extensions().get_ref::<TransparentProxyFlowMeta>();
        Self {
            outgoing: flow.outgoing.clone(),
            app: UdpFlowSocket::app_endpoint(meta),
            bound_interface: meta.and_then(TransparentProxyFlowMeta::bound_interface_index),
        }
    }

    /// Deliver a validated reply to this flow using the observed network source.
    pub(crate) fn send_reply(
        &self,
        payload: &[u8],
        source: SocketAddress,
    ) -> Result<(), DatagramError> {
        let source = match (source, self.app.ip_addr()) {
            (SocketAddress::V4(source), IpAddr::V6(app)) if app.to_ipv4_mapped().is_none() => {
                SocketAddrV6::new(source.ip.to_ipv6_mapped(), source.port, 0, 0).into()
            }
            (source, _) => source.into_std(),
        };
        (self.outgoing)(super::UdpReply::Borrowed(payload, source))
    }
}

impl fmt::Debug for UdpFlowSender {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UdpFlowSender")
            .field("app", &self.app)
            .finish_non_exhaustive()
    }
}

impl DatagramSender for UdpFlowSender {
    fn poll_send(
        &mut self,
        _cx: &mut Context<'_>,
        datagram: &SendDatagram<'_>,
    ) -> Poll<Result<(), DatagramError>> {
        // The app endpoint labels the flow; a socket's source-family rule does not apply to it.
        if let Err(error) = datagram.without_source_ip().validate(flow_capabilities()) {
            return Poll::Ready(Err(error));
        }
        // The flow's own interface names the link of an unzoned destination.
        let destination = match self.bound_interface {
            Some(interface) if datagram.destination().needs_interface_zone() => {
                datagram.destination().with_interface_zone(interface.get())
            }
            _ => datagram.destination(),
        };
        let app = self.app;
        if destination.into_canonical_ip_addr() != app.into_canonical_ip_addr() {
            return Poll::Ready(Err(DatagramError::ForeignDestination(
                datagram.destination(),
            )));
        }
        let Some(source) = datagram.source_addr() else {
            return Poll::Ready(Err(DatagramError::Io(io::Error::new(
                io::ErrorKind::InvalidInput,
                "a flow reply needs its source: a destination its app addressed",
            ))));
        };
        let source = SocketAddress::from_std(source);
        let interface = datagram
            .source_interface()
            .and_then(NonZeroU32::new)
            .or(self.bound_interface);
        let source = endpoint_on_interface(source, interface)
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error))?;
        Poll::Ready(self.send_reply(datagram.payload(), source))
    }

    fn capabilities(&self) -> DatagramCapabilities {
        flow_capabilities()
    }
}

/// One datagram at a time, each answered from a source the reply names.
const fn flow_capabilities() -> DatagramCapabilities {
    let mut capabilities = DatagramCapabilities::portable();
    capabilities.max_payload_ipv4 = MAX_UDP_PAYLOAD_IPV4;
    capabilities.max_payload_ipv6 = MAX_UDP_PAYLOAD_IPV6;
    capabilities.send_source_ip = true;
    capabilities.send_source_port = true;
    capabilities.receive_local_ip = true;
    capabilities.receive_original_destination = true;
    capabilities.receive_truncation = true;
    capabilities
}

#[cfg(test)]
mod tests;
