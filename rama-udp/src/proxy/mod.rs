//! Bounded, packet-preserving forwarding between fixed or routed UDP peers: the datagram
//! counterpart of forwarding a byte stream untouched.
//!
//! This is address translation, not an IP tunnel. Payloads and datagram boundaries
//! are preserved, including empty datagrams and GRO groups. ECN preservation is
//! explicit; timestamps, interface indices and original destinations remain local
//! receive metadata. No QUIC parsing, retransmission or congestion control occurs.

use std::{error::Error, fmt, io::ErrorKind, net::IpAddr, num::NonZeroUsize, time::Duration};

mod routed;
pub use routed::{DatagramRouter, RateLimitedDatagramRouter, RoutedDatagrams};

mod connected;
mod drain;
pub use drain::drain_until_idle;
mod recovery;
pub use recovery::{DatagramRecovery, DatagramRecoveryConfig, DatagramRecoveryFailureAction};

mod bridge;
pub use bridge::{
    DatagramBridgeInput, DatagramForwardRecovery, DatagramReplacementConnector,
    DatagramToProxyBridge, DatagramToProxyBridgeLayer, UdpConnector,
};

use rama_core::{
    Service,
    futures::try_join_with_drain,
    io::{Bridge, DatagramIo},
    telemetry::tracing,
};
use rama_utils::macros::generate_set_and_with;

use rama_net::address::{SocketAddress, ip::IntoCanonicalIpAddr as _};

use crate::{
    DatagramCapabilities, DatagramError, DatagramFeature, DatagramMetadata, DatagramSender,
    DatagramSenderExt as _, DatagramSocket, DatagramSocketExt as _, InvalidDatagramMetadata,
    SendDatagram, SendFailure,
};

mod egress;
pub use egress::{SharedPortEgress, SharedPortEgressConfig};

/// A [Bridge] between two datagram sockets, built with [Bridge::datagrams].
pub type DatagramBridge<Ingress, Egress> = Bridge<DatagramIo<Ingress>, DatagramIo<Egress>>;

/// ECN behavior selected before either direction starts sending.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EcnPolicy {
    /// Require receive/send support on both legs and an ECN value on every input.
    Preserve,
    /// Omit ECN on outgoing datagrams. This is an explicit metadata loss.
    Discard,
}

/// An application-authorized peer on a dedicated receive socket.
///
/// The address comes from trusted routing context, not a received payload.
/// Migration and rebinding are unsupported: input from another peer fails the
/// association. Do not share either receive side with another consumer.
#[derive(Debug)]
pub struct Peer<S> {
    pub socket: S,
    pub address: SocketAddress,
    /// Optional local source address for sends to this peer.
    pub source_ip: Option<IpAddr>,
}

impl<S: DatagramSocket> Peer<S> {
    /// The peer a connected socket is fixed to.
    pub fn connected(socket: S) -> Result<Self, DatagramError> {
        let address = socket.peer_addr().map_err(DatagramError::Io)?;
        Ok(Self {
            socket,
            address,
            source_ip: None,
        })
    }
}

/// How [`DatagramForwardService`] treats an error concerning one datagram.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum PacketErrorPolicy {
    /// Every error ends forwarding.
    #[default]
    FailAll,
    /// Drop a datagram that cannot be forwarded on its own (too large for
    /// the path, the peer's payload limit or the receive buffer; refused by a
    /// transient resource shortage) and keep forwarding. On a fixed association
    /// an unreachable or unexpected peer ends forwarding. On [RoutedDatagrams]
    /// an unreachable destination only loses that packet, so other clients
    /// can continue. Unusable sockets and invalid send descriptors are fatal.
    DropPacketLocal,
}

/// Forward a fixed [DatagramBridge] or a shared [RoutedDatagrams] bridge.
/// Both use the same receive budget, ECN policy and packet error policy.
/// Fixed peers can drain one remaining direction after the other closes.
/// A routed bridge has no per-peer close signal. Its scope controls shutdown.
#[derive(Debug, Clone, Copy)]
pub struct DatagramForwardService {
    /// Receive-buffer bytes in each direction, including any GRO grouping.
    /// At most two such buffers are retained by this relay. A larger input fails
    /// as truncated; no partial datagram is forwarded.
    buffer_bytes: NonZeroUsize,
    ecn: EcnPolicy,
    packet_errors: PacketErrorPolicy,
    close_timeout: Duration,
}

/// A forwarding failure ends both directions; a closed socket permits a bounded drain.
/// Neither outcome authorizes a route change.
#[derive(Debug)]
pub enum DatagramForwardError {
    Datagram(DatagramError),
    UnexpectedPeer {
        expected: SocketAddress,
        actual: SocketAddress,
    },
    Truncated,
    InvalidMetadata,
    MissingEcn,
}

impl fmt::Display for DatagramForwardError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Datagram(error) => error.fmt(f),
            Self::UnexpectedPeer { expected, actual } => {
                write!(f, "UDP relay expected {expected}, received {actual}")
            }
            Self::Truncated => f.write_str("UDP relay received a truncated datagram"),
            Self::InvalidMetadata => {
                f.write_str("UDP relay received inconsistent datagram metadata")
            }
            Self::MissingEcn => f.write_str("UDP relay cannot preserve an unreported ECN value"),
        }
    }
}

impl Error for DatagramForwardError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Datagram(error) => Some(error),
            _ => None,
        }
    }
}

impl From<DatagramError> for DatagramForwardError {
    fn from(error: DatagramError) -> Self {
        Self::Datagram(error)
    }
}

impl<A: DatagramSocket, B: DatagramSocket> Service<DatagramBridge<Peer<A>, Peer<B>>>
    for DatagramForwardService
{
    type Output = ();
    type Error = DatagramForwardError;

    /// Forward both directions. A closed destination drains the sibling for at most the
    /// close timeout; a closed receive side ends the association after its buffered input.
    /// Other I/O or preservation errors cancel both directions.
    /// Dropping the future drops its socket owners and pending send handles.
    /// Apply association admission, idle expiration and shutdown in the caller.
    async fn serve(
        &self,
        Bridge {
            mut ingress,
            mut egress,
        }: DatagramBridge<Peer<A>, Peer<B>>,
    ) -> Result<(), DatagramForwardError> {
        let ingress = &mut *ingress;
        let egress = &mut *egress;
        ingress.address = ingress.address.into_canonical_ip_addr();
        egress.address = egress.address.into_canonical_ip_addr();
        let mut to_ingress = ingress.socket.create_sender();
        let mut to_egress = egress.socket.create_sender();

        // Reject known capability gaps before consuming or emitting any input.
        self.check(&ingress.socket, &to_egress, egress.source_ip)?;
        self.check(&egress.socket, &to_ingress, ingress.source_ip)?;

        match try_join_with_drain(
            self.copy(
                &mut ingress.socket,
                ingress.address,
                &mut to_egress,
                egress.address,
                egress.source_ip,
            ),
            self.copy(
                &mut egress.socket,
                egress.address,
                &mut to_ingress,
                ingress.address,
                ingress.source_ip,
            ),
            Some(self.close_timeout),
            || {
                DatagramError::Io(std::io::Error::new(
                    ErrorKind::TimedOut,
                    "datagram forwarding close timeout",
                ))
                .into()
            },
        )
        .await
        {
            Ok(_) | Err(DatagramForwardError::Datagram(DatagramError::Closed)) => Ok(()),
            Err(error) => Err(error),
        }
    }
}

/// Forward between two connected sockets, as [`Peer::connected`] makes them: a
/// [`DatagramToProxyBridge`] association, for example.
impl<A: DatagramSocket, B: DatagramSocket> Service<DatagramBridge<A, B>>
    for DatagramForwardService
{
    type Output = ();
    type Error = DatagramForwardError;

    async fn serve(
        &self,
        Bridge { ingress, egress }: DatagramBridge<A, B>,
    ) -> Result<(), Self::Error> {
        use crate::DatagramTransport::{Connected, Network};
        match (
            ingress.into_inner().into_transport(),
            egress.into_inner().into_transport(),
        ) {
            (Network(a), Network(b)) => {
                self.serve(Bridge::datagrams(Peer::connected(a)?, Peer::connected(b)?))
                    .await
            }
            (Network(a), Connected(b)) => self.network_and_association(a, b).await,
            (Connected(a), Network(b)) => self.network_and_association(b, a).await,
            (Connected(a), Connected(b)) => self.serve(Bridge::messages(a, b)).await,
        }
    }
}

impl DatagramForwardService {
    /// Bound each direction's receive buffer and select an explicit ECN policy.
    /// There is no implicit metadata loss or unbounded default allocation.
    #[must_use]
    pub const fn new(buffer_bytes: NonZeroUsize, ecn: EcnPolicy) -> Self {
        Self {
            buffer_bytes,
            ecn,
            packet_errors: PacketErrorPolicy::FailAll,
            close_timeout: Duration::from_secs(5),
        }
    }

    generate_set_and_with! {
        /// Maximum receive-buffer bytes per direction, including a GRO group.
        /// Two buffers are retained at most; oversized input fails as truncated.
        pub fn buffer_bytes(mut self, bytes: NonZeroUsize) -> Self {
            self.buffer_bytes = bytes;
            self
        }
    }

    generate_set_and_with! {
        /// Select whether both directions preserve ECN or explicitly discard it.
        pub fn ecn(mut self, policy: EcnPolicy) -> Self {
            self.ecn = policy;
            self
        }
    }

    generate_set_and_with! {
        /// Select whether an error concerning one datagram ends forwarding.
        pub fn packet_errors(mut self, policy: PacketErrorPolicy) -> Self {
            self.packet_errors = policy;
            self
        }
    }

    generate_set_and_with! {
        /// Bound the remaining direction after a send reports a closed destination.
        /// Defaults to five seconds. A closed receive side ends the association immediately.
        /// The deadline starts at the first directional end and traffic cannot extend it.
        pub fn close_timeout(mut self, timeout: Duration) -> Self {
            self.close_timeout = timeout;
            self
        }
    }

    /// Decide whether a send error only loses this datagram.
    fn drop_send_error(
        &self,
        error: &DatagramError,
        destination: impl Into<Option<SocketAddress>>,
    ) -> bool {
        !error.is_destination_unreachable() && self.drop_packet_error(error, destination.into())
    }

    fn drop_packet_error(&self, error: &DatagramError, destination: Option<SocketAddress>) -> bool {
        if self.packet_errors == PacketErrorPolicy::FailAll {
            return false;
        }
        match (error.send_failure(), error) {
            (SendFailure::TooLarge, _) | (_, DatagramError::PayloadTooLarge { .. }) => {
                tracing::trace!(%error, ?destination, "dropped datagram too large to forward");
            }
            (SendFailure::Datagram, _) => {
                tracing::trace!(%error, ?destination, "dropped datagram refused by the socket");
            }
            (SendFailure::Descriptor | SendFailure::Socket, _) => return false,
        }
        true
    }

    /// Decide whether a truncated receive only loses this datagram.
    fn drop_truncated(&self, peer: SocketAddress) -> bool {
        if self.packet_errors == PacketErrorPolicy::FailAll {
            return false;
        }
        tracing::trace!(%peer, "dropped truncated datagram");
        true
    }

    fn check<S: DatagramSocket, T: DatagramSender>(
        &self,
        from: &S,
        to: &T,
        source_ip: Option<IpAddr>,
    ) -> Result<(), DatagramForwardError> {
        self.check_capabilities(from.capabilities(), to.capabilities(), source_ip)
    }

    fn check_capabilities(
        &self,
        from: DatagramCapabilities,
        to: DatagramCapabilities,
        source_ip: Option<IpAddr>,
    ) -> Result<(), DatagramForwardError> {
        if !from.receive_truncation {
            return Err(DatagramError::Unsupported(DatagramFeature::ReceiveTruncation).into());
        }
        if self.ecn == EcnPolicy::Preserve {
            if !from.receive_ecn {
                return Err(DatagramError::Unsupported(DatagramFeature::ReceiveEcn).into());
            }
            if !to.send_ecn {
                return Err(DatagramError::Unsupported(DatagramFeature::SendEcn).into());
            }
        }
        if source_ip.is_some() && !to.send_source_ip {
            return Err(DatagramError::Unsupported(DatagramFeature::SendSourceIp).into());
        }
        Ok(())
    }

    async fn copy<S: DatagramSocket, T: DatagramSender>(
        &self,
        from: &mut S,
        expected: SocketAddress,
        to: &mut T,
        destination: SocketAddress,
        source_ip: Option<IpAddr>,
    ) -> Result<(), DatagramForwardError> {
        match self
            .copy_direction(from, expected, to, destination, source_ip)
            .await
        {
            Err(CopyError::Send(DatagramError::Closed)) => Ok(()),
            result => result.map_err(CopyError::into_error),
        }
    }

    async fn copy_direction<S: DatagramSocket, T: DatagramSender>(
        &self,
        from: &mut S,
        expected: SocketAddress,
        to: &mut T,
        destination: SocketAddress,
        source_ip: Option<IpAddr>,
    ) -> Result<(), CopyError> {
        let mut buffer = vec![0; self.buffer_bytes.get()];
        loop {
            tokio::task::consume_budget().await;
            // Receive closure ends the association after its queued input. Unlike
            // a destination-only send failure, there is nothing left to drain from
            // this socket, nor a live destination for the reverse direction.
            let metadata = from.recv(&mut buffer).await.map_err(CopyError::Receive)?;
            match self.validate(&metadata, buffer.len(), expected) {
                Ok(()) => {}
                Err(DatagramForwardError::Truncated) if self.drop_truncated(expected) => continue,
                Err(error) => return Err(CopyError::Policy(error)),
            }
            let payload = &buffer[..metadata.len];
            let ecn = match self.ecn {
                EcnPolicy::Preserve => metadata.ecn,
                EcnPolicy::Discard => None,
            };
            let datagram = |bytes| {
                SendDatagram::new(destination, bytes)
                    .maybe_with_ecn(ecn)
                    .maybe_with_source_ip(source_ip)
            };
            if let Some(stride) = metadata.segment_size {
                let caps = to.capabilities();
                if metadata.segment_count() <= caps.max_send_segments
                    && stride.get() <= caps.max_payload_for(destination)
                {
                    match to.send(datagram(payload).with_segment_size(stride)).await {
                        Ok(()) => continue,
                        // A rejected segmented send accepts no prefix. Keep the original
                        // datagram boundaries if offload is refused or the group is too large.
                        Err(
                            DatagramError::SegmentationRejected(_)
                            | DatagramError::Unsupported(DatagramFeature::Segmentation)
                            | DatagramError::TooManySegments { .. },
                        ) => {}
                        Err(error)
                            if matches!(
                                error.send_failure(),
                                SendFailure::TooLarge | SendFailure::Datagram
                            ) && !error.is_destination_unreachable() => {}
                        Err(error) => return Err(CopyError::Send(error)),
                    }
                }
            }
            for packet in metadata.segments(payload) {
                let sent = to.send(datagram(packet)).await;
                match sent {
                    Ok(()) => {}
                    Err(DatagramError::Closed) => {
                        return Err(CopyError::Send(DatagramError::Closed));
                    }
                    Err(error) if self.drop_send_error(&error, destination) => {}
                    Err(error) => return Err(CopyError::Send(error)),
                }
            }
        }
    }

    fn validate(
        &self,
        metadata: &DatagramMetadata,
        capacity: usize,
        expected: SocketAddress,
    ) -> Result<(), DatagramForwardError> {
        if !metadata.is_from(expected) {
            return Err(DatagramForwardError::UnexpectedPeer {
                expected,
                actual: metadata.peer,
            });
        }
        self.validate_metadata(metadata, capacity)
    }

    fn validate_metadata(
        &self,
        metadata: &DatagramMetadata,
        capacity: usize,
    ) -> Result<(), DatagramForwardError> {
        metadata.validate(capacity).map_err(|error| match error {
            InvalidDatagramMetadata::Truncated => DatagramForwardError::Truncated,
            InvalidDatagramMetadata::Length | InvalidDatagramMetadata::Segments => {
                DatagramForwardError::InvalidMetadata
            }
        })?;
        if self.ecn == EcnPolicy::Preserve && metadata.ecn.is_none() {
            return Err(DatagramForwardError::MissingEcn);
        }
        Ok(())
    }
}

enum CopyError {
    Receive(DatagramError),
    Send(DatagramError),
    Policy(DatagramForwardError),
}

impl CopyError {
    fn is_recoverable_path_failure(&self) -> bool {
        match self {
            Self::Receive(DatagramError::Closed) | Self::Send(DatagramError::Closed) => true,
            Self::Receive(DatagramError::Io(error)) | Self::Send(DatagramError::Io(error)) => {
                matches!(
                    error.kind(),
                    ErrorKind::NetworkDown
                        | ErrorKind::NetworkUnreachable
                        | ErrorKind::HostUnreachable
                        | ErrorKind::AddrNotAvailable
                )
            }
            _ => false,
        }
    }

    fn into_error(self) -> DatagramForwardError {
        match self {
            Self::Receive(error) | Self::Send(error) => error.into(),
            Self::Policy(error) => error,
        }
    }
}

#[cfg(test)]
mod tests;
