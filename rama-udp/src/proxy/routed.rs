//! Forward many clients through a shared pair of sockets. Each logical
//! datagram is routed independently, so a client can change its source port.

use super::{
    DatagramBridge, DatagramForwardError, DatagramForwardService, EcnPolicy, PacketErrorPolicy,
};
use crate::{
    DatagramError, DatagramMetadata, DatagramSenderExt as _, DatagramSocket,
    DatagramSocketExt as _, SendDatagram, is_datagram_too_large,
};
use rama_core::{Service, extensions::ExtensionsRef, graceful::WeakScope, io::Bridge};
use rama_net::{
    address::SocketAddress,
    gate::{DatagramGates, GateDirection},
};

/// Route a shared socket pair, one logical packet at a time.
///
/// The method names identify the **sending** side of the [Bridge].
/// Each returns the destination and bytes to send, or `None` to drop.
///
/// ```text
/// client --> ingress -- to_egress  --> egress --> backend
/// client <-- ingress <-- to_ingress -- egress <-- backend
/// ```
///
/// The relay owns this policy exclusively. A route can borrow the received
/// bytes directly with [SendDatagram::new] or return a slice of its own
/// scratch space. A [Layer](rama_core::Layer) can wrap the policy to
/// transform packets without changing the receive loop or acquiring a lock.
/// Keep routing synchronous and bound any state retained between calls.
///
/// The relay calls [Self::accepts_reply] before [Self::to_ingress]. This keeps
/// the actual egress peer distinct from any address supplied by the payload.
pub trait DatagramRouter: Send {
    /// Largest UDP payload accepted from this client, in bytes.
    /// The relay checks each datagram before calling [Self::to_egress].
    /// IP and UDP headers are excluded. Use [DatagramMetadata::peer],
    /// [DatagramMetadata::local] or [DatagramMetadata::interface_index]
    /// to vary the limit by path. Called once per validated receive.
    /// With GRO, [DatagramMetadata::len] covers the entire batch but
    /// the limit applies to each datagram separately.
    fn max_ingress_payload(&self, meta: &DatagramMetadata) -> usize;

    /// Largest UDP payload accepted from this backend, including any
    /// framing. Checked like [Self::max_ingress_payload], after authorizing
    /// the peer and before calling [Self::to_ingress].
    fn max_egress_payload(&self, meta: &DatagramMetadata) -> usize;

    /// Select a backend or drop the packet. The listener is the bound ingress address.
    fn to_egress<'a>(
        &'a mut self,
        client: SocketAddress,
        listener: SocketAddress,
        payload: &'a [u8],
    ) -> Option<SendDatagram<'a>>;

    /// Only authorize live, trusted egress peers.
    fn accepts_reply(&self, peer: SocketAddress) -> bool;

    /// Resolve a client from a trusted reply, for example by transaction ID.
    /// Return `None` to drop. A framing layer can supply the return route
    /// when the payload is opaque and multiple clients share the same peer.
    fn to_ingress<'a>(
        &'a mut self,
        peer: SocketAddress,
        listener: SocketAddress,
        payload: &'a [u8],
    ) -> Option<SendDatagram<'a>>;
}

/// Apply a client-facing admission budget to a datagram router. Drop excess
/// packets immediately. Shared budgets provide an aggregate cap, without
/// per-peer fairness. Charge only routed packets, excluding private framing.
pub struct RateLimitedDatagramRouter<R, G> {
    pub router: R,
    pub gates: G,
}

impl<R: DatagramRouter, G: DatagramGates> DatagramRouter for RateLimitedDatagramRouter<R, G> {
    fn max_ingress_payload(&self, meta: &DatagramMetadata) -> usize {
        self.router.max_ingress_payload(meta)
    }

    fn max_egress_payload(&self, meta: &DatagramMetadata) -> usize {
        self.router.max_egress_payload(meta)
    }

    fn accepts_reply(&self, peer: SocketAddress) -> bool {
        self.router.accepts_reply(peer)
    }

    fn to_egress<'a>(
        &'a mut self,
        client: SocketAddress,
        listener: SocketAddress,
        payload: &'a [u8],
    ) -> Option<SendDatagram<'a>> {
        let packet = self.router.to_egress(client, listener, payload)?;
        self.gates
            .admit(GateDirection::Read, payload.len())
            .then_some(packet)
    }

    fn to_ingress<'a>(
        &'a mut self,
        peer: SocketAddress,
        listener: SocketAddress,
        payload: &'a [u8],
    ) -> Option<SendDatagram<'a>> {
        let reply = self.router.to_ingress(peer, listener, payload)?;
        self.gates
            .admit(GateDirection::Write, reply.payload().len())
            .then_some(reply)
    }
}

/// A [Bridge::datagrams] socket pair with an exclusive routing policy.
/// Ingress faces clients and egress faces backends. As with other bridges,
/// middleware reads extensions from ingress. Bind a concrete ingress address.
///
/// [DatagramForwardService] splits coalesced receives into logical packets
/// before routing. Size its buffers for the largest receive on either side,
/// including framing and any receive coalescing. A router returning `None`
/// or rejecting a reply peer is a deliberate drop under either error policy.
#[derive(Debug, ExtensionsRef)]
pub struct RoutedDatagrams<I, E, R> {
    #[extensions_ref]
    pub bridge: DatagramBridge<I, E>,
    pub router: R,
    /// Abort interrupts the loop even during a blocked send. On graceful
    /// cancellation stop new admissions in the router and keep forwarding
    /// until existing clients finish, then drop the forwarding future.
    pub scope: WeakScope,
}

impl<I, E, R> Service<RoutedDatagrams<I, E, R>> for DatagramForwardService
where
    I: DatagramSocket,
    E: DatagramSocket,
    R: DatagramRouter + 'static,
{
    type Output = ();
    type Error = DatagramForwardError;

    async fn serve(&self, mut input: RoutedDatagrams<I, E, R>) -> Result<(), DatagramForwardError> {
        self.forward_routed(&mut input).await
    }
}

impl DatagramForwardService {
    /// Borrow the sockets and policy so a controller may interrupt and
    /// resume the loop between updates. In-flight datagrams may be lost.
    pub async fn forward_routed<I: DatagramSocket, E: DatagramSocket, R: DatagramRouter>(
        &self,
        input: &mut RoutedDatagrams<I, E, R>,
    ) -> Result<(), DatagramForwardError> {
        let RoutedDatagrams {
            bridge: Bridge { ingress, egress },
            router,
            scope,
        } = input;
        let listener = ingress.local_addr().map_err(DatagramError::Io)?;
        let mut to_ingress = ingress.create_sender();
        let mut to_egress = egress.create_sender();
        self.check(&**ingress, &to_egress, None)?;
        self.check(&**egress, &to_ingress, None)?;

        let capacity = self.buffer_bytes.get();
        let required = ingress
            .capabilities()
            .min_receive_buffer_size
            .max(egress.capabilities().min_receive_buffer_size);
        if required > capacity {
            return Err(DatagramError::PayloadTooLarge {
                len: required,
                max: capacity,
            }
            .into());
        }
        let mut ingress_buf = vec![0; capacity];
        let mut egress_buf = vec![0; capacity];

        let relay = async {
            loop {
                tokio::task::consume_budget().await;
                let (received, buffer, reply) = tokio::select! {
                    result = ingress.recv(&mut ingress_buf) => (result, &ingress_buf, false),
                    result = egress.recv(&mut egress_buf) => (result, &egress_buf, true),
                };
                let meta = match received {
                    Ok(meta) => meta,
                    // UDP may report an earlier send failure on the next receive.
                    Err(error)
                        if self.packet_errors == PacketErrorPolicy::DropPacketLocal
                            && (error.is_destination_unreachable()
                                || matches!(&error, DatagramError::Io(e) if is_datagram_too_large(e))) =>
                    {
                        continue;
                    }
                    Err(error) => return Err(error.into()),
                };
                if reply && !router.accepts_reply(meta.peer) {
                    continue;
                }
                match self.validate_metadata(&meta, capacity) {
                    Ok(()) => {}
                    Err(DatagramForwardError::Truncated) if self.drop_truncated(meta.peer) => {
                        continue;
                    }
                    Err(error) => return Err(error),
                }
                let ecn = match self.ecn {
                    EcnPolicy::Preserve => meta.ecn,
                    EcnPolicy::Discard => None,
                };
                let limit = if reply {
                    router.max_egress_payload(&meta)
                } else {
                    router.max_ingress_payload(&meta)
                };
                for data in meta.segments(&buffer[..meta.len]) {
                    if data.len() > limit {
                        let error = DatagramError::PayloadTooLarge {
                            len: data.len(),
                            max: limit,
                        };
                        if self.drop_packet_error(&error, None) {
                            continue;
                        }
                        return Err(error.into());
                    }
                    let packet = if reply {
                        router.to_ingress(meta.peer, listener, data)
                    } else {
                        router.to_egress(meta.peer, listener, data)
                    };
                    let Some(packet) = packet else { continue };
                    let packet = packet.maybe_with_ecn(ecn);
                    let destination = packet.destination();
                    let sent = if reply {
                        to_ingress.send(packet).await
                    } else {
                        to_egress.send(packet).await
                    };
                    if let Err(error) = sent
                        && !self.drop_packet_error(&error, Some(destination))
                    {
                        return Err(error.into());
                    }
                }
            }
        };
        tokio::select! {
            biased;
            () = scope.aborted() => Ok(()),
            result = relay => result,
        }
    }
}
