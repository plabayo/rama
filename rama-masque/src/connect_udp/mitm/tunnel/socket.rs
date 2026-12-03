use crate::connect_udp::{
    encode_udp_payload,
    socket::{max_udp_payload, tunnel_capabilities},
};
use rama_core::{
    bytes::{Bytes, BytesMut},
    extensions::{Extensions, ExtensionsRef, ExtensionsTransfer},
};
use rama_http::datagram::NativeDatagrams;
use rama_net::{address::SocketAddress, stream::Socket};
use rama_udp::{
    DatagramCapabilities, DatagramError, DatagramMetadata, DatagramSender, DatagramSocket,
    SendDatagram,
};
use std::{
    fmt,
    io::{self, IoSliceMut},
    num::NonZeroU16,
    task::{Context, Poll, ready},
};
use tokio::sync::{mpsc, watch};

use super::Mode;
use tokio_util::sync::PollSender;

/// The context-zero UDP side of an accepted client-to-proxy tunnel.
/// Ingress reports the observed client peer when available. Egress reports the
/// selected [`crate::connect_udp::ConnectUdpTarget`] using its socket convention.
/// An unknown endpoint is unspecified with port zero. Sending uses the established
/// tunnel and never opens a socket or resolves the target locally.
#[derive(ExtensionsRef)]
pub struct TunnelDatagramSocket {
    incoming: mpsc::Receiver<Bytes>,
    sender: TunnelDatagramSender,
    local: SocketAddress,
    extensions: Extensions,
}

impl fmt::Debug for TunnelDatagramSocket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TunnelDatagramSocket")
            .field("local", &self.local)
            .field("peer", &self.sender.peer)
            .finish_non_exhaustive()
    }
}

/// Independently wakeable sender for a [`TunnelDatagramSocket`].
#[derive(Clone, Debug)]
pub struct TunnelDatagramSender {
    outgoing: PollSender<Bytes>,
    peer: SocketAddress,
    native: Option<NativeDatagrams>,
    decision: Option<watch::Receiver<Mode>>,
}

impl DatagramSender for TunnelDatagramSender {
    fn capabilities(&self) -> DatagramCapabilities {
        tunnel_capabilities(self.native.as_ref(), None)
    }

    fn poll_send(
        &mut self,
        cx: &mut Context<'_>,
        datagram: &SendDatagram<'_>,
    ) -> Poll<Result<(), DatagramError>> {
        // A peeker may have kept a sender. It cannot change the original
        // traffic before selecting inspection, or after selecting forwarding.
        if let Some(decision) = &self.decision {
            let mode = *decision.borrow();
            match mode {
                Mode::Inspect => self.decision = None,
                Mode::Forward => return Poll::Ready(Err(DatagramError::Closed)),
                Mode::Peek => {
                    return Poll::Ready(Err(DatagramError::Io(io::Error::new(
                        io::ErrorKind::NotConnected,
                        "CONNECT-UDP tunnel is awaiting a route",
                    ))));
                }
            }
        }

        if datagram.destination() != self.peer {
            return Poll::Ready(Err(DatagramError::ForeignDestination(
                datagram.destination(),
            )));
        }
        if datagram.segment_size().is_some() {
            return Poll::Ready(Err(DatagramError::TooManySegments { count: 2, max: 1 }));
        }
        let payload = datagram.payload();
        let max = max_udp_payload(self.native.as_ref());
        if payload.len() > max {
            return Poll::Ready(Err(DatagramError::PayloadTooLarge {
                len: payload.len(),
                max,
            }));
        }
        ready!(self.outgoing.poll_reserve(cx)).map_err(|_closed| DatagramError::Closed)?;
        let mut encoded = BytesMut::with_capacity(1 + payload.len());
        encode_udp_payload(&mut encoded, payload).map_err(|_oversize| {
            DatagramError::PayloadTooLarge {
                len: payload.len(),
                max,
            }
        })?;
        Poll::Ready(
            self.outgoing
                .send_item(encoded.freeze())
                .map_err(|_closed| DatagramError::Closed),
        )
    }
}

/// The carrier delivers received UDP here and drains the service's replies.
pub(super) struct SocketQueues {
    pub(super) to_socket: mpsc::Sender<Bytes>,
    pub(super) from_socket: mpsc::Receiver<Bytes>,
}

impl TunnelDatagramSocket {
    pub(super) fn channel(
        peer: Option<SocketAddress>,
        carrier: &Extensions,
        transfer: &dyn ExtensionsTransfer,
        queue: NonZeroU16,
        decision: Option<watch::Receiver<Mode>>,
    ) -> (Self, SocketQueues) {
        let peer = peer.unwrap_or(SocketAddress::default_ipv4(0));
        let local = if peer.ip_addr.is_ipv6() {
            SocketAddress::default_ipv6(0)
        } else {
            SocketAddress::default_ipv4(0)
        };
        let queue = usize::from(queue.get());
        let (to_socket, incoming) = mpsc::channel(queue);
        let (outgoing, from_socket) = mpsc::channel(queue);

        let socket = Self {
            local,
            extensions: carrier.fork_connection(transfer),
            incoming,
            sender: TunnelDatagramSender {
                peer,
                outgoing: PollSender::new(outgoing),
                decision,
                native: carrier.get_ref::<NativeDatagrams>().cloned(),
            },
        };
        (
            socket,
            SocketQueues {
                to_socket,
                from_socket,
            },
        )
    }
}

impl Socket for TunnelDatagramSocket {
    fn local_addr(&self) -> io::Result<SocketAddress> {
        Ok(self.local)
    }
    fn peer_addr(&self) -> io::Result<SocketAddress> {
        Ok(self.sender.peer)
    }
}

impl DatagramSocket for TunnelDatagramSocket {
    type Sender = TunnelDatagramSender;
    fn create_sender(&self) -> Self::Sender {
        self.sender.clone()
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
        let payload = ready!(self.incoming.poll_recv(cx)).ok_or(DatagramError::Closed)?;
        let len = buffer.len().min(payload.len());
        buffer[..len].copy_from_slice(&payload[..len]);
        let mut received = DatagramMetadata::empty();
        received.len = len;
        received.original_len = payload.len();
        received.truncated = len < payload.len();
        received.peer = self.sender.peer;
        received.local = self.local;
        metadata[0] = received;
        Poll::Ready(Ok(1))
    }

    fn capabilities(&self) -> DatagramCapabilities {
        self.sender.capabilities()
    }
}
