use crate::connect_udp::{
    encode_udp_payload,
    socket::{max_udp_payload, tunnel_capabilities},
};
use rama_core::{
    bytes::{Bytes, BytesMut},
    extensions::{Extensions, ExtensionsRef, ExtensionsTransfer},
};
use rama_http::datagram::NativeDatagrams;

use rama_udp::{DatagramCapabilities, DatagramError};
use std::{
    fmt, io,
    num::NonZeroU16,
    task::{Context, Poll, ready},
};
use tokio::sync::{mpsc, watch};

use super::Mode;
use tokio_util::sync::PollSender;

/// The context-zero UDP side of an accepted client-to-proxy tunnel.
/// A send always reaches the other end of the established association.
#[derive(ExtensionsRef)]
pub struct TunnelDatagramSocket {
    incoming: mpsc::Receiver<Bytes>,
    sender: TunnelDatagramSender,
    extensions: Extensions,
}

impl fmt::Debug for TunnelDatagramSocket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TunnelDatagramSocket")
            .finish_non_exhaustive()
    }
}

/// Independently wakeable sender for a [`TunnelDatagramSocket`].
#[derive(Clone, Debug)]
pub struct TunnelDatagramSender {
    outgoing: PollSender<Bytes>,
    native: Option<NativeDatagrams>,
    decision: Option<watch::Receiver<Mode>>,
    running: watch::Receiver<()>,
}

impl rama_udp::ConnectedDatagramSender for TunnelDatagramSender {
    fn poll_send(
        &mut self,
        cx: &mut Context<'_>,
        payload: &[u8],
    ) -> Poll<Result<(), DatagramError>> {
        if self.running.has_changed().is_err() {
            return Poll::Ready(Err(DatagramError::Closed));
        }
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
        carrier: &Extensions,
        transfer: &dyn ExtensionsTransfer,
        queue: NonZeroU16,
        decision: Option<watch::Receiver<Mode>>,
        running: watch::Receiver<()>,
    ) -> (Self, SocketQueues) {
        let queue = usize::from(queue.get());
        let (to_socket, incoming) = mpsc::channel(queue);
        let (outgoing, from_socket) = mpsc::channel(queue);

        let socket = Self {
            extensions: carrier.fork_connection(transfer),
            incoming,
            sender: TunnelDatagramSender {
                outgoing: PollSender::new(outgoing),
                decision,
                running,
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

impl rama_udp::ConnectedDatagrams for TunnelDatagramSocket {
    type Sender = TunnelDatagramSender;
    fn payload_sender(&self) -> Self::Sender {
        self.sender.clone()
    }
    fn poll_recv(&mut self, cx: &mut Context<'_>) -> Poll<Result<Bytes, DatagramError>> {
        self.incoming
            .poll_recv(cx)
            .map(|p| p.ok_or(DatagramError::Closed))
    }
    fn capabilities(&self) -> DatagramCapabilities {
        tunnel_capabilities(self.sender.native.as_ref(), None)
    }
}
