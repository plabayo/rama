use super::Mode;
use crate::{
    connect_udp::{ContextPayloadError, context::oversized_udp, decode_context_payload},
    context::ContextId,
};
use rama_core::bytes::Bytes;
use rama_http::datagram::{
    DatagramRelayReader, DatagramRelaySource, DatagramTransport, SessionError, SessionEvent,
};
use rama_utils::octets::mib;
use std::{collections::VecDeque, io};
use tokio::{
    io::AsyncRead,
    sync::{mpsc, watch},
};

// Bound private capsule chunks as well as tiny or empty datagrams while the
// application is deciding. At the limit the peeker's deadline still runs.
pub(super) const PREFIX_BYTES: usize = mib(1);
pub(super) const PREFIX_EVENTS: usize = 512;

pub(super) struct Direction {
    decision: watch::Receiver<Mode>,
    mode: Mode,
    to_socket: Option<mpsc::Sender<Bytes>>,
    from_socket: mpsc::Receiver<Bytes>,
    prefix: VecDeque<SessionEvent>,
    prefix_bytes: usize,
    waiting: Option<Bytes>,
    input_ended: bool,
    output_ended: bool,
}

impl Direction {
    pub(super) fn new(
        mode: watch::Receiver<Mode>,
        to_socket: mpsc::Sender<Bytes>,
        from_socket: mpsc::Receiver<Bytes>,
    ) -> Self {
        Self {
            decision: mode,
            mode: Mode::Peek,
            to_socket: Some(to_socket),
            from_socket,
            prefix: VecDeque::new(),
            prefix_bytes: 0,
            waiting: None,
            input_ended: false,
            output_ended: false,
        }
    }

    fn retain(&mut self, event: SessionEvent) {
        self.prefix_bytes += match &event {
            SessionEvent::Datagram { payload, .. } => payload.len(),
            SessionEvent::Capsule { value, .. } => value.len(),
            SessionEvent::UnknownCapsuleData(data) => data.len(),
            SessionEvent::OversizedDatagram { prefix, .. } => prefix.len(),
            SessionEvent::UnknownCapsule(_) => 0,
        };
        self.prefix.push_back(event);
    }
}

fn udp(event: &SessionEvent) -> Result<Option<Bytes>, SessionError> {
    let bad = |error| SessionError::Io(io::Error::new(io::ErrorKind::InvalidData, error));
    match event {
        SessionEvent::Datagram { payload, .. } => {
            let (id, rest) = decode_context_payload(payload).map_err(bad)?;
            Ok((id == ContextId::UDP).then(|| payload.slice_ref(rest)))
        }
        SessionEvent::OversizedDatagram { prefix, length } => {
            if oversized_udp(prefix, *length) {
                return Err(bad(ContextPayloadError::UdpPayloadTooLarge));
            }
            Ok(None)
        }
        _ => Ok(None),
    }
}

impl<T: AsyncRead + Send> DatagramRelaySource<T> for Direction {
    async fn next_event(
        &mut self,
        receiver: &mut DatagramRelayReader<'_, T>,
        in_capsule: bool,
    ) -> Result<Option<SessionEvent>, SessionError> {
        loop {
            // The route is selected once. Live forwarding never polls the
            // decision channel or holds its read lock on a packet.
            if self.mode == Mode::Peek {
                self.mode = *self.decision.borrow_and_update();
            }
            let mode = self.mode;

            if mode != Mode::Peek {
                while let Some(event) = self.prefix.pop_front() {
                    if mode == Mode::Forward || udp(&event)?.is_none() {
                        return Ok(Some(event));
                    }
                }
            }

            if mode == Mode::Forward {
                self.waiting = None;
                self.to_socket = None;
                if self.input_ended {
                    return Ok(None);
                }
                return receiver.recv().await;
            }

            tokio::task::consume_budget().await;

            // The UDP service owns only context zero. It can finish while the
            // carrier still has private messages, including after the other
            // hop's FIN. End this direction when both of its inputs are done.
            if self.output_ended && self.input_ended {
                return Ok(None);
            }

            // Do not read another payload until this one has reached the socket.
            // Writes toward the other hop can still progress under backpressure.
            let can_read = !self.input_ended
                && self.waiting.is_none()
                && (mode == Mode::Inspect
                    || (self.prefix.len() < PREFIX_EVENTS && self.prefix_bytes < PREFIX_BYTES));

            tokio::select! {
                changed = self.decision.changed(), if mode == Mode::Peek => {
                    if changed.is_err() {
                        return Ok(None);
                    }
                }

                output = self.from_socket.recv(), if mode == Mode::Inspect && !self.output_ended && !in_capsule => {
                    if let Some(payload) = output {
                        return Ok(Some(SessionEvent::Datagram {
                            payload,
                            transport: DatagramTransport::Native,
                        }));
                    }
                    self.output_ended = true;
                }

                delivered = async {
                    let socket = self.to_socket.as_ref()?;
                    let permit = socket.reserve().await.ok()?;
                    permit.send(self.waiting.take()?);
                    Some(())
                }, if self.waiting.is_some() => {
                    if delivered.is_some() {
                        receiver.record_delivery();
                    } else {
                        self.waiting = None;
                        self.to_socket = None;
                    }
                }

                event = receiver.recv(), if can_read => {
                    let Some(event) = event? else {
                        self.input_ended = true;
                        self.to_socket = None;
                        continue;
                    };

                    let payload = udp(&event).inspect_err(|_| receiver.abort_malformed())?;
                    if mode == Mode::Peek {
                        self.retain(event);
                    } else if payload.is_none() {
                        return Ok(Some(event));
                    }

                    if self.to_socket.is_some() {
                        self.waiting = payload;
                    }
                }
            }
        }
    }
}
