use super::{ConnectUdpRelayBuffers, ConnectUdpServiceEnd, Mode};
use crate::{
    connect_udp::{ContextPayloadError, context::oversized_udp, decode_context_payload},
    context::ContextId,
};
use rama_core::bytes::Bytes;
use rama_http::datagram::{
    DatagramRelayReader, DatagramRelaySource, DatagramTransport, SessionError, SessionEvent,
};
use std::{collections::VecDeque, io};
use tokio::{
    io::AsyncRead,
    sync::{mpsc, watch},
};

pub(super) struct Direction {
    decision: Option<watch::Receiver<Mode>>,
    limits: ConnectUdpRelayBuffers,
    mode: Mode,
    to_socket: Option<mpsc::Sender<Bytes>>,
    from_socket: mpsc::Receiver<Bytes>,
    prefix: VecDeque<(SessionEvent, bool)>,
    prefix_bytes: usize,
    waiting: Option<Bytes>,
    input_ended: bool,
    output_ended: bool,
    service_end: ConnectUdpServiceEnd,
    running: Option<watch::Receiver<()>>,
}

impl Direction {
    pub(super) fn new(
        decision: Option<watch::Receiver<Mode>>,
        to_socket: mpsc::Sender<Bytes>,
        from_socket: mpsc::Receiver<Bytes>,
        limits: ConnectUdpRelayBuffers,
        service_end: ConnectUdpServiceEnd,
        running: watch::Receiver<()>,
    ) -> Self {
        Self {
            mode: if decision.is_some() {
                Mode::Peek
            } else {
                Mode::Inspect
            },
            decision,
            limits,
            to_socket: Some(to_socket),
            from_socket,
            prefix: VecDeque::new(),
            prefix_bytes: 0,
            waiting: None,
            input_ended: false,
            output_ended: false,
            service_end,
            running: Some(running),
        }
    }

    fn retain(&mut self, event: SessionEvent, delivered_as_udp: bool) {
        let bytes = match &event {
            SessionEvent::Datagram { payload, .. } => payload.len(),
            SessionEvent::Capsule { value, .. } => value.len(),
            SessionEvent::UnknownCapsuleData(data) => data.len(),
            SessionEvent::OversizedDatagram { prefix, .. } => prefix.len(),
            SessionEvent::UnknownCapsule(_) => 0,
        };
        self.prefix_bytes = self.prefix_bytes.saturating_add(bytes);
        self.prefix.push_back((event, delivered_as_udp));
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
            if let Some(decision) = &mut self.decision {
                self.mode = *decision.borrow_and_update();
                if self.mode != Mode::Peek {
                    self.decision = None;
                }
            }
            let mode = self.mode;

            if mode != Mode::Peek {
                while let Some((event, delivered_as_udp)) = self.prefix.pop_front() {
                    if self.prefix.is_empty() {
                        self.prefix = VecDeque::new();
                    }
                    if mode == Mode::Forward {
                        return Ok(Some(event));
                    }
                    if !delivered_as_udp {
                        udp(&event).inspect_err(|_| receiver.abort_malformed())?;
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

            if self
                .running
                .as_ref()
                .is_some_and(|watch| watch.has_changed().is_err())
            {
                self.running = None;
                self.from_socket.close();
                self.to_socket = None;
                self.waiting = None;
            }
            let closing =
                self.running.is_none() && self.service_end == ConnectUdpServiceEnd::CloseTunnel;
            if closing && !in_capsule && self.output_ended {
                return Ok(None);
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
            let can_read = (!closing || in_capsule)
                && !self.input_ended
                && self.waiting.is_none()
                && (mode == Mode::Inspect
                    || (self.prefix.len() < self.limits.peek_events.get()
                        && self.prefix_bytes < self.limits.peek_bytes.get()));

            tokio::select! {
                _ = async { self.running.as_mut()?.changed().await.ok() },
                    if self.running.is_some() => {},

                changed = async { self.decision.as_mut()?.changed().await.ok() }, if self.decision.is_some() => {
                    if changed.is_none() {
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

                    let payload = if mode == Mode::Peek {
                        // Only the chosen UDP endpoint enforces context-zero framing.
                        udp(&event).unwrap_or(None)
                    } else {
                        udp(&event).inspect_err(|_| receiver.abort_malformed())?
                    };
                    if mode == Mode::Peek {
                        // A sideband prelude can solicit the first UDP message. Preserve order
                        // once a UDP message is retained for a possible transparent replay.
                        if payload.is_none() && self.prefix.is_empty() { return Ok(Some(event)); }
                        self.retain(event, payload.is_some());
                    } else if payload.is_none() {
                        return Ok(Some(event));
                    }

                    if let (Some(socket), Some(payload)) = (&self.to_socket, payload) {
                        match socket.try_send(payload) {
                            Ok(()) => receiver.record_delivery(),
                            Err(mpsc::error::TrySendError::Full(payload)) => self.waiting = Some(payload),
                            Err(mpsc::error::TrySendError::Closed(_)) => self.to_socket = None,
                        }
                    }
                }
            }
        }
    }
}
