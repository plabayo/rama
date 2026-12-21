use std::{fmt, future::poll_fn, io, io::IoSliceMut, num::NonZeroUsize, task::Poll};

use rama_core::{
    error::{BoxError, ErrorExt as _},
    extensions::Extensions,
    telemetry::tracing,
};
use rama_net::{
    address::{HostWithPort, SocketAddress},
    client::{ConnectRequest, ConnectorService, EstablishedClientConnection},
    stream::Socket as _,
};
use rama_udp::{
    BoxedConnectedDatagrams, ConnectedDatagramSender, ConnectedDatagrams as _, DatagramError,
    DatagramIdleTimeout, DatagramMetadata, DatagramSenderExt as _, DatagramSocket,
    DatagramSocketExt as _, DatagramTransport, IdleDatagramSocket, SendDatagram, SendFailure,
    copy_datagram_payload,
};
use rama_utils::macros::{generate_set_and_with, nonzero};
use tokio::time::Instant;

use super::{DatagramEgressSeal, ReceivedDatagram};

/// Bounds of a [`ConnectorDatagramEgress`].
#[derive(Debug, Clone, Copy)]
pub struct DatagramEgressConfig {
    /// A datagram beyond this count closes the least recently used destination. Defaults to
    /// 256, enough for one association carrying a whole browser.
    pub destinations: NonZeroUsize,
    /// When a quiet destination is closed.
    pub idle_timeout: DatagramIdleTimeout,
}

impl Default for DatagramEgressConfig {
    fn default() -> Self {
        Self {
            destinations: nonzero!(256usize),
            idle_timeout: DatagramIdleTimeout::default(),
        }
    }
}

impl DatagramEgressConfig {
    generate_set_and_with! {
        pub fn destinations(mut self, destinations: NonZeroUsize) -> Self {
            self.destinations = destinations;
            self
        }
    }

    generate_set_and_with! {
        pub fn idle_timeout(mut self, timeout: impl Into<DatagramIdleTimeout>) -> Self {
            self.idle_timeout = timeout.into();
            self
        }
    }
}

/// One connection per destination, opened by `connector` on the first datagram to it.
///
/// A destination keeps the name it was asked for, and a reply is reported under that name. A
/// destination whose socket fails or closes is dropped, and the next datagram reopens it.
pub struct ConnectorDatagramEgress<C: ConnectorService<ConnectRequest, Connection: DatagramSocket>>
{
    pub(super) connector: C,
    extensions: Extensions,
    config: DatagramEgressConfig,
    destinations: Vec<Open<IdleDatagramSocket<C::Connection>>>,
    next: usize,
}

struct Open<S: DatagramSocket> {
    target: HostWithPort,
    transport: Transport<S>,
    active: Instant,
    closed: bool,
}

/// What a connector handed out for one destination.
enum Transport<S: DatagramSocket> {
    Network {
        socket: S,
        sender: S::Sender,
        peer: SocketAddress,
    },
    Connected {
        datagrams: BoxedConnectedDatagrams,
        sender: Box<dyn ConnectedDatagramSender>,
    },
}

impl<C> fmt::Debug for ConnectorDatagramEgress<C>
where
    C: ConnectorService<ConnectRequest, Connection: DatagramSocket> + fmt::Debug,
{
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ConnectorDatagramEgress")
            .field("connector", &self.connector)
            .field("config", &self.config)
            .field(
                "destinations",
                &self
                    .destinations
                    .iter()
                    .map(|open| &open.target)
                    .collect::<Vec<_>>(),
            )
            .finish_non_exhaustive()
    }
}

impl<C: ConnectorService<ConnectRequest, Connection: DatagramSocket>> ConnectorDatagramEgress<C> {
    /// Every request carries a fork of `extensions`, which the connector routes by.
    pub fn new(connector: C, extensions: Extensions, config: DatagramEgressConfig) -> Self {
        Self {
            connector,
            extensions,
            config,
            destinations: Vec::new(),
            next: 0,
        }
    }

    pub fn destination_count(&self) -> usize {
        self.destinations.len()
    }

    fn index_of(&self, destination: &HostWithPort) -> Option<usize> {
        self.destinations
            .iter()
            .position(|open| &open.target == destination)
    }

    async fn open(&mut self, destination: &HostWithPort) -> Result<usize, DatagramError> {
        if self.destinations.len() >= self.config.destinations.get() {
            let lru = self
                .destinations
                .iter()
                .enumerate()
                .min_by_key(|(_, open)| open.active)
                .map(|(index, _)| index);
            if let Some(index) = lru {
                let closed = self.destinations.swap_remove(index);
                tracing::debug!(
                    closed = %closed.target,
                    %destination,
                    "datagram egress: destination limit reached",
                );
            }
        }
        let request =
            ConnectRequest::new_with_extensions(destination.clone(), self.extensions.fork());
        let EstablishedClientConnection { conn, .. } = self
            .connector
            .connect(request)
            .await
            .map_err(|error| destination_lost(error.into_box_error(), destination))?;
        let peer = conn.peer_addr();
        let conn = conn.with_idle_timeout(self.config.idle_timeout);
        let transport = match conn.into_transport() {
            DatagramTransport::Network(socket) => {
                let sender = socket.create_sender();
                Transport::Network {
                    sender,
                    peer: peer.map_err(DatagramError::Io)?,
                    socket,
                }
            }
            DatagramTransport::Connected(datagrams) => {
                let sender = datagrams.payload_sender();
                Transport::Connected { datagrams, sender }
            }
        };
        self.destinations.push(Open {
            target: destination.clone(),
            transport,
            active: Instant::now(),
            closed: false,
        });
        tracing::trace!(%destination, "datagram egress: opened destination");
        Ok(self.destinations.len() - 1)
    }
}

impl<C> DatagramEgressSeal for ConnectorDatagramEgress<C>
where
    C: ConnectorService<ConnectRequest, Connection: DatagramSocket> + Send + Sync,
{
    async fn send(
        &mut self,
        destination: &HostWithPort,
        payload: &[u8],
    ) -> Result<(), DatagramError> {
        let index = match self.index_of(destination) {
            Some(index) => index,
            None => self.open(destination).await?,
        };
        let open = &mut self.destinations[index];
        open.active = Instant::now();
        let result = match &mut open.transport {
            Transport::Network { sender, peer, .. } => {
                sender.send(SendDatagram::new(*peer, payload)).await
            }
            Transport::Connected { sender, .. } => sender.send_payload(payload).await,
        };
        match result {
            Ok(()) => Ok(()),
            Err(error) => Err(match error.send_failure() {
                SendFailure::Datagram | SendFailure::TooLarge => error,
                // This destination is done, the egress is not.
                SendFailure::Descriptor | SendFailure::Socket => {
                    self.destinations.swap_remove(index);
                    destination_lost(error.into_box_error(), destination)
                }
            }),
        }
    }

    fn recv(
        &mut self,
        buffer: &mut [u8],
    ) -> impl Future<Output = Result<ReceivedDatagram, DatagramError>> + Send {
        poll_fn(move |cx| {
            let count = self.destinations.len();
            let mut outcome = None;
            for offset in 0..count {
                let index = (self.next + offset) % count;
                let open = &mut self.destinations[index];
                let received = match &mut open.transport {
                    Transport::Network { socket, .. } => {
                        let mut buffers = [IoSliceMut::new(buffer)];
                        let mut metadata = [DatagramMetadata::empty()];
                        socket
                            .poll_recv(cx, &mut buffers, &mut metadata)
                            .map_ok(|count| (count, metadata[0]))
                    }
                    Transport::Connected { datagrams, .. } => datagrams
                        .poll_recv(cx)
                        .map_ok(|payload| (1, copy_datagram_payload(&payload, buffer))),
                };
                match received {
                    Poll::Pending => {}
                    Poll::Ready(Ok((0, _))) => open.closed = true,
                    Poll::Ready(Ok((_, metadata))) => {
                        open.active = Instant::now();
                        self.next = index + 1;
                        outcome = Some(Ok(ReceivedDatagram {
                            destination: open.target.clone(),
                            metadata,
                        }));
                        break;
                    }
                    // Too large for this buffer loses the datagram, not the destination.
                    Poll::Ready(Err(error @ DatagramError::PayloadTooLarge { .. })) => {
                        outcome = Some(Err(error));
                        break;
                    }
                    Poll::Ready(Err(error)) => {
                        tracing::debug!(
                            %error,
                            destination = %open.target,
                            "datagram egress: closed destination",
                        );
                        open.closed = true;
                    }
                }
            }
            self.destinations.retain(|open| !open.closed);
            match outcome {
                Some(outcome) => Poll::Ready(outcome),
                None => Poll::Pending,
            }
        })
    }
}

fn destination_lost(error: BoxError, destination: &HostWithPort) -> DatagramError {
    DatagramError::Io(io::Error::new(
        io::ErrorKind::ConnectionAborted,
        error.context_field("destination", destination.clone()),
    ))
}
