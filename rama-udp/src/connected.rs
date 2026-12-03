//! Complete datagrams on a transport with exactly one peer.
use std::{
    fmt,
    task::{Context, Poll},
};

use rama_core::bytes::Bytes;

use crate::{DatagramCapabilities, DatagramError};

/// An established datagram association. Its transport selects the destination.
/// Receives yield one complete datagram, including an empty one, or an error.
pub trait ConnectedDatagrams: fmt::Debug + Send + Sync + 'static {
    type Sender: ConnectedDatagramSender;

    fn payload_sender(&self) -> Self::Sender;
    fn poll_recv(&mut self, cx: &mut Context<'_>) -> Poll<Result<Bytes, DatagramError>>;
    /// Receive the next complete payload. Cancelling leaves the next message available.
    fn recv_payload(&mut self) -> impl Future<Output = Result<Bytes, DatagramError>> + Send
    where
        Self: Sized,
    {
        std::future::poll_fn(|cx| self.poll_recv(cx))
    }

    fn capabilities(&self) -> DatagramCapabilities;
}

/// A send handle for one established association. Each handle must support
/// independent wakeup. Pending leaves the complete payload with the caller.
pub trait ConnectedDatagramSender: fmt::Debug + Send + 'static {
    fn poll_send(
        &mut self,
        cx: &mut Context<'_>,
        payload: &[u8],
    ) -> Poll<Result<(), DatagramError>>;

    /// Send one complete payload, waiting for room on this association.
    fn send_payload(
        &mut self,
        payload: &[u8],
    ) -> impl Future<Output = Result<(), DatagramError>> + Send
    where
        Self: Sized,
    {
        std::future::poll_fn(|cx| self.poll_send(cx, payload))
    }
}

/// Replays complete messages consumed by a peeker before reading from its transport.
#[derive(Debug, rama_core::extensions::ExtensionsRef)]
pub struct PrefixedConnectedDatagrams<S> {
    #[extensions_ref]
    inner: S,
    pending: std::collections::VecDeque<Bytes>,
}

impl<S> PrefixedConnectedDatagrams<S> {
    pub fn new(inner: S, pending: std::collections::VecDeque<Bytes>) -> Self {
        Self { inner, pending }
    }
}

impl<S: ConnectedDatagrams> ConnectedDatagrams for PrefixedConnectedDatagrams<S> {
    type Sender = S::Sender;
    fn payload_sender(&self) -> Self::Sender {
        self.inner.payload_sender()
    }
    fn poll_recv(&mut self, cx: &mut Context<'_>) -> Poll<Result<Bytes, DatagramError>> {
        match self.pending.pop_front() {
            Some(bytes) => Poll::Ready(Ok(bytes)),
            None => self.inner.poll_recv(cx),
        }
    }
    fn capabilities(&self) -> DatagramCapabilities {
        self.inner.capabilities()
    }
}

/// Transport selected by a datagram connector. Network sockets retain their
/// addressing and batching capabilities. A tunnel routes each complete message
/// to the peer that accepted the association.
#[derive(Debug)]
pub enum DatagramTransport<S> {
    Network(S),
    Connected(BoxedConnectedDatagrams),
}

impl<S> DatagramTransport<S> {
    pub fn map_network<T>(self, map: impl FnOnce(S) -> T) -> DatagramTransport<T> {
        match self {
            Self::Network(socket) => DatagramTransport::Network(map(socket)),
            Self::Connected(transport) => DatagramTransport::Connected(transport),
        }
    }
}

/// A type-erased established association, retaining independent send handles.
#[derive(Debug)]
pub struct BoxedConnectedDatagrams(
    Box<dyn ConnectedDatagrams<Sender = Box<dyn ConnectedDatagramSender>>>,
);

impl BoxedConnectedDatagrams {
    pub fn new<S: ConnectedDatagrams>(inner: S) -> Self {
        #[derive(Debug)]
        struct Erase<S>(S);

        impl<S: ConnectedDatagrams> ConnectedDatagrams for Erase<S> {
            type Sender = Box<dyn ConnectedDatagramSender>;
            fn payload_sender(&self) -> Self::Sender {
                Box::new(self.0.payload_sender())
            }
            fn poll_recv(&mut self, cx: &mut Context<'_>) -> Poll<Result<Bytes, DatagramError>> {
                self.0.poll_recv(cx)
            }
            fn capabilities(&self) -> DatagramCapabilities {
                self.0.capabilities()
            }
        }

        Self(Box::new(Erase(inner)))
    }
}

impl ConnectedDatagrams for BoxedConnectedDatagrams {
    type Sender = Box<dyn ConnectedDatagramSender>;
    fn payload_sender(&self) -> Self::Sender {
        self.0.payload_sender()
    }
    fn poll_recv(&mut self, cx: &mut Context<'_>) -> Poll<Result<Bytes, DatagramError>> {
        self.0.poll_recv(cx)
    }
    fn capabilities(&self) -> DatagramCapabilities {
        self.0.capabilities()
    }
}

impl ConnectedDatagramSender for Box<dyn ConnectedDatagramSender> {
    fn poll_send(
        &mut self,
        cx: &mut Context<'_>,
        payload: &[u8],
    ) -> Poll<Result<(), DatagramError>> {
        (**self).poll_send(cx, payload)
    }
}
