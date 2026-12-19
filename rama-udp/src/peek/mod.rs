//! Datagrams read ahead by an inspection, replayed before later input.

use std::{
    collections::VecDeque,
    fmt,
    io::{self, IoSliceMut},
    num::NonZeroUsize,
    sync::Arc,
    task::{Context, Poll},
};

use rama_core::{
    bytes::Bytes,
    extensions::ExtensionsRef,
    io::{Bridge, DatagramIo},
};
use rama_net::{address::SocketAddress, stream::Socket};

use crate::{
    DatagramActivity, DatagramCapabilities, DatagramError, DatagramMetadata, DatagramSocket,
    IdleDatagramSocket,
};

/// A datagram read before its socket was handed on, kept with its receive metadata.
#[derive(Debug, Clone)]
pub struct RetainedDatagram {
    pub payload: Bytes,
    pub metadata: DatagramMetadata,
}

/// A [`DatagramSocket`] that first yields the datagrams an inspection read ahead, in order and
/// with their boundaries and metadata, and only then what `inner` receives.
///
/// Sending goes straight to `inner`.
#[derive(ExtensionsRef)]
pub struct PrefixedDatagramSocket<S> {
    inner: S,
    prefix: VecDeque<RetainedDatagram>,
}

impl<S> PrefixedDatagramSocket<S> {
    /// Replay `prefix` before anything `inner` receives later.
    pub fn new(inner: S, prefix: impl IntoIterator<Item = RetainedDatagram>) -> Self {
        Self {
            inner,
            prefix: prefix.into_iter().collect(),
        }
    }

    /// The datagrams not yet received from this socket.
    #[must_use]
    pub fn retained(&self) -> &VecDeque<RetainedDatagram> {
        &self.prefix
    }

    /// The underlying socket.
    pub fn get_ref(&self) -> &S {
        &self.inner
    }
}

impl<S: fmt::Debug> fmt::Debug for PrefixedDatagramSocket<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PrefixedDatagramSocket")
            .field("inner", &self.inner)
            .field("retained", &self.prefix.len())
            .finish()
    }
}

impl<S> PrefixedDatagramSocket<IdleDatagramSocket<S>> {
    /// Borrow the association's activity handle for a separate reply path.
    #[must_use]
    #[inline(always)]
    pub fn activity(&self) -> &Arc<DatagramActivity> {
        self.inner.activity()
    }
}

impl<S: Socket> Socket for PrefixedDatagramSocket<S> {
    fn local_addr(&self) -> io::Result<SocketAddress> {
        self.inner.local_addr()
    }

    fn peer_addr(&self) -> io::Result<SocketAddress> {
        self.inner.peer_addr()
    }
}

impl<S: DatagramSocket> DatagramSocket for PrefixedDatagramSocket<S> {
    type Sender = S::Sender;

    fn into_transport(self) -> crate::DatagramTransport<Self> {
        use crate::{BoxedConnectedDatagrams, DatagramTransport};

        let Self { inner, prefix } = self;
        match inner.into_transport() {
            DatagramTransport::Network(inner) => DatagramTransport::Network(Self { inner, prefix }),
            DatagramTransport::Connected(inner) if prefix.is_empty() => {
                DatagramTransport::Connected(inner)
            }
            DatagramTransport::Connected(inner) => {
                DatagramTransport::Connected(BoxedConnectedDatagrams::new(PrefixedDatagramSocket {
                    inner,
                    prefix,
                }))
            }
        }
    }

    fn create_sender(&self) -> Self::Sender {
        self.inner.create_sender()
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
        let Some(first) = self.prefix.front() else {
            return self.inner.poll_recv(cx, buffers, metadata);
        };
        let Some(buffer) = buffers.first_mut() else {
            return Poll::Ready(Err(DatagramError::EmptyReceiveBatch));
        };
        // A truncated receive may report a larger original_len, but it can only
        // replay the bytes that were retained.
        let len = first.metadata.len;
        if len > first.payload.len() {
            self.prefix.pop_front();
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "retained datagram length exceeds its payload",
            )
            .into()));
        }
        // A retained datagram is never cut: it stays queued for a large enough buffer.
        if len > buffer.len() {
            return Poll::Ready(Err(DatagramError::PayloadTooLarge {
                len,
                max: buffer.len(),
            }));
        }
        buffer[..len].copy_from_slice(&first.payload[..len]);
        metadata[0] = first.metadata;
        let _replayed = self.prefix.pop_front();
        Poll::Ready(Ok(1))
    }

    fn poll_recv_observed(
        &mut self,
        cx: &mut Context<'_>,
        buffers: &mut [IoSliceMut<'_>],
        metadata: &mut [DatagramMetadata],
        observations: &mut [Option<Box<crate::userspace::Observation>>],
    ) -> Poll<Result<usize, DatagramError>> {
        if self.prefix.is_empty() {
            return self
                .inner
                .poll_recv_observed(cx, buffers, metadata, observations);
        }
        // Caller-provided retained bytes have no IP observation.
        crate::meta::validate_slots(buffers.len(), observations.len())?;
        let n = std::task::ready!(self.poll_recv(cx, buffers, metadata))?;
        observations[0] = None;
        Poll::Ready(Ok(n))
    }

    fn poll_discard(
        &mut self,
        cx: &mut Context<'_>,
        limit: NonZeroUsize,
    ) -> Poll<Result<usize, DatagramError>> {
        let count = self.prefix.len().min(limit.get());
        if count == 0 {
            return self.inner.poll_discard(cx, limit);
        }
        drop(self.prefix.drain(..count));
        Poll::Ready(Ok(count))
    }

    #[inline(always)]
    fn capabilities(&self) -> DatagramCapabilities {
        let mut capabilities = self.inner.capabilities();
        capabilities.min_receive_buffer_size = capabilities.min_receive_buffer_size.max(
            self.prefix
                .iter()
                .map(|datagram| datagram.metadata.len.min(datagram.payload.len()))
                .max()
                .unwrap_or(0),
        );
        capabilities
    }
}

// A connector can reveal a dedicated association after an addressed peeker
// retained a batch. Deliver its logical datagrams individually, without copying.
impl crate::ConnectedDatagrams for PrefixedDatagramSocket<crate::BoxedConnectedDatagrams> {
    type Sender = <crate::BoxedConnectedDatagrams as crate::ConnectedDatagrams>::Sender;

    fn payload_sender(&self) -> Self::Sender {
        self.inner.payload_sender()
    }

    fn poll_recv(&mut self, cx: &mut Context<'_>) -> Poll<Result<Bytes, DatagramError>> {
        let Some(mut item) = self.prefix.pop_front() else {
            return self.inner.poll_recv(cx);
        };
        item.metadata
            .validate(item.payload.len())
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
        item.payload.truncate(item.metadata.len);
        if let Some(size) = item.metadata.segment_size {
            let first = item.payload.split_to(size.get());
            item.metadata.len = item.payload.len();
            item.metadata.original_len = item.payload.len();
            if item.payload.len() <= size.get() {
                item.metadata.segment_size = None;
            }
            self.prefix.push_front(item);
            return Poll::Ready(Ok(first));
        }
        Poll::Ready(Ok(item.payload))
    }

    fn capabilities(&self) -> DatagramCapabilities {
        self.inner.capabilities()
    }
}

/// An input whose ingress datagrams an inspection may read ahead: a [`DatagramSocket`] itself,
/// or the ingress side of a [`Bridge`] whose egress was already prepared.
pub trait DatagramPeekInput: Send + 'static {
    /// The socket an inspection reads from.
    type Socket: Send + 'static;

    /// This input with its peeked socket replaced, usually by a [`PrefixedDatagramSocket`].
    type Mapped<Peeked: Send + 'static>: Send + 'static;

    /// The socket an inspection reads from.
    fn peek_socket_mut(&mut self) -> &mut Self::Socket;

    /// Consume the input and take its ingress socket, dropping any unused egress context.
    fn into_peek_socket(self) -> Self::Socket;

    /// Rebuild this input around `map`'s result for its peeked socket.
    fn map_peek_socket<Peeked, F>(self, map: F) -> Self::Mapped<Peeked>
    where
        Peeked: Send + 'static,
        F: FnOnce(Self::Socket) -> Peeked;
}

impl<S: DatagramSocket> DatagramPeekInput for S {
    type Socket = S;
    type Mapped<Peeked: Send + 'static> = Peeked;

    fn peek_socket_mut(&mut self) -> &mut Self::Socket {
        self
    }

    fn into_peek_socket(self) -> Self::Socket {
        self
    }

    fn map_peek_socket<Peeked, F>(self, map: F) -> Self::Mapped<Peeked>
    where
        Peeked: Send + 'static,
        F: FnOnce(Self::Socket) -> Peeked,
    {
        map(self)
    }
}

impl<Ingress, Egress> DatagramPeekInput for Bridge<DatagramIo<Ingress>, DatagramIo<Egress>>
where
    Ingress: DatagramSocket,
    Egress: Send + 'static,
{
    type Socket = Ingress;
    type Mapped<Peeked: Send + 'static> = Bridge<DatagramIo<Peeked>, DatagramIo<Egress>>;

    fn peek_socket_mut(&mut self) -> &mut Self::Socket {
        &mut self.ingress
    }

    fn into_peek_socket(self) -> Self::Socket {
        self.ingress.into_inner()
    }

    fn map_peek_socket<Peeked, F>(self, map: F) -> Self::Mapped<Peeked>
    where
        Peeked: Send + 'static,
        F: FnOnce(Self::Socket) -> Peeked,
    {
        Bridge {
            ingress: self.ingress.map_inner(map),
            egress: self.egress,
        }
    }
}

#[cfg(test)]
mod tests;
