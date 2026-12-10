use rama_core::error::{BoxError, BoxErrorExt as _};
use std::{
    io,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll, Waker, ready},
};
use tokio::{io::ReadBuf, time::Sleep};

use rama_core::io::Io;
use rama_core::{
    extensions::ExtensionsRef,
    futures::{self, SinkExt, StreamExt, task},
    telemetry::tracing::{debug, trace},
};
use rama_http::io::upgrade;

use crate::{
    Message, ProtocolError,
    protocol::{CloseFrame, Progress, Role, TransportNeed, WebSocketConfig, WebSocketContext},
};

/// A wrapper around an underlying raw stream which implements the WebSocket
/// protocol.
///
/// A `AsyncWebSocket<S>` represents a handshake that has been completed
/// successfully and both the server and the client are ready for receiving
/// and sending data. Message from a `AsyncWebSocket<S>` are accessible
/// through the respective `Stream` and `Sink`.
#[derive(Debug, ExtensionsRef)]
pub struct AsyncWebSocket<S = upgrade::Upgraded> {
    #[extensions_ref]
    socket: S,
    context: WebSocketContext,
    lifecycle: Lifecycle,
    /// Bounds [`Lifecycle::Draining`], so a server keeping its side open cannot stall a close.
    drain_deadline: Option<Pin<Box<Sleep>>>,
    /// No write is pending: the sink takes the next message right away.
    ready: bool,
    /// Wakers of the split halves left waiting on the transport. One half can drive
    /// transport operations of the other (a pong reply written while reading), and the
    /// transport keeps only the waker of the last poll per direction.
    wakers: SideWakers,
}

/// The tasks parked on the transport, per side of an [`AsyncWebSocket`].
#[derive(Debug)]
struct SideWakers {
    sides: Arc<BothSides>,
    /// Wakes both sides. Transport writes and the shutdown are polled with it: either
    /// side may drive what the other waits on.
    both: Waker,
}

/// A waker of both sides of an [`AsyncWebSocket`].
#[derive(Debug, Default)]
struct BothSides {
    stream: task::AtomicWaker,
    sink: task::AtomicWaker,
}

impl BothSides {
    fn slot(&self, side: Side) -> &task::AtomicWaker {
        match side {
            Side::Stream => &self.stream,
            Side::Sink => &self.sink,
        }
    }
}

impl task::ArcWake for BothSides {
    fn wake_by_ref(arc_self: &Arc<Self>) {
        arc_self.stream.wake();
        arc_self.sink.wake();
    }
}

/// The side of an [`AsyncWebSocket`] a poll comes from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Side {
    Stream,
    Sink,
}

impl SideWakers {
    fn new() -> Self {
        let sides = Arc::new(BothSides::default());
        let both = task::waker(sides.clone());
        Self { sides, both }
    }

    /// Keeps the waker of `side`, woken by [`Self::both`].
    fn register(&self, side: Side, cx: &Context<'_>) {
        self.sides.slot(side).register(cx.waker());
    }

    /// Wakes the other side, which may wait on what `side` just finished.
    fn wake_other(&self, side: Side) {
        self.sides.slot(side.other()).wake();
    }
}

impl Side {
    fn other(self) -> Self {
        match self {
            Self::Stream => Self::Sink,
            Self::Sink => Self::Stream,
        }
    }
}

/// Where an [`AsyncWebSocket`] is between opening and ending its transport.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Lifecycle {
    /// Messages flow in both directions.
    Open,
    /// A close is queued but not yet flushed.
    Closing,
    /// The WebSocket closed; its transport is being shut down.
    ShuttingDown,
    /// The client half-closed and is waiting for the server's transport end.
    Draining,
    /// The transport was shut down: nothing is left to read.
    Ended,
    /// A protocol error ended the stream; the transport is left as it is.
    Failed,
}

impl<S> AsyncWebSocket<S> {
    /// Convert a raw socket into a AsyncWebSocket without performing a
    /// handshake.
    pub async fn from_raw_socket(stream: S, role: Role, config: Option<WebSocketConfig>) -> Self
    where
        S: Io + Unpin + ExtensionsRef,
    {
        Self::new(stream, WebSocketContext::new(role, config))
    }

    /// Convert a raw socket into a AsyncWebSocket without performing a
    /// handshake.
    pub async fn from_partially_read(
        stream: S,
        part: Vec<u8>,
        role: Role,
        config: Option<WebSocketConfig>,
    ) -> Self
    where
        S: Io + Unpin + ExtensionsRef,
    {
        Self::new(
            stream,
            WebSocketContext::from_partially_read(part, role, config),
        )
    }

    fn new(socket: S, context: WebSocketContext) -> Self {
        Self {
            socket,
            context,
            lifecycle: Lifecycle::Open,
            drain_deadline: None,
            ready: true,
            wakers: SideWakers::new(),
        }
    }

    /// Consumes the `AsyncWebSocket` and returns the underlying stream.
    pub fn into_inner(self) -> S {
        self.socket
    }

    /// Returns a shared reference to the inner stream.
    pub fn get_ref(&self) -> &S
    where
        S: Io + Unpin,
    {
        &self.socket
    }

    /// Returns a mutable reference to the inner stream.
    pub fn get_mut(&mut self) -> &mut S
    where
        S: Io + Unpin,
    {
        &mut self.socket
    }

    /// Returns a reference to the configuration of the tungstenite stream.
    pub fn get_config(&self) -> &WebSocketConfig {
        self.context.get_config()
    }

    /// Start the close handshake by sending a Close frame.
    ///
    /// The handshake completes once the peer's Close is read: keep receiving until the
    /// stream ends. Dropping the socket before that aborts the connection.
    pub async fn close(&mut self, msg: Option<CloseFrame>) -> Result<(), ProtocolError>
    where
        S: Io + Unpin,
    {
        self.send(Message::Close(msg)).await
    }
}

impl<S: Io + Unpin> AsyncWebSocket<S> {
    #[inline]
    /// Writes and immediately flushes a message.
    pub fn send_message(
        &mut self,
        msg: Message,
    ) -> impl Future<Output = Result<(), ProtocolError>> + Send + '_ {
        self.send(msg)
    }

    pub async fn recv_message(&mut self) -> Result<Message, ProtocolError> {
        self.next().await.ok_or_else(|| {
            ProtocolError::Io(io::Error::new(
                io::ErrorKind::ConnectionAborted,
                BoxError::from_static_str(
                    "Connection closed: no messages to be received any longer",
                ),
            ))
        })?
    }

    /// Performs one transport operation the context needs, polled from `side`.
    fn poll_transport(
        &mut self,
        side: Side,
        need: TransportNeed,
        cx: &mut Context<'_>,
    ) -> Poll<Result<(), ProtocolError>> {
        let socket = Pin::new(&mut self.socket);
        // Writes wake both sides: the other side may wait on bytes this one queued.
        if need != TransportNeed::Read {
            self.wakers.register(side, cx);
        }
        let mut both_cx = Context::from_waker(&self.wakers.both);
        let polled = match need {
            TransportNeed::Read => {
                let mut buf = ReadBuf::new(self.context.read_buf());
                match socket.poll_read(cx, &mut buf) {
                    Poll::Ready(Ok(())) => {
                        let size = buf.filled().len();
                        self.context.filled(size);
                        Poll::Ready(Ok(()))
                    }
                    other => other,
                }
            }
            TransportNeed::Write => match self.context.out_chunk() {
                Some(chunk) => {
                    let written = match chunk.payload {
                        None => socket.poll_write(&mut both_cx, chunk.buffered),
                        Some(payload) if chunk.buffered.is_empty() => {
                            socket.poll_write(&mut both_cx, payload)
                        }
                        Some(payload) => socket.poll_write_vectored(
                            &mut both_cx,
                            &[io::IoSlice::new(chunk.buffered), io::IoSlice::new(payload)],
                        ),
                    };
                    match written {
                        Poll::Ready(Ok(size)) => return Poll::Ready(self.context.written(size)),
                        Poll::Ready(Err(err)) => Poll::Ready(Err(err)),
                        Poll::Pending => Poll::Pending,
                    }
                }
                None => Poll::Ready(Ok(())),
            },
            TransportNeed::Flush => match socket.poll_flush(&mut both_cx) {
                Poll::Ready(Ok(())) => {
                    self.context.flushed();
                    Poll::Ready(Ok(()))
                }
                other => other,
            },
        };
        match polled {
            Poll::Ready(result) => {
                Poll::Ready(result.map_err(|err| self.context.transport_error(err)))
            }
            Poll::Pending => {
                if need == TransportNeed::Read {
                    self.wakers.register(side, cx);
                }
                Poll::Pending
            }
        }
    }

    /// Runs a write operation of the context, polled from the sink.
    fn poll_drive(
        &mut self,
        cx: &mut Context<'_>,
        mut step: impl FnMut(&mut WebSocketContext) -> Result<Progress<()>, ProtocolError>,
    ) -> Poll<Result<(), ProtocolError>> {
        loop {
            let need = match step(&mut self.context) {
                Ok(Progress::Done(())) => return Poll::Ready(Ok(())),
                Ok(Progress::Needs(need)) => need,
                Err(err) => return Poll::Ready(Err(err)),
            };
            ready!(self.poll_transport(Side::Sink, need, cx))?;
        }
    }

    /// Reads the next message, polled from the stream.
    fn poll_read_message(&mut self, cx: &mut Context<'_>) -> Poll<Result<Message, ProtocolError>> {
        let mut write = true;
        loop {
            let need = match self.context.read_step(write) {
                Ok(Progress::Done(message)) => return Poll::Ready(Ok(message)),
                Ok(Progress::Needs(need)) => need,
                Err(err) => return Poll::Ready(Err(err)),
            };
            match self.poll_transport(Side::Stream, need, cx) {
                Poll::Ready(Ok(())) => write |= need == TransportNeed::Read,
                Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                Poll::Pending if need == TransportNeed::Read => return Poll::Pending,
                Poll::Pending => {
                    // A reply the transport cannot take yet waits: read on, and try it again
                    // once the transport wakes both sides.
                    write = false;
                }
            }
        }
    }
}

impl<T> futures::Stream for AsyncWebSocket<T>
where
    T: Io + Unpin,
{
    type Item = Result<Message, ProtocolError>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        trace!("Stream.poll_next");

        match self.lifecycle {
            // Fused: the end or the error was already returned.
            Lifecycle::Ended | Lifecycle::Failed => return Poll::Ready(None),
            Lifecycle::ShuttingDown | Lifecycle::Draining => {
                ready!(self.poll_shutdown_transport(Side::Stream, cx));
                return Poll::Ready(None);
            }
            Lifecycle::Open | Lifecycle::Closing => (),
        }

        match ready!(self.poll_read_message(cx)) {
            Ok(v) => Poll::Ready(Some(Ok(v))),
            Err(e) => {
                // A transport end is clean once the peer's Close arrived; before that it is an
                // abnormal closure (RFC 6455 §7.1.5) and reported.
                if e.is_connection_error() && !self.context.can_read() {
                    self.begin_shutdown();
                    ready!(self.poll_shutdown_transport(Side::Stream, cx));
                    Poll::Ready(None)
                } else {
                    self.lifecycle = Lifecycle::Failed;
                    Poll::Ready(Some(Err(e)))
                }
            }
        }
    }
}

impl<S: Io + Unpin> AsyncWebSocket<S> {
    /// End the transport cleanly once the WebSocket closed: a FIN on TCP and HTTP/3,
    /// END_STREAM on HTTP/2 (RFC 6455 §7.1.1, RFC 9220 §3). Clients then wait for the
    /// server's transport end: dropping an H2 stream while its receive side is
    /// open would send CANCEL, even after queuing our END_STREAM.
    ///
    /// Both split halves may poll it: the one that completes it wakes the other.
    fn poll_shutdown_transport(&mut self, side: Side, cx: &Context<'_>) -> Poll<()> {
        if !matches!(
            self.lifecycle,
            Lifecycle::ShuttingDown | Lifecycle::Draining
        ) {
            return Poll::Ready(());
        }
        self.wakers.register(side, cx);
        let mut both_cx = Context::from_waker(&self.wakers.both);
        if self.lifecycle == Lifecycle::ShuttingDown {
            let Poll::Ready(result) = Pin::new(&mut self.socket).poll_shutdown(&mut both_cx) else {
                return Poll::Pending;
            };
            match result {
                Ok(()) if self.context.role() == Role::Client => {
                    self.lifecycle = Lifecycle::Draining;
                    self.drain_deadline = self
                        .context
                        .get_config()
                        .close_drain_timeout
                        .map(|timeout| Box::pin(tokio::time::sleep(timeout)));
                }
                Ok(()) => self.lifecycle = Lifecycle::Ended,
                Err(error) => {
                    trace!("websocket transport shutdown after close: {error}");
                    self.lifecycle = Lifecycle::Ended;
                }
            }
        }
        let drain_expired = self
            .drain_deadline
            .as_mut()
            .is_some_and(|deadline| deadline.as_mut().poll(&mut both_cx).is_ready());
        if drain_expired {
            trace!("websocket server did not end its transport in time after close");
        } else if self.lifecycle == Lifecycle::Draining {
            let mut discard = [0; 1024];
            let mut buf = ReadBuf::new(&mut discard);
            match Pin::new(&mut self.socket).poll_read(&mut both_cx, &mut buf) {
                Poll::Ready(Ok(())) if buf.filled().is_empty() => {}
                Poll::Ready(Ok(())) => {
                    // Discard post-close data without monopolizing the executor.
                    cx.waker().wake_by_ref();
                    return Poll::Pending;
                }
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(error)) => trace!("websocket transport end after close: {error}"),
            }
        }
        self.lifecycle = Lifecycle::Ended;
        self.drain_deadline = None;
        // A split half parked elsewhere is ready now, even without a transport event.
        self.wakers.wake_other(side);
        Poll::Ready(())
    }

    /// Writes out the queue a sent message made due, as far as the transport takes it
    /// now; `poll_ready` writes the rest.
    #[cold]
    fn start_due_write(&mut self) -> Result<(), ProtocolError> {
        let mut cx = Context::from_waker(Waker::noop());
        match self.poll_drive(&mut cx, WebSocketContext::write_step) {
            Poll::Ready(result) => {
                self.ready = true;
                result
            }
            Poll::Pending => {
                self.ready = false;
                Ok(())
            }
        }
    }

    /// Queues `item` the write buffer had no room for, once the queue went out as far
    /// as the transport takes it now. Still without room, it is refused as before.
    #[cold]
    fn start_send_into_full_buffer(&mut self, item: Message) -> Result<(), ProtocolError> {
        let mut cx = Context::from_waker(Waker::noop());
        let result = match self.poll_drive(&mut cx, WebSocketContext::flush_step) {
            Poll::Ready(Err(e)) => Err(e),
            Poll::Ready(Ok(())) | Poll::Pending => self.context.write(item),
        };
        match result {
            Ok(()) if self.context.write_pending() => self.start_due_write(),
            Ok(()) => {
                self.ready = true;
                Ok(())
            }
            Err(e) => {
                self.ready = true;
                debug!("websocket start_send error: {e}");
                Err(e)
            }
        }
    }

    /// Queues the close once, writing out the queue first when it has no room for it.
    fn poll_queue_close(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), ProtocolError>> {
        if self.lifecycle == Lifecycle::Closing {
            return Poll::Ready(Ok(()));
        }
        let queued = match self.context.close(None) {
            // Not closing yet: a cancelled poll leaves nothing behind, a later one retries.
            Err(ProtocolError::WriteBufferFull(_)) => {
                match ready!(self.poll_drive(cx, WebSocketContext::flush_step)) {
                    Ok(()) => self.context.close(None),
                    Err(err) => Err(err),
                }
            }
            queued => queued,
        };
        if self.lifecycle == Lifecycle::Open {
            self.lifecycle = Lifecycle::Closing;
        }
        Poll::Ready(queued)
    }

    /// Start the transport shutdown, unless the socket already ended or failed.
    fn begin_shutdown(&mut self) {
        if matches!(self.lifecycle, Lifecycle::Open | Lifecycle::Closing) {
            self.lifecycle = Lifecycle::ShuttingDown;
        }
    }
}

impl<T> futures::stream::FusedStream for AsyncWebSocket<T>
where
    T: Io + Unpin,
{
    fn is_terminated(&self) -> bool {
        matches!(self.lifecycle, Lifecycle::Ended | Lifecycle::Failed)
    }
}

impl<T> futures::Sink<Message> for AsyncWebSocket<T>
where
    T: Io + Unpin,
{
    type Error = ProtocolError;

    fn poll_ready(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        if self.ready {
            return Poll::Ready(Ok(()));
        }
        // Write out what the last message made due.
        let result = ready!(self.poll_drive(cx, WebSocketContext::write_step));
        self.ready = true;
        Poll::Ready(result)
    }

    fn start_send(mut self: Pin<&mut Self>, item: Message) -> Result<(), Self::Error> {
        match self.context.write(item) {
            Ok(()) if self.context.write_pending() => self.start_due_write(),
            Ok(()) => {
                self.ready = true;
                Ok(())
            }
            Err(ProtocolError::WriteBufferFull(item)) => self.start_send_into_full_buffer(item),
            Err(e) => {
                self.ready = true;
                debug!("websocket start_send error: {e}");
                Err(e)
            }
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        if matches!(
            self.lifecycle,
            Lifecycle::ShuttingDown | Lifecycle::Draining
        ) {
            ready!(self.poll_shutdown_transport(Side::Sink, cx));
            return Poll::Ready(Ok(()));
        }
        self.context.require_transport_flush();
        let result = ready!(self.poll_drive(cx, WebSocketContext::flush_step));
        self.ready = true;
        match result {
            // The flush completed the close handshake: end the transport, so the queued close
            // reaches the peer followed by an orderly end of stream. Only the peer's Close makes
            // a lost connection an orderly end; our own Close alone does not.
            Err(err) if err.is_connection_error() && !self.context.can_read() => {
                self.begin_shutdown();
                ready!(self.poll_shutdown_transport(Side::Sink, cx));
                Poll::Ready(Ok(()))
            }
            other => Poll::Ready(other),
        }
    }

    fn poll_close(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        match self.lifecycle {
            Lifecycle::ShuttingDown | Lifecycle::Draining => {
                ready!(self.poll_shutdown_transport(Side::Sink, cx));
                return Poll::Ready(Ok(()));
            }
            Lifecycle::Ended => return Poll::Ready(Ok(())),
            Lifecycle::Open | Lifecycle::Closing | Lifecycle::Failed => (),
        }
        self.ready = true;
        self.context.require_transport_flush();
        let res = match ready!(self.poll_queue_close(cx)) {
            Ok(()) => ready!(self.poll_drive(cx, WebSocketContext::flush_step)),
            Err(err) => Err(err),
        };

        match res {
            // The peer's Close arrived and ours is flushed: end the transport as well.
            Ok(()) if !self.context.can_read() => {
                self.begin_shutdown();
                ready!(self.poll_shutdown_transport(Side::Sink, cx));
                Poll::Ready(Ok(()))
            }
            Ok(()) => Poll::Ready(Ok(())),
            Err(err) => {
                if err.is_connection_error() && !self.context.can_read() {
                    self.begin_shutdown();
                    ready!(self.poll_shutdown_transport(Side::Sink, cx));
                    Poll::Ready(Ok(()))
                } else {
                    debug!("websocket close error: {}", err);
                    Poll::Ready(Err(err))
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use crate::{
        protocol::{Message, Role, WebSocketConfig},
        runtime::AsyncWebSocket,
    };
    use parking_lot::Mutex;
    use rama_core::{
        ServiceInput,
        futures::{
            SinkExt, StreamExt as _,
            task::{ArcWake, waker},
        },
    };
    use std::{
        assert_matches,
        pin::Pin,
        sync::{
            Arc,
            atomic::{AtomicBool, Ordering},
        },
        task::{Context, Poll, Waker},
        time::Duration,
    };

    fn is_unpin<T: Unpin>() {}

    #[tokio::test]
    async fn client_close_waits_for_the_servers_transport_end() {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

        let (mut server, client) = tokio::io::duplex(1024);
        let mut client =
            AsyncWebSocket::from_raw_socket(ServiceInput::new(client), Role::Client, None).await;
        client.close(None).await.unwrap();
        let mut close = [0; 6];
        server.read_exact(&mut close).await.unwrap();
        server.write_all(&[0x88, 0]).await.unwrap();
        assert_matches!(client.next().await, Some(Ok(Message::Close(None))));

        let closing = SinkExt::close(&mut client);
        let mut closing = std::pin::pin!(closing);
        assert!(rama_core::futures::poll!(closing.as_mut()).is_pending());
        // Local shutdown must happen before waiting for the peer's end.
        assert_eq!(server.read(&mut [0]).await.unwrap(), 0);
        server.shutdown().await.unwrap();
        tokio::time::timeout(Duration::from_secs(5), closing)
            .await
            .unwrap()
            .unwrap();
    }

    #[tokio::test]
    async fn client_close_stops_waiting_for_a_server_that_keeps_its_side_open() {
        use tokio::io::AsyncWriteExt as _;

        // `None` keeps the default timeout.
        for (keep_sending, drain_timeout) in [
            (false, None),
            (false, Some(Duration::from_millis(300))),
            (true, Some(Duration::from_millis(300))),
        ] {
            let (mut server, client) = tokio::io::duplex(1024);
            let config = drain_timeout
                .map(|timeout| WebSocketConfig::default().with_close_drain_timeout(timeout));
            let mut client =
                AsyncWebSocket::from_raw_socket(ServiceInput::new(client), Role::Client, config)
                    .await;
            server.write_all(&[0x88, 0]).await.unwrap();
            assert_matches!(client.next().await, Some(Ok(Message::Close(None))));
            let server = tokio::spawn(async move {
                while keep_sending && server.write_all(&[0; 512]).await.is_ok() {}
                std::future::pending::<()>().await;
            });

            let mut closing = std::pin::pin!(SinkExt::close(&mut client));
            // Polling keeps this independent of how late a loaded runner fires timers.
            for _ in 0..8 {
                assert!(
                    rama_core::futures::poll!(closing.as_mut()).is_pending(),
                    "the server gets a chance to end its side first"
                );
                tokio::task::yield_now().await;
            }
            tokio::time::timeout(Duration::from_secs(10), closing)
                .await
                .expect("client close must not wait forever for the server's end")
                .unwrap();
            assert_matches!(client.next().await, None);
            server.abort();
        }
    }

    /// A completed close handshake ends the transport cleanly, even while the socket
    /// itself is kept around: the peer observes an orderly end of stream.
    #[tokio::test]
    async fn close_handshake_shuts_down_the_transport() {
        let (server_io, client_io) = tokio::io::duplex(1024);
        let mut server =
            AsyncWebSocket::from_raw_socket(ServiceInput::new(server_io), Role::Server, None).await;
        let mut client =
            AsyncWebSocket::from_raw_socket(ServiceInput::new(client_io), Role::Client, None).await;
        client.send(Message::Close(None)).await.unwrap();
        assert_matches!(server.next().await, Some(Ok(Message::Close(_))));
        assert!(server.next().await.is_none());
        let end = tokio::time::timeout(Duration::from_secs(5), async {
            while let Some(message) = client.next().await {
                assert_matches!(message, Ok(Message::Close(_)), "{message:?}");
            }
        })
        .await;
        assert!(
            end.is_ok(),
            "the client never saw the server end the transport"
        );
        drop(server);
    }

    /// A peer transport replaying `reads`, then failing every read and write with `fail`.
    struct Scripted {
        reads: std::collections::VecDeque<Vec<u8>>,
        fail: std::io::ErrorKind,
        written: Vec<u8>,
    }

    impl tokio::io::AsyncRead for Scripted {
        fn poll_read(
            mut self: std::pin::Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
            buf: &mut tokio::io::ReadBuf<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::task::Poll::Ready(match self.reads.pop_front() {
                Some(bytes) => {
                    buf.put_slice(&bytes);
                    Ok(())
                }
                None => Err(self.fail.into()),
            })
        }
    }

    impl tokio::io::AsyncWrite for Scripted {
        fn poll_write(
            mut self: std::pin::Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
            buf: &[u8],
        ) -> std::task::Poll<std::io::Result<usize>> {
            // The peer's Close is read first; it resets before taking our reply.
            if self.reads.is_empty() && !self.written.is_empty() {
                return std::task::Poll::Ready(Err(self.fail.into()));
            }
            self.written.extend_from_slice(buf);
            std::task::Poll::Ready(Ok(buf.len()))
        }
        fn poll_flush(
            self: std::pin::Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::task::Poll::Ready(Ok(()))
        }
        fn poll_shutdown(
            self: std::pin::Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::task::Poll::Ready(Ok(()))
        }
    }

    // A client's empty Close frame, masked with a zero key.
    const PEER_CLOSE: [u8; 6] = [0x88, 0x80, 0, 0, 0, 0];

    async fn server_over(reads: Vec<Vec<u8>>) -> AsyncWebSocket<ServiceInput<Scripted>> {
        let io = Scripted {
            reads: reads.into(),
            fail: std::io::ErrorKind::ConnectionReset,
            written: Vec::new(),
        };
        AsyncWebSocket::from_raw_socket(ServiceInput::new(io), Role::Server, None).await
    }

    /// RFC 6455 §7.1.4: once both Close frames crossed, a transport reset is a clean close.
    #[tokio::test]
    async fn a_reset_after_the_closing_handshake_is_a_clean_end() {
        let mut server = server_over(vec![PEER_CLOSE.to_vec()]).await;
        server.close(None).await.unwrap();
        assert_matches!(server.next().await, Some(Ok(Message::Close(_))));
        assert!(server.next().await.is_none());
    }

    /// The peer's Close states how the session ended, even when it resets before our reply.
    #[tokio::test]
    async fn a_reset_after_the_peers_close_is_a_clean_end() {
        let mut server = server_over(vec![PEER_CLOSE.to_vec()]).await;
        assert_matches!(server.next().await, Some(Ok(Message::Close(_))));
        let after = server.next().await;
        assert!(
            after.is_none(),
            "no more messages after the peer's Close: {after:?}"
        );
    }

    /// RFC 6455 §7.1.5: a reset before any Close is abnormal (1006), and reported.
    #[tokio::test]
    async fn a_reset_before_any_close_fails_the_stream() {
        let mut server = server_over(Vec::new()).await;
        let error = server.next().await.unwrap().unwrap_err();
        assert_matches!(&error, crate::protocol::ProtocolError::Io(error)
                if error.kind() == std::io::ErrorKind::ConnectionReset, "{error:?}");
        assert!(server.next().await.is_none());
    }

    /// A transport that takes every write, fails each flush after the first `flushes` with a
    /// reset, and has nothing to read.
    struct ResetOnFlush {
        flushes: usize,
    }

    impl tokio::io::AsyncRead for ResetOnFlush {
        fn poll_read(
            self: std::pin::Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
            _: &mut tokio::io::ReadBuf<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::task::Poll::Pending
        }
    }

    impl tokio::io::AsyncWrite for ResetOnFlush {
        fn poll_write(
            self: std::pin::Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
            buf: &[u8],
        ) -> std::task::Poll<std::io::Result<usize>> {
            std::task::Poll::Ready(Ok(buf.len()))
        }
        fn poll_flush(
            mut self: std::pin::Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::task::Poll::Ready(match self.flushes.checked_sub(1) {
                Some(left) => {
                    self.flushes = left;
                    Ok(())
                }
                None => Err(std::io::ErrorKind::ConnectionReset.into()),
            })
        }
        fn poll_shutdown(
            self: std::pin::Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::task::Poll::Ready(Ok(()))
        }
    }

    /// RFC 6455 §7.1.5: our own Close does not make a later reset an orderly end; only the
    /// peer's Close does. Sending Close and closing the sink both report the reset.
    #[tokio::test]
    async fn a_reset_after_only_our_close_fails() {
        for role in [Role::Client, Role::Server] {
            // Sending Close flushes it, which meets the reset.
            let mut socket = AsyncWebSocket::from_raw_socket(
                ServiceInput::new(ResetOnFlush { flushes: 0 }),
                role,
                None,
            )
            .await;
            let result = socket.send(Message::Close(None)).await;
            assert!(result.is_err(), "{role:?} send Close: {result:?}");

            let mut socket = AsyncWebSocket::from_raw_socket(
                ServiceInput::new(ResetOnFlush { flushes: 0 }),
                role,
                None,
            )
            .await;
            let result = SinkExt::close(&mut socket).await;
            assert!(result.is_err(), "{role:?} close: {result:?}");
        }
    }

    /// A transport whose writes wait until the test opens them, and whose reads
    /// wait once the scripted bytes ran out.
    #[derive(Default)]
    struct Gated {
        reads: std::collections::VecDeque<Vec<u8>>,
        gate: Arc<Mutex<Gate>>,
    }

    #[derive(Default)]
    struct Gate {
        writable: bool,
        write_waker: Option<Waker>,
        flushes: usize,
        written: Vec<u8>,
    }

    impl tokio::io::AsyncRead for Gated {
        fn poll_read(
            mut self: Pin<&mut Self>,
            _: &mut Context<'_>,
            buf: &mut tokio::io::ReadBuf<'_>,
        ) -> Poll<std::io::Result<()>> {
            match self.reads.pop_front() {
                Some(bytes) => {
                    buf.put_slice(&bytes);
                    Poll::Ready(Ok(()))
                }
                None => Poll::Pending,
            }
        }
    }

    impl tokio::io::AsyncWrite for Gated {
        fn poll_write(
            self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<std::io::Result<usize>> {
            let mut gate = self.gate.lock();
            if gate.writable {
                gate.written.extend_from_slice(buf);
                Poll::Ready(Ok(buf.len()))
            } else {
                gate.write_waker = Some(cx.waker().clone());
                Poll::Pending
            }
        }
        fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            self.gate.lock().flushes += 1;
            Poll::Ready(Ok(()))
        }
        fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    struct Flag(AtomicBool);

    impl ArcWake for Flag {
        fn wake_by_ref(arc_self: &Arc<Self>) {
            arc_self.0.store(true, Ordering::Release);
        }
    }

    fn flag_waker() -> (Arc<Flag>, Waker) {
        let flag = Arc::new(Flag(AtomicBool::new(false)));
        (flag.clone(), waker(flag))
    }

    /// The sink taking the transport's write wakeup, then giving up its flush, still
    /// leaves the stream woken for the pong it waits to write.
    #[tokio::test]
    async fn writable_transport_wakes_a_stream_with_a_pending_reply() {
        let gate = Arc::new(Mutex::new(Gate::default()));
        let io = Gated {
            // An unmasked server Ping.
            reads: [vec![0x89, 0x00]].into(),
            gate: gate.clone(),
        };
        let mut socket =
            AsyncWebSocket::from_raw_socket(ServiceInput::new(io), Role::Client, None).await;

        let (stream_woken, stream_waker) = flag_waker();
        let mut stream_cx = Context::from_waker(&stream_waker);
        let ping = socket.poll_next_unpin(&mut stream_cx);
        assert_matches!(ping, Poll::Ready(Some(Ok(Message::Ping(_)))));
        // The pong waits for the transport; reading on waits as well.
        let poll = socket.poll_next_unpin(&mut stream_cx);
        assert!(poll.is_pending(), "{poll:?}");
        let (_, sink_waker) = flag_waker();
        let flush = socket.poll_flush_unpin(&mut Context::from_waker(&sink_waker));
        assert!(flush.is_pending(), "{flush:?}");

        let write_waker = {
            let mut gate = gate.lock();
            gate.writable = true;
            gate.write_waker.take().unwrap()
        };
        write_waker.wake();
        assert!(stream_woken.0.load(Ordering::Acquire));
    }

    #[tokio::test]
    async fn every_flush_flushes_the_transport() {
        let gate = Arc::new(Mutex::new(Gate {
            writable: true,
            ..Gate::default()
        }));
        let io = Gated {
            gate: gate.clone(),
            ..Gated::default()
        };
        let mut socket =
            AsyncWebSocket::from_raw_socket(ServiceInput::new(io), Role::Server, None).await;
        socket.flush().await.unwrap();
        socket.flush().await.unwrap();
        assert_eq!(gate.lock().flushes, 2);
    }

    /// A server socket over a transport that takes nothing until the gate opens.
    async fn blocked_socket(
        write: usize,
        max_write: usize,
    ) -> (AsyncWebSocket<ServiceInput<Gated>>, Arc<Mutex<Gate>>) {
        let gate = Arc::new(Mutex::new(Gate::default()));
        let io = Gated {
            gate: gate.clone(),
            ..Gated::default()
        };
        let config = WebSocketConfig::default()
            .with_write_buffer_size(write)
            .with_max_write_buffer_size(max_write);
        let socket =
            AsyncWebSocket::from_raw_socket(ServiceInput::new(io), Role::Server, Some(config))
                .await;
        (socket, gate)
    }

    fn open(gate: &Mutex<Gate>) {
        let waker = {
            let mut gate = gate.lock();
            gate.writable = true;
            gate.write_waker.take()
        };
        if let Some(waker) = waker {
            waker.wake();
        }
    }

    #[tokio::test]
    async fn a_close_without_room_waits_for_the_transport() {
        let (mut socket, gate) = blocked_socket(6, 7).await;
        socket.feed(Message::text("one!")).await.unwrap();
        let (_, waker) = flag_waker();
        let poll = socket.poll_close_unpin(&mut Context::from_waker(&waker));
        assert_matches!(poll, Poll::Pending);
        open(&gate);
        SinkExt::close(&mut socket).await.unwrap();
        assert_eq!(gate.lock().written, b"\x81\x04one!\x88\x00");
    }

    #[test]
    fn web_socket_stream_has_traits() {
        is_unpin::<AsyncWebSocket<tokio::net::TcpStream>>();
    }
}
