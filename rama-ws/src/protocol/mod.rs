//! Generic WebSocket message stream.

#![expect(
    clippy::unreachable,
    reason = "vendored from upstream `tungstenite-rs`: arms gated on caller-validated WebSocket protocol state that the type system can't enforce"
)]

use rama_core::error::{BoxError, BoxErrorExt as _};
use rama_core::extensions::ExtensionsRef;
use rama_core::telemetry::tracing;
use rama_core::telemetry::tracing::{debug, trace};
use rama_utils::octets::{kib, mib};
use std::{
    fmt,
    io::{self, Read, Write},
    time::Duration,
};

#[cfg(feature = "compression")]
use rama_http::headers::sec_websocket_extensions;

pub mod frame;

mod error;
mod message;

#[cfg(feature = "compression")]
mod per_message_deflate;

pub use error::ProtocolError;

#[cfg(test)]
mod tests;

use crate::protocol::{
    frame::{
        Frame, FrameCodec, FrameMasking, OutChunk, Utf8Bytes,
        coding::{CloseCode, OpCode, OpCodeControl, OpCodeData},
    },
    message::{IncompleteMessage, IncompleteMessageType},
};

#[cfg(feature = "compression")]
use self::per_message_deflate::PerMessageDeflateState;

pub use self::{frame::CloseFrame, message::Message};

/// Indicates a Client or Server role of the websocket
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    /// This socket is a server
    Server,
    /// This socket is a client
    Client,
}

/// The configuration for WebSocket connection.
///
/// # Example
/// ```
/// # use rama_ws::protocol::WebSocketConfig;
///
/// let conf = WebSocketConfig::default()
///     .with_read_buffer_size(256 * 1024)
///     .with_write_buffer_size(256 * 1024);
/// ```
#[derive(Debug, Clone, Copy)]
#[non_exhaustive]
pub struct WebSocketConfig {
    /// Initial read buffer capacity, allocated on the first read.
    ///
    /// The buffer doubles with the data that arrives, up to 128 KiB per read (or this
    /// size, if larger), so a busy connection reads in large chunks while an idle one
    /// keeps a small buffer.
    ///
    /// The default value is 4 KiB.
    pub read_buffer_size: usize,

    /// The target minimum size of the write buffer to reach before writing the data
    /// to the underlying stream.
    /// The default value is 128 KiB.
    ///
    /// If set to `0` each message will be eagerly written to the underlying stream.
    /// It is often more optimal to allow them to buffer a little, hence the default value.
    ///
    /// Note: [`flush`](WebSocket::flush) will always fully write the buffer regardless.
    pub write_buffer_size: usize,

    /// The max size of the write buffer in bytes. Setting this can provide backpressure
    /// in the case the write buffer is filling up due to write errors.
    /// The default value is unlimited.
    ///
    /// Note: The write buffer only builds up past [`write_buffer_size`](Self::write_buffer_size)
    /// when writes to the underlying stream are failing. So the **write buffer can not
    /// fill up if you are not observing write errors even if not flushing**.
    ///
    /// Note: Should always be at least [`write_buffer_size + 1 message`](Self::write_buffer_size)
    /// and probably a little more depending on error handling strategy.
    pub max_write_buffer_size: usize,

    /// The maximum size of an incoming message. `None` means no size limit. The default value is 64 MiB
    /// which should be reasonably big for all normal use-cases but small enough to prevent
    /// memory eating by a malicious user.
    pub max_message_size: Option<usize>,

    /// The maximum size of a single incoming message frame. `None` means no size limit. The limit is for
    /// frame payload NOT including the frame header. The default value is 16 MiB which should
    /// be reasonably big for all normal use-cases but small enough to prevent memory eating
    /// by a malicious user.
    pub max_frame_size: Option<usize>,

    /// When set to `true`, the server will accept and handle unmasked frames
    /// from the client. According to the RFC 6455, the server must close the
    /// connection to the client in such cases, however it seems like there are
    /// some popular libraries that are sending unmasked frames, ignoring the RFC.
    /// By default this option is set to `false`, i.e. according to RFC 6455.
    pub accept_unmasked_frames: bool,

    /// How long a client waits for the server to end its transport after the close
    /// handshake and its own transport end (RFC 6455 §7.1.1). `None` waits without limit.
    /// The default value is 2 seconds.
    pub close_drain_timeout: Option<Duration>,

    #[cfg(feature = "compression")]
    #[cfg_attr(docsrs, doc(cfg(feature = "compression")))]
    /// Per-message-deflate configuration, specify it
    /// to enable per-message (de)compression using the Deflate algorithm
    /// as specified by [`RFC7692`].
    ///
    /// [`RFC7692`]: https://datatracker.ietf.org/doc/html/rfc7692
    pub per_message_deflate: Option<PerMessageDeflateConfig>,
}

#[cfg(feature = "compression")]
#[cfg_attr(docsrs, doc(cfg(feature = "compression")))]
/// Per-message-deflate configuration as specified in [`RFC7692`]
///
/// [`RFC7692`]: https://datatracker.ietf.org/doc/html/rfc7692
#[derive(Debug, Clone, Copy)]
pub struct PerMessageDeflateConfig {
    /// Prevents Server Context Takeover
    ///
    /// This extension parameter enables a client to request that
    /// the server forgo context takeover, thereby eliminating
    /// the client's need to retain memory for the LZ77 sliding window between messages.
    ///
    /// A client's omission of this parameter indicates its capability to decompress messages
    /// even if the server utilizes context takeover.
    ///
    /// Servers should support this parameter and confirm acceptance by
    /// including it in their response;
    /// they may even include it if not explicitly requested by the client.
    pub server_no_context_takeover: bool,

    /// Manages Client Context Takeover
    ///
    /// This extension parameter allows a client to indicate to
    /// the server its intent not to use context takeover,
    /// even if the server doesn't explicitly respond with the same parameter.
    ///
    /// When a server receives this, it can either ignore it or include
    /// `client_no_context_takeover` in its response,
    /// which prevents the client from using context
    /// takeover and helps the server conserve memory.
    /// If the server's response omits this parameter,
    /// it signals its ability to decompress messages where
    /// the client does use context takeover.
    ///
    /// Clients are required to support this parameter in a server's response.
    pub client_no_context_takeover: bool,

    /// Limits Server Window Size
    ///
    /// This extension parameter allows a client to propose
    /// a maximum LZ77 sliding window size for the server
    /// to use when compressing messages, specified as a base-2 logarithm (8-15).
    ///
    /// This helps the client reduce its memory requirements.
    /// If a client omits this parameter,
    /// it signals its capacity to handle messages compressed with a window up to 32,768 bytes.
    ///
    /// A server accepts by echoing the parameter with an equal or smaller value;
    /// otherwise, it declines. Notably, a server may suggest a window size
    /// even if the client didn't initially propose one.
    pub server_max_window_bits: Option<u8>,

    /// Adjusts Client Window Size
    ///
    /// This extension parameter allows a client to propose,
    /// optionally with a value between 8 and 15 (base-2 logarithm),
    /// the maximum LZ77 sliding window size it will use for compression.
    ///
    /// This signals to the server that the client supports this parameter in responses and,
    /// if a value is provided, hints that the client won't exceed that window size
    /// for its own compression, regardless of the server's response.
    ///
    /// A server can then include client_max_window_bits in its response
    /// with an equal or smaller value, thereby limiting the client's window size
    /// and reducing its own memory overhead for decompression.
    ///
    /// If the server's response omits this parameter,
    /// it signifies its ability to decompress messages compressed with a client window
    /// up to 32,768 bytes.
    ///
    /// Servers must not include this parameter in their response
    /// if the client's initial offer didn't contain it.
    pub client_max_window_bits: Option<u8>,
}

#[cfg(feature = "compression")]
#[cfg_attr(docsrs, doc(cfg(feature = "compression")))]
impl From<&sec_websocket_extensions::PerMessageDeflateConfig> for PerMessageDeflateConfig {
    fn from(value: &sec_websocket_extensions::PerMessageDeflateConfig) -> Self {
        Self {
            server_no_context_takeover: value.server_no_context_takeover,
            client_no_context_takeover: value.client_no_context_takeover,
            server_max_window_bits: value.server_max_window_bits,
            client_max_window_bits: value.client_max_window_bits,
        }
    }
}

#[cfg(feature = "compression")]
#[cfg_attr(docsrs, doc(cfg(feature = "compression")))]
impl From<sec_websocket_extensions::PerMessageDeflateConfig> for PerMessageDeflateConfig {
    #[inline]
    fn from(value: sec_websocket_extensions::PerMessageDeflateConfig) -> Self {
        Self::from(&value)
    }
}

#[cfg(feature = "compression")]
#[cfg_attr(docsrs, doc(cfg(feature = "compression")))]
impl From<&PerMessageDeflateConfig> for sec_websocket_extensions::PerMessageDeflateConfig {
    fn from(value: &PerMessageDeflateConfig) -> Self {
        Self {
            server_no_context_takeover: value.server_no_context_takeover,
            client_no_context_takeover: value.client_no_context_takeover,
            server_max_window_bits: value.server_max_window_bits,
            client_max_window_bits: value.client_max_window_bits,
            ..Default::default()
        }
    }
}

#[cfg(feature = "compression")]
#[cfg_attr(docsrs, doc(cfg(feature = "compression")))]
impl From<PerMessageDeflateConfig> for sec_websocket_extensions::PerMessageDeflateConfig {
    #[inline]
    fn from(value: PerMessageDeflateConfig) -> Self {
        Self::from(&value)
    }
}

#[cfg(feature = "compression")]
#[cfg_attr(docsrs, doc(cfg(feature = "compression")))]
#[expect(clippy::derivable_impls)]
impl Default for PerMessageDeflateConfig {
    fn default() -> Self {
        Self {
            // By default, allow context takeover in both directions
            server_no_context_takeover: false,
            client_no_context_takeover: false,

            // No limit: means default 15-bit window (32768 bytes)
            server_max_window_bits: None,
            client_max_window_bits: None,
        }
    }
}

impl Default for WebSocketConfig {
    fn default() -> Self {
        Self {
            read_buffer_size: kib(4),
            write_buffer_size: kib(128),
            max_write_buffer_size: usize::MAX,
            max_message_size: Some(mib(64)),
            max_frame_size: Some(mib(16)),
            accept_unmasked_frames: false,
            close_drain_timeout: Some(Duration::from_secs(2)),
            #[cfg(feature = "compression")]
            per_message_deflate: None,
        }
    }
}

impl WebSocketConfig {
    rama_utils::macros::generate_set_and_with! {
        /// Set [`Self::read_buffer_size`].
        #[must_use]
        pub fn read_buffer_size(mut self, read_buffer_size: usize) -> Self {
            self.read_buffer_size = read_buffer_size;
            self
        }
    }

    rama_utils::macros::generate_set_and_with! {
        /// Set [`Self::write_buffer_size`].
        #[must_use]
        pub fn write_buffer_size(mut self, write_buffer_size: usize) -> Self {
            self.write_buffer_size = write_buffer_size;
            self
        }
    }

    rama_utils::macros::generate_set_and_with! {
        /// Set [`Self::max_write_buffer_size`].
        #[must_use]
        pub fn max_write_buffer_size(mut self, max_write_buffer_size: usize) -> Self {
            self.max_write_buffer_size = max_write_buffer_size;
            self
        }
    }

    rama_utils::macros::generate_set_and_with! {
        /// Set [`Self::max_message_size`].
        #[must_use]
        pub fn max_message_size(mut self, max_message_size: Option<usize>) -> Self {
            self.max_message_size = max_message_size;
            self
        }
    }

    rama_utils::macros::generate_set_and_with! {
        /// Set [`Self::max_frame_size`].
        #[must_use]
        pub fn max_frame_size(mut self, max_frame_size: Option<usize>) -> Self {
            self.max_frame_size = max_frame_size;
            self
        }
    }

    rama_utils::macros::generate_set_and_with! {
        /// Set [`Self::accept_unmasked_frames`].
        #[must_use]
        pub fn accept_unmasked_frames(mut self, accept_unmasked_frames: bool) -> Self {
            self.accept_unmasked_frames = accept_unmasked_frames;
            self
        }
    }

    rama_utils::macros::generate_set_and_with! {
        /// Set [`Self::close_drain_timeout`].
        #[must_use]
        pub fn close_drain_timeout(mut self, close_drain_timeout: Option<Duration>) -> Self {
            self.close_drain_timeout = close_drain_timeout;
            self
        }
    }

    #[cfg(feature = "compression")]
    rama_utils::macros::generate_set_and_with! {
        /// Set [`Self::per_message_deflate`] with the default config..
        #[must_use]
        #[cfg_attr(docsrs, doc(cfg(feature = "compression")))]
        pub fn per_message_deflate_default(mut self) -> Self {
            self.per_message_deflate = Some(Default::default());
            self
        }
    }

    #[cfg(feature = "compression")]
    rama_utils::macros::generate_set_and_with! {
        /// Set [`Self::per_message_deflate`].
        #[must_use]
        #[cfg_attr(docsrs, doc(cfg(feature = "compression")))]
        pub fn per_message_deflate(mut self, per_message_deflate: Option<PerMessageDeflateConfig>) -> Self {
            self.per_message_deflate = per_message_deflate;
            self
        }
    }

    /// Panic if values are invalid.
    pub(crate) fn assert_valid(&self) {
        assert!(
            self.max_write_buffer_size > self.write_buffer_size,
            "WebSocketConfig::max_write_buffer_size must be greater than write_buffer_size, \
            see WebSocketConfig docs`"
        );
    }
}

/// WebSocket input-output stream.
///
/// This is THE structure you want to create to be able to speak the WebSocket protocol.
/// It may be created by calling `connect`, `accept` or `client` functions.
///
/// Use [`WebSocket::read`], [`WebSocket::send`] to received and send messages.
#[derive(ExtensionsRef)]
pub struct WebSocket<Stream> {
    /// The underlying socket.
    #[extensions_ref]
    socket: Stream,
    /// The context for managing a WebSocket.
    context: WebSocketContext,
}

impl<Stream: fmt::Debug> fmt::Debug for WebSocket<Stream> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WebSocket")
            .field("socket", &self.socket)
            .field("context", &self.context)
            .finish()
    }
}

impl<Stream> WebSocket<Stream> {
    /// Convert a raw socket into a WebSocket without performing a handshake.
    ///
    /// # Panics
    /// Panics if config is invalid e.g. `max_write_buffer_size <= write_buffer_size`.
    pub fn from_raw_socket(stream: Stream, role: Role, config: Option<WebSocketConfig>) -> Self {
        Self {
            socket: stream,
            context: WebSocketContext::new(role, config),
        }
    }

    /// Convert a raw socket into a WebSocket without performing a handshake.
    ///
    /// # Panics
    /// Panics if config is invalid e.g. `max_write_buffer_size <= write_buffer_size`.
    pub fn from_partially_read(
        stream: Stream,
        part: Vec<u8>,
        role: Role,
        config: Option<WebSocketConfig>,
    ) -> Self {
        Self {
            socket: stream,
            context: WebSocketContext::from_partially_read(part, role, config),
        }
    }

    /// Returns a shared reference to the inner stream.
    pub fn get_ref(&self) -> &Stream {
        &self.socket
    }
    /// Returns a mutable reference to the inner stream.
    pub fn get_mut(&mut self) -> &mut Stream {
        &mut self.socket
    }

    /// Change the configuration.
    ///
    /// # Panics
    /// Panics if config is invalid e.g. `max_write_buffer_size <= write_buffer_size`.
    pub fn set_config(&mut self, set_func: impl FnOnce(&mut WebSocketConfig)) {
        self.context.set_config(set_func);
    }

    /// Read the configuration.
    pub fn get_config(&self) -> &WebSocketConfig {
        self.context.get_config()
    }

    /// Check if it is possible to read messages.
    ///
    /// Reading is impossible after receiving `Message::Close`. It is still possible after
    /// sending close frame since the peer still may send some data before confirming close.
    pub fn can_read(&self) -> bool {
        self.context.can_read()
    }

    /// Check if it is possible to write messages.
    ///
    /// Writing gets impossible immediately after sending or receiving `Message::Close`.
    pub fn can_write(&self) -> bool {
        self.context.can_write()
    }
}

impl<Stream: Read + Write> WebSocket<Stream> {
    /// Read a message from stream, if possible.
    ///
    /// This will also queue responses to ping and close messages. These responses
    /// will be written and flushed on the next call to [`read`](Self::read),
    /// [`write`](Self::write) or [`flush`](Self::flush).
    ///
    /// # Closing the connection
    /// When the remote endpoint decides to close the connection this will return
    /// the close message with an optional close frame.
    ///
    /// You should continue calling [`read`](Self::read), [`write`](Self::write) or
    /// [`flush`](Self::flush) to drive the reply to the close frame until [`ProtocolError::Io`] (close)
    /// is returned. Once that happens it is safe to drop the underlying connection.
    pub fn read(&mut self) -> Result<Message, ProtocolError> {
        let mut write = true;
        loop {
            let need = match self.context.read_step(write)? {
                Progress::Done(message) => return Ok(message),
                Progress::Needs(need) => need,
            };
            match self.transport(need) {
                Ok(()) => write |= need == TransportNeed::Read,
                // A reply the stream cannot take yet waits: read on, and try it again later.
                Err(ProtocolError::Io(err))
                    if need != TransportNeed::Read && err.kind() == io::ErrorKind::WouldBlock =>
                {
                    write = false;
                }
                Err(err) => return Err(err),
            }
        }
    }

    /// Writes and immediately flushes a message.
    /// Equivalent to calling [`write`](Self::write) then [`flush`](Self::flush).
    pub fn send(&mut self, message: Message) -> Result<(), ProtocolError> {
        self.write(message)?;
        self.flush()
    }

    /// Write a message to the provided stream, if possible.
    ///
    /// A subsequent call should be made to [`flush`](Self::flush) to flush writes.
    ///
    /// In the event of stream write failure the message frame will be stored
    /// in the write buffer and will try again on the next call to [`write`](Self::write)
    /// or [`flush`](Self::flush).
    ///
    /// If the write buffer would exceed the configured [`WebSocketConfig::max_write_buffer_size`]
    /// [`Err(WriteBufferFull(msg_frame))`](ProtocolError::WriteBufferFull) is returned.
    ///
    /// This call will generally not flush. However, if there are queued automatic messages
    /// they will be written and eagerly flushed.
    ///
    /// For example, upon receiving ping messages this crate queues pong replies automatically.
    /// The next call to [`read`](Self::read), [`write`](Self::write) or [`flush`](Self::flush)
    /// will write & flush the pong reply. This means you should not respond to ping frames manually.
    ///
    /// You can however send pong frames manually in order to indicate a unidirectional heartbeat
    /// as described in [RFC 6455](https://tools.ietf.org/html/rfc6455#section-5.5.3). Note that
    /// if [`read`](Self::read) returns a ping, you should [`flush`](Self::flush) before passing
    /// a custom pong to [`write`](Self::write), otherwise the automatic queued response to the
    /// ping will not be sent as it will be replaced by your custom pong message.
    ///
    /// # Errors
    /// - If the WebSocket's write buffer is full, [`ProtocolError::WriteBufferFull`] will be returned
    ///   along with the equivalent passed message frame.
    /// - If the connection is closed and should be dropped, this will return [`ProtocolError::Io`] (close).
    /// - If you try again after [`ProtocolError::Io`] (close) was returned either from here or from
    ///   [`read`](Self::read), [`ProtocolError::Io`] with reason will be returned. This indicates a program
    ///   error on your part.
    /// - [`ProtocolError::Io`] is returned if the underlying connection returns an error
    ///   (consider these fatal except for WouldBlock).
    /// - [`ProtocolError::Io`] if your message size is bigger than the configured max message size.
    pub fn write(&mut self, message: Message) -> Result<(), ProtocolError> {
        self.context.write(message)?;
        self.drive(WebSocketContext::write_step)
    }

    /// Flush writes.
    ///
    /// Ensures all messages previously passed to [`write`](Self::write) and automatic
    /// queued pong responses are written & flushed into the underlying stream.
    pub fn flush(&mut self) -> Result<(), ProtocolError> {
        self.context.require_transport_flush();
        self.drive(WebSocketContext::flush_step)
    }

    /// Close the connection.
    ///
    /// This function guarantees that the close frame will be queued.
    /// There is no need to call it again. Calling this function is
    /// the same as calling `write(Message::Close(..))`.
    ///
    /// After queuing the close frame you should continue calling [`read`](Self::read) or
    /// [`flush`](Self::flush) to drive the close handshake to completion.
    ///
    /// The websocket RFC defines that the underlying connection should be closed
    /// by the server. This crate takes care of this asymmetry for you.
    ///
    /// When the close handshake is finished (we have both sent and received
    /// a close message), [`read`](Self::read) or [`flush`](Self::flush) will return
    /// [`ProtocolError::Io`] (close) if this endpoint is the server.
    ///
    /// If this endpoint is a client, [`ProtocolError::Io`] (close) will only be
    /// returned after the server has closed the underlying connection.
    ///
    /// It is thus safe to drop the underlying connection as soon as [`ProtocolError::Io`] (close)
    /// is returned from [`read`](Self::read) or [`flush`](Self::flush).
    pub fn close(&mut self, code: Option<CloseFrame>) -> Result<(), ProtocolError> {
        self.context.close(code)?;
        self.flush()
    }

    /// Runs a write operation of the context until it is done.
    fn drive(
        &mut self,
        mut step: impl FnMut(&mut WebSocketContext) -> Result<Progress<()>, ProtocolError>,
    ) -> Result<(), ProtocolError> {
        loop {
            match step(&mut self.context)? {
                Progress::Done(()) => return Ok(()),
                Progress::Needs(need) => self.transport(need)?,
            }
        }
    }

    /// Performs one transport operation the context needs.
    fn transport(&mut self, need: TransportNeed) -> Result<(), ProtocolError> {
        let result = match need {
            TransportNeed::Read => self
                .socket
                .read(self.context.read_buf())
                .map(|size| self.context.filled(size)),
            TransportNeed::Write => match self.context.out_chunk() {
                Some(chunk) => match chunk.write_to(&mut self.socket) {
                    Ok(size) => return self.context.written(size),
                    Err(err) => Err(err),
                },
                None => Ok(()),
            },
            TransportNeed::Flush => self.socket.flush().map(|()| self.context.flushed()),
        };
        result.map_err(|err| self.context.transport_error(err))
    }
}

/// The transport operation a [`WebSocketContext`] waits on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransportNeed {
    /// Read received bytes into [`WebSocketContext::read_buf`].
    Read,
    /// Write [`WebSocketContext::out_chunk`].
    Write,
    /// Flush what was written.
    Flush,
}

/// Where an operation of a [`WebSocketContext`] stands.
#[derive(Debug)]
pub enum Progress<T> {
    /// The operation completed.
    Done(T),
    /// The operation goes on once the transport did what is needed.
    Needs(TransportNeed),
}

/// The WebSocket protocol, without IO of its own (sans-IO).
///
/// A driver feeds it the bytes it reads ([`Self::read_buf`], [`Self::filled`]) and writes
/// what it queues ([`Self::out_chunk`], [`Self::written`]), as the [`Progress`] of each
/// operation asks. [`WebSocket`] drives it over blocking IO, and the async `AsyncWebSocket`
/// over a non-blocking transport.
#[derive(Debug)]
pub struct WebSocketContext {
    #[cfg(feature = "dial9")]
    dial9: crate::dial9::Lifecycle,
    /// Server or client?
    role: Role,
    /// encoder/decoder of frame.
    frame: FrameCodec,
    /// The state of processing, either "active" or "closing".
    state: WebSocketState,
    #[cfg(feature = "compression")]
    /// The state used in function per-message compression,
    /// only set in case the extension is enabled.
    per_message_deflate_state: Option<PerMessageDeflateState>,
    /// Receive: an incomplete message being processed.
    incomplete: Option<IncompleteMessage>,
    /// Send in addition to regular messages E.g. "pong" or "close".
    additional_send: Option<Frame>,
    /// A queued pong or close reply still has to be flushed.
    flush_due: bool,
    /// The queue grew past its write length and has to be written out.
    write_due: bool,
    /// Bytes were written since the transport last flushed, or an explicit flush
    /// asked for a transport flush.
    io_flush_due: bool,
    /// The transport's receive side ended.
    transport_ended: bool,
    /// The configuration for the websocket session.
    config: WebSocketConfig,
}

impl WebSocketContext {
    /// Create a WebSocket context that manages a post-handshake stream.
    ///
    /// # Panics
    /// Panics if config is invalid e.g. `max_write_buffer_size <= write_buffer_size`.
    #[must_use]
    pub fn new(role: Role, config: Option<WebSocketConfig>) -> Self {
        let conf = config.unwrap_or_default();
        Self::_new(role, FrameCodec::new(conf.read_buffer_size), conf)
    }

    /// Create a WebSocket context that manages a post-handshake stream.
    ///
    /// # Panics
    /// Panics if config is invalid e.g. `max_write_buffer_size <= write_buffer_size`.
    #[must_use]
    pub fn from_partially_read(part: Vec<u8>, role: Role, config: Option<WebSocketConfig>) -> Self {
        let conf = config.unwrap_or_default();
        Self::_new(
            role,
            FrameCodec::from_partially_read(part, conf.read_buffer_size),
            conf,
        )
    }

    fn _new(role: Role, mut frame: FrameCodec, config: WebSocketConfig) -> Self {
        config.assert_valid();
        frame.set_max_out_buffer_len(config.max_write_buffer_size);
        frame.set_out_buffer_write_len(config.write_buffer_size);
        Self {
            #[cfg(feature = "dial9")]
            dial9: crate::dial9::Lifecycle::new(role),
            role,
            frame,
            state: WebSocketState::Active,
            #[cfg(feature = "compression")]
            per_message_deflate_state: config
                .per_message_deflate
                .map(|cfg| PerMessageDeflateState::new(role, cfg)),
            incomplete: None,
            additional_send: None,
            flush_due: false,
            write_due: false,
            io_flush_due: false,
            transport_ended: false,
            config,
        }
    }

    pub(crate) fn role(&self) -> Role {
        self.role
    }

    /// Change the configuration.
    ///
    /// # Panics
    /// Panics if config is invalid e.g. `max_write_buffer_size <= write_buffer_size`.
    pub fn set_config(&mut self, set_func: impl FnOnce(&mut WebSocketConfig)) {
        set_func(&mut self.config);
        self.config.assert_valid();
        self.frame
            .set_max_out_buffer_len(self.config.max_write_buffer_size);
        self.frame
            .set_out_buffer_write_len(self.config.write_buffer_size);
    }

    /// Read the configuration.
    pub fn get_config(&self) -> &WebSocketConfig {
        &self.config
    }

    /// Check if it is possible to read messages.
    ///
    /// Reading is impossible after receiving `Message::Close`. It is still possible after
    /// sending close frame since the peer still may send some data before confirming close.
    pub fn can_read(&self) -> bool {
        self.state.can_read()
    }

    /// Check if it is possible to write messages.
    ///
    /// Writing gets impossible immediately after sending or receiving `Message::Close`.
    pub fn can_write(&self) -> bool {
        self.state.is_active()
    }

    /// Room to read received bytes into; report how many arrived with [`Self::filled`].
    pub fn read_buf(&mut self) -> &mut [u8] {
        self.frame.read_buf()
    }

    /// Takes in `size` bytes read into [`Self::read_buf`]; `0` reports the end of the
    /// transport's receive side.
    pub fn filled(&mut self, size: usize) {
        if size == 0 {
            self.transport_ended = true;
        } else {
            self.frame.filled(size);
        }
    }

    /// The queued bytes to write next, or `None` when nothing is queued. Report what the
    /// transport took with [`Self::written`].
    pub fn out_chunk(&mut self) -> Option<OutChunk<'_>> {
        self.frame.out_chunk()
    }

    /// Drops the `size` bytes the transport took of the last [`Self::out_chunk`].
    ///
    /// `0` reports a transport that takes no more bytes.
    pub fn written(&mut self, size: usize) -> Result<(), ProtocolError> {
        self.io_flush_due = true;
        self.frame.advance_out(size)
    }

    /// Makes the next [`Self::flush_step`] flush the transport, also with nothing
    /// written since its last flush: an explicit flush reaches bytes the transport
    /// holds of its own, such as a handshake response.
    pub fn require_transport_flush(&mut self) {
        self.io_flush_due = true;
    }

    /// Reports that the transport flushed what it was given.
    pub fn flushed(&mut self) {
        self.io_flush_due = false;
    }

    /// Turns an error of the transport into the [`ProtocolError`] it ends the
    /// operation with.
    pub fn transport_error(&mut self, error: io::Error) -> ProtocolError {
        let error = ProtocolError::Io(error);
        #[cfg(feature = "dial9")]
        self.dial9
            .result(Err(&error), self.state == WebSocketState::Terminated);
        error
    }

    /// Tells if queued messages still have to be written (or flushed) by [`Self::write_step`].
    pub fn write_pending(&self) -> bool {
        self.write_due || self.flush_due
    }

    /// Reads the next message, from the bytes [`Self::filled`] in.
    ///
    /// Queued replies to pings and closes go out first, when `write` allows it: pass `false`
    /// once the transport could not take them, to read on and try them again later.
    ///
    /// When the peer closes the connection this returns the close message with its
    /// optional close frame. Keep reading (or flushing) to drive the reply to it, until
    /// [`ProtocolError::Io`] (close) is returned: it is then safe to drop the transport.
    pub fn read_step(&mut self, write: bool) -> Result<Progress<Message>, ProtocolError> {
        let result = self.read_step_inner(write);
        #[cfg(feature = "dial9")]
        match &result {
            Ok(Progress::Done(message)) => self.dial9.read(
                &Ok(message.clone()),
                self.state == WebSocketState::Terminated,
            ),
            Ok(Progress::Needs(_)) => {}
            Err(error) => self
                .dial9
                .result(Err(error), self.state == WebSocketState::Terminated),
        }
        result
    }

    fn read_step_inner(&mut self, write: bool) -> Result<Progress<Message>, ProtocolError> {
        // Do not read from already closed connections.
        self.state.check_not_terminated()?;

        loop {
            if self.additional_send.is_some() || self.flush_due {
                // Since we may get ping or close, we need to reply to the messages even during read.
                if write && let Progress::Needs(need) = self.flush_step_inner()? {
                    return Ok(Progress::Needs(need));
                }
            } else if self.role == Role::Server && !self.state.can_read() {
                self.state = WebSocketState::Terminated;
                return Err(ProtocolError::Io(io::Error::new(
                    io::ErrorKind::ConnectionAborted,
                    BoxError::from_static_str("Connection closed normally by me-the-server"),
                )));
            }

            let Some(frame) = self.read_frame()? else {
                return Ok(Progress::Needs(TransportNeed::Read));
            };
            if let Some(message) = self.read_message_frame(frame)? {
                trace!("Received message {message}");
                return Ok(Progress::Done(message));
            }
        }
    }

    /// Queues a message for the transport.
    ///
    /// Drive the write with [`Self::write_step`] once [`Self::write_pending`]: the queue is
    /// written once it grows past [`WebSocketConfig::write_buffer_size`], and queued pong
    /// and close replies are flushed right away.
    ///
    /// Upon receiving ping messages this context queues pong replies automatically. You can
    /// however send pong frames yourself, for a unidirectional heartbeat as described in
    /// [RFC 6455](https://tools.ietf.org/html/rfc6455#section-5.5.3). A pong you write
    /// replaces a queued automatic one.
    ///
    /// # Errors
    /// - [`ProtocolError::WriteBufferFull`], along with the passed message frame, if the queue
    ///   would exceed [`WebSocketConfig::max_write_buffer_size`].
    /// - [`ProtocolError::SendAfterClosing`] once a close frame was sent or received.
    /// - [`ProtocolError::Io`] once the connection ended.
    pub fn write(&mut self, message: Message) -> Result<(), ProtocolError> {
        #[cfg(feature = "dial9")]
        let size = self.dial9.message_size(&message);
        let result = self.write_inner(message);
        #[cfg(feature = "dial9")]
        self.dial9
            .written(size, &result, self.state == WebSocketState::Terminated);
        result
    }

    fn write_inner(&mut self, message: Message) -> Result<(), ProtocolError> {
        // When terminated, return AlreadyClosed.
        self.state.check_not_terminated()?;

        // Do not write after sending a close frame.
        if !self.state.is_active() {
            return Err(ProtocolError::SendAfterClosing);
        }

        let frame = match message {
            Message::Text(data) => {
                #[cfg(feature = "compression")]
                match self.per_message_deflate_state.as_mut() {
                    Some(deflate_state) => {
                        let data = match deflate_state.encoder.encode(data.as_bytes()) {
                            Ok(data) => data,
                            Err(err) => return Err(ProtocolError::DeflateError(err)),
                        };
                        let mut msg = Frame::message(data, OpCode::Data(OpCodeData::Text), true);
                        msg.header_mut().rsv1 = true;
                        msg
                    }
                    None => Frame::message(data, OpCode::Data(OpCodeData::Text), true),
                }
                #[cfg(not(feature = "compression"))]
                Frame::message(data, OpCode::Data(OpCodeData::Text), true)
            }
            Message::Binary(data) => {
                #[cfg(feature = "compression")]
                match self.per_message_deflate_state.as_mut() {
                    Some(deflate_state) => {
                        let data = match deflate_state.encoder.encode(data.as_ref()) {
                            Ok(data) => data,
                            Err(err) => return Err(ProtocolError::DeflateError(err)),
                        };
                        let mut msg = Frame::message(data, OpCode::Data(OpCodeData::Binary), true);
                        msg.header_mut().rsv1 = true;
                        msg
                    }
                    None => Frame::message(data, OpCode::Data(OpCodeData::Binary), true),
                }
                #[cfg(not(feature = "compression"))]
                Frame::message(data, OpCode::Data(OpCodeData::Binary), true)
            }
            Message::Ping(data) => Frame::ping(data),
            Message::Pong(data) => {
                self.set_additional(Frame::pong(data));
                // A pong you write is not flushed right away, unlike an automatic one.
                return self.queue_additional(false);
            }
            Message::Close(code) => return self.close(code),
            Message::Frame(f) => f,
        };

        if self.buffer_frame(frame)? {
            self.write_due = true;
        }
        self.queue_additional(true)
    }

    /// Writes the queue as far as [`Self::write`] made it due.
    pub fn write_step(&mut self) -> Result<Progress<()>, ProtocolError> {
        if self.write_due {
            if self.frame.out_pending() {
                return Ok(Progress::Needs(TransportNeed::Write));
            }
            self.write_due = false;
        }
        if self.flush_due {
            return self.flush_step();
        }
        Ok(Progress::Done(()))
    }

    /// Writes and flushes all queued messages, automatic pong and close replies included.
    pub fn flush_step(&mut self) -> Result<Progress<()>, ProtocolError> {
        let result = self.flush_step_inner();
        #[cfg(feature = "dial9")]
        match &result {
            Ok(Progress::Needs(_)) => {}
            Ok(Progress::Done(())) => self
                .dial9
                .result(Ok(()), self.state == WebSocketState::Terminated),
            Err(error) => self
                .dial9
                .result(Err(error), self.state == WebSocketState::Terminated),
        }
        result
    }

    fn flush_step_inner(&mut self) -> Result<Progress<()>, ProtocolError> {
        self.queue_additional(true)?;

        // If we're closing and there is nothing to send anymore, we should close the connection.
        if self.role == Role::Server && !self.state.can_read() {
            // The underlying TCP connection, in most normal cases, SHOULD be closed
            // first by the server, so that it holds the TIME_WAIT state and not the
            // client (as this would prevent it from re-opening the connection for 2
            // maximum segment lifetimes (2MSL), while there is no corresponding
            // server impact as a TIME_WAIT connection is immediately reopened upon
            // a new SYN with a higher seq number). (RFC 6455)
            if self.frame.out_pending() {
                return Ok(Progress::Needs(TransportNeed::Write));
            }
            // The close reply may still sit in a buffering transport.
            if self.io_flush_due {
                return Ok(Progress::Needs(TransportNeed::Flush));
            }
            self.state = WebSocketState::Terminated;
            return Err(ProtocolError::Io(io::Error::new(
                io::ErrorKind::ConnectionAborted,
                BoxError::from_static_str("Connection closed normally by me-the-server (EOF)"),
            )));
        }

        if self.frame.out_pending() {
            return Ok(Progress::Needs(TransportNeed::Write));
        }
        if self.io_flush_due {
            return Ok(Progress::Needs(TransportNeed::Flush));
        }
        self.write_due = false;
        self.flush_due = false;
        Ok(Progress::Done(()))
    }

    /// Queues `additional_send`, the pong or close reply; `flush` makes a flush of it due.
    fn queue_additional(&mut self, flush: bool) -> Result<(), ProtocolError> {
        // Upon receipt of a Ping frame, an endpoint MUST send a Pong frame in
        // response, unless it already received a Close frame. It SHOULD
        // respond with Pong frame as soon as is practical. (RFC 6455)
        if let Some(msg) = self.additional_send.take() {
            trace!("Sending pong/close");
            match self.buffer_frame(msg) {
                Err(ProtocolError::WriteBufferFull(msg)) => {
                    // if an system message would exceed the buffer put it back in
                    // `additional_send` for retry. Otherwise returning this error
                    // may not make sense to the user, e.g. calling `flush`.
                    if let Message::Frame(msg) = msg {
                        self.set_additional(msg);
                    } else {
                        unreachable!();
                    }
                }
                Err(err) => return Err(err),
                Ok(due) => {
                    self.write_due |= due;
                    self.flush_due |= flush;
                }
            }
        }
        Ok(())
    }

    /// Queues a close frame, starting the close handshake.
    ///
    /// The close frame is queued only once; drive it out with [`Self::flush_step`]. Calling
    /// this function is the same as writing `Message::Close(..)`.
    ///
    /// The websocket RFC defines that the underlying connection should be closed
    /// by the server: when both close frames crossed, [`Self::read_step`] and
    /// [`Self::flush_step`] of a server return [`ProtocolError::Io`] (close). A client sees
    /// it only once the server ended the transport.
    pub fn close(&mut self, code: Option<CloseFrame>) -> Result<(), ProtocolError> {
        if self.state == WebSocketState::Active {
            // Queued before the state moves on: a close without room is refused as it
            // came, and stays to be sent.
            let due = match self.buffer_frame(Frame::close(code.clone())) {
                Ok(due) => due,
                Err(ProtocolError::WriteBufferFull(_)) => {
                    return Err(ProtocolError::WriteBufferFull(Message::Close(code)));
                }
                Err(err) => return Err(err),
            };
            #[cfg(feature = "dial9")]
            if let Some(frame) = &code {
                self.dial9.sent_close_code = u32::from(u16::from(frame.code));
            }
            self.state = WebSocketState::ClosedByUs;
            self.write_due |= due;
        }
        self.flush_due = true;
        Ok(())
    }

    /// Decodes the next frame, `None` until its bytes arrived.
    #[inline]
    fn read_frame(&mut self) -> Result<Option<Frame>, ProtocolError> {
        let masking = match self.role {
            Role::Server if self.config.accept_unmasked_frames => FrameMasking::UnmaskIfMasked,
            Role::Server => FrameMasking::RequireMask,
            Role::Client => FrameMasking::AsIs,
        };
        if let Some(frame) = self.frame.read_frame(self.config.max_frame_size, masking)? {
            return Ok(Some(frame));
        }
        if !self.transport_ended {
            return Ok(None);
        }
        // Connection closed by peer
        trace!("no frame received");
        match std::mem::replace(&mut self.state, WebSocketState::Terminated) {
            WebSocketState::ClosedByPeer | WebSocketState::CloseAcknowledged => {
                Err(ProtocolError::Io(io::Error::new(
                    io::ErrorKind::ConnectionAborted,
                    BoxError::from_static_str("Connection closed normally by peer"),
                )))
            }
            WebSocketState::Active | WebSocketState::ClosedByUs | WebSocketState::Terminated => {
                Err(ProtocolError::ResetWithoutClosingHandshake)
            }
        }
    }

    /// Processes one received frame, returning the message it completes, if any.
    fn read_message_frame(&mut self, frame: Frame) -> Result<Option<Message>, ProtocolError> {
        if !self.state.can_read() {
            return Err(ProtocolError::ReceivedAfterClosing);
        }

        #[cfg(feature = "compression")]
        // to ensure that this is valid in later branches,
        // as this is not always true despite an extension active that supports it
        let mut rsv1_set = false;

        // MUST be 0 unless an extension is negotiated that defines meanings
        // for non-zero values.  If a nonzero value is received and none of
        // the negotiated extensions defines the meaning of such a nonzero
        // value, the receiving endpoint MUST _Fail the WebSocket
        // Connection_.
        {
            let hdr = frame.header();
            if hdr.rsv1 {
                #[cfg(feature = "compression")]
                {
                    rsv1_set = true;
                    if self.per_message_deflate_state.is_none() {
                        tracing::debug!(
                            "rsv1 bit is set but PMD state is none: no use case for it"
                        );
                        return Err(ProtocolError::NonZeroReservedBits);
                    }
                }
                #[cfg(not(feature = "compression"))]
                {
                    tracing::debug!("rsv1 bit is set but compression feature no enabled");
                    return Err(ProtocolError::NonZeroReservedBits);
                }
            }
            // No extension gives RSV2 or RSV3 a meaning, whatever RSV1 says (RFC 6455 §5.2).
            if hdr.rsv2 || hdr.rsv3 {
                tracing::debug!("rsv2 or rsv3 bit set: not expected ever");
                return Err(ProtocolError::NonZeroReservedBits);
            }
        }

        if self.role == Role::Client && frame.is_masked() {
            // A client MUST close a connection if it detects a masked frame. (RFC 6455)
            return Err(ProtocolError::MaskedFrameFromServer);
        }

        match frame.header().opcode {
            OpCode::Control(ctl) => {
                #[cfg(feature = "compression")]
                if rsv1_set {
                    tracing::debug!("rsv1 bit set in control frame: not expected");
                    return Err(ProtocolError::NonZeroReservedBits);
                }

                match ctl {
                    // All control frames MUST have a payload length of 125 bytes or less
                    // and MUST NOT be fragmented. (RFC 6455)
                    _ if !frame.header().is_final => Err(ProtocolError::FragmentedControlFrame),
                    _ if frame.payload().len() > 125 => Err(ProtocolError::ControlFrameTooBig),
                    OpCodeControl::Close => {
                        Ok(self.do_close(frame.into_close()?).map(Message::Close))
                    }
                    OpCodeControl::Reserved(i) => Err(ProtocolError::UnknownControlFrameType(i)),
                    OpCodeControl::Ping => {
                        let data = frame.into_payload();
                        // No ping processing after we sent a close frame.
                        if self.state.is_active() {
                            self.set_additional(Frame::pong(data.clone()));
                        }
                        Ok(Some(Message::Ping(data)))
                    }
                    OpCodeControl::Pong => Ok(Some(Message::Pong(frame.into_payload()))),
                }
            }

            OpCode::Data(data) => {
                let fin = frame.header().is_final;

                #[cfg(feature = "compression")]
                if matches!(data, OpCodeData::Continue) && rsv1_set {
                    tracing::debug!("rsv1 bit set in CONTINUE frame: not expected");
                    return Err(ProtocolError::NonZeroReservedBits);
                }

                // A compressed message in progress is held apart from `incomplete`, and a new
                // data frame may not start inside either (RFC 6455 §5.4).
                #[cfg(feature = "compression")]
                let compressed_in_progress = self
                    .per_message_deflate_state
                    .as_ref()
                    .is_some_and(|state| state.decompress_incomplete_msg.msg_type.is_some());
                #[cfg(feature = "compression")]
                if compressed_in_progress && !matches!(data, OpCodeData::Continue) {
                    return Err(ProtocolError::ExpectedFragment(data));
                }

                let payload = match (data, self.incomplete.as_mut()) {
                    (OpCodeData::Continue, None) => {
                        #[cfg(feature = "compression")]
                        if let Some(deflate_state) = self.per_message_deflate_state.as_mut() {
                            if fin {
                                let (compressed_data, msg_type) =
                                    deflate_state.decompress_incomplete_msg.fin_buffer(
                                        frame.into_payload(),
                                        self.config.max_message_size,
                                    )?;
                                let decoded = deflate_state
                                    .decoder
                                    .decode(compressed_data.as_ref(), self.config.max_message_size);
                                deflate_state.decompress_incomplete_msg.release();
                                return match decoded {
                                    Ok(raw_data) => match msg_type {
                                        IncompleteMessageType::Text => {
                                            Ok(Some(Message::Text(Utf8Bytes::try_from(raw_data)?)))
                                        }
                                        IncompleteMessageType::Binary => {
                                            Ok(Some(Message::Binary(raw_data.into())))
                                        }
                                    },
                                    Err(err) => Err(err),
                                };
                            }

                            if !compressed_in_progress {
                                return Err(ProtocolError::UnexpectedContinueFrame);
                            }
                            deflate_state
                                .decompress_incomplete_msg
                                .extend(frame.into_payload(), self.config.max_message_size)?;
                            Ok(None)
                        } else {
                            return Err(ProtocolError::UnexpectedContinueFrame);
                        }

                        #[cfg(not(feature = "compression"))]
                        return Err(ProtocolError::UnexpectedContinueFrame);
                    }
                    (OpCodeData::Continue, Some(incomplete)) => {
                        incomplete.extend(frame.into_payload(), self.config.max_message_size)?;
                        Ok(None)
                    }
                    (_, Some(_)) => Err(ProtocolError::ExpectedFragment(data)),
                    (OpCodeData::Text, _) => {
                        Ok(Some((frame.into_payload(), IncompleteMessageType::Text)))
                    }
                    (OpCodeData::Binary, _) => {
                        Ok(Some((frame.into_payload(), IncompleteMessageType::Binary)))
                    }
                    (OpCodeData::Reserved(i), _) => Err(ProtocolError::UnknownDataFrameType(i)),
                }?;

                match (payload, fin) {
                    (None, true) =>
                    {
                        #[expect(
                            clippy::expect_used,
                            reason = "we can only reach here if incomplete is Some"
                        )]
                        Ok(Some(
                            self.incomplete
                                .take()
                                .expect("incomplete to be there")
                                .complete()?,
                        ))
                    }
                    (None, false) => Ok(None),
                    (Some((payload, t)), true) => {
                        check_max_size(payload.len(), self.config.max_message_size)?;

                        #[cfg(feature = "compression")]
                        if rsv1_set {
                            if let Some(deflate_state) = self.per_message_deflate_state.as_mut() {
                                let compressed_data = payload;
                                let raw_data = deflate_state
                                    .decoder
                                    .decode(&compressed_data, self.config.max_message_size)?;
                                match t {
                                    IncompleteMessageType::Text => {
                                        Ok(Some(Message::Text(Utf8Bytes::try_from(raw_data)?)))
                                    }
                                    IncompleteMessageType::Binary => {
                                        Ok(Some(Message::Binary(raw_data.into())))
                                    }
                                }
                            } else {
                                tracing::debug!(
                                    "rsv1 bit set in text frame but deflate state is none"
                                );
                                Err(ProtocolError::NonZeroReservedBits)
                            }
                        } else {
                            match t {
                                IncompleteMessageType::Text => {
                                    Ok(Some(Message::Text(payload.try_into()?)))
                                }
                                IncompleteMessageType::Binary => Ok(Some(Message::Binary(payload))),
                            }
                        }

                        #[cfg(not(feature = "compression"))]
                        match t {
                            IncompleteMessageType::Text => {
                                Ok(Some(Message::Text(payload.try_into()?)))
                            }
                            IncompleteMessageType::Binary => Ok(Some(Message::Binary(payload))),
                        }
                    }
                    (Some((payload, t)), false) => {
                        #[cfg(feature = "compression")]
                        if rsv1_set {
                            if let Some(deflate_state) = self.per_message_deflate_state.as_mut() {
                                deflate_state.decompress_incomplete_msg.reset(t);
                                deflate_state
                                    .decompress_incomplete_msg
                                    .extend(payload, self.config.max_message_size)?;
                                Ok(None)
                            } else {
                                tracing::debug!(
                                    "rsv1 bit set in non-fin bin/text frame but deflate state is none"
                                );
                                Err(ProtocolError::NonZeroReservedBits)
                            }
                        } else {
                            let mut incomplete = IncompleteMessage::new(t);
                            incomplete.extend(payload, self.config.max_message_size)?;
                            self.incomplete = Some(incomplete);
                            Ok(None)
                        }
                        #[cfg(not(feature = "compression"))]
                        {
                            let mut incomplete = IncompleteMessage::new(t);
                            incomplete.extend(payload, self.config.max_message_size)?;
                            self.incomplete = Some(incomplete);
                            Ok(None)
                        }
                    }
                }
            }
        } // match opcode
    }

    /// Received a close frame. Tells if we need to return a close frame to the user.
    #[expect(clippy::option_option)]
    fn do_close(&mut self, close: Option<CloseFrame>) -> Option<Option<CloseFrame>> {
        rama_core::telemetry::tracing::trace!("Received close frame: {close:?}");
        match self.state {
            WebSocketState::Active => {
                self.state = WebSocketState::ClosedByPeer;

                let close = close.map(|frame| {
                    if !frame.code.is_allowed() {
                        CloseFrame {
                            code: CloseCode::Protocol,
                            reason: Utf8Bytes::from_static("Protocol violation"),
                        }
                    } else {
                        frame
                    }
                });

                let reply = Frame::close(close.clone());
                #[cfg(feature = "dial9")]
                if let Some(frame) = &close {
                    self.dial9.sent_close_code = u32::from(u16::from(frame.code));
                }
                debug!("Replying to close with {reply:?}");
                self.set_additional(reply);

                Some(close)
            }
            WebSocketState::ClosedByPeer | WebSocketState::CloseAcknowledged => {
                // It is already closed, just ignore.
                None
            }
            WebSocketState::ClosedByUs => {
                // We received a reply.
                self.state = WebSocketState::CloseAcknowledged;
                Some(close)
            }
            WebSocketState::Terminated => unreachable!(),
        }
    }

    /// Queue a single frame in the write-buffer; `true` once the queue is due to be written.
    #[inline]
    fn buffer_frame(&mut self, mut frame: Frame) -> Result<bool, ProtocolError> {
        match self.role {
            Role::Server => {}
            Role::Client => {
                // 5.  If the data is being sent by the client, the frame(s) MUST be
                // masked as defined in Section 5.3. (RFC 6455)
                frame.set_random_mask();
            }
        }

        trace!("Sending frame: {frame:?}");
        self.frame.buffer_frame(frame)
    }

    /// Replace `additional_send` if it is currently a `Pong` message.
    fn set_additional(&mut self, add: Frame) {
        let empty_or_pong = self
            .additional_send
            .as_ref()
            .is_none_or(|f| f.header().opcode == OpCode::Control(OpCodeControl::Pong));
        if empty_or_pong {
            self.additional_send.replace(add);
        }
    }
}

fn check_max_size(size: usize, max_size: Option<usize>) -> Result<(), ProtocolError> {
    if let Some(max_size) = max_size
        && size > max_size
    {
        return Err(ProtocolError::MessageTooLong { size, max_size });
    }
    Ok(())
}

/// The current connection state.
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
enum WebSocketState {
    /// The connection is active.
    Active,
    /// We initiated a close handshake.
    ClosedByUs,
    /// The peer initiated a close handshake.
    ClosedByPeer,
    /// The peer replied to our close handshake.
    CloseAcknowledged,
    /// The connection does not exist anymore.
    Terminated,
}

impl WebSocketState {
    /// Tell if we're allowed to process normal messages.
    fn is_active(self) -> bool {
        matches!(self, Self::Active)
    }

    /// Tell if we should process incoming data. Note that if we send a close frame
    /// but the remote hasn't confirmed, they might have sent data before they receive our
    /// close frame, so we should still pass those to client code, hence ClosedByUs is valid.
    fn can_read(self) -> bool {
        matches!(self, Self::Active | Self::ClosedByUs)
    }

    /// Check if the state is active, return error if not.
    fn check_not_terminated(self) -> Result<(), ProtocolError> {
        match self {
            Self::Terminated => Err(ProtocolError::Io(io::Error::new(
                io::ErrorKind::NotConnected,
                BoxError::from_static_str("Trying to work with closed connection"),
            ))),
            Self::Active | Self::CloseAcknowledged | Self::ClosedByPeer | Self::ClosedByUs => {
                Ok(())
            }
        }
    }
}
