use crate::h2::codec::UserError;

use rama_core::extensions::ExtensionsRef;
use rama_http_types::proto::h2::frame::{self, Frame, FrameSize};
use rama_http_types::proto::h2::hpack;

use rama_core::bytes::{Buf, BufMut, BytesMut};
use rama_core::stream::io::poll_write_buf;
use rama_core::telemetry::tracing;
use rama_utils::octets::kib;

use std::pin::Pin;
use std::task::{Context, Poll};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use std::io::{self, Cursor};

// A macro to get around a method needing to borrow &mut self
macro_rules! limited_write_buf {
    ($self:expr) => {{
        let limit = $self.max_frame_size() + frame::HEADER_LEN;
        $self.buf.get_mut().limit(limit)
    }};
}

#[derive(Debug, ExtensionsRef)]
pub(super) struct FramedWrite<T, B> {
    /// Upstream `AsyncWrite`
    inner: T,
    final_flush_done: bool,

    encoder: Encoder<B>,
}

#[derive(Debug)]
struct Encoder<B> {
    /// HPACK encoder
    hpack: hpack::Encoder,

    /// Write buffer
    ///
    /// TODO: Should this be a ring buffer?
    buf: Cursor<BytesMut>,

    /// Next frame to encode
    next: Option<Next<B>>,

    /// Last data frame
    last_data_frame: Option<frame::Data<B>>,

    /// Max frame size, this is specified by the peer
    max_frame_size: FrameSize,

    /// Chain payloads at or above this size.
    chain_threshold: usize,
}

#[derive(Debug)]
enum Next<B> {
    Data(frame::Data<B>),
    /// A complete DATA frame waiting for the current batch to drain.
    DeferredData(frame::Data<B>),
    Continuation(frame::Continuation),
}

/// Initialize the connection with this amount of write buffer.
///
/// The minimum MAX_FRAME_SIZE is 16 KiB, so always be able to send a HEADERS
/// frame that big.
const DEFAULT_BUFFER_CAPACITY: usize = kib(16);

/// Chain payloads at or above this size when vectored I/O is enabled. The remote
/// will never advertise a max frame size less than this (well, the spec says
/// the max frame size can't be less than 16 KiB, so not even close).
const CHAIN_THRESHOLD: usize = 256;

/// Without vectored I/O, chain payloads at or above this size. Buffer smaller
/// DATA frames together so they can share a write.
const CHAIN_THRESHOLD_WITHOUT_VECTORED_IO: usize = kib(4);

/// Keep the first write of a chained frame near 1 KiB without copying a full
/// batching threshold from a large payload. Includes the header and queued bytes.
const CHAIN_PREFIX_TARGET: usize = kib(1);

// TODO: Make generic
impl<T, B> FramedWrite<T, B>
where
    T: AsyncWrite + Unpin,
    B: Buf,
{
    pub(super) fn new(inner: T) -> Self {
        let chain_threshold = if inner.is_write_vectored() {
            CHAIN_THRESHOLD
        } else {
            CHAIN_THRESHOLD_WITHOUT_VECTORED_IO
        };
        Self {
            inner,
            final_flush_done: false,
            encoder: Encoder {
                hpack: hpack::Encoder::default(),
                buf: Cursor::new(BytesMut::with_capacity(DEFAULT_BUFFER_CAPACITY)),
                next: None,
                last_data_frame: None,
                max_frame_size: frame::DEFAULT_MAX_FRAME_SIZE,
                chain_threshold,
            },
        }
    }

    /// Returns `Ready` when `send` is able to accept a frame
    ///
    /// Calling this function may result in the current contents of the buffer
    /// to be flushed to `T`.
    pub(super) fn poll_ready(&mut self, cx: &mut Context) -> Poll<io::Result<()>> {
        if !self.encoder.has_capacity() {
            ready!(self.drain(cx, Drain::ForCapacity))?;
            debug_assert!(self.encoder.has_capacity());
        }

        Poll::Ready(Ok(()))
    }

    /// Returns whether a frame can be buffered without first flushing the
    /// underlying I/O object.
    pub(crate) fn has_capacity(&self) -> bool {
        self.encoder.has_capacity()
    }

    /// Buffer a frame.
    ///
    /// `poll_ready` must be called first to ensure that a frame may be
    /// accepted.
    pub(super) fn buffer(&mut self, item: Frame<B>) -> Result<(), UserError> {
        self.encoder.buffer(item)
    }

    /// Flush buffered data to the wire
    pub(super) fn flush(&mut self, cx: &mut Context) -> Poll<io::Result<()>> {
        self.drain(cx, Drain::All)
    }

    fn drain(&mut self, cx: &mut Context, mode: Drain) -> Poll<io::Result<()>> {
        let span = tracing::trace_span!("FramedWrite::flush");
        let _e = span.enter();

        loop {
            while !self.encoder.is_empty() {
                let n = if let Some(Next::Data(ref mut frame)) = self.encoder.next {
                    tracing::trace!(queued_data_frame = true);
                    let mut buf = (&mut self.encoder.buf).chain(frame.payload_mut());
                    ready!(poll_write_buf(Pin::new(&mut self.inner), cx, &mut buf))?
                } else {
                    tracing::trace!(queued_data_frame = false);
                    ready!(poll_write_buf(
                        Pin::new(&mut self.inner),
                        cx,
                        &mut self.encoder.buf
                    ))?
                };
                if n == 0 {
                    // No progress is possible; retrying would busy-loop.
                    tracing::trace!("write returned zero, but non-zero bytes remaining");
                    return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
                }
            }

            match self.encoder.unset_frame() {
                // Readiness can append more frames to the new batch. An
                // explicit flush must also write the frame we just encoded.
                ControlFlow::BufferedData if matches!(mode, Drain::ForCapacity) => {
                    return Poll::Ready(Ok(()));
                }
                ControlFlow::BufferedData | ControlFlow::Continue => (),
                ControlFlow::Break => break,
            }
        }

        tracing::trace!("flushing buffer");
        // Flush the upstream
        ready!(Pin::new(&mut self.inner).poll_flush(cx))?;

        Poll::Ready(Ok(()))
    }

    /// Close the codec
    pub(super) fn shutdown(&mut self, cx: &mut Context) -> Poll<io::Result<()>> {
        if !self.final_flush_done {
            ready!(self.flush(cx))?;
            self.final_flush_done = true;
        }

        #[cfg(not(any(
            target_os = "macos",
            target_os = "freebsd",
            target_os = "openbsd",
            target_os = "netbsd",
            target_os = "dragonfly"
        )))]
        return Pin::new(&mut self.inner).poll_shutdown(cx);

        // Mac OS and BSD variants can throw this error if shutdown was already called (eg by tcp reset).
        // This is not a problem on linux since this error will be ignored inside the kernel.
        // Catching this here will prevent this (harmless) error from blowing up.
        // TODO: remove this once the root causes of this issue are fixed
        // - <https://github.com/tokio-rs/tokio/issues/4665>
        // - <https://github.com/hyperium/h2/issues/843>
        #[cfg(any(
            target_os = "macos",
            target_os = "freebsd",
            target_os = "openbsd",
            target_os = "netbsd",
            target_os = "dragonfly"
        ))]
        match ready!(Pin::new(&mut self.inner).poll_shutdown(cx)) {
            Err(err) if err.kind() == std::io::ErrorKind::NotConnected => Poll::Ready(Ok(())),
            result => Poll::Ready(result),
        }
    }
}

#[derive(Clone, Copy)]
enum Drain {
    ForCapacity,
    All,
}

#[must_use]
enum ControlFlow {
    BufferedData,
    Continue,
    Break,
}

impl<B> Encoder<B>
where
    B: Buf,
{
    fn unset_frame(&mut self) -> ControlFlow {
        // Clear internal buffer
        self.buf.set_position(0);
        self.buf.get_mut().clear();

        // The data frame has been written, so unset it
        match self.next.take() {
            Some(Next::Data(frame)) => {
                self.last_data_frame = Some(frame);
                debug_assert!(self.is_empty());
                ControlFlow::Break
            }
            Some(Next::DeferredData(mut frame)) => {
                frame.encode_chunk(self.buf.get_mut());
                self.last_data_frame = Some(frame);
                ControlFlow::BufferedData
            }
            Some(Next::Continuation(frame)) => {
                // Buffer the continuation frame, then try to write again
                let mut buf = limited_write_buf!(self);
                if let Some(continuation) = frame.encode(&mut buf) {
                    self.next = Some(Next::Continuation(continuation));
                }
                ControlFlow::Continue
            }
            None => ControlFlow::Break,
        }
    }

    fn buffer(&mut self, item: Frame<B>) -> Result<(), UserError> {
        // Ensure that we have enough capacity to accept the write.
        assert!(self.has_capacity());
        let span = tracing::trace_span!("FramedWrite::buffer", frame = ?item);
        let _e = span.enter();

        tracing::trace!("send: frame = {item:?}");

        match item {
            Frame::Data(mut v) => {
                // Ensure that the payload is not greater than the max frame.
                let len = v.payload().remaining();

                if len > self.max_frame_size() {
                    return Err(UserError::PayloadTooBig);
                }

                if len >= self.chain_threshold {
                    let head = v.head();

                    // Encode the frame head to the buffer
                    head.encode(len, self.buf.get_mut());

                    let prefix = self.chain_threshold.min(CHAIN_PREFIX_TARGET);
                    if self.buf.get_ref().remaining() < prefix {
                        let extra_bytes = prefix - self.buf.remaining();
                        self.buf.get_mut().put(v.payload_mut().take(extra_bytes));
                    }

                    // Save the data frame
                    self.next = Some(Next::Data(v));
                } else if len + frame::HEADER_LEN > self.remaining_capacity() {
                    // Keep the header with its payload. The stream scheduler
                    // reclaims this frame only after it starts the next batch.
                    self.next = Some(Next::DeferredData(v));
                } else {
                    v.encode_chunk(self.buf.get_mut());

                    // The chunk has been fully encoded, so there is no need to
                    // keep it around
                    assert_eq!(v.payload().remaining(), 0, "chunk not fully encoded");

                    // Save off the last frame...
                    self.last_data_frame = Some(v);
                }
            }
            Frame::AltSvc(v) => {
                if v.payload_len() > self.max_frame_size() {
                    return Err(UserError::PayloadTooBig);
                }
                v.encode(self.buf.get_mut());
            }
            Frame::Headers(v) => {
                let mut buf = limited_write_buf!(self);
                if let Some(continuation) = v.encode(&mut self.hpack, &mut buf) {
                    self.next = Some(Next::Continuation(continuation));
                }
            }
            Frame::PushPromise(v) => {
                let mut buf = limited_write_buf!(self);
                if let Some(continuation) = v.encode(&mut self.hpack, &mut buf) {
                    self.next = Some(Next::Continuation(continuation));
                }
            }
            Frame::Settings(v) => {
                v.encode(self.buf.get_mut());
                tracing::trace!("encoded settings: rem = {}", self.buf.remaining());
            }
            Frame::GoAway(v) => {
                v.encode(self.buf.get_mut());
                tracing::trace!("encoded go_away: rem = {}", self.buf.remaining());
            }
            Frame::Ping(v) => {
                v.encode(self.buf.get_mut());
                tracing::trace!("encoded ping: rem = {}", self.buf.remaining());
            }
            Frame::WindowUpdate(v) => {
                v.encode(self.buf.get_mut());
                tracing::trace!("encoded window_update: rem = {}", self.buf.remaining());
            }

            // Only replayed early frames send PRIORITY.
            Frame::Priority(v) => {
                v.encode(self.buf.get_mut());
                tracing::trace!("encoded priority: rem = {}", self.buf.remaining());
            }
            Frame::Reset(v) => {
                v.encode(self.buf.get_mut());
                tracing::trace!("encoded reset: rem = {}", self.buf.remaining());
            }
        }

        Ok(())
    }

    fn remaining_capacity(&self) -> usize {
        let buf = self.buf.get_ref();
        buf.capacity() - buf.len()
    }

    fn has_capacity(&self) -> bool {
        // Keep the vectored writer's minimum headroom for both paths.
        // Larger inline DATA frames are checked individually in buffer().
        self.next.is_none() && self.remaining_capacity() >= CHAIN_THRESHOLD + frame::HEADER_LEN
    }

    fn is_empty(&self) -> bool {
        match self.next {
            Some(Next::Data(ref frame)) => !frame.payload().has_remaining(),
            _ => !self.buf.has_remaining(),
        }
    }
}

impl<B> Encoder<B> {
    fn max_frame_size(&self) -> usize {
        self.max_frame_size as usize
    }
}

impl<T, B> FramedWrite<T, B> {
    /// Returns the max frame size that can be sent
    pub(super) fn max_frame_size(&self) -> usize {
        self.encoder.max_frame_size()
    }

    /// Set the peer's max frame size.
    pub(super) fn set_max_frame_size(&mut self, val: usize) {
        assert!(val <= frame::MAX_MAX_FRAME_SIZE as usize);
        self.encoder.max_frame_size = val as FrameSize;
    }

    /// Set the peer's header table size.
    pub(super) fn set_header_table_size(&mut self, val: usize) {
        self.encoder.hpack.update_max_size(val);
    }

    /// Retrieve the last data frame that has been sent
    pub(super) fn take_last_data_frame(&mut self) -> Option<frame::Data<B>> {
        self.encoder.last_data_frame.take()
    }

    pub(super) fn get_mut(&mut self) -> &mut T {
        &mut self.inner
    }
}

#[warn(clippy::missing_trait_methods)]
impl<T: AsyncRead + Unpin, B> AsyncRead for FramedWrite<T, B> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

// We never project the Pin to `B`.
impl<T: Unpin, B> Unpin for FramedWrite<T, B> {}

#[cfg(feature = "unstable")]
mod unstable {
    use super::*;

    impl<T, B> FramedWrite<T, B> {
        pub(in crate::h2::codec) fn get_ref(&self) -> &T {
            &self.inner
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const FILL: &[u8] = &[1; kib(15) / 4 - frame::HEADER_LEN];
    const EXACT: &[u8] = &[2; kib(1) - frame::HEADER_LEN];
    const OVER: &[u8] = &[3; kib(1) - frame::HEADER_LEN + 1];

    // Four frames leave exactly 1 KiB in the default buffer.
    fn almost_full(io: tokio_test::io::Mock) -> FramedWrite<tokio_test::io::Mock, &'static [u8]> {
        let mut writer = FramedWrite::new(io);
        for _ in 0..4 {
            writer.buffer(data(FILL).into()).unwrap();
            assert!(writer.take_last_data_frame().is_some());
        }
        assert_eq!(writer.encoder.remaining_capacity(), kib(1));
        assert!(writer.has_capacity());
        writer
    }

    fn data(payload: &'static [u8]) -> frame::Data<&'static [u8]> {
        frame::Data::new(frame::StreamId::from(1), payload).unwrap()
    }

    fn expected_bytes(tail: &[&'static [u8]]) -> BytesMut {
        let mut bytes = BytesMut::new();
        for payload in [FILL; 4].into_iter().chain(tail.iter().copied()) {
            data(payload).encode_chunk(&mut bytes);
        }
        bytes
    }

    #[tokio::test]
    async fn data_fits_exactly_in_remaining_capacity() {
        let expected = expected_bytes(&[EXACT]);
        let mut writer = almost_full(tokio_test::io::Builder::new().write(&expected).build());
        writer.buffer(data(EXACT).into()).unwrap();
        assert_eq!(writer.encoder.remaining_capacity(), 0);
        assert!(writer.take_last_data_frame().is_some());
        assert!(!writer.has_capacity());
        std::future::poll_fn(|cx| writer.flush(cx)).await.unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn deferred_data_starts_next_batch_after_partial_write() {
        let expected = expected_bytes(&[OVER, EXACT]);
        let io = tokio_test::io::Builder::new()
            .write(&expected[..17])
            .wait(std::time::Duration::from_millis(1))
            .write(&expected[17..])
            .build();
        let mut writer = almost_full(io);
        writer.buffer(data(OVER).into()).unwrap();
        assert!(!writer.has_capacity());
        assert_eq!(writer.encoder.remaining_capacity(), kib(1));
        assert!(
            writer
                .poll_ready(&mut Context::from_waker(std::task::Waker::noop()))
                .is_pending()
        );
        assert_eq!(writer.encoder.buf.position(), 17);
        assert!(writer.take_last_data_frame().is_none());

        std::future::poll_fn(|cx| writer.poll_ready(cx))
            .await
            .unwrap();
        assert_eq!(writer.encoder.buf.remaining(), kib(1) + 1);
        assert!(writer.take_last_data_frame().is_some());
        assert!(writer.take_last_data_frame().is_none());
        writer.buffer(data(EXACT).into()).unwrap();
        assert_eq!(writer.encoder.buf.remaining(), kib(2) + 1);
        std::future::poll_fn(|cx| writer.flush(cx)).await.unwrap();
    }

    #[tokio::test]
    async fn explicit_flush_includes_deferred_data() {
        let expected = expected_bytes(&[OVER]);
        let mut writer = almost_full(tokio_test::io::Builder::new().write(&expected).build());
        writer.buffer(data(OVER).into()).unwrap();
        assert!(writer.take_last_data_frame().is_none());
        std::future::poll_fn(|cx| writer.flush(cx)).await.unwrap();
        assert!(writer.take_last_data_frame().is_some());
        assert_eq!(writer.encoder.remaining_capacity(), DEFAULT_BUFFER_CAPACITY);
    }

    #[tokio::test]
    async fn failed_drain_does_not_reclaim_deferred_data() {
        let io = tokio_test::io::Builder::new()
            .write_error(io::ErrorKind::BrokenPipe.into())
            .build();
        let mut writer = almost_full(io);
        writer.buffer(data(OVER).into()).unwrap();
        let err = std::future::poll_fn(|cx| writer.poll_ready(cx))
            .await
            .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::BrokenPipe);
        assert!(writer.take_last_data_frame().is_none());
        assert!(!writer.has_capacity());
    }

    #[tokio::test]
    async fn vectored_data_still_chains_at_256_bytes() {
        use tokio::io::AsyncReadExt;

        let (io, mut peer) = tokio::io::duplex(kib(1));
        let mut writer = FramedWrite::new(io);
        let mut expected = BytesMut::new();
        data(&[1; 255]).encode_chunk(&mut expected);
        data(&[2; 256]).encode_chunk(&mut expected);

        writer.buffer(data(&[1; 255]).into()).unwrap();
        assert!(writer.take_last_data_frame().is_some());
        writer.buffer(data(&[2; 256]).into()).unwrap();
        assert!(!writer.has_capacity());
        assert!(writer.take_last_data_frame().is_none());
        std::future::poll_fn(|cx| writer.flush(cx)).await.unwrap();
        assert!(writer.take_last_data_frame().is_some());
        let mut bytes = vec![0; expected.len()];
        peer.read_exact(&mut bytes).await.unwrap();
        assert_eq!(bytes, expected);
    }

    #[tokio::test]
    async fn non_vectored_limits_chained_prefix() {
        let id = frame::StreamId::from(1);
        let payload = &[7u8; kib(16)][..];
        let mut expected = BytesMut::new();
        frame::Data::new(id, payload)
            .unwrap()
            .encode_chunk(&mut expected);
        let io = tokio_test::io::Builder::new().write(&expected).build();
        let mut writer = FramedWrite::new(io);
        writer
            .buffer(frame::Data::new(id, payload).unwrap().into())
            .unwrap();
        assert_eq!(writer.encoder.buf.remaining(), kib(1));
        assert!(!writer.has_capacity());
        std::future::poll_fn(|cx| writer.flush(cx)).await.unwrap();
        assert!(writer.has_capacity());
    }

    #[tokio::test]
    async fn non_vectored_batches_data_below_chain_threshold() {
        let id = frame::StreamId::from(1);
        let small = &[1u8; kib(1)][..];
        let just_below = &[2u8; kib(4) - 1][..];
        let boundary = &[3u8; kib(4)][..];
        let mut expected = BytesMut::new();
        for payload in [small, small, just_below, boundary] {
            frame::Data::new(id, payload)
                .unwrap()
                .encode_chunk(&mut expected);
        }

        let io = tokio_test::io::Builder::new().write(&expected).build();
        let mut writer = FramedWrite::new(io);
        for payload in [small, small, just_below] {
            let data = frame::Data::new(id, payload).unwrap();
            writer.buffer(data.into()).unwrap();
            assert!(writer.take_last_data_frame().is_some());
            assert!(writer.has_capacity());
        }

        let queued = writer.encoder.buf.remaining();
        let data = frame::Data::new(id, boundary).unwrap();
        writer.buffer(data.into()).unwrap();
        assert_eq!(writer.encoder.buf.remaining(), queued + frame::HEADER_LEN);
        assert!(!writer.has_capacity());
        assert!(writer.take_last_data_frame().is_none());
        std::future::poll_fn(|cx| writer.flush(cx)).await.unwrap();
        assert!(writer.take_last_data_frame().is_some());
        assert!(writer.has_capacity());
    }
}
