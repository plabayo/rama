//! Streaming request or response [`Body`](crate::Body)
//! that rewrites JSON on the fly.

use std::collections::VecDeque;
use std::iter;
use std::pin::Pin;
use std::task::{Context, Poll};

use pin_project_lite::pin_project;
use rama_core::bytes::{Buf, Bytes};
use rama_core::error::BoxError;
use rama_core::futures::ready;
use rama_json::path::JsonPath;
use rama_json::rewrite::{JsonValueHandler, RewriteTransform};
use rama_json::tokenizer::{DEFAULT_MAX_BUFFERED_BYTES, TokenizeError};
use rama_json::transform::{JsonTransform, JsonTransformer};

use crate::HeaderMap;
use crate::body::{Frame, SizeHint, StreamingBody};
use crate::layer::util::stream_body::{
    EndHook, FnHook, IntoHandler, OnEnd, fire_on_end, poll_passthrough_frame,
};

impl<T> IntoHandler<T> for JsonTransformer<T> {
    fn finish_handler(self) -> T {
        self.into_transform()
    }
}

pin_project! {
    /// A body that feeds the inner body's frames through a
    /// [`JsonTransform`], emitting its output chunks as they become available.
    ///
    /// Data frames are fed as [`Bytes`], so input the transform forwards
    /// unchanged leaves as slices of the inner body's frames. Build it with
    /// [`new`](Self::new) (transforming) or [`passthrough`](Self::passthrough)
    /// (forward unchanged). Attach [`on_end`](Self::on_end) to recover the
    /// transform once the stream finishes.
    ///
    /// Errors of the inner body, the tokenizer and the transform surface as
    /// [`BoxError`]; a transform error keeps its own type for downcasting.
    pub struct JsonTransformBody<B, T> {
        #[pin]
        inner: B,
        // `None` => passthrough, or the stream ended and the hook took it.
        transformer: Option<JsonTransformer<T>>,
        // Fired once after `end()` on clean termination; `None` => no hook.
        on_end: Option<OnEnd<T>>,
        // Output not yet returned as frames, in order.
        queued: VecDeque<Bytes>,
        pending_trailers: Option<HeaderMap>,
        // Set once the inner body has ended and the transform is flushed.
        done: bool,
    }
}

impl<B, T> JsonTransformBody<B, T>
where
    T: JsonTransform,
{
    /// Wraps `inner`, transforming it with `transform`.
    pub fn new(inner: B, transform: T) -> Self {
        Self::with_max_buffered_bytes(inner, transform, DEFAULT_MAX_BUFFERED_BYTES)
    }

    /// Wraps `inner` with a custom tokenizer token length limit.
    pub fn with_max_buffered_bytes(inner: B, transform: T, max_buffered_bytes: usize) -> Self {
        Self {
            inner,
            transformer: Some(JsonTransformer::with_max_buffered_bytes(
                transform,
                max_buffered_bytes,
            )),
            on_end: None,
            queued: VecDeque::new(),
            pending_trailers: None,
            done: false,
        }
    }
}

impl<B, T> JsonTransformBody<B, T> {
    /// Wraps `inner` without transforming - frames pass through unchanged
    /// (their data type normalized to [`Bytes`]).
    pub fn passthrough(inner: B) -> Self {
        Self {
            inner,
            transformer: None,
            on_end: None,
            queued: VecDeque::new(),
            pending_trailers: None,
            done: false,
        }
    }

    /// Installs a completion hook, handed the transform by value after the
    /// stream ends - for reading state it accumulated.
    ///
    /// Fires once after [`JsonTransformer::end`] on clean termination (inner
    /// EOF or trailers); not on the error path, nor in
    /// [`passthrough`](Self::passthrough) mode. A later call replaces an
    /// earlier hook.
    #[must_use]
    pub fn on_end<F>(self, on_end: F) -> Self
    where
        F: FnOnce(T) + Send + Sync + 'static,
    {
        self.with_end_hook(Box::new(FnHook(on_end)))
    }

    fn with_end_hook(mut self, on_end: OnEnd<T>) -> Self {
        self.on_end = Some(on_end);
        self
    }
}

impl<B, T> StreamingBody for JsonTransformBody<B, T>
where
    B: StreamingBody<Error: Into<BoxError>>,
    T: JsonTransform<Error: Into<BoxError>>,
{
    type Data = Bytes;
    type Error = BoxError;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        let mut this = self.project();

        loop {
            if let Some(chunk) = this.queued.pop_front() {
                return Poll::Ready(Some(Ok(Frame::data(chunk))));
            }

            if let Some(trailers) = this.pending_trailers.take() {
                *this.done = true;
                return Poll::Ready(Some(Ok(Frame::trailers(trailers))));
            }

            if *this.done {
                return Poll::Ready(None);
            }

            let Some(transformer) = this.transformer.as_mut() else {
                return poll_passthrough_frame(this.inner.as_mut(), cx, this.done);
            };

            match ready!(this.inner.as_mut().poll_frame(cx)) {
                Some(Ok(frame)) => match frame.into_data() {
                    Ok(mut data) => {
                        // Zero-copy for `Bytes` data, one copy for other buffers.
                        let data = data.copy_to_bytes(data.remaining());
                        if let Err(err) = transformer.write_bytes(&data) {
                            return Poll::Ready(Some(Err(into_box_error(err))));
                        }
                        this.queued
                            .extend(iter::from_fn(|| transformer.pop_chunk()));
                    }
                    // A trailers frame terminates the body. Flush the
                    // transform first so data never appears after trailers.
                    Err(frame) => {
                        if let Ok(trailers) = frame.into_trailers() {
                            if let Err(err) = transformer.end() {
                                return Poll::Ready(Some(Err(into_box_error(err))));
                            }
                            this.queued
                                .extend(iter::from_fn(|| transformer.pop_chunk()));
                            fire_on_end(this.transformer, this.on_end);
                            *this.pending_trailers = Some(trailers);
                        }
                    }
                },
                Some(Err(err)) => return Poll::Ready(Some(Err(err.into()))),
                None => {
                    *this.done = true;
                    if let Err(err) = transformer.end() {
                        return Poll::Ready(Some(Err(into_box_error(err))));
                    }
                    this.queued
                        .extend(iter::from_fn(|| transformer.pop_chunk()));
                    fire_on_end(this.transformer, this.on_end);
                }
            }
        }
    }

    fn size_hint(&self) -> SizeHint {
        if self.transformer.is_some() {
            // Transforming changes the body length unpredictably.
            SizeHint::default()
        } else {
            self.inner.size_hint()
        }
    }
}

fn into_box_error<E: Into<BoxError>>(err: TokenizeError<E>) -> BoxError {
    match err {
        TokenizeError::Json(err) => err.into(),
        TokenizeError::Sink(err) => err.into(),
    }
}

/// Hands the handler of a finished [`RewriteTransform`] to a handler hook.
struct HandlerHook<F>(F);

impl<H, F: FnOnce(H)> EndHook<RewriteTransform<H>> for HandlerHook<F> {
    fn call(self: Box<Self>, transform: RewriteTransform<H>) {
        (self.0)(transform.into_handler());
    }
}

pin_project! {
    /// A [`JsonTransformBody`] running a [`RewriteTransform`]: feeds the
    /// inner body's bytes through the streaming JSON rewriter, emitting
    /// rewritten chunks as they become available.
    ///
    /// Build it directly with [`new`](Self::new) (rewriting) or
    /// [`passthrough`](Self::passthrough) (forward unchanged), or let
    /// [`JsonRewriteLayer`](super::JsonRewriteLayer) and
    /// [`JsonRequestRewriteLayer`](super::JsonRequestRewriteLayer) construct
    /// one per body. Attach [`on_end`](Self::on_end) to recover the handler
    /// (and any state it accumulated) once the rewrite finishes.
    pub struct JsonRewriteBody<B, H> {
        #[pin]
        inner: JsonTransformBody<B, RewriteTransform<H>>,
    }
}

impl<B, H> JsonRewriteBody<B, H>
where
    H: JsonValueHandler,
{
    /// Wraps `inner`, rewriting values matching `selectors` with `handler`.
    pub fn new(inner: B, selectors: impl IntoIterator<Item = JsonPath>, handler: H) -> Self {
        Self::with_max_buffered_bytes(inner, selectors, handler, DEFAULT_MAX_BUFFERED_BYTES)
    }

    /// Wraps `inner` with a custom tokenizer buffered-input limit.
    pub fn with_max_buffered_bytes(
        inner: B,
        selectors: impl IntoIterator<Item = JsonPath>,
        handler: H,
        max_buffered_bytes: usize,
    ) -> Self {
        Self {
            inner: JsonTransformBody::with_max_buffered_bytes(
                inner,
                RewriteTransform::new(selectors, handler),
                max_buffered_bytes,
            ),
        }
    }
}

impl<B, H> JsonRewriteBody<B, H> {
    /// Wraps `inner` without rewriting - frames pass through unchanged (their
    /// data type normalized to [`Bytes`]).
    ///
    /// Lets a layer keep one body type for responses it must not rewrite
    /// (e.g. a non-JSON content type).
    pub fn passthrough(inner: B) -> Self {
        Self {
            inner: JsonTransformBody::passthrough(inner),
        }
    }

    /// Installs a completion hook, handed the finalized handler by value
    /// after the rewrite ends - for reading state it accumulated.
    ///
    /// Fires once after the rewrite ends cleanly (inner EOF or trailers); not
    /// on the error path, nor in [`passthrough`](Self::passthrough) mode (no
    /// handler). A later call replaces an earlier hook.
    #[must_use]
    pub fn on_end<F>(self, on_end: F) -> Self
    where
        F: FnOnce(H) + Send + Sync + 'static,
    {
        Self {
            inner: self.inner.with_end_hook(Box::new(HandlerHook(on_end))),
        }
    }
}

impl<B, H> StreamingBody for JsonRewriteBody<B, H>
where
    B: StreamingBody<Error: Into<BoxError>>,
    H: JsonValueHandler,
{
    type Data = Bytes;
    type Error = BoxError;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        self.project().inner.poll_frame(cx)
    }

    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }
}
