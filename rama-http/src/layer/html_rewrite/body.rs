//! Streaming response [`Body`](crate::Body)
//! that rewrites HTML on the fly.

use std::pin::Pin;
use std::task::{Context, Poll};

use pin_project_lite::pin_project;
use rama_core::bytes::{Buf, Bytes};
use rama_core::error::BoxError;
use rama_core::futures::ready;
use rama_utils::macros::generate_set_and_with;

use crate::HeaderMap;
use crate::body::{Frame, SizeHint, StreamingBody};
use crate::layer::util::stream_body::{
    FnHook, IntoHandler, OnEnd, fire_on_end, poll_passthrough_frame,
};
use crate::protocols::html::rewrite::{
    ElementContentHandler, HtmlRewriter, MemoryLimitPolicy, ScopeMode,
};
use crate::protocols::html::selector::Selector;

impl<H: ElementContentHandler> IntoHandler<H> for HtmlRewriter<H> {
    fn finish_handler(self) -> H {
        self.into_handler()
    }
}

pin_project! {
    /// A response body that feeds the inner body's bytes through an
    /// [`HtmlRewriter`], emitting rewritten chunks as they become available.
    ///
    /// Build it directly with [`new`](Self::new) (rewriting) or
    /// [`passthrough`](Self::passthrough) (forward unchanged), or let
    /// [`HtmlRewriteLayer`](super::HtmlRewriteLayer) construct one per
    /// response. Attach [`on_end`](Self::on_end) to recover the handler (and
    /// any state it accumulated) once the rewrite finishes.
    pub struct HtmlRewriteBody<B, H> {
        #[pin]
        inner: B,
        // `None` => passthrough; `Some` => actively rewriting.
        rewriter: Option<HtmlRewriter<H>>,
        // Fired once after `end()` on clean termination; `None` => no hook.
        on_end: Option<OnEnd<H>>,
        pending_trailers: Option<HeaderMap>,
        // Set once the inner body has ended and the rewriter is flushed.
        done: bool,
    }
}

impl<B, H> HtmlRewriteBody<B, H>
where
    H: ElementContentHandler,
{
    /// Wraps `inner`, rewriting elements matching `selectors` with `handler`
    /// (the `selector` index passed to the handler is the index into
    /// `selectors`).
    pub fn new(inner: B, selectors: &[Selector], handler: H) -> Self {
        Self {
            inner,
            rewriter: Some(HtmlRewriter::new(selectors, handler)),
            on_end: None,
            pending_trailers: None,
            done: false,
        }
    }
}

impl<B, H> HtmlRewriteBody<B, H>
where
    H: ElementContentHandler,
{
    generate_set_and_with! {
        /// Sets how element scopes are tracked, see [`ScopeMode`]. Applies
        /// before the first frame is read; a passthrough body ignores it.
        pub fn scope_mode(mut self, mode: ScopeMode) -> Self {
            if let Some(rewriter) = self.rewriter.as_mut() {
                rewriter.set_scope_mode(mode);
            }
            self
        }
    }

    generate_set_and_with! {
        /// Sets the budget of one HTML construct while it is buffered, see
        /// [`HtmlRewriter::with_max_buffered_bytes`]; a
        /// passthrough body ignores it.
        pub fn max_buffered_bytes(mut self, max_buffered_bytes: usize) -> Self {
            if let Some(rewriter) = self.rewriter.as_mut() {
                rewriter.set_max_buffered_bytes(max_buffered_bytes);
            }
            self
        }
    }

    generate_set_and_with! {
        /// Sets what happens to a construct over
        /// [`max_buffered_bytes`](Self::with_max_buffered_bytes), see
        /// [`MemoryLimitPolicy`]; a passthrough body ignores it.
        pub fn memory_limit_policy(mut self, policy: MemoryLimitPolicy) -> Self {
            if let Some(rewriter) = self.rewriter.as_mut() {
                rewriter.set_memory_limit_policy(policy);
            }
            self
        }
    }
}

impl<B, H> HtmlRewriteBody<B, H> {
    /// Wraps `inner` without rewriting — frames pass through unchanged (their
    /// data type normalized to [`Bytes`]).
    ///
    /// Lets a layer keep one body type for responses it must not rewrite
    /// (e.g. a non-HTML content type).
    pub fn passthrough(inner: B) -> Self {
        Self {
            inner,
            rewriter: None,
            on_end: None,
            pending_trailers: None,
            done: false,
        }
    }

    /// Installs a completion hook, handed the finalized handler by value
    /// after the rewrite ends — for reading state it accumulated.
    ///
    /// Fires once after [`HtmlRewriter::end`] on clean termination (inner EOF
    /// or trailers); not on the error path, nor in
    /// [`passthrough`](Self::passthrough) mode (no handler). A later call
    /// replaces an earlier hook.
    #[must_use]
    pub fn on_end<F>(mut self, on_end: F) -> Self
    where
        F: FnOnce(H) + Send + Sync + 'static,
    {
        self.on_end = Some(Box::new(FnHook(on_end)));
        self
    }
}

impl<B, H> StreamingBody for HtmlRewriteBody<B, H>
where
    B: StreamingBody<Error: Into<BoxError>>,
    H: ElementContentHandler,
{
    type Data = Bytes;
    type Error = BoxError;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        let mut this = self.project();

        if let Some(trailers) = this.pending_trailers.take() {
            *this.done = true;
            return Poll::Ready(Some(Ok(Frame::trailers(trailers))));
        }

        if *this.done {
            return Poll::Ready(None);
        }

        let Some(rewriter) = this.rewriter.as_mut() else {
            return poll_passthrough_frame(this.inner.as_mut(), cx, this.done);
        };

        loop {
            match ready!(this.inner.as_mut().poll_frame(cx)) {
                Some(Ok(frame)) => match frame.into_data() {
                    Ok(mut data) => {
                        // Feed the rewriter straight from the buffer's chunks:
                        // the tokenizer copies what it needs into its own
                        // buffer, so there is no intermediate `Bytes` copy.
                        while data.has_remaining() {
                            let chunk = data.chunk();
                            let len = chunk.len();
                            if let Err(err) = rewriter.write(chunk) {
                                return Poll::Ready(Some(Err(err)));
                            }
                            data.advance(len);
                        }
                        let out = rewriter.take_output();
                        if !out.is_empty() {
                            return Poll::Ready(Some(Ok(Frame::data(Bytes::from(out)))));
                        }
                        // The rewriter buffered an incomplete construct (e.g. a
                        // partial tag); keep polling for more input.
                    }
                    // A trailers frame terminates the body. Flush the
                    // rewriter first so data never appears after trailers.
                    Err(frame) => {
                        if let Ok(trailers) = frame.into_trailers() {
                            if let Err(err) = rewriter.end() {
                                return Poll::Ready(Some(Err(err)));
                            }
                            let out = rewriter.take_output();
                            fire_on_end(this.rewriter, this.on_end);
                            if out.is_empty() {
                                *this.done = true;
                                return Poll::Ready(Some(Ok(Frame::trailers(trailers))));
                            }
                            *this.pending_trailers = Some(trailers);
                            return Poll::Ready(Some(Ok(Frame::data(Bytes::from(out)))));
                        }
                    }
                },
                Some(Err(err)) => return Poll::Ready(Some(Err(err.into()))),
                None => {
                    *this.done = true;
                    if let Err(err) = rewriter.end() {
                        return Poll::Ready(Some(Err(err)));
                    }
                    let out = rewriter.take_output();
                    fire_on_end(this.rewriter, this.on_end);
                    return if out.is_empty() {
                        Poll::Ready(None)
                    } else {
                        Poll::Ready(Some(Ok(Frame::data(Bytes::from(out)))))
                    };
                }
            }
        }
    }

    fn size_hint(&self) -> SizeHint {
        if self.rewriter.is_some() {
            // Rewriting changes the body length unpredictably.
            SizeHint::default()
        } else {
            self.inner.size_hint()
        }
    }
}
