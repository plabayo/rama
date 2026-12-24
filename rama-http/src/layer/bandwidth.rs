//! Pace request and response data per HTTP stream, including multiplexed requests.
//! A pending frame retains its original bytes. Headers and trailers do not spend tokens.

use crate::{
    Body, Request, Response,
    body::{Frame, SizeHint, StreamingBody},
};
use rama_core::{Layer, Service, bytes::Bytes, error::BoxError};
use rama_net::{gate::StreamGate as _, rate::Bandwidth, stream::layer::ThrottleBudget};
use std::{
    pin::Pin,
    task::{Context, Poll, ready},
};

#[derive(Clone, Debug)]
pub enum BandwidthLayer {
    Upload(Bandwidth),
    Download(Bandwidth),
}

impl<S> Layer<S> for BandwidthLayer {
    type Service = BandwidthService<S>;

    fn layer(&self, inner: S) -> Self::Service {
        BandwidthService {
            inner,
            layer: self.clone(),
        }
    }
}

#[derive(Clone, Debug)]
pub struct BandwidthService<S> {
    inner: S,
    layer: BandwidthLayer,
}

impl<S: Service<Request, Output = Response>> Service<Request> for BandwidthService<S> {
    type Output = Response;

    type Error = S::Error;

    async fn serve(&self, request: Request) -> Result<Response, S::Error> {
        match &self.layer {
            BandwidthLayer::Upload(limit) => {
                self.inner
                    .serve(request.map(|body| paced(body, limit)))
                    .await
            }
            BandwidthLayer::Download(limit) => Ok(self
                .inner
                .serve(request)
                .await?
                .map(|body| paced(body, limit))),
        }
    }
}

fn paced(inner: Body, limit: &Bandwidth) -> Body {
    if inner.is_end_stream() {
        return inner;
    }
    Body::new(PacedBody {
        inner,
        pending: Bytes::new(),
        budget: limit.budget(),
    })
}

struct PacedBody {
    inner: Body,
    pending: Bytes,
    budget: ThrottleBudget,
}

impl StreamingBody for PacedBody {
    type Data = Bytes;

    type Error = BoxError;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
        let this = self.get_mut();
        if this.pending.is_empty() {
            match ready!(Pin::new(&mut this.inner).poll_frame(cx)) {
                Some(Ok(frame)) => match frame.into_data() {
                    Ok(bytes) if !bytes.is_empty() => this.pending = bytes,
                    Ok(bytes) => return Poll::Ready(Some(Ok(Frame::data(bytes)))),
                    Err(frame) => return Poll::Ready(Some(Ok(frame))),
                },
                rest => return Poll::Ready(rest),
            }
        }
        let count = ready!(this.budget.poll_admit(cx, this.pending.len() as u64));
        let data = this.pending.split_to(count as usize);
        this.budget.settle(count);
        Poll::Ready(Some(Ok(Frame::data(data))))
    }

    fn is_end_stream(&self) -> bool {
        self.pending.is_empty() && self.inner.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        let hint = self.inner.size_hint();
        let buffered = self.pending.len() as u64;
        let mut result = SizeHint::new();
        result.set_lower(hint.lower().saturating_add(buffered));
        if let Some(upper) = hint.upper().and_then(|n| n.checked_add(buffered)) {
            result.set_upper(upper);
        }
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::body::util::BodyExt as _;
    use rama_core::futures::stream;
    use rama_net::stream::layer::ThrottleMode;
    use rama_utils::rate::{Rate, RateLimiter};
    use std::time::{Duration, Instant};

    #[tokio::test]
    async fn split_without_copy_and_preserve_remainder_and_trailers() {
        let data = Bytes::from_static(b"abcdefgh");
        let mut trailers = crate::HeaderMap::new();
        trailers.insert("x-last", crate::HeaderValue::from_static("yes"));
        let frames: [Result<Frame<Bytes>, BoxError>; 2] = [
            Ok(Frame::data(data.clone())),
            Ok(Frame::trailers(trailers.clone())),
        ];
        let inner = Body::from_frame_stream(stream::iter(frames));
        let limit = Bandwidth {
            mode: ThrottleMode::per_conn(Rate::per_sec(1024)),
            quantum: Some(3),
        };
        let mut body = paced(inner, &limit);
        let mut offset = 0;
        for len in [3, 3, 2] {
            let frame = body.frame().await.unwrap().unwrap().into_data().unwrap();
            assert_eq!(frame.as_ptr(), data[offset..].as_ptr());
            assert_eq!(frame.len(), len);
            offset += len;
        }
        assert_eq!(
            body.frame()
                .await
                .unwrap()
                .unwrap()
                .into_trailers()
                .unwrap(),
            trailers
        );
        assert!(body.frame().await.is_none());
    }

    #[tokio::test]
    async fn aggregate_credit_survives_stream_boundaries() {
        let limiter = RateLimiter::new(Rate::per_sec(50), 2);
        let budget = Bandwidth {
            mode: ThrottleMode::shared(limiter),
            quantum: Some(1),
        };
        let mut first = paced(Body::from("a"), &budget);
        let mut next = paced(Body::from("bc"), &budget);
        let start = Instant::now();
        assert_eq!(
            first.frame().await.unwrap().unwrap().into_data().unwrap(),
            "a"
        );
        assert_eq!(
            next.frame().await.unwrap().unwrap().into_data().unwrap(),
            "b"
        );
        assert_eq!(next.size_hint().exact(), Some(1));
        assert!(!next.is_end_stream());
        assert_eq!(
            next.frame().await.unwrap().unwrap().into_data().unwrap(),
            "c"
        );
        assert!(start.elapsed() >= Duration::from_millis(19));
    }

    #[tokio::test]
    async fn cancellation_releases_a_waiting_stream() {
        let budget = Bandwidth::new(ThrottleMode::shared(RateLimiter::new(Rate::per_sec(20), 1)));
        let mut body = paced(Body::from("ab"), &budget);
        assert_eq!(
            body.frame().await.unwrap().unwrap().into_data().unwrap(),
            "a"
        );
        tokio::time::timeout(Duration::from_millis(1), body.frame())
            .await
            .unwrap_err();
        drop(body);
        let mut next = paced(Body::from("z"), &budget);
        let frame = tokio::time::timeout(Duration::from_secs(2), next.frame())
            .await
            .unwrap();
        assert_eq!(frame.unwrap().unwrap().into_data().unwrap(), "z");
    }
}
