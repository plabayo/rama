//! Apply a request-body limit at the HTTP application layer.
//!
//! This is distinct from [`crate::BodyLimitLayer`], which attaches a
//! connection-wide request/response policy to a transport before HTTP is
//! decoded. Rama's H1/H2 adapter enforces that transport policy. This layer is
//! useful for a stricter per-route or per-service request limit.
//!
//! When both layers are present, the smaller request limit wins. This layer
//! detects an equal or stricter inherited transport limit and avoids wrapping
//! the request body a second time.
//!
//! # Example
//!
//! ```
//! use rama_http::{Body, Request, Response};
//! use std::convert::Infallible;
//! use rama_core::service::service_fn;
//! use rama_core::{Layer, Service};
//! use rama_http::layer::body_limit::BodyLimitLayer;
//!
//! async fn handle<B>(_: Request<B>) -> Result<Response, Infallible> {
//!     // ...
//!     # Ok(Response::new(Body::default()))
//! }
//!
//! # #[tokio::main]
//! # async fn main() -> Result<(), Box<dyn std::error::Error>> {
//! let mut svc = (
//!      // Limit the request body to 2MB
//!     BodyLimitLayer::new(2*1024*1024),
//! ).into_layer(service_fn(handle));
//!
//! // Call the service
//! let request = Request::new(Body::default());
//!
//! svc.serve(request).await?;
//! # Ok(())
//! # }
//! ```

use crate::{Body, BodyLimit, Request, StreamingBody, body::util::Limited};
use rama_core::{
    Layer, Service,
    bytes::Bytes,
    error::BoxError,
    extensions::{Extension, Extensions, ExtensionsRef, Ingress},
};
use rama_utils::macros::define_inner_service_accessors;
use std::fmt;

/// Strictest request body limit applied by an outer [`BodyLimitService`],
/// for inner layers that transform the body.
#[derive(Debug, Clone, Copy, Extension)]
pub(crate) struct AppliedRequestBodyLimit(pub(crate) usize);

/// Apply a limit to the request body's size.
///
/// See the [module docs](crate::layer::body_limit) for an example.
#[derive(Debug, Clone)]
pub struct BodyLimitLayer {
    size: usize,
}

impl BodyLimitLayer {
    /// Create a new [`BodyLimitLayer`].
    #[must_use]
    pub const fn new(size: usize) -> Self {
        Self { size }
    }

    /// Return 413 before dispatch when the body already has a known lower
    /// bound above the configured limit. Unknown lengths are still limited
    /// as the inner service consumes them. A zero limit disables both checks.
    #[must_use]
    pub const fn reject_oversized(self) -> RejectOversizedLayer {
        RejectOversizedLayer(self)
    }
}

/// Request limit with early rejection of known oversized bodies.
#[derive(Clone, Debug)]
pub struct RejectOversizedLayer(BodyLimitLayer);

impl<S> Layer<S> for RejectOversizedLayer {
    type Service = RejectOversized<S>;

    fn layer(&self, inner: S) -> Self::Service {
        RejectOversized(self.0.layer(inner))
    }
}

/// A service created by [BodyLimitLayer::reject_oversized].
#[derive(Clone, Debug)]
pub struct RejectOversized<S>(BodyLimitService<S>);

impl<S> Service<Request> for RejectOversized<S>
where
    S: Service<Request, Output = crate::Response>,
{
    type Output = crate::Response;

    type Error = S::Error;

    async fn serve(&self, req: Request) -> Result<Self::Output, Self::Error> {
        use crate::service::web::response::IntoResponse as _;

        if self.0.size != 0 && req.body().size_hint().lower() > self.0.size as u64 {
            return Ok(crate::StatusCode::PAYLOAD_TOO_LARGE.into_response());
        }
        self.0.serve(req).await
    }
}

impl<S> Layer<S> for BodyLimitLayer {
    type Service = BodyLimitService<S>;

    fn layer(&self, inner: S) -> Self::Service {
        BodyLimitService::new(inner, self.size)
    }
}

/// Apply a transformation to the request body.
///
/// See the [module docs](crate::layer::body_limit) for an example.
#[derive(Clone, ExtensionsRef)]
pub struct BodyLimitService<S> {
    inner: S,
    size: usize,
}

impl<S> BodyLimitService<S> {
    /// Create a new [`BodyLimitService`].
    pub const fn new(service: S, size: usize) -> Self {
        Self {
            inner: service,
            size,
        }
    }

    define_inner_service_accessors!();
}

impl<S, ReqBody> Service<Request<ReqBody>> for BodyLimitService<S>
where
    S: Service<Request<Body>>,
    ReqBody: StreamingBody<Data = Bytes, Error: Into<BoxError>> + Send + Sync + 'static,
{
    type Output = S::Output;
    type Error = S::Error;

    async fn serve(&self, req: Request<ReqBody>) -> Result<Self::Output, Self::Error> {
        let inherited_limit = inherited_request_limit(req.extensions());
        let additional_limit = additional_request_limit(self.size, inherited_limit);
        // Only a stricter limit replaces the marker, so nested layers keep the smallest one.
        if let Some(limit) = additional_limit {
            req.extensions().insert(AppliedRequestBodyLimit(limit));
        }
        let req = req.map(|body| match additional_limit {
            Some(limit) => Body::new(Limited::new(body, limit)),
            None => Body::new(body),
        });
        self.inner.serve(req).await
    }
}

/// Strictest request limit already enforced by the transport or an outer body limit layer.
fn inherited_request_limit(extensions: &Extensions) -> Option<usize> {
    let transport = extensions
        .get_ref::<Ingress<Extensions>>()
        .and_then(|ingress| ingress.get_ref::<BodyLimit>())
        .and_then(BodyLimit::request);
    let application = extensions
        .get_ref::<AppliedRequestBodyLimit>()
        .map(|limit| limit.0);
    [transport, application].into_iter().flatten().min()
}

fn additional_request_limit(configured: usize, inherited: Option<usize>) -> Option<usize> {
    if configured == 0 || inherited.is_some_and(|inherited| inherited <= configured) {
        None
    } else {
        Some(configured)
    }
}

impl<S> fmt::Debug for BodyLimitService<S>
where
    S: fmt::Debug,
{
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BodyLimitService")
            .field("inner", &self.inner)
            .field("size", &self.size)
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::{AppliedRequestBodyLimit, additional_request_limit, inherited_request_limit};
    use crate::BodyLimit;
    use rama_core::extensions::{Extensions, Ingress};

    #[test]
    fn inherited_and_application_limits_compose_to_the_stricter_value() {
        assert_eq!(additional_request_limit(0, None), None);
        assert_eq!(additional_request_limit(8, None), Some(8));
        assert_eq!(additional_request_limit(8, Some(5)), None);
        assert_eq!(additional_request_limit(8, Some(8)), None);
        assert_eq!(additional_request_limit(5, Some(8)), Some(5));
    }

    #[tokio::test]
    async fn early_rejection_accepts_the_exact_limit() {
        use super::BodyLimitLayer;
        use crate::{Body, Request, StatusCode, service::web::response::IntoResponse as _};
        use rama_core::{Layer as _, Service as _, service::service_fn};

        let svc = BodyLimitLayer::new(4)
            .reject_oversized()
            .into_layer(service_fn(async |_: Request| {
                Ok::<_, std::convert::Infallible>(StatusCode::NO_CONTENT.into_response())
            }));
        for (text, expected) in [("1234", 204), ("12345", 413)] {
            let response = svc.serve(Request::new(Body::from(text))).await.unwrap();
            assert_eq!(response.status(), expected);
        }
    }

    #[test]
    fn transport_limit_is_found_in_ingress_extensions() {
        let request_extensions = Extensions::new();
        request_extensions.insert(BodyLimit::request_only(1));
        assert_eq!(inherited_request_limit(&request_extensions), None);

        let ingress_extensions = Extensions::new();
        ingress_extensions.insert(BodyLimit::request_only(5));
        request_extensions.insert(Ingress(ingress_extensions));

        assert_eq!(inherited_request_limit(&request_extensions), Some(5));
        assert_eq!(additional_request_limit(8, Some(5)), None);
    }

    #[test]
    fn outer_application_limit_is_inherited() {
        let request_extensions = Extensions::new();
        request_extensions.insert(AppliedRequestBodyLimit(3));
        assert_eq!(inherited_request_limit(&request_extensions), Some(3));

        let ingress_extensions = Extensions::new();
        ingress_extensions.insert(BodyLimit::request_only(5));
        request_extensions.insert(Ingress(ingress_extensions));
        assert_eq!(inherited_request_limit(&request_extensions), Some(3));
    }
}
