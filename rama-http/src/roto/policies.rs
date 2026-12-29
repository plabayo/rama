use super::*;
use crate::layer::{bandwidth::BandwidthLayer, normalize_path::NormalizePathLayer};
use rama_core::layer::{
    LimitLayer,
    limit::policy::{ConcurrentPolicy, LimitReached, RateLimitReached},
};
use rama_net::rate::{Bandwidth, Quota};
use rama_net::{AuthorityInputExt, roto::Domains};
use rama_roto::Diagnostics;

pub(super) fn register(m: &mut Library, errors: Diagnostics) -> Result<(), BoxError> {
    let bad_timeout = errors.clone();
    let bad_limit = errors.clone();

    rama_roto::functions!(m, {
        /// Trim trailing slashes before routing. Preserve the root path and query string.
        #[rust = "rama::http::layer::normalize_path::NormalizePathLayer::trim_trailing_slash"]
        fn trim_trailing_slash() {
            HttpLayer::native(NormalizePathLayer::trim_trailing_slash())
        }

        /// Append a missing trailing slash before routing. Preserve the query string.
        #[rust = "rama::http::layer::normalize_path::NormalizePathLayer::append_trailing_slash"]
        fn append_trailing_slash() {
            HttpLayer::native(NormalizePathLayer::append_trailing_slash())
        }

        /// One token bucket across this layer. Reject with 429 and Retry-After, or use pace() to wait.
        #[rust = "rama::net::rate::Quota::shared"]
        fn rate_limit(rate: Object<Quota>) {
            HttpLayer::native(LimitLayer::new(rate.shared()).with_error_into_response_fn(
                |err: RateLimitReached| Ok::<_, Infallible>(err.into_response()),
            ))
        }

        /// One bucket per resolved client IP. Apply trusted forwarding first when behind a proxy.
        /// IPv6 defaults to /64. Return 429 on exhaustion and 503 for missing identity or a full client table.
        #[rust = "rama::net::rate::Quota::per_client"]
        fn rate_limit_per_client(rate: Object<Quota>) {
            HttpLayer::native(
                LimitLayer::new(rate.per_client()).with_error_into_response_fn(|err: BoxError| {
                    Ok::<_, Infallible>(match err.downcast_ref::<RateLimitReached>() {
                        Some(limit) => RateLimitReached::new(limit.retry_after).into_response(),
                        None => StatusCode::SERVICE_UNAVAILABLE.into_response(),
                    })
                }),
            )
        }

        /// Bound concurrent calls until response headers are ready. Reject excess requests with 503.
        fn concurrency_limit(count: u64) {
            let count = errors
                .count("concurrency_limit", count)
                .map_or(1, |n| n.get() as usize);
            HttpLayer::native(
                LimitLayer::new(ConcurrentPolicy::max(count)).with_error_into_response_fn(
                    |_: LimitReached| {
                        Ok::<_, Infallible>(StatusCode::SERVICE_UNAVAILABLE.into_response())
                    },
                ),
            )
        }

        /// Pace request body bytes. Each request gets a fresh budget unless shared().
        fn upload(budget: Object<Bandwidth>) {
            HttpLayer::native(BandwidthLayer::Upload(budget.into_inner()))
        }

        /// Pace response body bytes, independently of other streams on the same connection unless shared().
        fn download(budget: Object<Bandwidth>) {
            HttpLayer::native(BandwidthLayer::Download(budget.into_inner()))
        }

        /// Reject declared oversized bodies with 413. Enforce the limit as unknown-length bodies stream.
        #[rust = "rama::http::layer::body_limit::BodyLimitLayer::reject_oversized"]
        fn body_limit(bytes: u64) {
            let bytes = usize::try_from(bytes)
                .ok()
                .filter(|n| *n > 0 && bytes != u64::MAX)
                .unwrap_or_else(|| {
                    bad_limit.error_at(
                        "body_limit",
                        "body_limit requires a positive byte count below u64::MAX that fits usize",
                    );
                    1
                });
            HttpLayer::native(
                crate::layer::body_limit::BodyLimitLayer::new(bytes).reject_oversized(),
            )
        }

        /// Return gateway timeout (504) if the inner service has not produced headers before the deadline.
        fn timeout(duration: std::time::Duration) {
            if duration.is_zero() {
                bad_timeout.error_at("timeout", "timeout requires a positive duration");
            }
            Object::new(HttpLayer(Box::new(move |_, inner| {
                Ok(boxed(service_fn(move |req: Request| {
                    let inner = inner.clone();
                    async move {
                        tokio::time::timeout(duration, inner.serve(req))
                            .await
                            .unwrap_or_else(|_| Ok(StatusCode::GATEWAY_TIMEOUT.into_response()))
                    }
                })))
            })))
        }

        /// Require a matching request authority. Clients choose this value. Use for virtual hosts, never for authentication.
        fn allow_domains(domains: Object<Domains>) {
            Object::new(HttpLayer(Box::new(move |_, inner| {
                let domains = domains.clone();
                Ok(boxed(service_fn(move |req: Request| {
                    let inner = inner.clone();
                    let allowed = req.authority().is_some_and(|authority| {
                        let host = authority.host;
                        host.try_as_ip().is_err()
                            && host
                                .try_into_domain()
                                .is_ok_and(|domain| domains.contains(domain))
                    });
                    async move {
                        if allowed {
                            inner.serve(req).await
                        } else {
                            Ok(StatusCode::FORBIDDEN.into_response())
                        }
                    }
                })))
            })))
        }
    })
}
