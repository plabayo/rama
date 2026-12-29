//! Resolve fixed edits when the script builds the stack. Request-dependent edits
//! belong to the Request and Response hooks.
use super::HttpLayer;
use crate::{
    HeaderName, HeaderValue, StatusCode,
    layer::{
        error_handling::ErrorHandlerLayer,
        remove_header::{RemoveRequestHeaderLayer, RemoveResponseHeaderLayer},
        request_id::{MakeRequestUuid, PropagateRequestIdLayer, SetRequestIdLayer},
        required_header::{AddRequiredRequestHeadersLayer, AddRequiredResponseHeadersLayer},
        set_header::{SetRequestHeaderLayer, SetResponseHeaderLayer},
    },
};
use rama_core::error::{BoxError, BoxErrorExt as _};
use rama_roto::{Diagnostics, Library, Object};

fn invalid(errors: &Diagnostics, binding: &str) -> Object<HttpLayer> {
    // Don't include a potentially sensitive value in diagnostics.
    let message = "invalid HTTP header name or value";
    errors.error_at(binding, message);
    Object::new(HttpLayer(Box::new(move |_, _| {
        Err(BoxError::from_static_str(message))
    })))
}

fn fixed(
    errors: &Diagnostics,
    binding: &str,
    name: String,
    value: String,
    make: impl FnOnce(HeaderName, HeaderValue) -> Object<HttpLayer>,
) -> Object<HttpLayer> {
    match (HeaderName::try_from(name), HeaderValue::try_from(value)) {
        (Ok(name), Ok(value)) => make(name, value),
        _ => invalid(errors, binding),
    }
}

fn named(
    errors: &Diagnostics,
    binding: &str,
    name: String,
    make: impl FnOnce(HeaderName) -> Object<HttpLayer>,
) -> Object<HttpLayer> {
    match HeaderName::try_from(name) {
        Ok(name) => make(name),
        Err(_) => invalid(errors, binding),
    }
}

pub(super) fn register(m: &mut Library) -> Result<(), BoxError> {
    let set_req = m.diagnostics();
    let set_res = m.diagnostics();
    let append_req = m.diagnostics();
    let append_res = m.diagnostics();
    let default_req = m.diagnostics();
    let default_res = m.diagnostics();
    let remove_req = m.diagnostics();
    let remove_res = m.diagnostics();
    let prefix_req = m.diagnostics();
    let prefix_res = m.diagnostics();

    rama_roto::functions!(m, {
        /// Replace all values of a request header with one fixed value.
        #[rust = "rama::http::layer::set_header::SetRequestHeaderLayer::overriding"]
        fn set_request_header(name: String, value: String) {
            fixed(&set_req, "set_request_header", name, value, |n, v| {
                HttpLayer::native(SetRequestHeaderLayer::overriding(n, v))
            })
        }

        /// Replace all values of a response header with one fixed value.
        #[rust = "rama::http::layer::set_header::SetResponseHeaderLayer::overriding"]
        fn set_response_header(name: String, value: String) {
            fixed(&set_res, "set_response_header", name, value, |n, v| {
                HttpLayer::native(SetResponseHeaderLayer::overriding(n, v))
            })
        }

        /// Add a request header value alongside any existing values.
        #[rust = "rama::http::layer::set_header::SetRequestHeaderLayer::appending"]
        fn append_request_header(name: String, value: String) {
            fixed(&append_req, "append_request_header", name, value, |n, v| {
                HttpLayer::native(SetRequestHeaderLayer::appending(n, v))
            })
        }

        /// Add a response header value alongside any existing values.
        #[rust = "rama::http::layer::set_header::SetResponseHeaderLayer::appending"]
        fn append_response_header(name: String, value: String) {
            fixed(
                &append_res,
                "append_response_header",
                name,
                value,
                |n, v| HttpLayer::native(SetResponseHeaderLayer::appending(n, v)),
            )
        }

        /// Set a request header only if it is missing.
        #[rust = "rama::http::layer::set_header::SetRequestHeaderLayer::if_not_present"]
        fn default_request_header(name: String, value: String) {
            fixed(
                &default_req,
                "default_request_header",
                name,
                value,
                |n, v| HttpLayer::native(SetRequestHeaderLayer::if_not_present(n, v)),
            )
        }

        /// Set a response header only if it is missing.
        #[rust = "rama::http::layer::set_header::SetResponseHeaderLayer::if_not_present"]
        fn default_response_header(name: String, value: String) {
            fixed(
                &default_res,
                "default_response_header",
                name,
                value,
                |n, v| HttpLayer::native(SetResponseHeaderLayer::if_not_present(n, v)),
            )
        }

        /// Remove every value of one request header.
        #[rust = "rama::http::layer::remove_header::RemoveRequestHeaderLayer::exact"]
        fn remove_request_header(name: String) {
            named(&remove_req, "remove_request_header", name, |n| {
                HttpLayer::native(RemoveRequestHeaderLayer::exact(n))
            })
        }

        /// Remove every value of one response header.
        #[rust = "rama::http::layer::remove_header::RemoveResponseHeaderLayer::exact"]
        fn remove_response_header(name: String) {
            named(&remove_res, "remove_response_header", name, |n| {
                HttpLayer::native(RemoveResponseHeaderLayer::exact(n))
            })
        }

        /// Drop request headers matching a nonempty prefix, ignoring ASCII case.
        #[rust = "rama::http::layer::remove_header::RemoveRequestHeaderLayer::prefix"]
        fn remove_request_headers_with_prefix(prefix: String) {
            named(
                &prefix_req,
                "remove_request_headers_with_prefix",
                prefix,
                |n| HttpLayer::native(RemoveRequestHeaderLayer::prefix(n.as_str())),
            )
        }

        /// Drop response headers matching a nonempty prefix, ignoring ASCII case.
        #[rust = "rama::http::layer::remove_header::RemoveResponseHeaderLayer::prefix"]
        fn remove_response_headers_with_prefix(prefix: String) {
            named(
                &prefix_res,
                "remove_response_headers_with_prefix",
                prefix,
                |n| HttpLayer::native(RemoveResponseHeaderLayer::prefix(n.as_str())),
            )
        }

        /// Drop credentials, cookies and other request headers recognized as sensitive by Rama.
        #[rust = "rama::http::layer::remove_header::RemoveRequestHeaderLayer::sensitive"]
        fn remove_sensitive_request_headers() {
            HttpLayer::native(RemoveRequestHeaderLayer::sensitive())
        }

        /// Remove all Set-Cookie fields from the response.
        #[rust = "rama::http::layer::remove_header::RemoveResponseHeaderLayer::sensitive"]
        fn remove_sensitive_response_headers() {
            HttpLayer::native(RemoveResponseHeaderLayer::sensitive())
        }

        /// Strip Forwarded, Via, X-Forwarded-* and client address aliases from requests.
        #[rust = "rama::http::layer::remove_header::RemoveRequestHeaderLayer::forwarding_metadata"]
        fn remove_forwarding_metadata() {
            HttpLayer::native(RemoveRequestHeaderLayer::forwarding_metadata())
        }

        /// Remove proxy credentials on requests and proxy authentication fields on responses.
        #[rust = "rama::http::layer::remove_header::RemoveRequestHeaderLayer::proxy_auth"]
        fn remove_proxy_auth_headers() {
            HttpLayer::native((
                RemoveRequestHeaderLayer::proxy_auth(),
                RemoveResponseHeaderLayer::proxy_auth(),
            ))
        }

        /// Sanitize both sides of a proxy hop. Preserve valid upgrades and reject unrequested upgrades with 502.
        #[rust = "rama::http::layer::remove_header::RemoveRequestHeaderLayer::hop_by_hop"]
        fn remove_hop_by_hop_headers() {
            HttpLayer::native((
                RemoveRequestHeaderLayer::hop_by_hop(),
                RemoveResponseHeaderLayer::hop_by_hop(),
            ))
        }

        /// Strip hop-by-hop fields in both directions. Use only where upgrades and trailers are unsupported.
        #[rust = "rama::http::layer::remove_header::RemoveRequestHeaderLayer::hop_by_hop_strict"]
        fn remove_hop_by_hop_headers_strict() {
            HttpLayer::native((
                RemoveRequestHeaderLayer::hop_by_hop_strict(),
                RemoveResponseHeaderLayer::hop_by_hop_strict(),
            ))
        }

        /// Fill missing Host and User-Agent on outgoing requests. Return 400 if Host cannot be derived.
        #[rust = "rama::http::layer::required_header::AddRequiredRequestHeadersLayer::new"]
        fn add_required_request_headers() {
            HttpLayer::native((
                ErrorHandlerLayer::new().error_mapper(|_: BoxError| StatusCode::BAD_REQUEST),
                AddRequiredRequestHeadersLayer::new(),
            ))
        }

        /// Fill missing Server and Date on responses. Preserve values set by the service.
        #[rust = "rama::http::layer::required_header::AddRequiredResponseHeadersLayer::new"]
        fn add_required_response_headers() {
            HttpLayer::native(AddRequiredResponseHeadersLayer::new())
        }

        /// Generate a UUID for a missing X-Request-Id and copy it to responses that lack one.
        /// To replace client-supplied IDs, apply `http.remove_request_header("x-request-id")` first.
        #[rust = "rama::http::layer::request_id::SetRequestIdLayer::x_request_id"]
        fn request_id() {
            HttpLayer::native((
                SetRequestIdLayer::x_request_id(MakeRequestUuid),
                PropagateRequestIdLayer::x_request_id(),
            ))
        }
    })
}
