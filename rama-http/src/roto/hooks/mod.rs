//! Synchronous request and response hooks. Bodies and extensions stay in Rust.

mod headers;
mod request;

use super::*;
use crate::fingerprint::{AkamaiH2, Ja4H};
use crate::{
    HeaderValue, Version,
    proto::h2::{PseudoHeaderOrder, frame::EarlyFrameCapture},
};
use headers::{Changes, HeaderEdits};
use rama_core::bytes::Bytes;
use rama_core::extensions::ExtensionsRef as _;
use rama_net::address::HostWithOptPort;
use rama_roto::{Inline, Text};
#[cfg(feature = "tls")]
use rama_tls::{
    client::NegotiatedTlsParameters,
    fingerprint::{Ja3, Ja3S, Ja4, Ja4S, PeetPrint},
    server::ServerHandshakeHellos,
};
use std::future::ready;

rama_roto::types! {
    fn register_header {
        /// A header prepared once in a script constant.
        type Header = HeaderEdits;
    }
}

rama_roto::types! {
    inline fn register_heads {
        /// Copies share the original request. Equality compares their pending header edits.
        /// The body stays with the native service.
        type Request = Head;

        /// HTTP response metadata or a new text response. Hooks can read the
        /// status and edit headers. The original response headers stay in Rust.
        type Response = Reply;
    }
}

// Every branch of a synchronous call borrows the same request. Only
// the accepted branch's pending edits leave the hook.
#[derive(Clone, Default, PartialEq)]
struct Head {
    edits: Changes,
}

#[derive(Clone, PartialEq)]
struct Reply {
    status: StatusCode,
    edits: Changes,
    text: Option<Text>,
    preserve_body: bool,
    #[cfg(feature = "tls")]
    upstream: Option<Object<NegotiatedTlsParameters>>,
}

impl Reply {
    fn new(status: StatusCode, text: Option<Text>) -> Inline<Self> {
        Inline(Self {
            status,
            edits: Changes::default(),
            text,
            preserve_body: false,
            #[cfg(feature = "tls")]
            upstream: None,
        })
    }

    fn finish(reply: Inline<Self>) -> Response {
        let reply = reply.0;
        if reply.edits.invalid() {
            rama_core::telemetry::tracing::debug!("invalid HTTP response header edit in Roto hook");
            return StatusCode::INTERNAL_SERVER_ERROR.into_response();
        }
        let mut res = match reply.text {
            Some(text) => {
                let mut response = Bytes::from_owner(text).into_response();
                response.headers_mut().insert(
                    crate::header::CONTENT_TYPE,
                    HeaderValue::from_static("text/plain; charset=utf-8"),
                );
                response
            }
            None => reply.status.into_response(),
        };
        *res.status_mut() = reply.status;
        reply.edits.apply(res.headers_mut());
        res
    }
}

pub(super) fn register(lib: &mut Library) -> Result<(), BoxError> {
    register_heads(lib)?;
    register_header(lib)?;

    rama_roto::methods!(lib, inline Head, {
        /// Return the HTTP method token.
        fn method(_r) {
            request::with(|req| Text::from(req.method().as_str()))
        }

        /// Inspect the parsed request URI.
        fn uri(_r) {
            Inline(request::with(|req| req.uri().clone()))
        }

        /// Read the target host from the URI or Host header, without the port.
        /// This value is supplied by the client. Ignores forwarded headers.
        /// An invalid or missing host returns None.
        fn host(r) {
            request::with(|req| req.uri().host().map(|h| h.into_owned()).or_else(|| {
                let value = r.edits.get(req.headers(), "host")?;
                HostWithOptPort::try_from(value.as_bytes()).ok().map(|h| h.host)
            }).map(Inline))
        }

        #[cfg(feature = "tls")]
        /// Compute the wire ClientHello JA4 fingerprint when available.
        /// Enable `capture_client_hello()` on the TLS listener. Clients can share
        /// fingerprints, so use this for diagnostics only.
        #[rust = "rama::tls::fingerprint::Ja4::compute_from_client_hello"]
        fn ja4(_r) {
            request::with(|req| {
                let handshake = req.extensions().get_ref::<ServerHandshakeHellos>()?;
                let hello = handshake.hellos().wire()?;
                let fingerprint = Ja4::compute_from_client_hello(hello).ok()?;
                Some(Text::from(fingerprint.to_string().as_str()))
            })
        }

        #[cfg(feature = "tls")]
        /// JA3 digest of the captured wire ClientHello, when available.
        #[rust = "rama::tls::fingerprint::Ja3::compute_from_client_hello"]
        fn ja3(_r) {
            request::with(|req| {
                let handshake = req.extensions().get_ref::<ServerHandshakeHellos>()?;
                let hello = handshake.hellos().wire()?;
                Some(Ja3::compute_from_client_hello(hello).ok()?.hash())
            })
        }

        #[cfg(feature = "tls")]
        /// PeetPrint of the captured wire ClientHello, when available.
        #[rust = "rama::tls::fingerprint::PeetPrint::compute_from_client_hello"]
        fn peet_print(_r) {
            request::with(|req| {
                let handshake = req.extensions().get_ref::<ServerHandshakeHellos>()?;
                let hello = handshake.hellos().wire()?;
                Some(PeetPrint::compute_from_client_hello(hello).ok()?.to_string())
            })
        }

        /// JA4H of the request at entry to this hook, before pending edits.
        /// Place this hook first when original header order matters.
        #[rust = "rama::http::fingerprint::Ja4H::compute_from_parts"]
        fn ja4h(_r) {
            request::with(|req| {
                if req.headers().is_empty() {
                    return None;
                }

                Ja4H::compute_from_parts(req.headers(), req.method(), req.version())
                    .ok().map(|value| value.to_string())
            })
        }

        /// HTTP/2 fingerprint if early frame capture and pseudo-header order are available.
        /// Enable capture_http2() on the listener.
        #[rust = "rama::http::fingerprint::AkamaiH2::compute_from_capture"]
        fn akamai_h2(_r) {
            request::with(|req| {
                if req.version() != Version::HTTP_2 {
                    return None;
                }

                let frames = req.extensions().get_ref::<EarlyFrameCapture>()?;
                let order = req.extensions().get_ref::<PseudoHeaderOrder>()?;
                AkamaiH2::compute_from_capture(frames, order)
                    .ok().map(|value| value.to_string())
            })
        }

        /// Replace all values of a request header at the first line's position
        /// using the supplied spelling. Other lines keep their order. For fixed values
        /// prefer `set_header` with a `Header` constant.
        fn header(mut r, name: Text, value: Text) {
            r.0.edits.edit().set(&name, value);
            r
        }

        /// Apply a prepared header, replacing previous values.
        fn set_header(mut r, header: Object<HeaderEdits>) {
            r.0.edits.add(header);
            r
        }

        /// Append a request header line, keeping previous values in place.
        fn append_header(mut r, name: Text, value: Text) {
            r.0.edits.edit().append(&name, value);
            r
        }

        /// Remove every value of a request header.
        fn remove_header(mut r, name: Text) {
            r.0.edits.edit().remove(&name);
            r
        }

        /// Read a text request header.
        fn get_header(r, name: Text) {
            request::with(|req| {
                r.edits.get(req.headers(), &name)
                    .and_then(|v| v.to_str().ok())
                    .map(Text::from)
            })
        }
    })?;

    rama_roto::methods!(lib, inline Reply, {
        #[cfg(feature = "tls")]
        /// JA3S digest if the upstream TLS client stored a ServerHello.
        #[rust = "rama::tls::fingerprint::Ja3S::compute_from_server_hello"]
        fn ja3s(r) {
            let hello = r.upstream.as_ref()?.server_hello.as_ref()?;
            Some(Ja3S::compute_from_server_hello(hello).hash())
        }

        #[cfg(feature = "tls")]
        /// JA4S if the upstream TLS client stored a ServerHello.
        #[rust = "rama::tls::fingerprint::Ja4S::compute_from_server_hello"]
        fn ja4s(r) {
            let hello = r.upstream.as_ref()?.server_hello.as_ref()?;
            Some(Ja4S::compute_from_server_hello(hello).ok()?.to_string())
        }

        /// Append a response header line, keeping previous values in place.
        fn append_header(mut r, name: Text, value: Text) {
            r.0.edits.edit().append(&name, value);
            r
        }

        /// Remove every value of a response header.
        fn remove_header(mut r, name: Text) {
            r.0.edits.edit().remove(&name);
            r
        }

        /// Read the response status.
        fn status(r) {
            u64::from(r.status.as_u16())
        }

        /// Replace all values of a response header at the first line's position
        /// using the supplied spelling. Other lines keep their order. For fixed values
        /// prefer `set_header` with a `Header` constant.
        fn header(mut r, name: Text, value: Text) {
            r.0.edits.edit().set(&name, value);
            r
        }

        /// Apply a prepared header, replacing previous values.
        fn set_header(mut r, header: Object<HeaderEdits>) {
            r.0.edits.add(header);
            r
        }
    })
}

pub(super) fn functions(m: &mut Library) -> Result<(), BoxError> {
    let diagnostics = m.diagnostics();
    rama_roto::functions!(m, {
        /// Prepare a fixed header in a constant for reuse across requests.
        fn header(name: Text, value: Text) {
            let mut edits = HeaderEdits::default();
            edits.set(&name, value);
            if edits.invalid {
                diagnostics.constant_error("invalid header name or value in http.header");
            }
            Object::new(edits)
        }

        /// Return plain text from a handler.
        fn text(body: Text) {
            Reply::new(StatusCode::OK, Some(body))
        }

        /// Create a response with an empty body.
        fn response(status: u64) {
            Reply::new(
                u16::try_from(status)
                    .ok()
                    .and_then(|n| StatusCode::from_u16(n).ok())
                    .unwrap_or(StatusCode::INTERNAL_SERVER_ERROR),
                None,
            )
        }

        /// Use the script's `endpoint(Request) -> Response` function.
        #[rust = "rama::http::roto::endpoint"]
        fn endpoint() {
            HttpService::build(endpoint)
        }

        /// Select an endpoint by name when a script defines several handlers.
        #[rust = "rama::http::roto::endpoint_named"]
        fn endpoint_named(name: String) {
            HttpService::build(move |program| endpoint_named(program, &name))
        }

        /// Wrap a service with `.layers([http.roto_layer()])`. At startup Rama looks up
        /// `handle_request` and `handle_response` by name in the same script. Define either or both.
        /// The request filter can pass an edited request to the service or reject it immediately.
        /// The response hook runs only on replies from the service.
        /// If a hook is omitted, no other function may have its signature.
        #[rust = "rama::http::roto::RotoLayer::from_program"]
        fn roto_layer() {
            script_layer(RotoLayer::from_program)
        }

        /// Select a named pair of request and response hooks. Both must exist.
        /// To stack multiple pairs, list them in `.layers([...])` in request order.
        /// Responses travel in reverse order. A rejection skips the rejecting layer’s
        /// response hook but still passes through outer response hooks.
        /// Hooks are top-level definitions referenced by name. Inline closures are unsupported.
        #[rust = "rama::http::roto::RotoLayer::from_named_hooks"]
        fn roto_layer_named(handle_request: String, handle_response: String) {
            script_layer(move |program| {
                RotoLayer::from_named_hooks(program, &handle_request, &handle_response)
            })
        }

        /// Run only the named request filter. It can accept an edited request
        /// or reject it without calling the inner service.
        #[rust = "rama::http::roto::RotoLayer::from_request_hook"]
        fn roto_request_layer(name: String) {
            script_layer(move |program| RotoLayer::from_request_hook(program, &name))
        }

        /// Run only the named response hook. Place it before a request
        /// filter in the layer list to edit replies rejected by that filter.
        #[rust = "rama::http::roto::RotoLayer::from_response_hook"]
        fn roto_response_layer(name: String) {
            script_layer(move |program| RotoLayer::from_response_hook(program, &name))
        }
    })
}

fn script_layer(
    resolve: impl Fn(&mut Program) -> Result<RotoLayer, BoxError> + Send + Sync + 'static,
) -> Object<HttpLayer> {
    Object::new(HttpLayer(Box::new(move |program, inner| {
        Ok(boxed(resolve(program)?.into_layer(inner)))
    })))
}

/// Register request, response and URI bindings without file or listener capabilities.
pub fn register_handlers(lib: &mut Library) -> Result<(), BoxError> {
    rama_net::roto::register_uri(lib)?;
    register_types(lib)?;
    register_layers(lib)?;
    lib.module("http", "HTTP handlers", functions)
}

/// Compile a standalone request handler into an ordinary HTTP endpoint.
pub fn endpoint(program: &mut Program) -> Result<Endpoint, BoxError> {
    endpoint_named(program, "endpoint")
}

/// Resolve an explicitly named endpoint.
pub fn endpoint_named(program: &mut Program, name: &str) -> Result<Endpoint, BoxError> {
    let handler = program.function::<Inline<Head>, Inline<Reply>>(name)?;
    Ok(boxed(service_fn(move |req: Request| {
        let res = Reply::finish(request::scope(&req, || handler(Inline(Head::default()))));
        ready(Ok(res))
    })))
}

type RequestHook = Arc<dyn Fn(Inline<Head>) -> Result<Inline<Head>, Inline<Reply>> + Send + Sync>;

type ResponseHook = Arc<dyn Fn(Inline<Reply>) -> Inline<Reply> + Send + Sync>;

/// A compiled request filter and response transform. The native service
/// owns the async boundary, preserving streaming bodies on both sides.
///
/// # Loading a middleware file
///
/// Download the middleware file from the
/// [header sanitizing example](https://ramaproxy.org/docs/roto/examples/sanitize_headers/).
/// The Rust application supplies the listener and the inner service. The script
/// only needs the hooks it uses, without a `main` or `endpoint`.
///
/// Call [`register_handlers`] to expose the HTTP types and functions, then
/// compile the file once at startup. Compilation blocks, so run it before
/// starting the async runtime or on a blocking thread. Use [`Self::from_program`]
/// for conventional hook names or [`Self::from_named_hooks`] for an explicit pair.
/// To select just one hook by name, use [`Self::from_request_hook`] or
/// [`Self::from_response_hook`]. Apply the layer with [`Layer::into_layer`] or [`RotoService::new`].
///
/// ```no_run
/// use rama_core::{Layer, Service, error::BoxError};
/// use rama_http::{Request, Response, roto};
/// use rama_roto::Library;
///
/// fn wrap<S>(inner: S) -> Result<roto::RotoService<S>, BoxError>
/// where
///     S: Service<Request, Output = Response>,
/// {
///     let mut library = Library::default();
///     roto::register_handlers(&mut library)?;
///     let mut program = library.compile("sanitize_headers.middleware.roto")?;
///     let layer = roto::RotoLayer::from_program(&mut program)?;
///     Ok(layer.into_layer(inner))
/// }
/// ```
///
/// With the `rama` facade, import `rama::{Layer, Service, error::BoxError}`,
/// `rama::http::{Request, Response, roto}` and `rama::roto::Library`.
#[derive(Clone)]
pub struct RotoLayer {
    request: Option<RequestHook>,
    response: Option<ResponseHook>,
}

impl RotoLayer {
    /// Resolve `handle_request`, `handle_response` or both. When a conventional
    /// name is missing, a function with its signature makes the choice ambiguous.
    /// Use [`Self::from_named_hooks`] to select a specific pair in that case.
    pub fn from_program(program: &mut Program) -> Result<Self, BoxError> {
        let request = request_hook(program, "handle_request")?;
        let response = program
            .optional_function::<Inline<Reply>, Inline<Reply>>("handle_response")?
            .map(|f| Arc::new(f) as ResponseHook);

        if request.is_none() && response.is_none() {
            return Err(BoxError::from_static_str(
                "expected handle_request or handle_response",
            ));
        }

        // A typo in the request filter must never silently admit traffic.
        // Ask the compiler about compatible functions only for an absent hook.
        if request.is_none() {
            // A missing verdict or a bare accept/reject has the unit type.
            macro_rules! check_filter {
                ($accept:ty, $reject:ty) => {
                    if let Some(name) = program
                        .filter_names::<Inline<Head>, $accept, $reject>()
                        .next()
                    {
                        return Err(
                            format!("found request filter {name} but no handle_request").into()
                        );
                    }
                };
            }

            check_filter!(Inline<Head>, Inline<Reply>);
            check_filter!(Inline<Head>, ());
            check_filter!((), Inline<Reply>);
            check_filter!((), ());
        }

        if response.is_none()
            && let Some(name) = program
                .function_names::<Inline<Reply>, Inline<Reply>>()
                .next()
        {
            return Err(format!("found response hook {name} but no handle_response").into());
        }

        Ok(Self { request, response })
    }

    /// Resolve both named callbacks. A misspelling must never silently omit a filter.
    pub fn from_named_hooks(
        program: &mut Program,
        handle_request: &str,
        handle_response: &str,
    ) -> Result<Self, BoxError> {
        let mut layer = Self::from_request_hook(program, handle_request)?;
        layer.response = Some(Arc::new(
            program.function::<Inline<Reply>, Inline<Reply>>(handle_response)?,
        ));
        Ok(layer)
    }

    /// Resolve just the named request filter. Ignore any response hooks.
    pub fn from_request_hook(program: &mut Program, name: &str) -> Result<Self, BoxError> {
        let request =
            request_hook(program, name)?.ok_or_else(|| format!("missing request hook {name}"))?;
        Ok(Self {
            request: Some(request),
            response: None,
        })
    }

    /// Resolve just the named response hook. Ignore any request filters.
    pub fn from_response_hook(program: &mut Program, name: &str) -> Result<Self, BoxError> {
        let response = program.function::<Inline<Reply>, Inline<Reply>>(name)?;
        Ok(Self {
            request: None,
            response: Some(Arc::new(response)),
        })
    }
}

fn request_hook(program: &mut Program, name: &str) -> Result<Option<RequestHook>, BoxError> {
    let error = match program.optional_filter::<Inline<Head>, Inline<Head>, Inline<Reply>>(name) {
        Ok(Some(filter)) => return Ok(Some(Arc::new(filter))),
        Ok(None) => return Ok(None),
        Err(error) => error,
    };

    // Resolve the unit verdicts once at startup. Bare rejection defaults to
    // 403. Bare acceptance passes the original request through unchanged.
    let forbidden = |()| Reply::new(StatusCode::FORBIDDEN, None);
    if let Ok(filter) = program.filter::<Inline<Head>, Inline<Head>, ()>(name) {
        return Ok(Some(Arc::new(move |head| filter(head).map_err(forbidden))));
    }

    if let Ok(filter) = program.filter::<Inline<Head>, (), Inline<Reply>>(name) {
        return Ok(Some(Arc::new(move |head| {
            filter(head.clone()).map(|()| head)
        })));
    }

    if let Ok(filter) = program.filter::<Inline<Head>, (), ()>(name) {
        return Ok(Some(Arc::new(move |head| {
            filter(head.clone()).map(|()| head).map_err(forbidden)
        })));
    }

    Err(format!("invalid request hook {name}: {error}").into())
}

/// An HTTP service wrapped by [`RotoLayer`]. A rejected request skips the
/// inner service and this layer’s response hook. Inner errors propagate unchanged.
#[derive(Clone)]
pub struct RotoService<S> {
    hooks: RotoLayer,
    inner: S,
}

impl<S> RotoService<S> {
    /// Wrap an existing service with hooks resolved at startup.
    pub const fn new(inner: S, hooks: RotoLayer) -> Self {
        Self { inner, hooks }
    }

    rama_utils::macros::define_inner_service_accessors!();
}

impl<S> Layer<S> for RotoLayer {
    type Service = RotoService<S>;

    fn layer(&self, inner: S) -> Self::Service {
        RotoService::new(inner, self.clone())
    }

    fn into_layer(self, inner: S) -> Self::Service {
        RotoService::new(inner, self)
    }
}

impl<S: Service<Request, Output = Response>> Service<Request> for RotoService<S> {
    type Output = Response;

    type Error = S::Error;

    async fn serve(&self, mut req: Request) -> Result<Response, S::Error> {
        // Drop the request metadata before awaiting the inner service.
        if let Some(request) = &self.hooks.request {
            let head = match request::scope(&req, || request(Inline(Head::default()))) {
                Ok(head) => head.0,
                Err(reply) => return Ok(Reply::finish(reply)),
            };
            if head.edits.invalid() {
                rama_core::telemetry::tracing::debug!(
                    "invalid HTTP request header edit in Roto hook"
                );
                return Ok(StatusCode::INTERNAL_SERVER_ERROR.into_response());
            }
            head.edits.apply(req.headers_mut());
        }

        let mut res = self.inner.serve(req).await?;
        let Some(response) = &self.hooks.response else {
            return Ok(res);
        };

        let reply = Inline(Reply {
            status: res.status(),
            edits: Changes::default(),
            text: None,
            preserve_body: true,
            #[cfg(feature = "tls")]
            upstream: res
                .extensions()
                .get_arc::<NegotiatedTlsParameters>()
                .filter(|params| params.server_hello.is_some())
                .map(Object::from_arc),
        });
        let reply = response(reply);
        if !reply.preserve_body || reply.edits.invalid() {
            return Ok(Reply::finish(reply));
        }

        // The script returned the original response with optional header edits.
        // Leave the streaming body and extensions in place.
        reply.0.edits.apply(res.headers_mut());
        Ok(res)
    }
}
