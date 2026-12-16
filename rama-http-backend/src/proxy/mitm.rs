use std::{convert::TryFrom, sync::Arc, time::Duration};

use rama_core::{
    Layer, Service,
    error::{BoxError, BoxErrorExt as _, ErrorContext as _, ErrorExt as _},
    extensions::ExtensionsRef,
    graceful::{Cause, Scope, WeakScope, attach_scope, enter_scope_with},
    io::{AbortableIo, Bridge, BridgeIo, Io, rewind::Rewind},
    layer::ArcLayer,
    matcher::Matcher,
    service::service_fn,
    telemetry::tracing,
};
use rama_http::{
    Body, HeaderName, HeaderValue, Method, Request, Response, StatusCode, Version,
    conn::{H2ClientContextParams, H2ServerContextParams, H2SettingsLimits, TargetHttpVersion},
    header::{self, trailer::ForbiddenTrailers},
    headers::{DateNow, HeaderMapExt as _},
    io::upgrade::{OnUpgrade, Upgraded},
    layer::{
        remove_header::{RemoveRequestHeaderLayer, RemoveResponseHeaderLayer},
        upgrade::mitm::UpgradeDispatch,
        validate_request::{BoundAuthority, ValidateRequest, ValidateRequestHeaderLayer},
    },
    service::web::response::IntoResponse,
};
use rama_http_core::{
    client::conn::http2::TransportEndSignal,
    h2::server::inspect_client_initial_settings,
    server::conn::{
        auto::Builder as AutoConnBuilder, http1::Builder as Http1ConnBuilder,
        http2::Builder as H2ConnBuilder,
    },
};
use rama_http_types::proto::{
    HeaderValueWhitespacePolicy,
    h1::ext::{CloseDelimitedResponse, ConnectionClose, OriginalResponseBodyFraming},
    h2::{
        ext::ResetStream,
        frame::{DEFAULT_INITIAL_WINDOW_SIZE, Reason, Setting, SettingId, Settings},
    },
};
use rama_net::{
    client::EstablishedClientConnection,
    conn::{ConnectionHealth, ConnectionHealthWatcher},
    proxy::IoForwardService,
    uri::Uri,
};
use rama_utils::{guard::DropGuard, octets::mib_u32, time::deadline_after};
use tokio::{
    sync::{Mutex, watch},
    time::Instant,
};

use crate::{
    client::{
        HttpClientService, ResponseLimits, SendAttempts, http_connect_with, http2_eager_handshake,
    },
    server::HttpServer,
};

use super::upgrade::UpgradeFallback;

/// Default hard cap on how long we wait for the upstream's initial h2
/// SETTINGS frame during eager egress handshake before giving up and
/// treating the connection as non-compliant. Keeps adversarial /
/// dead-but-open peers from stalling the relay indefinitely. Override
/// per-instance with [`HttpMitmRelay::with_eager_peer_settings_timeout`].
pub const DEFAULT_EAGER_PEER_SETTINGS_TIMEOUT: Duration = Duration::from_secs(5);

/// The default for [`HttpMitmRelay::with_max_mirrored_h2_connection_credit`]; browsers
/// ask for up to about 15 MiB.
pub const DEFAULT_MAX_MIRRORED_H2_CONNECTION_CREDIT: u32 = mib_u32(16);

#[derive(Debug, Clone, Copy, Default)]
/// Default [`Response`] used in case the inner (egress)
/// client of the [`HttpMitmRelay`] is erroring.
pub struct DefaultErrorResponse;

impl DefaultErrorResponse {
    #[inline(always)]
    pub fn new() -> Self {
        Self
    }
}

impl From<DefaultErrorResponse> for Response {
    #[inline(always)]
    fn from(_: DefaultErrorResponse) -> Self {
        let mut response = StatusCode::BAD_GATEWAY.into_response();
        response.headers_mut().insert(
            HeaderName::from_static("x-proxy-framework"),
            header::identity_header().clone(),
        );
        response.headers_mut().typed_insert(DateNow::new());
        response
    }
}

/// Why the relay could not complete an ingress request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum RelayErrorReason {
    EgressConnectFailed,
    EgressClosed,
    RequestFailed,
    NeverProcessed,
    ProtocolMismatch,
}

/// The ingress request for which the relay is generating a response.
#[derive(Debug, Clone, Copy)]
#[non_exhaustive]
pub struct RelayErrorContext<'a> {
    pub version: Version,
    pub method: &'a Method,
    pub uri: &'a Uri,
    pub reason: RelayErrorReason,
}

/// The relay error response hook shared by the HTTP/1-2 and HTTP/3 relays.
#[derive(Clone, Default)]
pub(super) struct ErrorResponse {
    handler: Option<Arc<dyn Fn(RelayErrorContext<'_>) -> Response + Send + Sync>>,
    abort_on_middleware_error: bool,
}

impl std::fmt::Debug for ErrorResponse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ErrorResponse")
    }
}

impl ErrorResponse {
    /// Build every relay error response with `f` instead of the default one.
    pub(super) fn set_handler(
        &mut self,
        f: impl Fn(RelayErrorContext<'_>) -> Response + Send + Sync + 'static,
    ) {
        self.handler = Some(Arc::new(f));
    }

    /// The response for `context`, leaving connection and stream handling to the relay.
    pub(super) fn response(&self, context: RelayErrorContext<'_>) -> Response {
        let mut response = self.handler.as_ref().map_or_else(
            || DefaultErrorResponse.into(),
            |f| f(context).with_extensions(Default::default()),
        );
        // A failed request never gets the tunnel or protocol switch a hook's status would announce.
        if response.status().is_informational()
            || (*context.method == Method::CONNECT && response.status().is_success())
        {
            *response.status_mut() = StatusCode::BAD_GATEWAY;
        }
        if matches!(
            context.version,
            Version::HTTP_09 | Version::HTTP_10 | Version::HTTP_11
        ) {
            response
                .headers_mut()
                .insert(header::CONNECTION, HeaderValue::from_static("close"));
        }
        response
    }

    /// Build the response for the configured proxy error policy.
    fn build(&self, context: RelayErrorContext<'_>, ingress: &WeakScope) -> Response {
        let abort = match context.reason {
            RelayErrorReason::ProtocolMismatch | RelayErrorReason::EgressClosed => true,
            RelayErrorReason::EgressConnectFailed => context.version == Version::HTTP_2,
            RelayErrorReason::RequestFailed => {
                self.abort_on_middleware_error && context.version != Version::HTTP_2
            }
            RelayErrorReason::NeverProcessed => false,
        };
        if abort {
            ingress.abort(CLOSE_INGRESS);
        }
        let response = self.response(context);
        if context.reason == RelayErrorReason::NeverProcessed {
            response
                .extensions()
                .insert(ResetStream(Reason::REFUSED_STREAM));
        }
        response
    }
}

/// Default middleware used by [`HttpMitmRelay`].
pub type DefaultMiddleware = ArcLayer;

#[derive(Debug, Clone)]
/// A utility that can be used by MITM services such as transparent proxies,
/// in order to relay HTTP requests and responses between a client and server,
/// as part of a deep protocol inspection protocol (DPI) flow.
///
/// Useful if you have a fairly standard MITM http flow and already
/// have pre-established ingress and egress connections (e.g. because
/// you already MITM'd the <L7 layers, such as SOCKS5 MITM'ng, TLS, ...).
///
/// HTTP/1 responses originally delimited by EOF (without Content-Length or
/// Transfer-Encoding) retain that framing downstream, including HTTP/1.1.
/// They stream without chunking and close the downstream connection at body EOF.
/// Preserving EOF framing sacrifices downstream connection reuse and explicit truncation detection.
/// Middleware can select different framing by adding Content-Length or
/// Transfer-Encoding; a Trailer header also prevents automatic EOF framing.
/// HTTP/2 framing is unaffected.
///
/// HTTP/2 header lists use [`H2SettingsLimits::header_list_size`] (256 KiB by
/// default) when no peer header-list cap is mirrored, including lazy connections
/// and late upstream SETTINGS. Explicit connection context settings retain their
/// precedence. The concurrent-stream fallback remains the native hop's cap.
///
/// When an HTTP/2 egress connection ends (EOF, `GOAWAY`, error), the
/// ingress connection is shut down gracefully with a `GOAWAY`, so idle
/// clients reconnect instead of sending into a dead relay. Ingress
/// requests the egress provably never processed (over all attempts
/// middleware made for them) are reset with `REFUSED_STREAM`, which
/// clients may safely retry: they raced that close (never sent, or not
/// covered by the egress `GOAWAY`), or the egress refused their stream.
/// This replaces any response middleware made for such a request, e.g.
/// the default `502`.
///
/// HTTP/2 field values with outer SP or HTAB are relayed as received in both
/// directions ([`HeaderValueWhitespacePolicy::PRESERVE`]), as origins send them and
/// browsers accept them; see [`Self::with_header_value_whitespace`] for the strict opt-out.
///
/// The relay does not consume proxy-authentication fields: a transparent
/// intermediary may be forwarding them to the proxy that owns the exchange.
/// A proxy that owns that exchange should explicitly apply the `proxy_auth`
/// request and response removal layers in its middleware.
pub struct HttpMitmRelay<M = DefaultMiddleware, P = bool> {
    http_server: HttpServer<AutoConnBuilder>,
    middleware: M,
    upgrade_fallback: UpgradeFallback,
    error_response: ErrorResponse,
    authority: Option<BoundAuthority<P>>,
    scope: WeakScope,
    eager_peer_settings_timeout: Duration,
    max_mirrored_h2_connection_credit: u32,
    forbidden_trailers: ForbiddenTrailers,
    grace: Option<Duration>,
    header_value_whitespace: HeaderValueWhitespacePolicy,
}

impl HttpMitmRelay {
    #[inline(always)]
    #[must_use]
    /// Create a new [`HttpMitmRelay`], ready to serve.
    pub fn new(scope: impl Into<WeakScope>) -> Self {
        let scope = scope.into();
        // Baseline CONNECT-on for the *lazy* path (plain h2, no ALPN).
        // The eager path in `serve()` overrides this per-conn via
        // `H2ServerContextParams`, which is what closes #932 for TLS h2.
        // See `rama_http_core::server::conn::http2::apply_h2_server_context_params`.
        let mut http_server = HttpServer::auto(scope.clone());
        // Request EOF must not discard a response still being produced by the origin.
        http_server.http1_mut().set_half_close(true);
        http_server.h2_mut().set_enable_connect_protocol();
        http_server.h2_mut().set_observe_early_frames(true);
        http_server
            .h2_mut()
            .set_max_header_list_size(H2SettingsLimits::default().header_list_size)
            .set_header_value_whitespace(HeaderValueWhitespacePolicy::PRESERVE);
        Self {
            http_server,
            middleware: ArcLayer::new(),
            upgrade_fallback: UpgradeFallback::new(IoForwardService::new(scope.clone())),
            scope,
            error_response: ErrorResponse::default(),
            authority: None,
            eager_peer_settings_timeout: DEFAULT_EAGER_PEER_SETTINGS_TIMEOUT,
            max_mirrored_h2_connection_credit: DEFAULT_MAX_MIRRORED_H2_CONNECTION_CREDIT,
            forbidden_trailers: ForbiddenTrailers::AllowAll,
            grace: None,
            header_value_whitespace: HeaderValueWhitespacePolicy::PRESERVE,
        }
    }
}

impl<M, P> HttpMitmRelay<M, P> {
    /// Set the byte relay for accepted upgrades that middleware has not claimed.
    ///
    /// The fallback runs after the handshake response is sent. By default it
    /// forwards bytes in both directions. An explicit upgrade middleware match
    /// takes precedence.
    #[must_use]
    pub fn with_upgrade_fallback<F>(mut self, fallback: F) -> Self
    where
        F: Service<BridgeIo<Upgraded, Upgraded>, Error: Into<BoxError>>,
    {
        self.upgrade_fallback = UpgradeFallback::new(fallback);
        self
    }

    /// Customize the status, headers and body of a relay error using the ingress request and failure reason.
    /// The default response is a dated 502 Bad Gateway. The relay retains control of
    /// connection closure and retry-safe HTTP/2 stream resets.
    #[must_use]
    pub fn with_error_response(
        mut self,
        f: impl Fn(RelayErrorContext<'_>) -> Response + Send + Sync + 'static,
    ) -> Self {
        self.error_response.set_handler(f);
        self
    }

    /// Bind this intercepted connection to its trusted logical origin and policy.
    ///
    /// Every request is checked before dispatch and again after HTTP middleware.
    /// Authority mismatches and revoked policy return 421 without allocating an
    /// upstream request stream. The origin comes from the interception decision,
    /// not the first request, SNI alone, or a physical connector override.
    pub fn with_bound_authority<Q>(self, authority: BoundAuthority<Q>) -> HttpMitmRelay<M, Q> {
        HttpMitmRelay {
            http_server: self.http_server,
            upgrade_fallback: self.upgrade_fallback,
            error_response: self.error_response,
            middleware: self.middleware,
            authority: Some(authority),
            scope: self.scope,
            eager_peer_settings_timeout: self.eager_peer_settings_timeout,
            max_mirrored_h2_connection_credit: self.max_mirrored_h2_connection_credit,
            forbidden_trailers: self.forbidden_trailers,
            grace: self.grace,
            header_value_whitespace: self.header_value_whitespace,
        }
    }

    /// Set HTTP middleware to use between server and client.
    ///
    /// Context-aware hop-by-hop sanitation remains at the relay boundary.
    /// Fields received from each connection are consumed before this
    /// middleware handles the message. Transport intent added by the
    /// middleware is therefore originated for the next connection.
    pub fn with_http_middleware<N>(self, middleware: N) -> HttpMitmRelay<N, P> {
        HttpMitmRelay {
            http_server: self.http_server,
            upgrade_fallback: self.upgrade_fallback,
            error_response: ErrorResponse {
                abort_on_middleware_error: true,
                ..self.error_response
            },
            middleware,
            authority: self.authority,
            scope: self.scope,
            eager_peer_settings_timeout: self.eager_peer_settings_timeout,
            max_mirrored_h2_connection_credit: self.max_mirrored_h2_connection_credit,
            forbidden_trailers: self.forbidden_trailers,
            grace: self.grace,
            header_value_whitespace: self.header_value_whitespace,
        }
    }

    #[inline(always)]
    /// Http1 builder.
    pub fn http1(&self) -> &Http1ConnBuilder {
        self.http_server.http1()
    }

    #[inline(always)]
    /// Http1 mutable builder.
    pub fn http1_mut(&mut self) -> &mut Http1ConnBuilder {
        self.http_server.http1_mut()
    }

    #[inline(always)]
    /// H2 builder.
    pub fn h2(&self) -> &H2ConnBuilder {
        self.http_server.h2()
    }

    #[inline(always)]
    /// H2 mutable builder, for the ingress connection only.
    pub fn h2_mut(&mut self) -> &mut H2ConnBuilder {
        self.http_server.h2_mut()
    }

    rama_utils::macros::generate_set_and_with! {
        /// How HTTP/2 ingress and egress connections handle outer SP and HTAB of
        /// field values. Defaults to [`HeaderValueWhitespacePolicy::PRESERVE`], so values
        /// are relayed as received; [`HeaderValueWhitespacePolicy::STRICT`] rejects and
        /// trims them as RFC 9113 §8.2.1 requires. For the ingress an
        /// [`H2ServerContextParams::header_value_whitespace`] on its IO takes precedence, and
        /// for the egress a [`HeaderValueWhitespacePolicy`] on its IO.
        pub fn header_value_whitespace(mut self, policy: HeaderValueWhitespacePolicy) -> Self {
            self.header_value_whitespace = policy;
            self.http_server.h2_mut().set_header_value_whitespace(policy);
            self
        }
    }

    rama_utils::macros::generate_set_and_with! {
        /// Hard cap on how long the eager phase-2 init waits for the
        /// upstream's initial h2 SETTINGS frame before giving up and
        /// proceeding without mirroring. Defaults to
        /// [`DEFAULT_EAGER_PEER_SETTINGS_TIMEOUT`]. Only applies when
        /// the egress IO carries `TargetHttpVersion(HTTP_2)`.
        pub fn eager_peer_settings_timeout(mut self, timeout: Duration) -> Self {
            self.eager_peer_settings_timeout = timeout;
            self
        }
    }

    rama_utils::macros::generate_set_and_with! {
        /// The most initial H2 connection credit a client's first WINDOW_UPDATE may
        /// make the egress connection grant; larger requests are lowered to it.
        /// It bounds what an origin may send ahead of a slower client. Defaults to
        /// [`DEFAULT_MAX_MIRRORED_H2_CONNECTION_CREDIT`].
        pub fn max_mirrored_h2_connection_credit(mut self, credit: u32) -> Self {
            self.max_mirrored_h2_connection_credit = credit;
            self
        }
    }

    rama_utils::macros::generate_set_and_with! {
        /// How long the ingress may keep going once the transport of its h2 egress connection
        /// ended, before it is cut. The budget starts when that connection's transport task
        /// stops; a `GOAWAY` only ends new requests. Earlier limits of a parent scope still
        /// apply. Unbounded by default.
        pub fn grace(mut self, grace: Option<Duration>) -> Self {
            self.grace = grace;
            self
        }
    }

    rama_utils::macros::generate_set_and_with! {
        /// Which trailer fields the relay forwards although their definitions do not allow
        /// them in trailers. Defaults to [`ForbiddenTrailers::AllowAll`]: a relay forwards
        /// trailers as received, except fields that frame or route the message.
        pub fn forbidden_trailers(mut self, forbidden_trailers: ForbiddenTrailers) -> Self {
            self.forbidden_trailers = forbidden_trailers;
            self
        }
    }
}

impl<Ingress, Egress, M, P> Service<BridgeIo<Ingress, Egress>> for HttpMitmRelay<M, P>
where
    Ingress: Io + Unpin + ExtensionsRef,
    Egress: Io + Unpin + ExtensionsRef,
    (
        RemoveRequestHeaderLayer,
        M,
        RemoveResponseHeaderLayer,
        ValidateRequestHeaderLayer<Option<BoundAuthority<P>>>,
    ): Layer<
            HttpClientService<Body>,
            Service: Service<Request, Output = Response, Error: Into<BoxError>> + Clone,
        > + Clone,
    M: Send + Sync + 'static + Clone,
    P: Matcher<Request> + Clone,
{
    type Output = ();
    type Error = BoxError;

    async fn serve(
        &self,
        Bridge {
            ingress: ingress_stream,
            egress: egress_stream,
        }: BridgeIo<Ingress, Egress>,
    ) -> Result<Self::Output, Self::Error> {
        let request_scope = self.scope.clone();
        let (egress_health, egress_health_rx) = watch::channel(None);
        let egress_health = Arc::new(egress_health);

        tracing::debug!("HTTP MITM Relay: start");

        // Use the same receive budget even when no peer SETTINGS can be mirrored
        // (lazy h2 or a late upstream). Context overrides still take precedence.
        let mut http_server = self.http_server.clone();
        if let Some(limits) = ingress_stream.extensions().get_ref::<H2SettingsLimits>() {
            http_server
                .h2_mut()
                .set_max_header_list_size(limits.header_list_size);
        }
        let mut egress_params = egress_stream
            .extensions()
            .get_ref::<H2ClientContextParams>()
            .cloned()
            .unwrap_or_default();
        let egress_limits = egress_stream
            .extensions()
            .get_ref::<H2SettingsLimits>()
            .copied()
            .unwrap_or_default();
        egress_params
            .max_header_list_size
            .get_or_insert(egress_limits.header_list_size);

        // Initial SETTINGS are selected before either native leg writes its frame.
        // Mandatory downstream bytes cannot depend on a server SETTINGS response.
        let deadline = deadline_after(Instant::now(), self.eager_peer_settings_timeout);
        let egress_is_h2 = egress_stream
            .extensions()
            .get_ref::<TargetHttpVersion>()
            .is_some_and(|target| target.0 == Version::HTTP_2);
        let (ingress_stream, downstream_settings) = if egress_is_h2 {
            tokio::time::timeout_at(deadline, inspect_client_initial_settings(ingress_stream))
                .await
                .map_err(|_elapsed| {
                    BoxError::from_static_str("downstream initial H2 SETTINGS deadline elapsed")
                })??
        } else {
            (
                Rewind::new_buffered(ingress_stream, Default::default()),
                None,
            )
        };
        if let Some(client) = downstream_settings {
            let params = &mut egress_params;
            // The relay forwards no pushes: whatever ENABLE_PUSH the client advertises,
            // egress refuses each PUSH_PROMISE instead of holding pushed streams.
            params.refuse_push_promises = Some(true);
            if params.initial_settings.is_some() {
                tracing::debug!("HTTP MITM Relay: explicit egress H2 SETTINGS used as configured");
            } else if let Some(settings) = fit_h2_settings(&client.settings, &egress_limits, false)
            {
                params.initial_settings = Some(Arc::new(settings));
            }
            // Both hops start from the client's initial connection credit; later
            // WINDOW_UPDATEs follow each hop's own flow control.
            if let Some(increment) = client.connection_window_increment
                && params.init_connection_window_size.is_none()
                && params.adaptive_window != Some(true)
            {
                // The protocol caps a connection window at 2^31-1 (RFC 9113 §6.9.1).
                let budget = self
                    .max_mirrored_h2_connection_credit
                    .min((u32::MAX >> 1) - DEFAULT_INITIAL_WINDOW_SIZE);
                if increment > budget {
                    tracing::debug!(
                        increment,
                        "HTTP MITM Relay: lowers mirrored H2 connection credit to its budget"
                    );
                }
                params.init_connection_window_size =
                    Some(DEFAULT_INITIAL_WINDOW_SIZE + increment.min(budget));
            }
        }
        egress_stream.extensions().insert(egress_params);
        // Eager and lazy egress both read the policy from the IO, never from the request.
        if !egress_stream
            .extensions()
            .contains::<HeaderValueWhitespacePolicy>()
        {
            egress_stream
                .extensions()
                .insert(self.header_value_whitespace);
        }

        // Cancelled by the h2 egress transport task as it ends, eager or lazy: its hard phase is
        // that instant plus `grace`, however late the relay observes it.
        let egress_end = self.grace.map(|grace| {
            let end = Scope::new().with_grace(grace);
            egress_stream
                .extensions()
                .insert(TransportEndSignal::new(end.clone_weak()));
            end.into_weak_scope()
        });
        let forwarding = ValidateRequestHeaderLayer::custom(
            self.authority.clone().map(BoundAuthority::for_forwarding),
        );
        let relay_state = if egress_is_h2 {
            let scope = request_scope.clone();
            let (conn, peer_handle) = tokio::time::timeout_at(
                deadline,
                http2_eager_handshake::<_, Body>(egress_stream, scope),
            )
            .await
            .map_err(|_elapsed| {
                BoxError::from_static_str("upstream H2 handshake deadline elapsed")
            })??;
            match tokio::time::timeout_at(deadline, peer_handle.await_settings()).await {
                Ok(Some(peer)) => {
                    let limits = ingress_stream
                        .extensions()
                        .get_ref::<H2SettingsLimits>()
                        .copied()
                        .unwrap_or_default();
                    let mut params = ingress_stream
                        .extensions()
                        .get_ref::<H2ServerContextParams>()
                        .cloned()
                        .unwrap_or_default();
                    if params.initial_settings.is_some() {
                        tracing::debug!(
                            "HTTP MITM Relay: explicit ingress H2 SETTINGS used as configured"
                        );
                    } else if let Some(settings) = fit_h2_settings(&peer.0, &limits, true) {
                        if settings.config.max_header_list_size.is_none() {
                            params
                                .max_header_list_size
                                .get_or_insert(limits.header_list_size);
                        }
                        params.initial_settings = Some(Arc::new(settings));
                        ingress_stream.extensions().insert(params);
                    }
                }
                Ok(None) => {
                    return Err(BoxError::from_static_str(
                        "upstream closed before initial H2 SETTINGS",
                    ));
                }
                Err(_elapsed) => tracing::debug!(
                    "HTTP MITM Relay: upstream H2 SETTINGS late; ingress uses its own"
                ),
            }
            let health = egress_connection_health(&conn);
            egress_health.send_replace(Some(health.clone()));
            let client = (
                RemoveRequestHeaderLayer::hop_by_hop(),
                self.middleware.clone(),
                RemoveResponseHeaderLayer::hop_by_hop(),
                forwarding,
            )
                .layer(conn);
            RelayState::Http2 { client, health }
        } else {
            RelayState::new(
                egress_stream,
                (
                    RemoveRequestHeaderLayer::hop_by_hop(),
                    self.middleware.clone(),
                    RemoveResponseHeaderLayer::hop_by_hop(),
                    forwarding,
                ),
            )
        };

        let forbidden_trailers = self.forbidden_trailers.clone();
        let authority = self.authority.clone();
        let error_response = self.error_response.clone();
        // The ingress drains once the h2 egress stops taking requests (GOAWAY included), and is
        // cut `grace` after the egress transport ended; the server makes its connection a child.
        let Ok(relay_scope) = enter_scope_with(ingress_stream.extensions(), &self.scope) else {
            return Err(BoxError::from_static_str("the ingress scope is closed"));
        };
        let relay_scope = relay_scope.with_signal(egress_h2_gone(egress_health_rx));
        let relay_scope = match egress_end {
            Some(end) => relay_scope.with_hard_signal(end.aborted()),
            None => relay_scope,
        };
        // Aborting the relay scope cuts the ingress: its I/O, and the server's connection with it.
        let close_ingress = relay_scope.clone_weak();
        let abort_on_drop = close_ingress.clone();
        let mut abort_on_drop = DropGuard::new(move || abort_on_drop.abort(CLOSE_INGRESS));
        let relay_state = Arc::new((Mutex::new(relay_state), self.upgrade_fallback.clone()));
        let result = http_server
            .serve(
                AbortableIo::new(&relay_scope, ingress_stream),
                service_fn(move |req: Request| {
                    // Inherited by the forwarded request and the upstream's response.
                    req.extensions().insert(forbidden_trailers.clone());
                    let relay_state = relay_state.clone();
                    let authority = authority.clone();
                    let error_response = error_response.clone();
                    let close_ingress = close_ingress.clone();
                    let scope = request_scope.clone();
                    let egress_health = egress_health.clone();
                    async move {
                        let req = match authority.validate(req).await {
                            Ok(req) => req,
                            Err(response) => return Ok(response),
                        };
                        let version = req.version();
                        let upgrade = begin_upgrade(&req, &close_ingress);
                        let (relay_state, forwarding) = &*relay_state;
                        let mut resp = handle_relay_request(
                            relay_state,
                            req,
                            scope,
                            close_ingress,
                            &egress_health,
                            &error_response,
                        )
                        .await;
                        finish_upgrade(upgrade, &mut resp, forwarding);
                        // Hop sanitation has already consumed received framing headers.
                        // Use decoder metadata, while respecting framing originated by middleware.
                        if matches!(version, Version::HTTP_10 | Version::HTTP_11)
                            && resp.extensions().get_ref::<OriginalResponseBodyFraming>()
                                == Some(&OriginalResponseBodyFraming::CloseDelimited)
                            && ![
                                header::CONTENT_LENGTH,
                                header::TRANSFER_ENCODING,
                                header::TRAILER,
                            ]
                            .iter()
                            .any(|name| resp.headers().contains_key(name))
                        {
                            resp.extensions().insert(CloseDelimitedResponse);
                        }
                        Ok(resp)
                    }
                }),
            )
            .await
            .context("serve HTTP MITM relay");
        if result.is_ok() {
            // HTTP/1 can hand off both sockets before the relay task ends.
            _ = relay_scope.join().await;
            abort_on_drop.disarm();
        }

        tracing::debug!("HTTP MITM Relay: Shutdown: done");
        result
    }
}

fn begin_upgrade(req: &Request, close_ingress: &WeakScope) -> Option<(UpgradeDispatch, Scope)> {
    let upgrade = UpgradeDispatch::begin(req)?;
    let scope = close_ingress.try_hold().ok()?;
    attach_scope(req.extensions(), &scope);
    Some((upgrade, scope))
}

fn finish_upgrade(
    upgrade: Option<(UpgradeDispatch, Scope)>,
    response: &mut Response,
    forwarding: &UpgradeFallback,
) {
    let Some((upgrade, scope)) = upgrade else {
        return;
    };
    let Some(fallback) = upgrade.finish(response) else {
        return;
    };
    let forwarding = forwarding.0.clone();
    scope.into_spawn_task(async move {
        let result = match fallback.await {
            Ok(bridge) => forwarding.serve(bridge).await,
            Err(error) => Err(error),
        };
        if let Err(error) = result {
            tracing::debug!(%error, "HTTP MITM relay upgrade failed");
        }
    });
}

/// Why a relay cuts its ingress on its own.
const CLOSE_INGRESS: Cause = Cause::Reason("MITM relay closes the ingress");

#[derive(Debug, Clone, Copy)]
enum RelayMode {
    Http1,
    Http2,
}

impl RelayMode {
    fn as_str(self) -> &'static str {
        match self {
            Self::Http1 => "http1",
            Self::Http2 => "http2",
        }
    }
}

impl TryFrom<Version> for RelayMode {
    type Error = BoxError;

    fn try_from(version: Version) -> Result<Self, Self::Error> {
        match version {
            Version::HTTP_2 => Ok(Self::Http2),
            Version::HTTP_09 | Version::HTTP_10 | Version::HTTP_11 => Ok(Self::Http1),
            version => Err(
                BoxError::from_static_str("unsupported request version for MITM relay")
                    .context_debug_field("version", version),
            ),
        }
    }
}

enum RelayState<Egress, Middleware>
where
    Egress: Io + Unpin + ExtensionsRef,
    Middleware: Layer<HttpClientService<Body>>,
{
    Uninitialized {
        egress_stream: Option<Egress>,
        middleware: Middleware,
    },
    Http1 {
        client: Middleware::Service,
    },
    Http2 {
        client: Middleware::Service,
        health: Arc<ConnectionHealthWatcher>,
    },
    Closed,
}

/// Egress h2 connection health, published once that connection exists:
/// before serving ingress (eager) or on the first request (lazy).
type EgressHealth = watch::Sender<Option<Arc<ConnectionHealthWatcher>>>;

fn egress_connection_health(conn: &HttpClientService<Body>) -> Arc<ConnectionHealthWatcher> {
    conn.extensions()
        .get_arc_or_insert(|| Arc::new(ConnectionHealthWatcher::default()))
}

/// Resolves once the egress h2 connection can no longer take requests
/// (EOF, GOAWAY, connection error), so ingress can be told with a
/// graceful GOAWAY instead of finding out on its next request.
async fn egress_h2_gone(mut egress_health: watch::Receiver<Option<Arc<ConnectionHealthWatcher>>>) {
    let health = match egress_health.wait_for(Option::is_some).await {
        Ok(health) => health.clone(),
        Err(_) => None,
    };
    let Some(health) = health else {
        // never an h2 egress: nothing to follow
        return std::future::pending().await;
    };
    let mut changed = health.watch();
    while health.health() != ConnectionHealth::Broken {
        if changed.changed().await.is_none() {
            break;
        }
    }
    tracing::debug!("egress h2 connection is gone: gracefully shut down ingress");
}

impl<Egress, Middleware> RelayState<Egress, Middleware>
where
    Egress: Io + Unpin + ExtensionsRef,
    Middleware: Layer<HttpClientService<Body>>,
{
    fn new(egress_stream: Egress, middleware: Middleware) -> Self {
        Self::Uninitialized {
            egress_stream: Some(egress_stream),
            middleware,
        }
    }
}

async fn handle_relay_request<Egress, Middleware>(
    relay_state: &Mutex<RelayState<Egress, Middleware>>,
    req: Request,
    scope: WeakScope,
    close_ingress: WeakScope,
    egress_health: &EgressHealth,
    error_response: &ErrorResponse,
) -> Response
where
    Egress: Io + Unpin + ExtensionsRef,
    Middleware: Layer<
            HttpClientService<Body>,
            Service: Service<Request, Output = Response, Error: Into<BoxError>> + Clone,
        > + Clone,
{
    let method = req.method().clone();
    let uri = req.uri().clone();
    let version = req.version();

    let respond = |reason| {
        error_response.build(
            RelayErrorContext {
                version,
                method: &method,
                uri: &uri,
                reason,
            },
            &close_ingress,
        )
    };
    let relay_mode = match RelayMode::try_from(version) {
        Ok(mode) => mode,
        Err(err) => {
            tracing::debug!("failed to derive relay mode from request version: {err}");
            return respond(RelayErrorReason::ProtocolMismatch);
        }
    };
    tracing::trace!(
        http.request.method = %method,
        url.full = %uri,
        ?version,
        mode = relay_mode.as_str(),
        "dispatching request on MITM relay egress"
    );

    let result = match relay_mode {
        RelayMode::Http1 => {
            let mut state = relay_state.lock().await;
            serve_http1_request(&mut *state, req, scope, &method, &uri, version).await
        }
        RelayMode::Http2 => {
            // Acquire-release: only briefly grab the state lock to
            // ensure the egress h2 client is connected, then drop
            // it. The actual upstream serve must NOT hold the lock
            // (see `serve_http2_request` rationale).
            let client_and_req = {
                let mut state = relay_state.lock().await;
                relay_connect_http2_if_needed(&mut *state, req, scope, egress_health).await
            };

            match client_and_req {
                Ok((client, health, req)) => {
                    serve_http2_request(&client, &health, req, &method, &uri, version).await
                }
                Err(reason) => Err(reason),
            }
        }
    };
    match result {
        Ok(resp) => {
            tracing::trace!(
                http.request.method = %method,
                url.full = %uri,
                ?version,
                http.response.status_code = resp.status().as_u16(),
                "received response from MITM relay egress"
            );
            resp
        }
        Err(reason) => respond(reason),
    }
}

async fn serve_http1_request<Egress, Middleware>(
    state: &mut RelayState<Egress, Middleware>,
    req: Request,
    scope: WeakScope,
    method: &Method,
    uri: &Uri,
    version: Version,
) -> Result<Response, RelayErrorReason>
where
    Egress: Io + Unpin + ExtensionsRef,
    Middleware: Layer<
            HttpClientService<Body>,
            Service: Service<Request, Output = Response, Error: Into<BoxError>> + Clone,
        > + Clone,
{
    let req = relay_connect_http1_if_needed(state, req, scope).await?;

    match state {
        RelayState::Http1 { client } => {
            let result = client.serve(req).await.into_box_error();
            match result {
                Ok(mut resp) => {
                    if resp.extensions().contains::<ConnectionClose>()
                        && !resp.extensions().contains::<OnUpgrade>()
                    {
                        tracing::debug!(
                            http.request.method = %method,
                            url.full = %uri,
                            http.version = %resp.version(),
                            "upstream closed fixed HTTP/1 MITM relay connection"
                        );
                        *state = RelayState::Closed;
                        if resp.version() == Version::HTTP_11 {
                            resp.headers_mut()
                                .insert(header::CONNECTION, HeaderValue::from_static("close"));
                        }
                    }
                    Ok(resp)
                }
                Err(err) => {
                    tracing::debug!(
                        http.request.method = %method,
                        url.full = %uri,
                        ?version,
                        "upstream MITM relay request failed: {err}"
                    );
                    *state = RelayState::Closed;
                    Err(RelayErrorReason::RequestFailed)
                }
            }
        }
        RelayState::Closed => Err(RelayErrorReason::EgressClosed),
        RelayState::Http2 { .. } | RelayState::Uninitialized { .. } => {
            *state = RelayState::Closed;
            Err(RelayErrorReason::ProtocolMismatch)
        }
    }
}

async fn relay_connect_http1_if_needed<Egress, Middleware>(
    state: &mut RelayState<Egress, Middleware>,
    req: Request,
    scope: WeakScope,
) -> Result<Request, RelayErrorReason>
where
    Egress: Io + Unpin + ExtensionsRef,
    Middleware: Layer<
            HttpClientService<Body>,
            Service: Service<Request, Output = Response, Error: Into<BoxError>> + Clone,
        > + Clone,
{
    match state {
        RelayState::Http1 { .. } => Ok(req),
        RelayState::Http2 { .. } => {
            tracing::debug!("received HTTP/1 relay request on HTTP/2 relay state; closing relay");
            *state = RelayState::Closed;
            Err(RelayErrorReason::ProtocolMismatch)
        }
        RelayState::Closed => Err(RelayErrorReason::EgressClosed),
        RelayState::Uninitialized { .. } => {
            let req = connect_relay(state, req, scope).await?;
            if let RelayState::Http1 { .. } = state {
                Ok(req)
            } else {
                tracing::debug!("failed to initialize HTTP/1 relay state from first request");
                *state = RelayState::Closed;
                Err(RelayErrorReason::ProtocolMismatch)
            }
        }
    }
}

async fn relay_connect_http2_if_needed<Egress, Middleware>(
    state: &mut RelayState<Egress, Middleware>,
    req: Request,
    scope: WeakScope,
    egress_health: &EgressHealth,
) -> Result<(Middleware::Service, Arc<ConnectionHealthWatcher>, Request), RelayErrorReason>
where
    Egress: Io + Unpin + ExtensionsRef,
    Middleware: Layer<
            HttpClientService<Body>,
            Service: Service<Request, Output = Response, Error: Into<BoxError>> + Clone,
        > + Clone,
{
    match state {
        RelayState::Http2 { client, health } => Ok((client.clone(), health.clone(), req)),
        RelayState::Http1 { .. } => {
            tracing::debug!("received HTTP/2 relay request on HTTP/1 relay state; closing relay");
            *state = RelayState::Closed;
            Err(RelayErrorReason::ProtocolMismatch)
        }
        RelayState::Closed => Err(RelayErrorReason::EgressClosed),
        RelayState::Uninitialized { .. } => {
            let req = connect_relay(state, req, scope).await?;
            if let RelayState::Http2 { client, health } = state {
                egress_health.send_replace(Some(health.clone()));
                Ok((client.clone(), health.clone(), req))
            } else {
                tracing::debug!("failed to initialize HTTP/2 relay state from first request");
                *state = RelayState::Closed;
                Err(RelayErrorReason::ProtocolMismatch)
            }
        }
    }
}

async fn connect_relay<Egress, Middleware>(
    state: &mut RelayState<Egress, Middleware>,
    req: Request,
    scope: WeakScope,
) -> Result<Request, RelayErrorReason>
where
    Egress: Io + Unpin + ExtensionsRef,
    Middleware: Layer<
            HttpClientService<Body>,
            Service: Service<Request, Output = Response, Error: Into<BoxError>> + Clone,
        > + Clone,
{
    let RelayState::Uninitialized {
        egress_stream,
        middleware,
    } = state
    else {
        return Ok(req);
    };

    let Some(egress_stream) = egress_stream.take() else {
        *state = RelayState::Closed;
        return Err(RelayErrorReason::EgressClosed);
    };

    // The lazy connector reads request-scoped knobs, whereas the eager connector
    // reads the IO. Carry the relay's egress budget across without replacing an
    // explicit request override.
    if let Some(egress_params) = egress_stream
        .extensions()
        .get_ref::<H2ClientContextParams>()
    {
        let mut params = req
            .extensions()
            .get_ref::<H2ClientContextParams>()
            .cloned()
            .unwrap_or_else(|| egress_params.clone());
        if params.max_header_list_size.is_none() {
            params.max_header_list_size = egress_params.max_header_list_size;
        }
        req.extensions().insert(params);
    }
    // The egress IO sets the outer whitespace policy, as it does eagerly.
    match http_connect_with(egress_stream, req, scope, ResponseLimits::RELAY_EGRESS).await {
        Ok(EstablishedClientConnection { input, conn }) => {
            let version = input.version();
            match RelayMode::try_from(version) {
                Ok(RelayMode::Http1) => {
                    let client = middleware.layer(conn);
                    *state = RelayState::Http1 { client };
                    Ok(input)
                }
                Ok(RelayMode::Http2) => {
                    let health = egress_connection_health(&conn);
                    let client = middleware.layer(conn);
                    *state = RelayState::Http2 { client, health };
                    Ok(input)
                }
                Err(err) => {
                    tracing::debug!("failed to derive relay mode after egress connect: {err}");
                    *state = RelayState::Closed;
                    Err(RelayErrorReason::ProtocolMismatch)
                }
            }
        }
        Err(err) => {
            tracing::debug!("failed to establish egress HTTP connection: {err}");
            *state = RelayState::Closed;
            Err(RelayErrorReason::EgressConnectFailed)
        }
    }
}

async fn serve_http2_request<Client>(
    client: &Client,
    health: &ConnectionHealthWatcher,
    req: Request,
    method: &Method,
    uri: &Uri,
    version: Version,
) -> Result<Response, RelayErrorReason>
where
    Client: Service<Request, Output = Response, Error: Into<BoxError>>,
{
    // No relay state lock across the upstream serve: h2 streams share
    // one `RelayState`, holding it would serialise all of them.
    //
    // Egress failures never cut the ingress connection: other ingress
    // streams may still be finishing on the same egress connection (e.g.
    // after an upstream graceful GOAWAY). Once egress is gone for good,
    // `egress_h2_gone` winds ingress down with a graceful GOAWAY.
    //
    // Retry safety is judged over every egress attempt middleware made
    // for this request (redirects, retries), never the final error alone:
    // an earlier hop may have reached the origin.
    let attempts = req
        .extensions()
        .insert_arc(Arc::new(SendAttempts::default()));
    let result = client.serve(req).await.map_err(Into::into);
    if attempts.none_processed() {
        // even when middleware already turned the failure into a response
        tracing::debug!(
            http.request.method = %method,
            url.full = %uri,
            ?version,
            egress.broken = health.health() == ConnectionHealth::Broken,
            "MITM relay request never processed by egress: refuse it (retry safe)"
        );
        return Err(RelayErrorReason::NeverProcessed);
    }
    match result {
        Ok(resp) => Ok(resp),
        Err(err) => {
            tracing::debug!(
                http.request.method = %method,
                url.full = %uri,
                ?version,
                egress.broken = health.health() == ConnectionHealth::Broken,
                "upstream MITM relay request failed: {err}"
            );
            Err(RelayErrorReason::RequestFailed)
        }
    }
}

/// `peer`'s initial SETTINGS in wire order, lowered to the local hop's `limits`.
///
/// Repeated and GREASE (`0x?a?a`) entries are kept, other unknown ones dropped.
/// Entries beyond the retained count are dropped, as is a server's ENABLE_PUSH
/// other than 0 (RFC 9113 §6.5.2). Every change is traced; `None` means the hop
/// uses its own SETTINGS. Omitted header-list caps fall back to `limits` in the
/// relay; omitted concurrent-stream caps stay enforced by the hop natively.
fn fit_h2_settings(peer: &Settings, limits: &H2SettingsLimits, server: bool) -> Option<Settings> {
    let entries: Vec<Setting> = match &peer.observation {
        Some(observation) if observation.complete => observation.entries.to_vec(),
        _ => peer.encoded_entries().collect(),
    };
    if entries.len() > limits.entries {
        tracing::debug!(
            count = entries.len(),
            "HTTP MITM Relay: drops H2 SETTINGS entries beyond its retained count"
        );
    }
    let fitted: Box<[Setting]> = entries
        .into_iter()
        .take(limits.entries)
        .filter_map(|setting| {
            let ceiling = match setting.id {
                SettingId::HeaderTableSize => limits.header_table_ceiling(),
                SettingId::MaxFrameSize => limits.frame_size_ceiling(),
                SettingId::MaxHeaderListSize => limits.header_list_size,
                SettingId::MaxConcurrentStreams => limits.max_concurrent_streams,
                SettingId::EnablePush if server && setting.value != 0 => {
                    tracing::debug!("HTTP MITM Relay: drops a server's H2 ENABLE_PUSH");
                    return None;
                }
                // A peer may act on an extension it understands and this relay does not.
                SettingId::Unknown(id) if !setting.id.is_grease() => {
                    tracing::debug!(
                        id,
                        "HTTP MITM Relay: drops an unsupported H2 SETTINGS entry"
                    );
                    return None;
                }
                _ => u32::MAX,
            };
            if setting.value > ceiling {
                tracing::debug!(
                    id = ?setting.id,
                    value = setting.value,
                    ceiling,
                    "HTTP MITM Relay: lowers H2 SETTINGS value to the local limit"
                );
            }
            Some(Setting {
                id: setting.id,
                value: setting.value.min(ceiling),
            })
        })
        .collect();
    Settings::from_ordered_entries(fitted)
        .inspect_err(|error| {
            tracing::debug!(%error, "HTTP MITM Relay: mirrored H2 SETTINGS unusable");
        })
        .ok()
}

#[cfg(test)]
mod tests {
    use rama_utils::octets::kib_u32;

    use super::*;

    fn literal(entries: &[(u16, u32)]) -> Settings {
        Settings::from_ordered_entries(
            entries
                .iter()
                .map(|&(id, value)| Setting {
                    id: SettingId::from(id),
                    value,
                })
                .collect(),
        )
        .unwrap()
    }

    fn entries(settings: &Settings) -> Vec<(u16, u32)> {
        settings
            .observation
            .as_ref()
            .unwrap()
            .entries
            .iter()
            .map(|setting| (u16::from(setting.id), setting.value))
            .collect()
    }

    #[test]
    fn a_hook_never_answers_a_failed_tunnel_or_switch_as_established() {
        let error_response = ErrorResponse {
            handler: Some(Arc::new(|context: RelayErrorContext<'_>| {
                let mut response = Response::new(Body::from("hook"));
                if context.uri.path_or_root().as_ref() == "/switch" {
                    *response.status_mut() = StatusCode::SWITCHING_PROTOCOLS;
                } else if context.uri.path_or_root().as_ref() == "/early" {
                    *response.status_mut() = StatusCode::EARLY_HINTS;
                }
                response
            })),
            abort_on_middleware_error: false,
        };
        let connect: Uri = Uri::parse_authority_form("origin.example:443").unwrap();
        let switch: Uri = "http://origin.example/switch".parse().unwrap();
        let plain: Uri = "http://origin.example/".parse().unwrap();
        let early: Uri = "http://origin.example/early".parse().unwrap();
        for version in [Version::HTTP_11, Version::HTTP_2, Version::HTTP_3] {
            for (method, uri, status) in [
                (Method::CONNECT, &connect, StatusCode::BAD_GATEWAY),
                (Method::GET, &switch, StatusCode::BAD_GATEWAY),
                (Method::GET, &early, StatusCode::BAD_GATEWAY),
                (Method::GET, &plain, StatusCode::OK),
            ] {
                let response = error_response.build(
                    RelayErrorContext {
                        version,
                        method: &method,
                        uri,
                        reason: RelayErrorReason::RequestFailed,
                    },
                    &WeakScope::detached(),
                );
                assert_eq!(response.status(), status, "{version:?} {method} {uri}");
            }
        }
    }

    #[test]
    fn configured_middleware_failure_refuses_upgrade_and_only_aborts_http1() {
        let connect = Uri::parse_authority_form("origin.example:443").unwrap();
        let switch = "http://origin.example/switch".parse().unwrap();
        for (version, method, uri, offered) in [
            (Version::HTTP_11, Method::CONNECT, &connect, StatusCode::OK),
            (
                Version::HTTP_11,
                Method::GET,
                &switch,
                StatusCode::SWITCHING_PROTOCOLS,
            ),
            (Version::HTTP_2, Method::CONNECT, &connect, StatusCode::OK),
        ] {
            let ingress = Scope::new();
            let relay = HttpMitmRelay::new(ingress.clone_weak())
                .with_http_middleware(ArcLayer::new())
                .with_error_response(move |_| {
                    let mut response = Response::new(Body::empty());
                    *response.status_mut() = offered;
                    response
                });
            let response = relay.error_response.build(
                RelayErrorContext {
                    version,
                    method: &method,
                    uri,
                    reason: RelayErrorReason::RequestFailed,
                },
                &ingress.clone_weak(),
            );
            assert_eq!(response.status(), StatusCode::BAD_GATEWAY);
            assert_eq!(ingress.is_aborted(), version == Version::HTTP_11);
        }
    }

    #[test]
    fn mirrored_h2_settings_keep_order_and_lower_or_drop_only_what_cannot_hold() {
        let limits = H2SettingsLimits::default();
        let peer = literal(&[
            (0x4a4a, 7),
            (0xface, 9),
            (1, mib_u32(1)),
            (2, 1),
            (5, (1 << 24) - 1),
            (1, 4096),
        ]);
        let fitted = |server| entries(&fit_h2_settings(&peer, &limits, server).unwrap());
        // A client may allow pushes; GREASE and repeated entries keep their place,
        // other unknown entries are dropped.
        assert_eq!(
            fitted(false),
            [(0x4a4a, 7), (1, 65536), (2, 1), (5, mib_u32(1)), (1, 4096)]
        );
        // A server must not send ENABLE_PUSH=1 (RFC 9113 §6.5.2); 0 is allowed.
        assert_eq!(
            fitted(true),
            [(0x4a4a, 7), (1, 65536), (5, mib_u32(1)), (1, 4096)]
        );
        let zero = literal(&[(2, 0)]);
        assert_eq!(
            entries(&fit_h2_settings(&zero, &limits, true).unwrap()),
            [(2, 0)]
        );
        let mut few = limits;
        few.entries = 2;
        assert_eq!(
            entries(&fit_h2_settings(&peer, &few, false).unwrap()),
            [(0x4a4a, 7)]
        );
    }

    #[test]
    fn mirrored_h2_settings_keep_browser_values_and_lower_oversized_caps() {
        let limits = H2SettingsLimits::default();
        let browser = literal(&[(3, 256), (6, kib_u32(256))]);
        let oversized = literal(&[(3, 100_000), (6, mib_u32(16))]);
        for server in [false, true] {
            assert_eq!(
                entries(&fit_h2_settings(&browser, &limits, server).unwrap()),
                [(3, 256), (6, kib_u32(256))]
            );
            assert_eq!(
                entries(&fit_h2_settings(&oversized, &limits, server).unwrap()),
                [(3, 1000), (6, kib_u32(256))]
            );
        }
    }

    #[test]
    fn limits_below_protocol_minimums_never_fail_a_mirrored_frame() {
        let mut tiny = H2SettingsLimits::default();
        tiny.header_table_size = 0;
        tiny.frame_size = 0;
        for peer in [literal(&[]), literal(&[(1, 65536), (5, mib_u32(1))])] {
            let fitted = fit_h2_settings(&peer, &tiny, true).unwrap();
            tiny.validate(&fitted).unwrap();
        }
    }
}
