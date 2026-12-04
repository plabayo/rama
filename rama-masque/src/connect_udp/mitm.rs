//! Relay a client's own CONNECT-UDP session to its chosen proxy.
//!
//! These adapters validate successful responses. A configured URI template can expose
//! the requested target for policy. The chosen proxy resolves names, validates requests and
//! owns their error responses. The default relay forwards datagrams and control
//! capsules opaquely. Use [`ConnectUdpMitmRelay`] to inspect ordinary UDP
//! within this same tunnel. The carrier HTTP version is preserved.

mod tunnel;
pub use tunnel::{
    ConnectUdpMitmRelay, ConnectUdpRelayBuffers, ConnectUdpServiceEnd, ConnectUdpTunnel,
    TunnelDatagramSender, TunnelDatagramSocket, TunnelDatagrams,
};

#[cfg(test)]
use super::ConnectUdpRequestMatcher;
use super::{
    ConnectUdpTargetHint, ConnectUdpTargetParser, InferConnectUdpTarget, TargetEvidence,
    request::request_names_connect_udp,
};
use rama_core::{
    Layer, Service,
    error::BoxError,
    extensions::{Extensions, ExtensionsRef},
    graceful::WeakScope,
    matcher::{
        Matcher,
        service::{ServiceMatch, ServiceMatcher},
    },
};
use rama_http::layer::upgrade::mitm::HttpUpgradeMitmRelayExtensions;
use rama_http::{
    Request, Response, StatusCode, Version,
    datagram::{
        HttpDatagramRelay, ViolationPolicy,
        handshake::{CapsuleHandshakeError, validate_capsule_response},
    },
    proto::ext::{HttpDatagrams, Protocol},
};
use rama_net::uri::Uri;
use std::convert::Infallible;
use std::sync::Arc;

fn selected<B: Send + 'static>(request: &Request<B>, matcher: &impl Matcher<Request<B>>) -> bool {
    // Most intercepted traffic is ordinary HTTP. Classify before allocating
    // matcher metadata, and leave request validity to the client's chosen proxy.
    if !matches!(
        request.version(),
        Version::HTTP_11 | Version::HTTP_2 | Version::HTTP_3
    ) || !request_names_connect_udp(request)
    {
        return false;
    }
    let extensions = Extensions::new();
    if !matcher.matches(Some(&extensions), request) {
        return false;
    }
    request.extensions().extend(&extensions);
    request.extensions().insert(HttpDatagrams);
    true
}

fn accepted<B>(version: Version, response: &Response<B>) -> Result<bool, CapsuleHandshakeError> {
    if !response.status().is_success() && response.status() != StatusCode::SWITCHING_PROTOCOLS {
        return Ok(false);
    }
    // Preserve the endpoint client's tolerance for ignorable response fields.
    // Status and upgrade-token checks still establish that a tunnel was accepted.
    validate_capsule_response(
        version,
        &Protocol::CONNECT_UDP,
        response,
        ViolationPolicy::Ignore,
    )?;
    response.extensions().insert(HttpDatagrams);
    Ok(true)
}

/// Bounded opaque forwarding, with the same two-minute idle default as a
/// CONNECT-UDP socket. A half-close allows five seconds for the other direction
/// to drain. Shutdown and errors abort both stream-local transports.
#[must_use]
pub fn relay(scope: impl Into<WeakScope>) -> HttpDatagramRelay {
    let scope = scope.into();
    HttpDatagramRelay::new(super::session_config()).with_scope(scope)
}

/// Select a CONNECT-UDP handler for an HTTP/1.1, HTTP/2 or HTTP/3 MITM relay.
///
/// Install in [`HttpUpgradeMitmRelayLayer`](rama_http::layer::upgrade::mitm::HttpUpgradeMitmRelayLayer)
/// alongside WebSocket and CONNECT matchers. The matcher marks the outgoing
/// request and the validated acceptance response with [`HttpDatagrams`]. Refused
/// responses pass through. Malformed successful handshakes fail before upgrading.
/// HTTP/3 can use native QUIC DATAGRAM frames when negotiated or reliable Capsules.
/// Supply [`ConnectUdpMitmRelay`] to inspect UDP while forwarding other tunnel messages.
/// Use [`ConnectUdpMitmLayer`] to opt into the relay's datagram fallback instead
/// of supplying a handler.
#[derive(Debug, Clone)]
pub struct ConnectUdpRelayRequestMatcher<S = HttpDatagramRelay, M = bool> {
    relay_svc: S,
    matcher: M,
    target_parser: TargetParser,
}

#[derive(Debug, Clone)]
enum TargetParser {
    Inferred(InferConnectUdpTarget),
    Custom(Arc<dyn ConnectUdpTargetParser>),
}

impl ConnectUdpTargetParser for TargetParser {
    #[inline(always)]
    fn parse_target(&self, uri: &Uri) -> Option<ConnectUdpTargetHint> {
        match self {
            Self::Inferred(parser) => parser.parse_target(uri),
            Self::Custom(parser) => parser.parse_target(uri),
        }
    }
}

impl Default for ConnectUdpRelayRequestMatcher {
    fn default() -> Self {
        Self::default_with_scope(WeakScope::detached())
    }
}

impl ConnectUdpRelayRequestMatcher {
    /// Use bounded opaque forwarding with the supplied shutdown scope.
    #[must_use]
    pub fn default_with_scope(scope: impl Into<WeakScope>) -> Self {
        let scope = scope.into();
        Self::new(relay(scope))
    }
}

impl<S> ConnectUdpRelayRequestMatcher<S> {
    /// Use a relay service, optionally decorated with ordinary Rama layers.
    /// The default [`InferConnectUdpTarget`] attaches a hint when the URI yields
    /// an unambiguous target. Only a known template also sets [`ConnectUdpTunnel::target`].
    #[must_use]
    pub fn new(relay_svc: S) -> Self {
        Self {
            relay_svc,
            matcher: true,
            target_parser: TargetParser::Inferred(InferConnectUdpTarget::default()),
        }
    }
}

impl<S, M> ConnectUdpRelayRequestMatcher<S, M> {
    rama_utils::macros::generate_set_and_with! {
        /// Replace the default [`InferConnectUdpTarget`] parser. A known
        /// template supplies the requested target. Heuristics and custom parsers
        /// can supply a [`ConnectUdpTargetHint`](super::ConnectUdpTargetHint).
        /// Extraction failure leaves the tunnel eligible for selection.
        pub fn target_extraction(mut self, parser: impl ConnectUdpTargetParser) -> Self {
            self.target_parser = TargetParser::Custom(Arc::new(parser));
            self
        }
    }

    /// Select sessions by destination, headers or connection metadata.
    /// A non-match leaves the request to other handlers; it does not deny access.
    /// Use HTTP policy middleware to reject a request before forwarding it.
    /// Matcher metadata is attached to the request. To pass selected metadata to
    /// the relay service, use HTTP middleware to copy those values into the
    /// request's own `HttpUpgradeMitmRelayExtensions` selection.
    #[must_use]
    pub fn with_matcher<N>(self, matcher: N) -> ConnectUdpRelayRequestMatcher<S, N> {
        ConnectUdpRelayRequestMatcher {
            relay_svc: self.relay_svc,
            matcher,
            target_parser: self.target_parser,
        }
    }
}

impl<S, M, B> ServiceMatcher<Request<B>> for ConnectUdpRelayRequestMatcher<S, M>
where
    S: Clone + Send + Sync + 'static,
    M: Matcher<Request<B>>,
    B: Send + 'static,
{
    type Service = ConnectUdpRelayResponseMatcher<S>;
    type Error = Infallible;
    type ModifiedInput = Request<B>;

    async fn match_service(
        &self,
        request: Request<B>,
    ) -> Result<ServiceMatch<Request<B>, Self::Service>, Infallible> {
        let service = if selected(&request, &self.matcher) {
            if let Some(hint) = self.target_parser.parse_target(request.uri()) {
                let extensions = request.extensions();
                let selected = &extensions
                    .self_get_ref_or_insert(HttpUpgradeMitmRelayExtensions::default)
                    .0;
                if hint.evidence == TargetEvidence::KnownTemplate {
                    selected.insert(hint.target.clone());
                }
                selected.insert(hint);
            }

            Some(ConnectUdpRelayResponseMatcher {
                version: request.version(),
                relay_svc: self.relay_svc.clone(),
            })
        } else {
            None
        };
        Ok(ServiceMatch {
            input: request,
            service,
        })
    }
}

/// The response half of [`ConnectUdpRelayRequestMatcher`].
#[derive(Debug, Clone)]
pub struct ConnectUdpRelayResponseMatcher<S> {
    version: Version,
    relay_svc: S,
}

impl<S, B> ServiceMatcher<Response<B>> for ConnectUdpRelayResponseMatcher<S>
where
    S: Clone + Send + Sync + 'static,
    B: Send + 'static,
{
    type Service = S;
    type Error = BoxError;
    type ModifiedInput = Response<B>;

    async fn match_service(
        &self,
        response: Response<B>,
    ) -> Result<ServiceMatch<Response<B>, S>, BoxError> {
        Ok(ServiceMatch {
            service: accepted(self.version, &response)?.then(|| self.relay_svc.clone()),
            input: response,
        })
    }

    async fn into_match_service(
        self,
        response: Response<B>,
    ) -> Result<ServiceMatch<Response<B>, S>, BoxError> {
        Ok(ServiceMatch {
            service: accepted(self.version, &response)?.then_some(self.relay_svc),
            input: response,
        })
    }
}

/// Mark CONNECT-UDP handshakes for an HTTP/3 MITM relay's datagram fallback.
///
/// The layer marks the request and its validated acceptance response with
/// [`HttpDatagrams`], leaving unclaimed tunnels to
/// [`Http3MitmRelay::with_datagram_fallback`](https://ramaproxy.org/book/proxies/mitm.html#http3-datagram-fallback).
/// Enable bounded datagrams on both QUIC transports for native forwarding.
/// Reliable Capsules can use the upgraded byte streams.
/// Use [`ConnectUdpRelayRequestMatcher`] when middleware should select its own
/// handler for the upgrade.
#[derive(Debug, Clone)]
pub struct ConnectUdpMitmLayer<M = bool> {
    matcher: M,
}

impl Default for ConnectUdpMitmLayer {
    fn default() -> Self {
        Self::new()
    }
}

impl ConnectUdpMitmLayer {
    /// Select all CONNECT-UDP handshakes.
    #[must_use]
    pub const fn new() -> Self {
        Self { matcher: true }
    }
}

impl<M> ConnectUdpMitmLayer<M> {
    /// Select sessions with an ordinary Rama matcher after protocol classification.
    /// A non-match is not an access denial; use HTTP middleware to reject requests.
    /// Matcher metadata is request-local. Use HTTP middleware to copy values
    /// for the upgraded ingress into the request's own
    /// `HttpUpgradeMitmRelayExtensions` selection.
    #[must_use]
    pub fn with_matcher<N>(self, matcher: N) -> ConnectUdpMitmLayer<N> {
        ConnectUdpMitmLayer { matcher }
    }
}

impl<S, M: Clone> Layer<S> for ConnectUdpMitmLayer<M> {
    type Service = ConnectUdpMitm<S, M>;
    fn layer(&self, inner: S) -> Self::Service {
        ConnectUdpMitm {
            inner,
            matcher: self.matcher.clone(),
        }
    }
}

/// Service created by [`ConnectUdpMitmLayer`].
#[derive(Debug, Clone, ExtensionsRef)]
pub struct ConnectUdpMitm<S, M = bool> {
    inner: S,
    matcher: M,
}

impl<S, M> ConnectUdpMitm<S, M> {
    rama_utils::macros::define_inner_service_accessors!();
}

impl<S, M, B, R> Service<Request<B>> for ConnectUdpMitm<S, M>
where
    B: Send + 'static,
    R: Send + 'static,
    M: Matcher<Request<B>>,
    S: Service<Request<B>, Output = Response<R>, Error: Into<BoxError>>,
{
    type Output = Response<R>;
    type Error = BoxError;

    async fn serve(&self, request: Request<B>) -> Result<Self::Output, BoxError> {
        let selected = selected(&request, &self.matcher);
        let version = request.version();
        let response = self.inner.serve(request).await.map_err(Into::into)?;
        if selected {
            accepted(version, &response)?;
        }
        Ok(response)
    }
}

#[cfg(test)]
mod tests;
