use crate::{
    layer::remove_header::{
        coalesce_cookie_headers, remove_illegal_h2_request_headers, remove_transfer_framing_headers,
    },
    utils::{is_adaptable_upgrade, is_plain_connect, request_connect_protocol},
};
use rama_core::{
    Layer, Service,
    error::{BoxError, BoxErrorExt as _, ErrorContext, ErrorExt as _},
    extensions::{Extension, ExtensionsRef},
    futures::FutureExt as _,
    telemetry::tracing,
};
use rama_http_headers::{
    Connection, HeaderMapExt, Host, SecWebSocketKey, SecWebSocketVersion, Upgrade,
};
use rama_http_types::{
    HeaderMap, Method, Request, Version,
    conn::TargetHttpVersion,
    header::{CONTENT_LENGTH, HOST, SEC_WEBSOCKET_KEY, SEC_WEBSOCKET_VERSION},
    proto::ext::Protocol,
};
use rama_net::{
    AuthorityInputExt, Protocol as Scheme, ProtocolInputExt,
    client::{ConnectionError, ConnectionErrorKind, ConnectorService, EstablishedClientConnection},
};
use rama_utils::macros::{define_inner_service_accessors, generate_set_and_with};

#[derive(Clone, Debug, ExtensionsRef)]
/// [`ConnectorService`] which will adapt the request version if needed.
///
/// It will adapt the request version to [`TargetHttpVersion`], or the configured
/// default version
pub struct RequestVersionAdapter<S> {
    inner: S,
    default_http_version: Option<Version>,
    websocket_token_policy: WebSocketTokenPolicy,
}

impl<S> RequestVersionAdapter<S> {
    define_inner_service_accessors!();

    /// Configure the wrapped connector before sharing the adapter.
    pub fn get_mut(&mut self) -> &mut S {
        &mut self.inner
    }

    pub fn new(inner: S) -> Self {
        Self {
            inner,
            default_http_version: None,
            websocket_token_policy: WebSocketTokenPolicy::default(),
        }
    }

    generate_set_and_with! {
        /// Set default request [`Version`] which will be used if [`TargetHttpVersion`] is
        /// is not present in extensions
        pub fn default_version(mut self, version: Option<Version>) -> Self {
            self.default_http_version = version;
            self
        }
    }

    generate_set_and_with! {
        /// Set the [`WebSocketTokenPolicy`] for an HTTP/1 WebSocket upgrade sent on as
        /// HTTP/2 or HTTP/3.
        pub fn websocket_token_policy(mut self, policy: WebSocketTokenPolicy) -> Self {
            self.websocket_token_policy = policy;
            self
        }
    }
}

impl<S, Body> Service<Request<Body>> for RequestVersionAdapter<S>
where
    S: ConnectorService<Request<Body>>,
    Body: Send + 'static,
{
    type Output = EstablishedClientConnection<S::Connection, Request<Body>>;
    type Error = ConnectionError;

    // Not an `async fn` but a map of the inner future, which then keeps
    // neither the request nor a second copy of that future in its state.
    fn serve(
        &self,
        req: Request<Body>,
    ) -> impl Future<Output = Result<Self::Output, Self::Error>> + Send + '_ {
        // Capture just the policy, not a reference to the entire connector stack.
        let default_http_version = self.default_http_version;
        let websocket_token_policy = self.websocket_token_policy;
        self.inner.connect(req).map(move |established| {
        let EstablishedClientConnection {
            conn,
            input: mut req,
        } = established?;

        let version = req
            .extensions()
            .clone_to_if_absent::<TargetHttpVersion>(conn.extensions())
            .map(|version| version.0);

        match (version, default_http_version) {
            (Some(version), _) => {
                tracing::trace!(
                    "setting request version to {:?} based on configured TargetHttpVersion (was: {:?})",
                    version,
                    req.version(),
                );
                adapt_request_version_with_policy(&mut req, version, websocket_token_policy)
                    .map_err(|error| {
                    ConnectionError::local(error, ConnectionErrorKind::InvalidInput)
                        .context("request version adapter: adapt negotiated HTTP version")
                })?;
            }
            (_, Some(version)) => {
                tracing::trace!(
                    "setting request version to {:?} based on configured default http version (was: {:?})",
                    version,
                    req.version(),
                );
                adapt_request_version_with_policy(&mut req, version, websocket_token_policy)
                    .map_err(|error| {
                    ConnectionError::local(error, ConnectionErrorKind::InvalidInput)
                        .context("request version adapter: adapt default HTTP version")
                })?;

                // Since this default is now the actual target, also store this on the connection so other components
                // can see this. This is needed in case this adapter is used twice e.g. with connection pooling
                conn.extensions().insert(TargetHttpVersion(version));
            }
            (None, None) => {
                tracing::trace!(
                    "no TargetHttpVersion or default http version configured, leaving request version {:?}",
                    req.version(),
                );
            }
        }

        Ok(EstablishedClientConnection { input: req, conn })
        })
    }
}

#[derive(Clone, Debug, Default)]
/// [`ConnectorService`] layer which will adapt the request version if needed.
///
/// It will adapt the request version to [`TargetHttpVersion`], or the configured
/// default version
pub struct RequestVersionAdapterLayer {
    default_http_version: Option<Version>,
    websocket_token_policy: WebSocketTokenPolicy,
}

impl RequestVersionAdapterLayer {
    #[must_use]
    pub fn new() -> Self {
        Self {
            default_http_version: None,
            websocket_token_policy: WebSocketTokenPolicy::default(),
        }
    }

    generate_set_and_with! {
        /// Set default request [`Version`] which will be used if [`TargetHttpVersion`] is
        /// is not present in extensions
        pub fn default_version(mut self, version: Option<Version>) -> Self {
            self.default_http_version = version;
            self
        }
    }

    generate_set_and_with! {
        /// Set the [`WebSocketTokenPolicy`] for an HTTP/1 WebSocket upgrade sent on as
        /// HTTP/2 or HTTP/3.
        pub fn websocket_token_policy(mut self, policy: WebSocketTokenPolicy) -> Self {
            self.websocket_token_policy = policy;
            self
        }
    }
}

impl<S> Layer<S> for RequestVersionAdapterLayer {
    type Service = RequestVersionAdapter<S>;

    fn layer(&self, inner: S) -> Self::Service {
        RequestVersionAdapter {
            inner,
            default_http_version: self.default_http_version,
            websocket_token_policy: self.websocket_token_policy,
        }
    }
}

/// How an HTTP/1 `Upgrade: websocket` token becomes the HTTP/2 or HTTP/3 `:protocol`.
///
/// Other tokens, and the way back to HTTP/1, are always sent as received.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[non_exhaustive]
pub enum WebSocketTokenPolicy {
    /// Send the canonical `websocket` (RFC 8441 §5), which some servers match exactly.
    #[default]
    Normalize,
    /// Send the token in the case the client used.
    Preserve,
}

/// Adapt request to match the provided [`Version`]
pub fn adapt_request_version<Body>(
    request: &mut Request<Body>,
    target_version: Version,
) -> Result<(), BoxError> {
    adapt_request_version_with_policy(request, target_version, WebSocketTokenPolicy::default())
}

/// [`adapt_request_version`] with an explicit [`WebSocketTokenPolicy`].
pub fn adapt_request_version_with_policy<Body>(
    request: &mut Request<Body>,
    target_version: Version,
    websocket_token_policy: WebSocketTokenPolicy,
) -> Result<(), BoxError> {
    let request_version = request.version();
    if request_version == target_version {
        tracing::trace!(
            ?target_version,
            "request version already satisfied, skipping it"
        );
        return Ok(());
    }
    tracing::trace!(
        ?request_version,
        ?target_version,
        "changing request version"
    );

    let request_is_h1 = request_version <= Version::HTTP_11;
    let target_is_h1 = target_version <= Version::HTTP_11;

    // Translate the handshake (WebSocket method / `:protocol` form) when
    // crossing the HTTP/1 <-> HTTP/2/3 boundary. Within a class it is already correct.
    match (request_is_h1, target_is_h1) {
        (true, false) => translate_request_upgrade(request, websocket_token_policy)?,
        (false, true) => translate_request_downgrade(request)?,
        (true, true) | (false, false) => {}
    }

    // Normalize the request so it is valid for the target version (runs regardless of
    // whether the version actually changed).
    *request.version_mut() = target_version;
    ensure_valid_request_for_version(request)?;

    Ok(())
}

/// Normalize `request` so it is valid for it's configured `version`
pub fn ensure_valid_request_for_version<Body>(request: &mut Request<Body>) -> Result<(), BoxError> {
    if request.version() <= Version::HTTP_11 {
        ensure_valid_h1_request(request)
    } else {
        ensure_valid_h2_or_h3_request(request)
    }
}

/// Normalize a request so it is a valid HTTP/1.x request: ensure a `Host` header and
/// collapse multiple `Cookie` headers into one (RFC 6265 §5.4).
pub fn ensure_valid_h1_request<Body>(request: &mut Request<Body>) -> Result<(), BoxError> {
    ensure_h1_host_header(request)?;
    coalesce_cookie_headers(request.headers_mut());
    Ok(())
}

/// Normalize a request so it is a valid HTTP/2 or HTTP/3 request: ensure the
/// authority/scheme live in the URI (for the `:authority`/`:scheme` pseudo-headers) and
/// strip the connection-specific headers those versions forbid (RFC 9113 §8.2.2).
pub fn ensure_valid_h2_or_h3_request<Body>(request: &mut Request<Body>) -> Result<(), BoxError> {
    ensure_h2_or_h3_uri_authority(request)?;
    remove_illegal_h2_request_headers(request.headers_mut());
    Ok(())
}

/// The `Sec-WebSocket-Key` an Extended CONNECT WebSocket gets if it is sent on as HTTP/1,
/// chosen by [`ResponseVersionAdapter`](super::ResponseVersionAdapter) so it can check the
/// origin's `Sec-WebSocket-Accept` (RFC 6455 §4.1).
#[derive(Clone, Debug, Extension)]
#[extension(tags(http))]
pub(crate) struct DowngradeWebSocketKey(pub(crate) SecWebSocketKey);

/// Translate the handshake envelope of an HTTP/1.x request up to HTTP/2 or HTTP/3.
///
/// Converts an HTTP/1 `GET` + `Upgrade` handshake (WebSocket, CONNECT-UDP, …) into an
/// Extended CONNECT with the same `:protocol` (RFC 8441 for HTTP/2, RFC 9220 for HTTP/3).
/// Any other genuine upgrade (`h2c`, a non-`GET` upgrade) is rejected rather than
/// silently dropped. Header validity (authority, stripping illegal headers) is handled
/// separately by [`ensure_valid_h2_or_h3_request`].
fn translate_request_upgrade<Body>(
    request: &mut Request<Body>,
    websocket_token_policy: WebSocketTokenPolicy,
) -> Result<(), BoxError> {
    match request_connect_protocol(request) {
        Some(protocol) if is_adaptable_upgrade(request.method(), request.version(), &protocol) => {
            // `GET` + `Upgrade: X` -> `CONNECT` + `:protocol: X`.
            tracing::trace!(
                %protocol,
                "translating h1 upgrade into h2/h3 extended CONNECT"
            );
            *request.method_mut() = Method::CONNECT;
            if protocol.is_websocket() {
                // The challenge belongs to the HTTP/1.1 handshake being replaced.
                request.headers_mut().remove(SEC_WEBSOCKET_KEY);
            }
            // The tunnel bytes are the Extended CONNECT stream itself, which no
            // Content-Length of the upgrade request describes.
            remove_body_framing(request.headers_mut());
            let protocol = if protocol.is_websocket()
                && websocket_token_policy == WebSocketTokenPolicy::Normalize
            {
                Protocol::WEBSOCKET
            } else {
                protocol
            };
            request.extensions().insert(protocol);
        }
        Some(protocol) => {
            return Err(BoxError::from_static_str(
                "cannot translate an HTTP/1 upgrade into an HTTP/2+ Extended CONNECT: only a GET with an Extended CONNECT protocol is supported",
            )
            .context_str_field("protocol", protocol.as_str())
            .context_str_field("method", request.method().as_str()));
        }
        None => {}
    }
    Ok(())
}

/// Translate the handshake envelope of an HTTP/2 or HTTP/3 request down to HTTP/1.x.
///
/// Converts an Extended CONNECT request back into an HTTP/1.x `GET` + `Upgrade`
/// handshake. An untranslatable Extended CONNECT is rejected, a plain `CONNECT` tunnel
/// (no `:protocol`) is left untouched. The `Host` header is added separately by
/// [`ensure_valid_h1_request`].
fn translate_request_downgrade<Body>(request: &mut Request<Body>) -> Result<(), BoxError> {
    match request_connect_protocol(request) {
        Some(protocol) if is_adaptable_upgrade(request.method(), request.version(), &protocol) => {
            // `CONNECT` + `:protocol: X` -> `GET` + `Upgrade: X`.
            tracing::trace!(
                %protocol,
                "translating h2/h3 extended CONNECT into h1 upgrade"
            );
            *request.method_mut() = Method::GET;
            // The key the response adapter checks the origin's accept against, else a fresh one.
            let key = request
                .extensions()
                .get_ref::<DowngradeWebSocketKey>()
                .map(|key| key.0.clone());

            let headers = request.headers_mut();
            // An HTTP/1 upgrade request has no body: the tunnel follows the 101.
            remove_body_framing(headers);
            let is_websocket = protocol.is_websocket();
            headers.typed_insert(Upgrade::from_protocol(protocol));
            headers.typed_insert(Connection::upgrade());
            if is_websocket {
                if !headers.contains_key(SEC_WEBSOCKET_KEY) {
                    headers.typed_insert(key.unwrap_or_else(SecWebSocketKey::random));
                }
                if !headers.contains_key(SEC_WEBSOCKET_VERSION) {
                    headers.typed_insert(SecWebSocketVersion::V13);
                }
            }

            // NOTE: the `:protocol` pseudo-header is carried via the `Protocol`
            // extension, which is only emitted on HTTP/2 CONNECT requests. It is inert
            // for HTTP/1 and `Extensions` has no removal API, so we leave it in place.
        }
        Some(protocol) => {
            return Err(BoxError::from_static_str(
                "cannot translate an HTTP/2+ Extended CONNECT request to HTTP/1: protocol has no HTTP/1 upgrade form",
            )
            .context_str_field("protocol", protocol.as_str()));
        }
        None => {}
    }
    Ok(())
}

fn remove_body_framing(headers: &mut HeaderMap) {
    headers.remove(CONTENT_LENGTH);
    remove_transfer_framing_headers(headers);
}

/// Ensure an HTTP/1.x request carries a `Host` header.
///
/// HTTP/1 carries the routing authority in the `Host` header, whereas HTTP/2 and
/// HTTP/3 carry it in the `:authority` pseudo-header (the URI). The `Host` header is
/// derived from the request authority when missing. Used both when downgrading a
/// request to HTTP/1 and as a general send-time backstop.
pub fn ensure_h1_host_header<Body>(request: &mut Request<Body>) -> Result<(), BoxError> {
    if request.headers().contains_key(HOST) {
        return Ok(());
    }
    let authority = request
        .target_authority()
        .context("ensure h1 Host header: request has no resolvable authority")?;
    // Strip the default port (browsers do this, and some reverse proxies 404 on a
    // non-exact authority match), except from a plain CONNECT, which names its port.
    let authority = if is_plain_connect(request) {
        authority
    } else {
        authority.without_default_port_for(request.target_protocol())
    };
    tracing::trace!("adding Host header {authority} derived from request authority");
    request.headers_mut().typed_insert(Host::from(authority));
    Ok(())
}

/// Ensure an HTTP/2 or HTTP/3 request carries its authority and scheme in the URI.
///
/// HTTP/2 and HTTP/3 require the `:authority`/`:scheme` pseudo-headers, which the
/// underlying crates derive from the URI. When converting up from HTTP/1 (where the
/// authority lives in the `Host` header) the URI authority and scheme are materialized
/// from the request authority if the URI lacks a host. Used both when upgrading a
/// request to HTTP/2+ and as a general send-time backstop.
pub fn ensure_h2_or_h3_uri_authority<Body>(request: &mut Request<Body>) -> Result<(), BoxError> {
    if request.uri().host().is_some() {
        return Ok(());
    }
    let authority = request
        .target_authority()
        .context("ensure h2 URI authority: request has no resolvable authority")?;
    let protocol = request.target_protocol().cloned();
    let authority = authority.without_default_port_for(protocol.as_ref());
    tracing::trace!("materializing authority {authority} and scheme into request URI");
    let uri = request.uri_mut();
    uri.set_scheme(protocol.unwrap_or(Scheme::HTTP));
    uri.set_host(authority.host);
    uri.set_port(authority.port);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use rama_http_types::header::{
        CONNECTION, COOKIE, HOST, TE, TRAILER, TRANSFER_ENCODING, UPGRADE,
    };

    /// HTTP/2 and HTTP/3 peers compare `TE: trailers` exactly.
    #[test]
    fn test_h1_to_h2_or_h3_keeps_te_as_the_exact_trailers() {
        for version in [Version::HTTP_2, Version::HTTP_3] {
            for (te, expected) in [
                ("trailers, gzip", Some("trailers")),
                ("Trailers", Some("trailers")),
                ("gzip", None),
            ] {
                // A `TE` sender also nominates it (RFC 9110 §10.1.4).
                for nominated in [false, true] {
                    let mut req = Request::builder()
                        .version(Version::HTTP_11)
                        .uri("https://example.com")
                        .header(TE, te);
                    if nominated {
                        req = req.header(CONNECTION, "TE");
                    }
                    let mut req = req.body(()).unwrap();
                    adapt_request_version(&mut req, version).unwrap();
                    assert_eq!(
                        req.headers().get(TE).map(|value| value.to_str().unwrap()),
                        expected,
                        "{version:?} {te} nominated: {nominated}"
                    );
                }
            }
        }
    }

    #[test]
    fn test_h1_to_h2_strips_connection_specific_headers() {
        let mut req = Request::builder()
            .version(Version::HTTP_11)
            .uri("https://example.com")
            .header(HOST, "example.com")
            .header(CONNECTION, "keep-alive, x-custom")
            .header("keep-alive", "timeout=5")
            .header(TRANSFER_ENCODING, "chunked")
            .header("x-custom", "1")
            .header("x-keep", "yes")
            .body(())
            .unwrap();

        adapt_request_version(&mut req, Version::HTTP_2).unwrap();

        assert_eq!(req.version(), Version::HTTP_2);
        for illegal in [&HOST, &CONNECTION, &TRANSFER_ENCODING] {
            assert!(
                !req.headers().contains_key(illegal),
                "expected {illegal:?} to be removed"
            );
        }
        // header named by the Connection header must also be gone
        assert!(!req.headers().contains_key("x-custom"));
        assert!(!req.headers().contains_key("keep-alive"));
        // unrelated headers are preserved
        assert_eq!(req.headers().get("x-keep").unwrap(), "yes");
    }

    #[test]
    fn test_h1_to_h2_websocket_upgrade_becomes_extended_connect() {
        let mut req = Request::builder()
            .version(Version::HTTP_11)
            .method(Method::GET)
            .uri("https://example.com/chat")
            .header(UPGRADE, "websocket")
            .header(CONNECTION, "Upgrade")
            .header(SEC_WEBSOCKET_KEY, "dGhlIHNhbXBsZSBub25jZQ==")
            .header(SEC_WEBSOCKET_VERSION, "13")
            .header("sec-websocket-protocol", "chat")
            .body(())
            .unwrap();

        adapt_request_version(&mut req, Version::HTTP_2).unwrap();

        assert_eq!(req.method(), Method::CONNECT);
        assert_eq!(
            req.extensions().get_ref::<Protocol>().map(|p| p.as_str()),
            Some("websocket"),
        );
        // h1 handshake headers are removed for h2 (RFC 8441 §5.1)
        assert!(!req.headers().contains_key(UPGRADE));
        assert!(!req.headers().contains_key(CONNECTION));
        assert!(!req.headers().contains_key(SEC_WEBSOCKET_KEY));
        // Sec-WebSocket-Version is kept in h2, as is the requested subprotocol
        assert_eq!(req.headers().get(SEC_WEBSOCKET_VERSION).unwrap(), "13");
        assert_eq!(req.headers().get("sec-websocket-protocol").unwrap(), "chat");
    }

    #[test]
    fn test_h1_to_h2_or_h3_websocket_token_policy() {
        for version in [Version::HTTP_2, Version::HTTP_3] {
            for (policy, upgrade, expected) in [
                (WebSocketTokenPolicy::Normalize, "WebSocket", "websocket"),
                (WebSocketTokenPolicy::Normalize, "websocket", "websocket"),
                (WebSocketTokenPolicy::Preserve, "WebSocket", "WebSocket"),
                (WebSocketTokenPolicy::Preserve, "websocket", "websocket"),
                (
                    WebSocketTokenPolicy::Normalize,
                    "Connect-UDP",
                    "Connect-UDP",
                ),
            ] {
                let mut req = Request::builder()
                    .version(Version::HTTP_11)
                    .method(Method::GET)
                    .uri("https://example.com/chat")
                    .header(UPGRADE, upgrade)
                    .header(CONNECTION, "Upgrade")
                    .body(())
                    .unwrap();

                adapt_request_version_with_policy(&mut req, version, policy).unwrap();

                assert_eq!(
                    req.extensions().get_ref::<Protocol>().map(|p| p.as_str()),
                    Some(expected),
                    "{version:?} {policy:?} {upgrade}",
                );
            }
        }
    }

    #[test]
    fn test_h2_to_h1_websocket_token_is_sent_as_received() {
        for policy in [
            WebSocketTokenPolicy::Normalize,
            WebSocketTokenPolicy::Preserve,
        ] {
            let mut req = Request::builder()
                .version(Version::HTTP_2)
                .method(Method::CONNECT)
                .uri("https://example.com/chat")
                .body(())
                .unwrap();
            req.extensions().insert(Protocol::from_static("WebSocket"));

            adapt_request_version_with_policy(&mut req, Version::HTTP_11, policy).unwrap();

            assert_eq!(req.headers()[UPGRADE], "WebSocket", "{policy:?}");
        }
    }

    #[test]
    fn test_h2_to_h1_websocket_connect_becomes_upgrade() {
        let mut req = Request::builder()
            .version(Version::HTTP_2)
            .method(Method::CONNECT)
            .uri("https://example.com/chat")
            .header(SEC_WEBSOCKET_VERSION, "13")
            .body(())
            .unwrap();
        req.extensions().insert(Protocol::from_static("websocket"));

        adapt_request_version(&mut req, Version::HTTP_11).unwrap();

        assert_eq!(req.method(), Method::GET);
        assert_eq!(req.version(), Version::HTTP_11);
        assert!(
            req.headers()
                .typed_get::<Upgrade>()
                .is_some_and(|u| u.is_websocket())
        );
        assert!(
            req.headers()
                .typed_get::<Connection>()
                .is_some_and(|c| c.contains_upgrade())
        );
        // a fresh key is generated and the version is retained
        assert!(req.headers().contains_key(SEC_WEBSOCKET_KEY));
        assert_eq!(req.headers().get(SEC_WEBSOCKET_VERSION).unwrap(), "13");
    }

    /// The translated WebSocket handshake never advertises a body it will not send.
    #[test]
    fn websocket_translations_drop_body_framing() {
        for (from, to) in [
            (Version::HTTP_2, Version::HTTP_11),
            (Version::HTTP_3, Version::HTTP_11),
        ] {
            let mut req = Request::builder()
                .version(from)
                .method(Method::CONNECT)
                .uri("https://example.com/chat")
                .header(TRAILER, "x-checksum")
                .header(CONTENT_LENGTH, "5")
                .header(TRANSFER_ENCODING, "chunked")
                .header(SEC_WEBSOCKET_VERSION, "13")
                .body(())
                .unwrap();
            req.extensions().insert(Protocol::from_static("websocket"));
            adapt_request_version(&mut req, to).unwrap();
            assert_eq!(req.method(), Method::GET, "{from:?}");
            assert!(!req.headers().contains_key(CONTENT_LENGTH), "{from:?}");
            assert!(!req.headers().contains_key(TRANSFER_ENCODING), "{from:?}");
            assert!(!req.headers().contains_key(TRAILER), "{from:?}");
        }
        for to in [Version::HTTP_2, Version::HTTP_3] {
            let mut req = Request::builder()
                .version(Version::HTTP_11)
                .method(Method::GET)
                .uri("https://example.com/chat")
                .header(UPGRADE, "websocket")
                .header(CONNECTION, "Upgrade")
                .header(CONTENT_LENGTH, "0")
                .body(())
                .unwrap();
            adapt_request_version(&mut req, to).unwrap();
            assert_eq!(req.method(), Method::CONNECT, "{to:?}");
            assert!(!req.headers().contains_key(CONTENT_LENGTH), "{to:?}");
        }
    }

    #[test]
    fn test_h2_to_h1_non_websocket_connect_untouched() {
        let mut req = Request::builder()
            .version(Version::HTTP_2)
            .method(Method::CONNECT)
            .uri("example.com:443")
            .header(HOST, "example.com:443")
            .body(())
            .unwrap();

        adapt_request_version(&mut req, Version::HTTP_11).unwrap();

        // plain CONNECT (no :protocol) must not gain websocket headers
        assert_eq!(req.method(), Method::CONNECT);
        assert!(!req.headers().contains_key(UPGRADE));
        assert!(!req.headers().contains_key(SEC_WEBSOCKET_KEY));
    }

    #[test]
    fn test_h2_to_h1_adds_host_from_authority() {
        let mut req = Request::builder()
            .version(Version::HTTP_2)
            .uri("https://example.com/path")
            .body(())
            .unwrap();

        adapt_request_version(&mut req, Version::HTTP_11).unwrap();

        // HTTP/1 carries the authority in the Host header, derived from the URI
        assert_eq!(req.version(), Version::HTTP_11);
        assert_eq!(req.headers().get(HOST).unwrap(), "example.com");
    }

    #[test]
    fn plain_connect_keeps_its_port_in_a_derived_host() {
        for (method, uri, host) in [
            (
                Method::CONNECT,
                "https://example.com:443",
                "example.com:443",
            ),
            (Method::CONNECT, "http://example.com:80", "example.com:80"),
            (Method::GET, "https://example.com:443/", "example.com"),
        ] {
            let mut req = Request::builder()
                .version(Version::HTTP_2)
                .method(method)
                .uri(uri)
                .body(())
                .unwrap();
            adapt_request_version(&mut req, Version::HTTP_11).unwrap();
            assert_eq!(req.headers()[HOST], host, "{uri}");
        }
    }

    #[test]
    fn test_h1_to_h2_materializes_uri_authority_and_strips_host() {
        let mut req = Request::builder()
            .version(Version::HTTP_11)
            .uri("/path")
            .header(HOST, "example.com")
            .body(())
            .unwrap();

        adapt_request_version(&mut req, Version::HTTP_2).unwrap();

        assert_eq!(req.version(), Version::HTTP_2);
        // authority now lives in the URI (for :authority/:scheme); Host header is gone
        assert_eq!(req.uri().host_str().as_deref(), Some("example.com"));
        assert!(!req.headers().contains_key(HOST));
    }

    #[test]
    fn test_h1_to_h3_websocket_upgrade_becomes_extended_connect() {
        let mut req = Request::builder()
            .version(Version::HTTP_11)
            .method(Method::GET)
            .uri("https://example.com/chat")
            .header(UPGRADE, "websocket")
            .header(CONNECTION, "Upgrade")
            .header(SEC_WEBSOCKET_KEY, "dGhlIHNhbXBsZSBub25jZQ==")
            .body(())
            .unwrap();

        adapt_request_version(&mut req, Version::HTTP_3).unwrap();

        // HTTP/3 reuses HTTP/2's Extended CONNECT model (RFC 9220), so the conversion
        // is identical — proving the class-based translation handles h3 for free.
        assert_eq!(req.version(), Version::HTTP_3);
        assert_eq!(req.method(), Method::CONNECT);
        assert_eq!(
            req.extensions().get_ref::<Protocol>().map(|p| p.as_str()),
            Some("websocket"),
        );
        assert!(!req.headers().contains_key(UPGRADE));
        assert!(!req.headers().contains_key(SEC_WEBSOCKET_KEY));
    }

    #[test]
    fn extended_connect_forwarding_preserves_an_existing_key() {
        let key = "dGhlIHNhbXBsZSBub25jZQ==";
        for from in [Version::HTTP_2, Version::HTTP_3] {
            for to in [Version::HTTP_2, Version::HTTP_3] {
                let mut req = Request::builder()
                    .version(from)
                    .method(Method::CONNECT)
                    .uri("https://example.com/chat")
                    .header(SEC_WEBSOCKET_KEY, key)
                    .body(())
                    .unwrap();
                req.extensions().insert(Protocol::from_static("websocket"));
                adapt_request_version(&mut req, to).unwrap();
                assert_eq!(req.headers().get(SEC_WEBSOCKET_KEY).unwrap(), key);
            }
        }
    }

    #[test]
    fn test_h2_to_h3_only_changes_version() {
        let mut req = Request::builder()
            .version(Version::HTTP_2)
            .uri("https://example.com/path")
            .header(COOKIE, "a=1")
            .header(COOKIE, "b=2")
            .body(())
            .unwrap();

        adapt_request_version(&mut req, Version::HTTP_3).unwrap();

        // same semantic class (h2<->h3): only the version field changes, no cookie
        // merge, nothing stripped
        assert_eq!(req.version(), Version::HTTP_3);
        assert_eq!(req.headers().get_all(COOKIE).iter().count(), 2);
    }

    #[test]
    fn test_h1_to_h2_unsupported_upgrade_errors() {
        // A genuine upgrade we can't translate is an explicit error, not a silent strip:
        // an HTTP version switch, or an upgrade that is not a `GET`.
        for (method, upgrade) in [
            (Method::GET, "h2c"),
            (Method::POST, "websocket"),
            (Method::POST, "connect-udp"),
        ] {
            for version in [Version::HTTP_2, Version::HTTP_3] {
                let mut req = Request::builder()
                    .version(Version::HTTP_11)
                    .method(method.clone())
                    .uri("https://example.com/")
                    .header(UPGRADE, upgrade)
                    .header(CONNECTION, "Upgrade")
                    .body(())
                    .unwrap();
                let err = adapt_request_version(&mut req, version).unwrap_err();
                assert!(
                    err.to_string()
                        .contains("only a GET with an Extended CONNECT protocol is supported"),
                    "{method} {upgrade} {version:?}: {err}"
                );
            }
        }
    }

    #[test]
    fn test_h1_to_h2_upgrade_advertisement_is_not_a_switch() {
        let mut req = Request::builder()
            .version(Version::HTTP_11)
            .method(Method::GET)
            .uri("https://example.com/")
            // `Upgrade` without `Connection: Upgrade` is a mere advertisement, not a
            // protocol switch -> no error, just stripped on the way to h2.
            .header(UPGRADE, "h2c")
            .body(())
            .unwrap();

        adapt_request_version(&mut req, Version::HTTP_2).unwrap();

        assert_eq!(req.version(), Version::HTTP_2);
        assert!(!req.headers().contains_key(UPGRADE));
    }

    #[test]
    fn test_h2_to_h1_unsupported_extended_connect_errors() {
        let mut req = Request::builder()
            .version(Version::HTTP_2)
            .method(Method::CONNECT)
            .uri("https://example.com/")
            .body(())
            .unwrap();
        req.extensions().insert(Protocol::from_static("h2c"));

        let err = adapt_request_version(&mut req, Version::HTTP_11).unwrap_err();
        assert!(
            err.to_string()
                .contains("protocol has no HTTP/1 upgrade form"),
            "{err}"
        );
    }

    #[test]
    fn test_h1_to_h2_or_h3_connect_udp_upgrade_becomes_extended_connect() {
        for version in [Version::HTTP_2, Version::HTTP_3] {
            let mut req = Request::builder()
                .version(Version::HTTP_11)
                .method(Method::GET)
                .uri("https://example.com/.well-known/masque/udp/1.2.3.4/443/")
                .header(UPGRADE, "connect-udp")
                .header(CONNECTION, "Upgrade")
                .header("capsule-protocol", "?1")
                .body(())
                .unwrap();

            adapt_request_version(&mut req, version).unwrap();

            assert_eq!(req.method(), Method::CONNECT, "{version:?}");
            assert_eq!(
                req.extensions().get_ref::<Protocol>(),
                Some(&Protocol::CONNECT_UDP),
                "{version:?}"
            );
            assert!(!req.headers().contains_key(UPGRADE), "{version:?}");
            assert!(!req.headers().contains_key(CONNECTION), "{version:?}");
            assert_eq!(req.headers()["capsule-protocol"], "?1", "{version:?}");
        }
    }

    #[test]
    fn test_h2_or_h3_to_h1_connect_udp_becomes_upgrade() {
        for version in [Version::HTTP_2, Version::HTTP_3] {
            let mut req = Request::builder()
                .version(version)
                .method(Method::CONNECT)
                .uri("https://example.com/.well-known/masque/udp/1.2.3.4/443/")
                .header("capsule-protocol", "?1")
                .body(())
                .unwrap();
            req.extensions().insert(Protocol::CONNECT_UDP);

            adapt_request_version(&mut req, Version::HTTP_11).unwrap();

            assert_eq!(req.method(), Method::GET, "{version:?}");
            assert!(
                req.headers()
                    .typed_get::<Upgrade>()
                    .is_some_and(|u| u.is_protocol(&Protocol::CONNECT_UDP)),
                "{version:?}"
            );
            assert!(
                req.headers()
                    .typed_get::<Connection>()
                    .is_some_and(|c| c.contains_upgrade()),
                "{version:?}"
            );
            assert!(
                !req.headers().contains_key(SEC_WEBSOCKET_KEY),
                "{version:?}"
            );
            assert!(
                !req.headers().contains_key("sec-websocket-version"),
                "{version:?}"
            );
            assert_eq!(req.headers()["capsule-protocol"], "?1", "{version:?}");
        }
    }

    #[test]
    fn test_merge_multiple_cookies_http2_to_http1() {
        let mut req = Request::builder()
            .version(Version::HTTP_2)
            .uri("https://example.com")
            .header(COOKIE, "a=1")
            .header(COOKIE, "b=2")
            .header(COOKIE, "c=3")
            .body(())
            .unwrap();

        adapt_request_version(&mut req, Version::HTTP_11).unwrap();

        // Should now have exactly one Cookie header
        let cookie_values: Vec<_> = req.headers().get_all(COOKIE).iter().collect();
        assert_eq!(
            cookie_values.len(),
            1,
            "Should have exactly one Cookie header"
        );

        // The merged value should contain all cookies joined by "; "
        assert_eq!(cookie_values[0].as_bytes(), b"a=1; b=2; c=3");

        // Version should be changed
        assert_eq!(req.version(), Version::HTTP_11);
    }

    #[test]
    fn test_merge_multiple_cookies_http3_to_http1() {
        let mut req = Request::builder()
            .version(Version::HTTP_3)
            .uri("https://example.com")
            .header(COOKIE, "session=abc123")
            .header(COOKIE, "token=xyz789")
            .body(())
            .unwrap();

        adapt_request_version(&mut req, Version::HTTP_11).unwrap();

        let cookie_values: Vec<_> = req.headers().get_all(COOKIE).iter().collect();
        assert_eq!(
            cookie_values.len(),
            1,
            "Should have exactly one Cookie header"
        );
        assert_eq!(cookie_values[0].as_bytes(), b"session=abc123; token=xyz789");
    }

    #[test]
    fn test_single_cookie_http2_to_http1_unchanged() {
        let mut req = Request::builder()
            .version(Version::HTTP_2)
            .uri("https://example.com")
            .header(COOKIE, "single=cookie")
            .body(())
            .unwrap();

        adapt_request_version(&mut req, Version::HTTP_11).unwrap();

        // Should still have one Cookie header, unchanged
        let cookie_values: Vec<_> = req.headers().get_all(COOKIE).iter().collect();
        assert_eq!(cookie_values.len(), 1);
        assert_eq!(cookie_values[0].as_bytes(), b"single=cookie");
    }

    #[test]
    fn test_no_merge_http1_to_http2() {
        let mut req = Request::builder()
            .version(Version::HTTP_11)
            .uri("https://example.com")
            .header(COOKIE, "a=1")
            .header(COOKIE, "b=2")
            .body(())
            .unwrap();

        adapt_request_version(&mut req, Version::HTTP_2).unwrap();

        // When going from HTTP/1 to HTTP/2, don't merge (keep as-is)
        let cookie_values: Vec<_> = req.headers().get_all(COOKIE).iter().collect();
        assert_eq!(
            cookie_values.len(),
            2,
            "Should preserve multiple headers when converting to HTTP/2"
        );
    }

    #[test]
    fn test_no_cookies_http2_to_http1() {
        let mut req = Request::builder()
            .version(Version::HTTP_2)
            .uri("https://example.com")
            .body(())
            .unwrap();

        adapt_request_version(&mut req, Version::HTTP_11).unwrap();

        // Should have no Cookie headers
        let cookie_values: Vec<_> = req.headers().get_all(COOKIE).iter().collect();
        assert_eq!(cookie_values.len(), 0);
    }

    #[test]
    fn test_merge_preserves_order() {
        let mut req = Request::builder()
            .version(Version::HTTP_2)
            .uri("https://example.com")
            .header(COOKIE, "first=1")
            .header(COOKIE, "second=2")
            .header(COOKIE, "third=3")
            .header(COOKIE, "fourth=4")
            .body(())
            .unwrap();

        adapt_request_version(&mut req, Version::HTTP_11).unwrap();

        // Should have only one cookie header and the order should be preserved
        let cookie_values: Vec<_> = req.headers().get_all(COOKIE).iter().collect();
        assert_eq!(cookie_values.len(), 1);
        assert_eq!(
            cookie_values[0].as_bytes(),
            b"first=1; second=2; third=3; fourth=4",
            "Cookie order should be preserved"
        );
    }

    #[test]
    fn test_complex_cookie_values() {
        let mut req = Request::builder()
            .version(Version::HTTP_2)
            .uri("https://example.com")
            .header(COOKIE, "uaid=abc123def456")
            .header(COOKIE, "MSCC=NR")
            .header(COOKIE, "MUID=1234567890ABCDEF")
            .header(COOKIE, "VAL1=ASD=DSA&HASH=41&LV=41&V=4&LU=41")
            .header(COOKIE, "empty=")
            .body(())
            .unwrap();

        adapt_request_version(&mut req, Version::HTTP_11).unwrap();

        // also should have only one cookie header with complex values preserved
        let cookie_values: Vec<_> = req.headers().get_all(COOKIE).iter().collect();
        assert_eq!(cookie_values.len(), 1);
        assert_eq!(
            cookie_values[0].as_bytes(),
            b"uaid=abc123def456; MSCC=NR; MUID=1234567890ABCDEF; VAL1=ASD=DSA&HASH=41&LV=41&V=4&LU=41; empty=",
        );
    }

    #[test]
    fn test_same_version_http2_keeps_multiple_cookies() {
        let mut req = Request::builder()
            .version(Version::HTTP_2)
            .uri("https://example.com")
            .header(COOKIE, "a=1")
            .header(COOKIE, "b=2")
            .body(())
            .unwrap();

        adapt_request_version(&mut req, Version::HTTP_2).unwrap();

        // multiple Cookie headers are legal in HTTP/2, so normalizing must not merge them
        let cookie_values: Vec<_> = req.headers().get_all(COOKIE).iter().collect();
        assert_eq!(cookie_values.len(), 2);
    }

    #[test]
    fn test_same_version_http1_is_noop() {
        let mut req = Request::builder()
            .version(Version::HTTP_11)
            .uri("https://example.com")
            .header(COOKIE, "a=1")
            .header(COOKIE, "b=2")
            .body(())
            .unwrap();

        // adapting to the same version is a no-op (it only translates across versions)
        adapt_request_version(&mut req, Version::HTTP_11).unwrap();

        let cookie_values: Vec<_> = req.headers().get_all(COOKIE).iter().collect();
        assert_eq!(cookie_values.len(), 2);
    }

    #[test]
    fn test_ensure_valid_h1_request_normalizes() {
        let mut req = Request::builder()
            .version(Version::HTTP_11)
            .uri("https://example.com")
            .header(COOKIE, "a=1")
            .header(COOKIE, "b=2")
            .body(())
            .unwrap();

        // the standalone normalizer makes the request valid for HTTP/1: multiple Cookie
        // headers are merged into one (RFC 6265 §5.4) and a Host header is ensured.
        ensure_valid_request_for_version(&mut req).unwrap();

        let cookie_values: Vec<_> = req.headers().get_all(COOKIE).iter().collect();
        assert_eq!(cookie_values.len(), 1);
        assert_eq!(cookie_values[0].as_bytes(), b"a=1; b=2");
        assert!(req.headers().contains_key(HOST));
    }
}
