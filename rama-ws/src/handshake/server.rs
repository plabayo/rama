//! WebSocket server types and utilities

use std::{
    fmt,
    future::{Future, poll_fn},
    ops::{Deref, DerefMut},
    pin::Pin,
    task::{Context, Poll},
};

use rama_core::{
    Service,
    error::{BoxError, BoxErrorExt as _, ErrorContext},
    extensions::{Extensions, ExtensionsRef},
    futures::{Sink, SinkExt as _, Stream, StreamExt as _},
    graceful::WeakScope,
    telemetry::tracing::{self, Instrument},
};
#[cfg(feature = "compression")]
use rama_http::headers::sec_websocket_extensions;
use rama_http::{
    Method, Request, Response, StatusCode, Version, header,
    headers::{
        self, HeaderMapExt,
        sec_websocket_extensions::{Extension, PerMessageDeflateConfig},
    },
    io::upgrade,
    layer::upgrade::UpgradeResponse,
    proto::ext::Protocol,
    request,
    service::web::response::{self, Headers, IntoResponse},
};
use rama_net::extensions::StreamTransformed;
use rama_utils::{
    collections::non_empty_smallvec,
    str::{NonEmptyStr, non_empty_str},
};

use crate::{
    Message, ProtocolError, WebSocketIo,
    protocol::{CloseFrame, Role, WebSocketConfig},
    runtime::AsyncWebSocket,
};

#[derive(Debug)]
/// Server error which can be triggered in case the request validation failed
pub enum RequestValidateError {
    UnexpectedHttpMethod(Method),
    UnexpectedHttpVersion(Version),
    UnexpectedPseudoProtocolHeader(Option<Protocol>),
    MissingUpgradeWebSocketHeader,
    MissingConnectionUpgradeHeader,
    InvalidSecWebSocketVersionHeader,
    InvalidSecWebSocketKeyHeader,
    InvalidSecWebSocketProtocolHeader(BoxError),
}

impl fmt::Display for RequestValidateError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnexpectedHttpMethod(method) => {
                write!(f, "unexpected HTTP method: {method:?}")
            }
            Self::UnexpectedHttpVersion(version) => {
                write!(f, "unexpected HTTP version: {version:?}")
            }
            Self::UnexpectedPseudoProtocolHeader(maybe_protocol) => {
                write!(
                    f,
                    "missing or invalid pseudo h2 protocol header: {maybe_protocol:?}"
                )
            }
            Self::MissingUpgradeWebSocketHeader => {
                write!(f, "missing upgrade WebSocket header")
            }
            Self::MissingConnectionUpgradeHeader => {
                write!(f, "missing connection upgrade header")
            }
            Self::InvalidSecWebSocketVersionHeader => {
                write!(f, "missing or invalid sec-websocket-version header")
            }
            Self::InvalidSecWebSocketKeyHeader => {
                write!(f, "missing or invalid sec-websocket-key header")
            }
            Self::InvalidSecWebSocketProtocolHeader(err) => {
                write!(f, "invalid sec-websocket-protocol header: {err}")
            }
        }
    }
}

impl std::error::Error for RequestValidateError {}

#[derive(Debug)]
pub struct ClientRequestData {
    pub accept_header: Option<headers::SecWebSocketAccept>,
    pub protocol: Option<headers::SecWebSocketProtocol>,
    pub extensions: Option<headers::SecWebSocketExtensions>,
}

pub fn validate_http_client_request<Body>(
    request: &Request<Body>,
) -> Result<ClientRequestData, RequestValidateError> {
    tracing::trace!(
        http.version = ?request.version(),
        "validate http client request"
    );

    let mut accept_header = None;

    match request.version() {
        Version::HTTP_10 | Version::HTTP_11 => {
            match request.method() {
                &Method::GET => (),
                method => return Err(RequestValidateError::UnexpectedHttpMethod(method.clone())),
            }

            // If the request lacks an |Upgrade| header field or the |Upgrade|
            // header field contains a value that is not an ASCII case-
            // insensitive match for the value "websocket", the server MUST
            // _Fail the WebSocket Connection_. (RFC 6455)
            if !request
                .headers()
                .typed_get::<headers::Upgrade>()
                .map(|u| u.is_websocket())
                .unwrap_or_default()
            {
                return Err(RequestValidateError::MissingUpgradeWebSocketHeader);
            }

            // If the request lacks a |Connection| header field or the
            // |Connection| header field doesn't contain a token that is an
            // ASCII case-insensitive match for the value "Upgrade", the server
            // MUST _Fail the WebSocket Connection_. (RFC 6455)
            if !request
                .headers()
                .typed_get::<headers::Connection>()
                .map(|c| c.contains_upgrade())
                .unwrap_or_default()
            {
                return Err(RequestValidateError::MissingConnectionUpgradeHeader);
            }

            // A |Sec-WebSocket-Key| header field with a base64-encoded (see
            // Section 4 of [RFC4648]) value that, when decoded, is 16 bytes in
            // length.
            //
            // Only used for http/1.1 style WebSocket upgrade, not h2
            // as in the latter it is deprecated by the `:protocol` PSEUDO header.
            accept_header = match request.headers().typed_get::<headers::SecWebSocketKey>() {
                Some(key) => headers::SecWebSocketAccept::try_from(key)
                    .inspect_err(|err| {
                        tracing::debug!(
                            "failed to create accept typed header from given key: {err}"
                        )
                    })
                    .ok(),
                None => return Err(RequestValidateError::InvalidSecWebSocketKeyHeader),
            };
        }
        // Extended CONNECT (RFC 8441 §5, RFC 9220 §3).
        Version::HTTP_2 | Version::HTTP_3 => {
            match request.method() {
                &Method::CONNECT => (),
                method => return Err(RequestValidateError::UnexpectedHttpMethod(method.clone())),
            }

            match request.extensions().get_ref::<Protocol>() {
                None => return Err(RequestValidateError::UnexpectedPseudoProtocolHeader(None)),
                Some(protocol) => {
                    if !protocol.is_websocket() {
                        return Err(RequestValidateError::UnexpectedPseudoProtocolHeader(Some(
                            protocol.clone(),
                        )));
                    }
                }
            }
        }
        version => {
            return Err(RequestValidateError::UnexpectedHttpVersion(version));
        }
    }

    // A |Sec-WebSocket-Version| header field, with a value of 13.
    if request
        .headers()
        .typed_get::<headers::SecWebSocketVersion>()
        .is_none()
    {
        return Err(RequestValidateError::InvalidSecWebSocketVersionHeader);
    }

    // Optionally, a |Sec-WebSocket-Protocol| header field, with a list
    // of values indicating which protocols the client would like to
    // speak, ordered by preference.
    let protocols_header = request.headers().typed_get();

    // Also optionally, a |Sec-WebSocket-Extensions| header field, with a list
    // of values indicating which extensions the client would like to
    // utilise, ordered by preference.
    let extensions_header = headers::SecWebSocketExtensions::decode_offers(
        request.headers().get_all(header::SEC_WEBSOCKET_EXTENSIONS),
    );

    Ok(ClientRequestData {
        accept_header,
        protocol: protocols_header,
        extensions: extensions_header,
    })
}

#[derive(Debug, Clone, Default)]
/// An acceptor that can be used for upgrades os WebSockets on the server side.
pub struct WebSocketAcceptor {
    protocols: Option<headers::SecWebSocketProtocol>,
    protocols_flex: bool,

    // extensions are always flexible in context of what both
    // client and server support... as such... extensions *_*
    extensions: Option<headers::SecWebSocketExtensions>,
}

impl WebSocketAcceptor {
    #[inline]
    /// Create a new default [`WebSocketAcceptor`].
    #[must_use]
    pub fn new() -> Self {
        Default::default()
    }

    rama_utils::macros::generate_set_and_with! {
        /// Define if the protocols validation and actioning is flexible.
        ///
        /// - In case no protocols are defined by server it implies that
        ///   the server will accept any incoming protocol instead of denying protocols.
        /// - Or in case server did specify a protocol allow list it will also
        ///   accept incoming requests which do not define a protocol.
        pub fn protocols_flex(mut self, flexible: bool) -> Self {
            self.protocols_flex = flexible;
            self
        }
    }

    rama_utils::macros::generate_set_and_with! {
        /// Define the WebSocket protocols.
        ///
        /// The protocols defined by the server (matcher) act as an allow list.
        /// You can make protocols optional in case you also wish to allow no
        /// protocols to be defined by marking protocols as flexible.
        pub fn protocols(mut self, protocols: Option<headers::SecWebSocketProtocol>) -> Self {
            self.protocols = protocols;
            self
        }
    }

    rama_utils::macros::generate_set_and_with! {
        /// Define the WebSocket rama echo protocols.
        pub fn echo_protocols(mut self) -> Self {
            self.protocols = Some(headers::SecWebSocketProtocol(non_empty_smallvec![
                ECHO_SERVICE_SUB_PROTOCOL_DEFAULT,
                    ECHO_SERVICE_SUB_PROTOCOL_UPPER,
                    ECHO_SERVICE_SUB_PROTOCOL_LOWER,
                ]));
            self
        }
    }

    rama_utils::macros::generate_set_and_with! {
        /// Define the WebSocket extensions to be supported by the server.
        pub fn extensions(mut self, extensions: Option<headers::SecWebSocketExtensions>) -> Self {
            self.extensions = extensions;
            self
        }
    }

    #[cfg(feature = "compression")]
    rama_utils::macros::generate_set_and_with! {
        /// Set or add the deflate WebSocket extension with the default config
        #[cfg_attr(docsrs, doc(cfg(feature = "compression")))]
        pub fn per_message_deflate(mut self) -> Self {
            self.extensions = match self.extensions.take() {
                Some(ext) => {
                    Some(ext.with_extra_extension(Extension::PerMessageDeflate(Default::default())))
                },
                None => Some(headers::SecWebSocketExtensions::per_message_deflate()),
            };
            self
        }
    }

    #[cfg(feature = "compression")]
    rama_utils::macros::generate_set_and_with! {
        /// Set the deflate WebSocket extension with the default config,
        /// erasing existing if it already exists.
        #[cfg_attr(docsrs, doc(cfg(feature = "compression")))]
        pub fn per_message_deflate_overwrite_extensions(mut self) -> Self {
            self.extensions = Some(headers::SecWebSocketExtensions::per_message_deflate());
            self
        }
    }

    #[cfg(feature = "compression")]
    rama_utils::macros::generate_set_and_with! {
        /// Set or add the deflate WebSocket extension with the given config,
        /// erasing existing if it already exists.
        #[cfg_attr(docsrs, doc(cfg(feature = "compression")))]
        pub fn per_message_deflate_with_config(mut self, config: impl Into<sec_websocket_extensions::PerMessageDeflateConfig>) -> Self {
            self.extensions = match self.extensions.take() {
                Some(ext) => {
                    Some(ext.with_extra_extension(Extension::PerMessageDeflate(config.into())))
                },
                None => Some(headers::SecWebSocketExtensions::per_message_deflate_with_config(config.into())),
            };
            self
        }
    }

    #[cfg(feature = "compression")]
    rama_utils::macros::generate_set_and_with! {
        /// Set or add the deflate WebSocket extension with the given config,
        /// erasing existing if it already exists.
        #[cfg_attr(docsrs, doc(cfg(feature = "compression")))]
        pub fn per_message_deflate_with_config_overwrite_extensions(mut self, config: impl Into<sec_websocket_extensions::PerMessageDeflateConfig>) -> Self {
            self.extensions = Some(headers::SecWebSocketExtensions::per_message_deflate_with_config(config.into()));
            self
        }
    }
}

impl WebSocketAcceptor {
    /// Consume `self` into an [`WebSocketAcceptorService`] ready to serve.
    ///
    /// Use the `UpgradeLayer` in case the ws upgrade is optional.
    pub fn into_service<S>(self, service: S) -> WebSocketAcceptorService<S> {
        WebSocketAcceptorService {
            acceptor: self,
            config: None,
            scope: None,
            service,
        }
    }

    /// Consume `self` into a [`WebSocketAcceptorService`] ready to serve.
    ///
    /// Same as [`Self::into_service`] but using the given scope
    /// to spawn child tasks instead of using the default (tokio) one.
    ///
    /// Use the `UpgradeLayer` in case the ws upgrade is optional.
    pub fn into_service_with_scope<S>(
        self,
        service: S,
        scope: impl Into<WeakScope>,
    ) -> WebSocketAcceptorService<S> {
        let scope = scope.into();
        WebSocketAcceptorService {
            acceptor: self,
            config: None,
            scope: Some(scope),
            service,
        }
    }

    /// Turn this [`WebSocketAcceptor`] into an echo [`WebSocketAcceptorService`]].
    #[must_use]
    pub fn into_echo_service(mut self) -> WebSocketAcceptorService<WebSocketEchoService> {
        self.norm_echo_flex_protocols_if_protocols_is_none();
        WebSocketAcceptorService {
            acceptor: self,
            config: None,
            scope: None,
            service: WebSocketEchoService::new(),
        }
    }

    /// Turn this [`WebSocketAcceptor`] into an echo [`WebSocketAcceptorService`]
    /// using the provided [`WeakScope`] instead of the default (tokio) one.
    ///
    /// Same as [`Self::into_echo_service`] but using the given scope
    /// to spawn child tasks instead of using the default (tokio) one.
    #[must_use]
    pub fn into_echo_service_with_scope(
        mut self,
        scope: impl Into<WeakScope>,
    ) -> WebSocketAcceptorService<WebSocketEchoService> {
        let scope = scope.into();
        self.norm_echo_flex_protocols_if_protocols_is_none();
        WebSocketAcceptorService {
            acceptor: self,
            config: None,
            scope: Some(scope),
            service: WebSocketEchoService::new(),
        }
    }

    fn norm_echo_flex_protocols_if_protocols_is_none(&mut self) {
        if self.protocols.is_none() {
            self.protocols_flex = true;
            self.protocols = Some(headers::SecWebSocketProtocol(non_empty_smallvec![
                ECHO_SERVICE_SUB_PROTOCOL_DEFAULT,
                ECHO_SERVICE_SUB_PROTOCOL_UPPER,
                ECHO_SERVICE_SUB_PROTOCOL_LOWER,
            ]));
        }
    }
}

impl<Body> Service<Request<Body>> for WebSocketAcceptor
where
    Body: Send + 'static,
{
    type Output = UpgradeResponse<Request<Body>, Response>;
    type Error = Response;

    async fn serve(&self, req: Request<Body>) -> Result<Self::Output, Self::Error> {
        let extensions = Extensions::default();
        extensions.insert(StreamTransformed {
            by: "rama-ws::WebSocketAcceptor",
        });

        match validate_http_client_request(&req) {
            Ok(request_data) => {
                let accepted_protocol = match (
                    self.protocols_flex,
                    request_data.protocol,
                    self.protocols.as_ref(),
                ) {
                    (false, Some(protocols), None) => {
                        tracing::debug!(
                            "WebSocketAcceptor: protocols found while none were expected: {protocols:?}"
                        );
                        return Err(StatusCode::BAD_REQUEST.into_response());
                    }
                    (false, None, Some(protocols)) => {
                        tracing::debug!(
                            "WebSocketAcceptor: no protocols found while one of following was expected: {protocols:?}"
                        );
                        return Err(StatusCode::BAD_REQUEST.into_response());
                    }
                    (_, None, None) | (true, None, Some(_)) => None,
                    (true, Some(found_protocols), None) => {
                        Some(found_protocols.accept_first_protocol())
                    }
                    (_, Some(found_protocols), Some(expected_protocols)) => {
                        if let Some(protocol) =
                            found_protocols.contains_any(expected_protocols.iter())
                        {
                            Some(protocol)
                        } else {
                            tracing::debug!(
                                "WebSocketAcceptor: no protocols from found protocol ({found_protocols:?}) matched for expected protocols: {expected_protocols:?}"
                            );
                            return Err(StatusCode::BAD_REQUEST.into_response());
                        }
                    }
                };

                let accepted_extension = match (request_data.extensions, self.extensions.as_ref()) {
                    (None, _) | (_, None) => None,
                    (Some(request_extensions), Some(allowed_extensions)) => {
                        request_extensions.0.iter().find_map(|request_ext| {
                            for allowed_ext in allowed_extensions.0.iter() {
                                // an offer is only answered under its own name (RFC 6455 §9)
                                if let (
                                    Extension::PerMessageDeflate(request_pmd),
                                    Extension::PerMessageDeflate(allowed_pmd),
                                ) = (&request_ext, allowed_ext)
                                    && request_pmd.identifier == allowed_pmd.identifier
                                {
                                    let mut resp = PerMessageDeflateConfig {
                                        identifier: allowed_pmd.identifier.clone(),
                                        client_no_context_takeover: request_pmd
                                            .client_no_context_takeover
                                            && allowed_pmd.client_no_context_takeover,
                                        // a requested one must be honoured (RFC 7692 §7.1.1.1)
                                        server_no_context_takeover: allowed_pmd
                                            .server_no_context_takeover
                                            || request_pmd.server_no_context_takeover,
                                        ..Default::default()
                                    };

                                    // server_max_window_bits
                                    // server may include this even if client did not offer it
                                    let srv_cap = allowed_pmd.server_max_window_bits.unwrap_or(15);
                                    // zlib compresses with at least a 9-bit window
                                    let srv_cap = if srv_cap == 0 {
                                        15
                                    } else {
                                        srv_cap.clamp(9, 15)
                                    };
                                    let cli_req_srv = request_pmd
                                        .server_max_window_bits
                                        .map(|v| if v == 0 { 15 } else { v.clamp(8, 15) });
                                    let chosen_srv_bits = match (cli_req_srv, Some(srv_cap)) {
                                        (Some(client_bits), Some(cap)) => {
                                            Some(client_bits.min(cap))
                                        }
                                        (None, Some(cap)) => Some(cap),
                                        _ => None,
                                    };
                                    // an offer demanding an 8-bit server window cannot be honoured
                                    if chosen_srv_bits == Some(8) {
                                        continue;
                                    }
                                    // include only if it actually constrains or was explicitly discussed
                                    resp.server_max_window_bits = match chosen_srv_bits {
                                        Some(bits) if bits < 15 || cli_req_srv.is_some() => {
                                            Some(bits)
                                        }
                                        _ => None,
                                    };

                                    // client_max_window_bits
                                    // server must not include unless client offered it
                                    resp.client_max_window_bits = request_pmd
                                        .client_max_window_bits
                                        .map(|client_bits_offer| {
                                            // the offered value is a hint, and zlib compresses
                                            // with at least a 9-bit window (RFC 7692 §7.1.2.2)
                                            let offer = if client_bits_offer == 0 {
                                                15
                                            } else {
                                                client_bits_offer.clamp(9, 15)
                                            };
                                            let cap =
                                                allowed_pmd.client_max_window_bits.unwrap_or(offer);
                                            if cap == 0 {
                                                offer
                                            } else {
                                                // zlib compresses with at least a 9-bit window
                                                offer.min(cap.clamp(9, 15))
                                            }
                                        });

                                    tracing::trace!(
                                        "accept and use ws deflate ext w/ config: {resp:?}"
                                    );

                                    return Some(Extension::PerMessageDeflate(resp));
                                }
                            }
                            None
                        })
                    }
                };

                let protocols_header = match accepted_protocol {
                    Some(p) => {
                        tracing::trace!("inject accepted ws protocol in cfg: {p:?}");
                        extensions.insert(p.clone());
                        Some(p.into_header())
                    }
                    None => None,
                };

                let extensions_header = match accepted_extension {
                    Some(ext) => {
                        tracing::trace!("inject accepted ws extension in cfg: {ext:?}");
                        extensions.insert(ext.clone());
                        Some(ext.into_header())
                    }
                    None => None,
                };

                match req.version() {
                    version @ (Version::HTTP_10 | Version::HTTP_11) => {
                        let accept_header = request_data.accept_header.ok_or_else(|| {
                            tracing::debug!("WebSocketAcceptor: missing accept header (no key?)");
                            StatusCode::BAD_REQUEST.into_response()
                        })?;

                        let mut response = (
                            StatusCode::SWITCHING_PROTOCOLS,
                            response::Headers((
                                accept_header,
                                headers::Upgrade::websocket(),
                                headers::Connection::upgrade(),
                            )),
                        )
                            .into_response();
                        *response.version_mut() = version;
                        if let Some(protocols) = protocols_header {
                            response.headers_mut().typed_insert(protocols);
                        }
                        if let Some(extensions) = extensions_header {
                            response.headers_mut().typed_insert(extensions);
                        }

                        Ok(UpgradeResponse {
                            response,
                            request: req,
                            extensions,
                        })
                    }
                    version @ (Version::HTTP_2 | Version::HTTP_3) => {
                        let mut response = StatusCode::OK.into_response();
                        *response.version_mut() = version;
                        if let Some(protocols) = protocols_header {
                            response.headers_mut().typed_insert(protocols);
                        }
                        if let Some(extensions) = extensions_header {
                            response.headers_mut().typed_insert(extensions);
                        }

                        Ok(UpgradeResponse {
                            response,
                            request: req,
                            extensions,
                        })
                    }
                    version => {
                        tracing::debug!(
                            http.version = ?version,
                            "WebSocketAcceptor: http client request has unexpected http version"
                        );
                        Err(StatusCode::BAD_REQUEST.into_response())
                    }
                }
            }
            Err(err) => {
                let response =
                    if matches!(err, RequestValidateError::InvalidSecWebSocketVersionHeader) {
                        (
                            Headers::single(headers::SecWebSocketVersion::V13),
                            StatusCode::BAD_REQUEST,
                        )
                            .into_response()
                    } else {
                        StatusCode::BAD_REQUEST.into_response()
                    };
                tracing::debug!("WebSocketAcceptor: http client request failed to validate: {err}");
                Err(response)
            }
        }
    }
}

/// Shortcut that can be used for endpoint WS services.
///
/// Created via [`WebSocketAcceptor::into_service`]
/// or `WebSocketAcceptor::into_echo_service`].
#[derive(Debug, Clone, ExtensionsRef)]
pub struct WebSocketAcceptorService<S> {
    acceptor: WebSocketAcceptor,
    config: Option<WebSocketConfig>,
    scope: Option<WeakScope>,
    #[extensions_ref]
    service: S,
}

impl<S> WebSocketAcceptorService<S> {
    rama_utils::macros::generate_set_and_with! {
        /// Set the [`WebSocketConfig`], overwriting the previous config if already set.
        pub fn config(mut self, cfg: Option<WebSocketConfig>) -> Self {
            self.config = cfg;
            self
        }
    }
}

#[derive(Debug, ExtensionsRef)]
/// Server WebSocket, used as input-output stream.
///
/// Utility type created via [`WebSocketAcceptorService`].
///
/// [`AcceptedWebSocketProtocol`] can be found in the extensions, if any.
///
/// [`AcceptedWebSocketProtocol`]: headers::sec_websocket_protocol::AcceptedWebSocketProtocol
pub struct ServerWebSocket<S = AsyncWebSocket> {
    /// Established WebSocket message transport.
    #[extensions_ref]
    pub socket: S,
    /// Original HTTP handshake request metadata.
    pub request: request::Parts,
}

impl<S> Deref for ServerWebSocket<S> {
    type Target = S;

    fn deref(&self) -> &Self::Target {
        &self.socket
    }
}

impl<S> DerefMut for ServerWebSocket<S> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.socket
    }
}

impl<S> Stream for ServerWebSocket<S>
where
    S: Stream<Item = Result<Message, ProtocolError>> + Unpin,
{
    type Item = Result<Message, ProtocolError>;

    fn poll_next(self: Pin<&mut Self>, ctx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        Stream::poll_next(Pin::new(&mut self.get_mut().socket), ctx)
    }
}

impl<S> Sink<Message> for ServerWebSocket<S>
where
    S: Sink<Message, Error = ProtocolError> + Unpin,
{
    type Error = ProtocolError;

    fn poll_ready(self: Pin<&mut Self>, ctx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Sink::poll_ready(Pin::new(&mut self.get_mut().socket), ctx)
    }

    fn start_send(self: Pin<&mut Self>, message: Message) -> Result<(), Self::Error> {
        Sink::start_send(Pin::new(&mut self.get_mut().socket), message)
    }

    fn poll_flush(self: Pin<&mut Self>, ctx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Sink::poll_flush(Pin::new(&mut self.get_mut().socket), ctx)
    }

    fn poll_close(self: Pin<&mut Self>, ctx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Sink::poll_close(Pin::new(&mut self.get_mut().socket), ctx)
    }
}

impl<S> ServerWebSocket<S> {
    /// Transform the message transport while preserving handshake metadata.
    #[must_use]
    pub fn map_socket<T>(self, map: impl FnOnce(S) -> T) -> ServerWebSocket<T> {
        ServerWebSocket {
            socket: map(self.socket),
            request: self.request,
        }
    }

    /// Write and flush one message.
    pub fn send_message(
        &mut self,
        message: Message,
    ) -> impl Future<Output = Result<(), ProtocolError>> + Send + '_
    where
        S: Sink<Message, Error = ProtocolError> + Send + Unpin,
    {
        self.socket.send(message)
    }

    /// Receive one complete message.
    pub async fn recv_message(&mut self) -> Result<Message, ProtocolError>
    where
        S: Stream<Item = Result<Message, ProtocolError>> + Unpin,
    {
        self.socket.next().await.ok_or_else(|| {
            ProtocolError::Io(std::io::Error::new(
                std::io::ErrorKind::ConnectionAborted,
                "Connection closed: no messages to receive",
            ))
        })?
    }

    /// Start the close handshake by sending a Close frame.
    ///
    /// The handshake completes once the peer's Close is read: keep receiving until the
    /// stream ends. Dropping the socket before that aborts the connection.
    pub async fn close(&mut self, message: Option<CloseFrame>) -> Result<(), ProtocolError>
    where
        S: Sink<Message, Error = ProtocolError> + Send + Unpin,
    {
        self.socket.send(Message::Close(message)).await
    }

    /// View the original request data, from which this server web socket was created.
    pub fn request(&self) -> &request::Parts {
        &self.request
    }

    /// Consume `self` and return its message transport.
    pub fn into_inner(self) -> S {
        self.socket
    }
}

impl<S, Body> Service<Request<Body>> for WebSocketAcceptorService<S>
where
    S: Clone + Service<ServerWebSocket, Output = ()>,
    Body: Send + 'static,
{
    type Output = Response;
    type Error = S::Error;

    async fn serve(&self, req: Request<Body>) -> Result<Self::Output, Self::Error> {
        match self.acceptor.serve(req).await {
            Ok(UpgradeResponse {
                response: resp,
                request: req,
                extensions,
            }) => {
                #[cfg(not(feature = "compression"))]
                if let Some(Extension::PerMessageDeflate(_)) = extensions.get_ref() {
                    tracing::error!(
                        "per-message-deflate is used but compression feature is disabled. Enable it if you wish to use this extension."
                    );
                    return Ok(StatusCode::INTERNAL_SERVER_ERROR.into_response());
                }

                let handler = self.service.clone();
                let span = tracing::trace_root_span!(
                    "ws::serve",
                    otel.kind = "server",
                    url.full = %req.request_uri(),
                    url.path = %req.uri().path_or_root().as_ref(),
                    url.query = %req.uri().query_or_empty().as_ref(),
                    url.scheme = %req.uri().scheme_str().unwrap_or_default(),
                    network.protocol.name = "ws",
                );

                let weak_scope = self.scope.clone().unwrap_or_default();
                let scope = match weak_scope.try_hold() {
                    Ok(scope) => scope,
                    Err(refused) => {
                        tracing::debug!(%refused, "ws upgrade refused");
                        return Ok(StatusCode::SERVICE_UNAVAILABLE.into_response());
                    }
                };
                scope.into_spawn_task(
                    async move {
                        match upgrade::handle_upgrade(&req).await {
                            Ok(upgraded) => {
                                upgraded.extensions().extend(&extensions);

                                #[cfg(feature = "compression")]
                                let maybe_ws_config = {
                                    let mut ws_cfg = None;

                                    tracing::trace!("check if pmd settings have to be applied to WS cfg...");

                                    if let Some(Extension::PerMessageDeflate(pmd_cfg)) = extensions.get_ref() {
                                        tracing::trace!(
                                            "apply accepted per-message-deflate cfg into WS server config: {pmd_cfg:?}"
                                        );
                                        ws_cfg = Some(WebSocketConfig {
                                            per_message_deflate: Some(pmd_cfg.into()),
                                            ..Default::default()
                                        });
                                    }

                                    ws_cfg
                                };

                                #[cfg(not(feature = "compression"))]
                                let maybe_ws_config = None;

                                let socket =
                                    AsyncWebSocket::from_raw_socket(upgraded, Role::Server, maybe_ws_config)
                                        .await;

                                let (parts, _) = req.into_parts();

                                let server_socket = ServerWebSocket {
                                    socket,
                                    request: parts,
                                };

                                _ = handler.serve(server_socket).await;
                            }
                            Err(e) => {
                                tracing::error!("ws upgrade error: {e:?}");
                            }
                        }
                    }
                    .instrument(span),
                );
                Ok(resp)
            }
            Err(resp) => Ok(resp),
        }
    }
}

const ECHO_SERVICE_SUB_PROTOCOL_DEFAULT_STR: &str = "echo";

/// Default protocol used by [`WebSocketEchoService`], incl when no match is found
pub const ECHO_SERVICE_SUB_PROTOCOL_DEFAULT: NonEmptyStr =
    non_empty_str!(ECHO_SERVICE_SUB_PROTOCOL_DEFAULT_STR);
/// Uppercase all characters as part of the echod response in [`WebSocketEchoService`].
pub const ECHO_SERVICE_SUB_PROTOCOL_UPPER: NonEmptyStr = non_empty_str!("echo-upper");
/// Lowercase all characters as part of the echod response in [`WebSocketEchoService`].
pub const ECHO_SERVICE_SUB_PROTOCOL_LOWER: NonEmptyStr = non_empty_str!("echo-lower");

#[derive(Debug, Clone, Default)]
#[non_exhaustive]
/// Create a service which echos all incoming messages.
pub struct WebSocketEchoService;

impl WebSocketEchoService {
    /// Create a new [`WebSocketEchoService`].
    #[must_use]
    pub fn new() -> Self {
        Self
    }
}

async fn serve_echo_web_socket<S>(mut socket: S) -> Result<(), BoxError>
where
    S: ExtensionsRef
        + Stream<Item = Result<Message, ProtocolError>>
        + Sink<Message, Error = ProtocolError>
        + Unpin,
{
    let protocol = socket
        .extensions()
        .get_ref::<headers::sec_websocket_protocol::AcceptedWebSocketProtocol>()
        .map(|p| p.0.as_ref())
        .unwrap_or(ECHO_SERVICE_SUB_PROTOCOL_DEFAULT_STR);

    let transformer = if protocol.eq_ignore_ascii_case(&ECHO_SERVICE_SUB_PROTOCOL_LOWER) {
        |msg: Message| match msg {
            Message::Text(original) => Some(original.to_lowercase().into()),
            msg @ Message::Binary(_) => Some(msg),
            Message::Ping(_) | Message::Pong(_) | Message::Close(_) | Message::Frame(_) => None,
        }
    } else if protocol.eq_ignore_ascii_case(&ECHO_SERVICE_SUB_PROTOCOL_UPPER) {
        |msg: Message| match msg {
            Message::Text(original) => Some(original.to_uppercase().into()),
            msg @ Message::Binary(_) => Some(msg),
            Message::Ping(_) | Message::Pong(_) | Message::Close(_) | Message::Frame(_) => None,
        }
    } else {
        |msg: Message| match msg {
            msg @ (Message::Text(_) | Message::Binary(_)) => Some(msg),
            Message::Ping(_) | Message::Pong(_) | Message::Close(_) | Message::Frame(_) => None,
        }
    };

    loop {
        // Echoes of messages already read are flushed together, once reading would wait.
        let msg = match poll_fn(|cx| Poll::Ready(socket.poll_next_unpin(cx))).await {
            Poll::Ready(msg) => msg,
            Poll::Pending => {
                socket.flush().await.context("flush echoed msgs")?;
                socket.next().await
            }
        };
        let msg = match msg {
            Some(Ok(msg)) => msg,
            end => {
                // Echoes read before the end still go out.
                if let Err(err) = socket.flush().await {
                    tracing::debug!("flush echoes at the end of the stream: {err}");
                }
                return match end {
                    Some(Err(err)) => Err::<(), _>(err).context("recv next msg"),
                    _ => Err(BoxError::from_static_str(
                        "WebSocket closed while waiting for message",
                    )),
                };
            }
        };
        if let Some(msg2) = transformer(msg) {
            socket.feed(msg2).await.context("echo msg back")?;
        }
    }
}

impl Service<AsyncWebSocket> for WebSocketEchoService {
    type Output = ();
    type Error = BoxError;

    async fn serve(&self, socket: AsyncWebSocket) -> Result<Self::Output, Self::Error> {
        serve_echo_web_socket(socket).await
    }
}

impl<S> Service<ServerWebSocket<S>> for WebSocketEchoService
where
    S: WebSocketIo,
{
    type Output = ();
    type Error = BoxError;

    async fn serve(&self, socket: ServerWebSocket<S>) -> Result<Self::Output, Self::Error> {
        let socket = socket.socket;
        serve_echo_web_socket(socket).await
    }
}

impl Service<upgrade::Upgraded> for WebSocketEchoService {
    type Output = ();
    type Error = BoxError;

    async fn serve(&self, io: upgrade::Upgraded) -> Result<Self::Output, Self::Error> {
        #[cfg(not(feature = "compression"))]
        let maybe_ws_config = {
            if let Some(Extension::PerMessageDeflate(_)) = io.extensions().get_ref() {
                return Err(BoxError::from_static_str(
                    "per-message-deflate is used but compression feature is disabled. Enable it if you wish to use this extension.",
                ));
            }
            None
        };

        #[cfg(feature = "compression")]
        let maybe_ws_config = {
            let mut ws_cfg = None;

            tracing::debug!("check if pmd settings have to be applied to WS cfg...");

            if let Some(Extension::PerMessageDeflate(pmd_cfg)) = io.extensions().get_ref() {
                tracing::debug!(
                    "apply accepted per-message-deflate cfg into WS server config: {pmd_cfg:?}"
                );
                ws_cfg = Some(WebSocketConfig {
                    per_message_deflate: Some(pmd_cfg.into()),
                    ..Default::default()
                });
            }

            ws_cfg
        };

        let socket = AsyncWebSocket::from_raw_socket(io, Role::Server, maybe_ws_config).await;
        self.serve(socket).await
    }
}

#[cfg(test)]
mod tests {
    #![expect(
        clippy::unreachable,
        reason = "test fixtures: the `Version` matcher exhausts the variants the test setup actually produces"
    )]

    use headers::sec_websocket_protocol::AcceptedWebSocketProtocol;
    use parking_lot::Mutex;
    use rama_core::{Layer as _, ServiceInput, service::service_fn};
    use rama_http::Body;
    use rama_http::layer::har::{
        recorder::{WebSocketCapture, WebSocketCaptureRecorder},
        spec::{WebSocketMessage, WebSocketMessageType},
    };
    use rama_utils::str::non_empty_str;
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };

    use super::*;
    use crate::layer::har::{HARWebSocket, HARWebSocketLayer};
    #[cfg(feature = "compression")]
    use rama_http::headers::sec_websocket_extensions::PerMessageDeflateIdentifier;

    /// Replies that together outgrow the write buffer still all go out: a full
    /// buffer first writes out what the transport takes.
    #[tokio::test]
    async fn echo_flushes_when_the_write_buffer_is_full() {
        let (server_io, client_io) = tokio::io::duplex(1024);
        let mut client = AsyncWebSocket::from_raw_socket(
            ServiceInput::new(client_io),
            crate::protocol::Role::Client,
            None,
        )
        .await;
        for text in ["one!", "two!"] {
            client.feed(Message::text(text)).await.unwrap();
        }
        client.flush().await.unwrap();

        // Each 6-byte echo fits on its own, two do not.
        let config = WebSocketConfig::default()
            .with_write_buffer_size(8)
            .with_max_write_buffer_size(10);
        let server = AsyncWebSocket::from_raw_socket(
            ServiceInput::new(server_io),
            crate::protocol::Role::Server,
            Some(config),
        )
        .await;
        let server = tokio::spawn(serve_echo_web_socket(server));
        for text in ["one!", "two!"] {
            let echo = client.next().await.unwrap().unwrap();
            assert_eq!(echo, Message::text(text));
        }
        server.abort();
    }

    #[derive(Default)]
    struct CaptureState {
        messages: Mutex<Vec<WebSocketMessage>>,
        closes: AtomicUsize,
    }

    struct TestCaptureRecorder(Arc<CaptureState>);

    impl WebSocketCaptureRecorder for TestCaptureRecorder {
        async fn record(&self, message: WebSocketMessage) -> Result<(), BoxError> {
            self.0.messages.lock().push(message);
            Ok(())
        }
    }

    async fn assert_websocket_acceptor_ok(
        request: Request,
        acceptor: &WebSocketAcceptor,
        expected_accepted_protocol: Option<AcceptedWebSocketProtocol>,
    ) {
        let UpgradeResponse {
            response: resp,
            request: req,
            extensions,
        } = acceptor.serve(request).await.unwrap();
        match req.version() {
            Version::HTTP_10 | Version::HTTP_11 => {
                assert_eq!(StatusCode::SWITCHING_PROTOCOLS, resp.status())
            }
            Version::HTTP_2 | Version::HTTP_3 => assert_eq!(StatusCode::OK, resp.status()),
            _ => unreachable!(),
        }
        let accepted_protocol = resp
            .headers()
            .typed_get::<headers::SecWebSocketProtocol>()
            .map(|p| p.accept_first_protocol());
        if let Some(expected_accepted_protocol) = expected_accepted_protocol {
            assert_eq!(
                accepted_protocol.as_ref(),
                Some(&expected_accepted_protocol),
                "request = {req:?}"
            );
            assert_eq!(
                extensions.get_ref::<AcceptedWebSocketProtocol>(),
                Some(&expected_accepted_protocol),
                "request = {req:?}"
            );
        } else {
            assert!(accepted_protocol.is_none());
            assert!(extensions.get_ref::<AcceptedWebSocketProtocol>().is_none());
        }
    }

    #[tokio::test]
    async fn har_layer_explicitly_wraps_server_endpoint() {
        type TestSocket = AsyncWebSocket<ServiceInput<tokio::io::DuplexStream>>;

        let state = Arc::new(CaptureState::default());
        let capture = WebSocketCapture::new(TestCaptureRecorder(state.clone()), {
            let state = state.clone();
            move || {
                state.closes.fetch_add(1, Ordering::AcqRel);
            }
        });
        let request = Request::new(Body::empty());
        request.extensions().insert(capture);
        let (request, _) = request.into_parts();

        let (server_io, client_io) = tokio::io::duplex(16 * 1024);
        let socket =
            AsyncWebSocket::from_raw_socket(ServiceInput::new(server_io), Role::Server, None).await;
        let websocket = ServerWebSocket { socket, request };
        let endpoint = service_fn(
            async |mut websocket: ServerWebSocket<HARWebSocket<TestSocket>>| {
                let message = websocket.recv_message().await.expect("server receive");
                let Message::Text(message) = message else {
                    panic!("expected text message");
                };
                websocket
                    .send_message(Message::text(format!("echo-{message}")))
                    .await
                    .expect("server send");
                Ok::<_, std::convert::Infallible>(())
            },
        );
        let endpoint = HARWebSocketLayer::new().into_layer(endpoint);
        let endpoint_task = tokio::spawn(async move {
            endpoint.serve(websocket).await.expect("serve endpoint");
        });

        let mut client =
            AsyncWebSocket::from_raw_socket(ServiceInput::new(client_io), Role::Client, None).await;
        client
            .send_message(Message::text("hello"))
            .await
            .expect("client send");
        assert_eq!(
            client.recv_message().await.expect("client receive"),
            Message::text("echo-hello")
        );
        endpoint_task.await.expect("endpoint task");

        let messages = state.messages.lock();
        assert_eq!(messages.len(), 2);
        assert_eq!(messages[0].r#type, WebSocketMessageType::Send);
        assert_eq!(messages[0].data.as_str(), "hello");
        assert_eq!(messages[1].r#type, WebSocketMessageType::Receive);
        assert_eq!(messages[1].data.as_str(), "echo-hello");
        drop(messages);
        assert_eq!(state.closes.load(Ordering::Acquire), 1);
    }

    /// Server IO counting its writes.
    struct CountWrites {
        io: tokio::io::DuplexStream,
        writes: Arc<AtomicUsize>,
    }

    impl tokio::io::AsyncRead for CountWrites {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut tokio::io::ReadBuf<'_>,
        ) -> Poll<std::io::Result<()>> {
            Pin::new(&mut self.io).poll_read(cx, buf)
        }
    }

    impl tokio::io::AsyncWrite for CountWrites {
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<std::io::Result<usize>> {
            self.writes.fetch_add(1, Ordering::Relaxed);
            Pin::new(&mut self.io).poll_write(cx, buf)
        }

        fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Pin::new(&mut self.io).poll_flush(cx)
        }

        fn poll_shutdown(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
        ) -> Poll<std::io::Result<()>> {
            Pin::new(&mut self.io).poll_shutdown(cx)
        }
    }

    /// An echo server on counted IO, and the raw client side.
    async fn raw_echo_server() -> (tokio::io::DuplexStream, Arc<AtomicUsize>) {
        let (server_io, client_io) = tokio::io::duplex(64 * 1024);
        let writes = Arc::new(AtomicUsize::new(0));
        let io = CountWrites {
            io: server_io,
            writes: writes.clone(),
        };
        let socket =
            AsyncWebSocket::from_raw_socket(ServiceInput::new(io), Role::Server, None).await;
        tokio::spawn(serve_echo_web_socket(socket));
        (client_io, writes)
    }

    /// Masked (with a zero key) client text frames, and the server's echo of them.
    fn text_frames(count: u8) -> (Vec<u8>, Vec<u8>) {
        let (mut masked, mut echoed) = (Vec::new(), Vec::new());
        for i in 0..count {
            masked.extend_from_slice(&[0x81, 0x81, 0, 0, 0, 0, b'a' + i]);
            echoed.extend_from_slice(&[0x81, 0x01, b'a' + i]);
        }
        (masked, echoed)
    }

    #[tokio::test]
    async fn echo_answers_pipelined_messages_in_one_write() {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

        let (mut client, writes) = raw_echo_server().await;
        let (masked, echoed) = text_frames(16);
        client.write_all(&masked).await.unwrap();
        let mut got = vec![0; echoed.len()];
        client.read_exact(&mut got).await.unwrap();
        assert_eq!(got, echoed);
        assert!(
            writes.load(Ordering::Relaxed) <= 2,
            "one echo write per message"
        );
    }

    #[tokio::test]
    async fn echo_sends_what_it_read_before_the_peer_stopped() {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

        let (mut client, _) = raw_echo_server().await;
        let (masked, echoed) = text_frames(3);
        client.write_all(&masked).await.unwrap();
        client.shutdown().await.unwrap();
        let mut got = Vec::new();
        client.read_to_end(&mut got).await.unwrap();
        assert_eq!(got, echoed);
    }

    async fn assert_websocket_acceptor_bad_request(request: Request, acceptor: &WebSocketAcceptor) {
        let resp = acceptor.serve(request).await.unwrap_err();
        assert_eq!(StatusCode::BAD_REQUEST, resp.status());
    }

    macro_rules! request {
        (
            $method:literal $version:literal $uri:literal
            $(
                $header_name:literal: $header_value:literal
            )*
        ) => {
            request!(
                $method $version $uri
                $(
                    $header_name: $header_value
                )*
                w/ []
            )
        };
        (
            $method:literal $version:literal $uri:literal
            $(
                $header_name:literal: $header_value:literal
            )*
            w/ [$($extension:expr),* $(,)?]
        ) => {
            {
                let req = Request::builder()
                    .uri($uri)
                    .version(match $version {
                        "HTTP/1.1" => Version::HTTP_11,
                        "HTTP/2" => Version::HTTP_2,
                        "HTTP/3" => Version::HTTP_3,
                        _ => unreachable!(),
                    })
                    .method(match $method {
                        "GET" => Method::GET,
                        "POST" => Method::POST,
                        "CONNECT" => Method::CONNECT,
                        _ => unreachable!(),
                    });

                $(
                    let req = req.header($header_name, $header_value);
                )*

                $(
                    let req = req.extension($extension);
                )*

                req.body(Body::empty()).unwrap()
            }
        };
    }

    #[tokio::test]
    async fn test_websocket_acceptor_default_http_2() {
        let acceptor = WebSocketAcceptor::default();

        assert_websocket_acceptor_bad_request(
            request! {
                "GET" "HTTP/2" "/"
                "Connection": "upgrade"
                "Upgrade": "websocket"
                "Sec-WebSocket-Version": "13"
                "Sec-WebSocket-Key": "foobar"
            },
            &acceptor,
        )
        .await;
        assert_websocket_acceptor_bad_request(
            request! {
                "CONNECT" "HTTP/2" "/"
                w/ [
                    Protocol::from_static("websocket"),
                ]
            },
            &acceptor,
        )
        .await;
        assert_websocket_acceptor_bad_request(
            request! {
                "GET" "HTTP/2" "/"
                w/ [
                    Protocol::from_static("websocket"),
                ]
            },
            &acceptor,
        )
        .await;

        assert_websocket_acceptor_ok(
            request! {
                "CONNECT" "HTTP/2" "/"
                "Sec-WebSocket-Version": "13"
                w/ [
                    Protocol::from_static("websocket"),
                ]
            },
            &acceptor,
            None,
        )
        .await;

        assert_websocket_acceptor_bad_request(
            request! {
                "CONNECT" "HTTP/2" "/"
                "Sec-WebSocket-Version": "13"
                "Sec-WebSocket-Key": "dGhlIHNhbXBsZSBub25jZQ=="
                "Sec-WebSocket-Protocol": "client"
                w/ [
                    Protocol::from_static("websocket"),
                ]
            },
            &acceptor,
        )
        .await;
    }

    #[cfg(feature = "compression")]
    async fn negotiated_extensions(acceptor: &WebSocketAcceptor, offer: &str) -> Option<String> {
        let request = Request::builder()
            .uri("/")
            .version(Version::HTTP_11)
            .method(Method::GET)
            .header("Connection", "upgrade")
            .header("Upgrade", "websocket")
            .header("Sec-WebSocket-Version", "13")
            .header("Sec-WebSocket-Key", "dGhlIHNhbXBsZSBub25jZQ==")
            .header("Sec-WebSocket-Extensions", offer)
            .body(Body::empty())
            .unwrap();
        let UpgradeResponse { response, .. } = acceptor.serve(request).await.unwrap();
        response
            .headers()
            .get("sec-websocket-extensions")
            .map(|value| value.to_str().unwrap().to_owned())
    }

    #[cfg(feature = "compression")]
    async fn negotiated_extensions_on(
        acceptor: &WebSocketAcceptor,
        version: Version,
        offer: &str,
    ) -> Option<String> {
        let request = if version == Version::HTTP_11 {
            Request::builder()
                .uri("/")
                .method(Method::GET)
                .header("Connection", "upgrade")
                .header("Upgrade", "websocket")
                .header("Sec-WebSocket-Key", "dGhlIHNhbXBsZSBub25jZQ==")
        } else {
            Request::builder()
                .uri("https://example.test/")
                .method(Method::CONNECT)
                .extension(Protocol::from_static("websocket"))
        }
        .version(version)
        .header("Sec-WebSocket-Version", "13")
        .header("Sec-WebSocket-Extensions", offer)
        .body(Body::empty())
        .unwrap();
        let UpgradeResponse { response, .. } = acceptor.serve(request).await.unwrap();
        response
            .headers()
            .get("sec-websocket-extensions")
            .map(|value| value.to_str().unwrap().to_owned())
    }

    /// RFC 7692 §7.1.1.1: a server accepting an offer that asks it to forgo context takeover
    /// says so in its response (and then compresses that way), on every HTTP version.
    #[cfg(feature = "compression")]
    #[tokio::test]
    async fn a_requested_server_no_context_takeover_is_honoured() {
        let acceptor = WebSocketAcceptor::new().with_per_message_deflate();
        for version in [Version::HTTP_11, Version::HTTP_2, Version::HTTP_3] {
            for (offer, accepted) in [
                (
                    "permessage-deflate; server_no_context_takeover",
                    "permessage-deflate; server_no_context_takeover",
                ),
                ("permessage-deflate", "permessage-deflate"),
            ] {
                assert_eq!(
                    negotiated_extensions_on(&acceptor, version, offer)
                        .await
                        .as_deref(),
                    Some(accepted),
                    "{version:?} {offer}"
                );
            }
        }
    }

    /// RFC 6455 §9: an offer is answered under its own name or not at all, on every HTTP
    /// version; parameters of an offer under another name do not count.
    #[cfg(feature = "compression")]
    #[tokio::test]
    async fn a_pmd_offer_is_only_answered_under_its_own_name() {
        let standard = WebSocketAcceptor::new().with_per_message_deflate();
        let webkit = WebSocketAcceptor::new().with_per_message_deflate_with_config(
            PerMessageDeflateConfig {
                identifier: PerMessageDeflateIdentifier::XWebKitDeflateFrame,
                ..Default::default()
            },
        );
        for version in [Version::HTTP_11, Version::HTTP_2, Version::HTTP_3] {
            for (acceptor, offer, accepted) in [
                (&standard, "permessage-deflate", Some("permessage-deflate")),
                (&standard, "perframe-deflate", None),
                (&standard, "x-webkit-deflate-frame", None),
                (
                    &standard,
                    "x-webkit-deflate-frame, permessage-deflate",
                    Some("permessage-deflate"),
                ),
                (
                    &standard,
                    "perframe-deflate; server_no_context_takeover, permessage-deflate",
                    Some("permessage-deflate"),
                ),
                (
                    &webkit,
                    "x-webkit-deflate-frame",
                    Some("x-webkit-deflate-frame"),
                ),
                (&webkit, "permessage-deflate", None),
                (&webkit, "perframe-deflate", None),
            ] {
                assert_eq!(
                    negotiated_extensions_on(acceptor, version, offer)
                        .await
                        .as_deref(),
                    accepted,
                    "{version:?} {offer}"
                );
            }
        }
    }

    #[cfg(feature = "compression")]
    #[tokio::test]
    async fn per_message_deflate_declines_only_the_invalid_offer() {
        let acceptor = WebSocketAcceptor::new().with_per_message_deflate();
        let accepted = negotiated_extensions(
            &acceptor,
            "permessage-deflate; server_max_window_bits=010, permessage-deflate",
        )
        .await;
        assert_eq!(accepted.as_deref(), Some("permessage-deflate"));
    }

    #[cfg(feature = "compression")]
    #[tokio::test]
    async fn per_message_deflate_offers_split_outside_quotes_only() {
        let acceptor = WebSocketAcceptor::new().with_per_message_deflate();
        let accepted =
            negotiated_extensions(&acceptor, r#"x-foo; p="a, permessage-deflate, b""#).await;
        assert_eq!(accepted, None);
    }

    /// A client window-bits offer meets an acceptor cap: the handshake succeeds or the
    /// acceptor declines, and both sides settle on the same windows.
    #[cfg(feature = "compression")]
    #[tokio::test]
    async fn client_and_acceptor_agree_on_client_window_bits() {
        use rama_http::headers::{HeaderMapExt as _, SecWebSocketExtensions};

        for client_bits in [None, Some(0), Some(8), Some(9), Some(15)] {
            for server_bits in [None, Some(8), Some(9), Some(15)] {
                let offer = SecWebSocketExtensions::per_message_deflate_with_config(
                    PerMessageDeflateConfig {
                        client_max_window_bits: client_bits,
                        ..Default::default()
                    },
                );
                let acceptor = WebSocketAcceptor::new().with_per_message_deflate_with_config(
                    PerMessageDeflateConfig {
                        client_max_window_bits: server_bits,
                        ..Default::default()
                    },
                );
                let mut request = Request::builder()
                    .uri("https://example.test/")
                    .method(Method::CONNECT)
                    .version(Version::HTTP_2)
                    .extension(Protocol::from_static("websocket"))
                    .header("Sec-WebSocket-Version", "13")
                    .body(Body::empty())
                    .unwrap();
                request.headers_mut().typed_insert(offer.clone());
                let UpgradeResponse {
                    response,
                    extensions,
                    ..
                } = acceptor.serve(request).await.unwrap();
                let case = format!("client {client_bits:?}, acceptor {server_bits:?}");
                let accepted = crate::handshake::client::validate_http_server_response(
                    &response,
                    None,
                    None,
                    Some(offer),
                )
                .unwrap_or_else(|err| panic!("{case}: {err}"));
                match (extensions.get_ref::<Extension>(), accepted.extension) {
                    (None, None) => {}
                    (
                        Some(Extension::PerMessageDeflate(server)),
                        Some(Extension::PerMessageDeflate(client)),
                    ) => {
                        assert_eq!(
                            server.client_max_window_bits, client.client_max_window_bits,
                            "{case}"
                        );
                        assert_eq!(
                            server.server_max_window_bits, client.server_max_window_bits,
                            "{case}"
                        );
                    }
                    other => panic!("{case}: sides disagree: {other:?}"),
                }
            }
        }
    }

    #[cfg(feature = "compression")]
    #[tokio::test]
    async fn per_message_deflate_caps_configured_8_bit_windows_to_9() {
        let acceptor = WebSocketAcceptor::new().with_per_message_deflate_with_config(
            PerMessageDeflateConfig {
                server_max_window_bits: Some(8),
                client_max_window_bits: Some(8),
                ..Default::default()
            },
        );
        let accepted =
            negotiated_extensions(&acceptor, "permessage-deflate; client_max_window_bits").await;
        assert_eq!(
            accepted.as_deref(),
            Some("permessage-deflate; server_max_window_bits=9; client_max_window_bits=9")
        );
    }

    #[cfg(feature = "compression")]
    #[tokio::test]
    async fn per_message_deflate_declines_an_8_bit_server_window() {
        let acceptor = WebSocketAcceptor::new().with_per_message_deflate();
        for (offer, accepted) in [
            ("permessage-deflate; server_max_window_bits=8", None),
            (
                "permessage-deflate; server_max_window_bits=9",
                Some("permessage-deflate; server_max_window_bits=9"),
            ),
        ] {
            let request = Request::builder()
                .uri("/")
                .version(Version::HTTP_11)
                .method(Method::GET)
                .header("Connection", "upgrade")
                .header("Upgrade", "websocket")
                .header("Sec-WebSocket-Version", "13")
                .header("Sec-WebSocket-Key", "dGhlIHNhbXBsZSBub25jZQ==")
                .header("Sec-WebSocket-Extensions", offer)
                .body(Body::empty())
                .unwrap();
            let UpgradeResponse { response, .. } = acceptor.serve(request).await.unwrap();
            let extensions = response
                .headers()
                .get("sec-websocket-extensions")
                .map(|value| value.to_str().unwrap().to_owned());
            assert_eq!(extensions.as_deref(), accepted, "{offer}");
        }
    }

    #[tokio::test]
    async fn test_websocket_acceptor_default_http_3() {
        let acceptor = WebSocketAcceptor::default();

        assert_websocket_acceptor_bad_request(
            request! {
                "GET" "HTTP/3" "/"
                "Connection": "upgrade"
                "Upgrade": "websocket"
                "Sec-WebSocket-Version": "13"
                "Sec-WebSocket-Key": "foobar"
            },
            &acceptor,
        )
        .await;
        assert_websocket_acceptor_bad_request(
            request! {
                "CONNECT" "HTTP/3" "/"
                w/ [
                    Protocol::from_static("websocket"),
                ]
            },
            &acceptor,
        )
        .await;
        assert_websocket_acceptor_bad_request(
            request! {
                "GET" "HTTP/3" "/"
                w/ [
                    Protocol::from_static("websocket"),
                ]
            },
            &acceptor,
        )
        .await;

        assert_websocket_acceptor_ok(
            request! {
                "CONNECT" "HTTP/3" "/"
                "Sec-WebSocket-Version": "13"
                w/ [
                    Protocol::from_static("websocket"),
                ]
            },
            &acceptor,
            None,
        )
        .await;

        assert_websocket_acceptor_bad_request(
            request! {
                "CONNECT" "HTTP/3" "/"
                "Sec-WebSocket-Version": "13"
                "Sec-WebSocket-Key": "dGhlIHNhbXBsZSBub25jZQ=="
                "Sec-WebSocket-Protocol": "client"
                w/ [
                    Protocol::from_static("websocket"),
                ]
            },
            &acceptor,
        )
        .await;
    }

    #[tokio::test]
    async fn test_websocket_acceptor_default_http_11() {
        let acceptor = WebSocketAcceptor::default();

        assert_websocket_acceptor_bad_request(
            request! {
                "GET" "HTTP/1.1" "/"
                "Connection": "upgrade"
                "Upgrade": "websocket"
                "Sec-WebSocket-Version": "13"
                "Sec-WebSocket-Key": "foobar"
            },
            &acceptor,
        )
        .await;

        assert_websocket_acceptor_bad_request(
            request! {
                "GET" "HTTP/1.1" "/"
                "Connection": "upgrade"
                "Upgrade": "websocket"
                "Sec-WebSocket-Key": "dGhlIHNhbXBsZSBub25jZQ=="
            },
            &acceptor,
        )
        .await;

        assert_websocket_acceptor_bad_request(
            request! {
                "GET" "HTTP/1.1" "/"
                "Connection": "upgrade"
                "Upgrade": "websocket"
                "Sec-WebSocket-Version": "14"
                "Sec-WebSocket-Key": "dGhlIHNhbXBsZSBub25jZQ=="
            },
            &acceptor,
        )
        .await;

        assert_websocket_acceptor_bad_request(
            request! {
                "GET" "HTTP/1.1" "/"
                "Connection": "upgrade"
                "Upgrade": "foo"
                "Sec-WebSocket-Version": "13"
                "Sec-WebSocket-Key": "dGhlIHNhbXBsZSBub25jZQ=="
            },
            &acceptor,
        )
        .await;

        assert_websocket_acceptor_bad_request(
            request! {
                "GET" "HTTP/1.1" "/"
                "Connection": "upgrade"
                "Sec-WebSocket-Version": "13"
                "Sec-WebSocket-Key": "dGhlIHNhbXBsZSBub25jZQ=="
            },
            &acceptor,
        )
        .await;

        assert_websocket_acceptor_bad_request(
            request! {
                "GET" "HTTP/1.1" "/"
                "Upgrade": "websocket"
                "Sec-WebSocket-Version": "13"
                "Sec-WebSocket-Key": "dGhlIHNhbXBsZSBub25jZQ=="
            },
            &acceptor,
        )
        .await;

        assert_websocket_acceptor_bad_request(
            request! {
                "GET" "HTTP/1.1" "/"
                "Connection": "keep-alive"
                "Upgrade": "websocket"
                "Sec-WebSocket-Version": "13"
                "Sec-WebSocket-Key": "dGhlIHNhbXBsZSBub25jZQ=="
            },
            &acceptor,
        )
        .await;

        assert_websocket_acceptor_ok(
            request! {
                "GET" "HTTP/1.1" "/"
                "Connection": "upgrade"
                "Upgrade": "websocket"
                "Sec-WebSocket-Version": "13"
                "Sec-WebSocket-Key": "dGhlIHNhbXBsZSBub25jZQ=="
            },
            &acceptor,
            None,
        )
        .await;
    }

    #[tokio::test]
    async fn test_websocket_accept_flex_protocols() {
        let acceptor = WebSocketAcceptor::default().with_protocols_flex(true);

        // no protocols

        assert_websocket_acceptor_ok(
            request! {
                "GET" "HTTP/1.1" "/"
                "Connection": "upgrade"
                "Upgrade": "websocket"
                "Sec-WebSocket-Version": "13"
                "Sec-WebSocket-Key": "dGhlIHNhbXBsZSBub25jZQ=="
            },
            &acceptor,
            None,
        )
        .await;

        assert_websocket_acceptor_ok(
            request! {
                "CONNECT" "HTTP/2" "/"
                "Sec-WebSocket-Version": "13"
                w/ [
                    Protocol::from_static("websocket"),
                ]
            },
            &acceptor,
            None,
        )
        .await;

        // with protocols

        assert_websocket_acceptor_ok(
            request! {
                "GET" "HTTP/1.1" "/"
                "Connection": "upgrade"
                "Upgrade": "websocket"
                "Sec-WebSocket-Version": "13"
                "Sec-WebSocket-Key": "dGhlIHNhbXBsZSBub25jZQ=="
                "Sec-WebSocket-Protocol": "foo"
            },
            &acceptor,
            Some(AcceptedWebSocketProtocol(non_empty_str!("foo"))),
        )
        .await;
        assert_websocket_acceptor_ok(
            request! {
                "CONNECT" "HTTP/2" "/"
                "Sec-WebSocket-Version": "13"
                "Sec-WebSocket-Protocol": "foo"
                w/ [
                    Protocol::from_static("websocket"),
                ]
            },
            &acceptor,
            Some(AcceptedWebSocketProtocol(non_empty_str!("foo"))),
        )
        .await;

        // with multiple protocols

        assert_websocket_acceptor_ok(
            request! {
                "GET" "HTTP/1.1" "/"
                "Connection": "upgrade"
                "Upgrade": "websocket"
                "Sec-WebSocket-Version": "13"
                "Sec-WebSocket-Key": "dGhlIHNhbXBsZSBub25jZQ=="
                "Sec-WebSocket-Protocol": "foo, bar"
            },
            &acceptor,
            Some(AcceptedWebSocketProtocol(non_empty_str!("foo"))),
        )
        .await;
        assert_websocket_acceptor_ok(
            request! {
                "CONNECT" "HTTP/2" "/"
                "Sec-WebSocket-Version": "13"
                "Sec-WebSocket-Protocol": "foo,baz, foo"
                w/ [
                    Protocol::from_static("websocket"),
                ]
            },
            &acceptor,
            Some(AcceptedWebSocketProtocol(non_empty_str!("foo"))),
        )
        .await;

        // without protocols, even though we have allow list, fine due to it being optional,
        // but we still only accept allowed protocols if defined

        let acceptor =
            acceptor.with_protocols(headers::SecWebSocketProtocol::new(non_empty_str!("foo")));

        assert_websocket_acceptor_ok(
            request! {
                "GET" "HTTP/1.1" "/"
                "Connection": "upgrade"
                "Upgrade": "websocket"
                "Sec-WebSocket-Version": "13"
                "Sec-WebSocket-Key": "dGhlIHNhbXBsZSBub25jZQ=="
            },
            &acceptor,
            None,
        )
        .await;

        assert_websocket_acceptor_bad_request(
            request! {
                "CONNECT" "HTTP/2" "/"
                "Sec-WebSocket-Version": "13"
                "Sec-WebSocket-Protocol": "baz,fo"
                w/ [
                    Protocol::from_static("websocket"),
                ]
            },
            &acceptor,
        )
        .await;
    }

    #[tokio::test]
    async fn test_websocket_accept_required_protocols() {
        let acceptor = WebSocketAcceptor::default().with_protocols(headers::SecWebSocketProtocol(
            non_empty_smallvec![
                non_empty_str!("foo"),
                non_empty_str!("a"),
                non_empty_str!("b")
            ],
        ));

        // no protocols, required so all bad

        assert_websocket_acceptor_bad_request(
            request! {
                "GET" "HTTP/1.1" "/"
                "Connection": "upgrade"
                "Upgrade": "websocket"
                "Sec-WebSocket-Version": "13"
                "Sec-WebSocket-Key": "dGhlIHNhbXBsZSBub25jZQ=="
            },
            &acceptor,
        )
        .await;
        assert_websocket_acceptor_bad_request(
            request! {
                "CONNECT" "HTTP/2" "/"
                "Sec-WebSocket-Version": "13"
                w/ [
                    Protocol::from_static("websocket"),
                ]
            },
            &acceptor,
        )
        .await;

        // with allowed protocol

        // RFC 6455 subprotocol identifiers are case-sensitive.
        assert_websocket_acceptor_bad_request(
            request! {
                "GET" "HTTP/1.1" "/"
                "Connection": "upgrade"
                "Upgrade": "websocket"
                "Sec-WebSocket-Version": "13"
                "Sec-WebSocket-Key": "dGhlIHNhbXBsZSBub25jZQ=="
                "Sec-WebSocket-Protocol": "Foo"
            },
            &acceptor,
        )
        .await;

        assert_websocket_acceptor_ok(
            request! {
                "GET" "HTTP/1.1" "/"
                "Connection": "upgrade"
                "Upgrade": "websocket"
                "Sec-WebSocket-Version": "13"
                "Sec-WebSocket-Key": "dGhlIHNhbXBsZSBub25jZQ=="
                "Sec-WebSocket-Protocol": "foo"
            },
            &acceptor,
            Some(AcceptedWebSocketProtocol(non_empty_str!("foo"))),
        )
        .await;
        assert_websocket_acceptor_ok(
            request! {
                "CONNECT" "HTTP/2" "/"
                "Sec-WebSocket-Version": "13"
                "Sec-WebSocket-Protocol": "b"
                w/ [
                    Protocol::from_static("websocket"),
                ]
            },
            &acceptor,
            Some(AcceptedWebSocketProtocol(non_empty_str!("b"))),
        )
        .await;

        // with multiple protocols (including at least one allowed one)

        assert_websocket_acceptor_ok(
            request! {
                "GET" "HTTP/1.1" "/"
                "Connection": "upgrade"
                "Upgrade": "websocket"
                "Sec-WebSocket-Version": "13"
                "Sec-WebSocket-Key": "dGhlIHNhbXBsZSBub25jZQ=="
                "Sec-WebSocket-Protocol": "test, b"
            },
            &acceptor,
            Some(AcceptedWebSocketProtocol(non_empty_str!("b"))),
        )
        .await;
        assert_websocket_acceptor_ok(
            request! {
                "CONNECT" "HTTP/2" "/"
                "Sec-WebSocket-Version": "13"
                "Sec-WebSocket-Protocol": "a,test, c"
                w/ [
                    Protocol::from_static("websocket"),
                ]
            },
            &acceptor,
            Some(AcceptedWebSocketProtocol(non_empty_str!("a"))),
        )
        .await;

        // only with non-allowed protocol(s)

        assert_websocket_acceptor_bad_request(
            request! {
                "GET" "HTTP/1.1" "/"
                "Connection": "upgrade"
                "Upgrade": "websocket"
                "Sec-WebSocket-Version": "13"
                "Sec-WebSocket-Key": "dGhlIHNhbXBsZSBub25jZQ=="
                "Sec-WebSocket-Protocol": "test, c"
            },
            &acceptor,
        )
        .await;
        assert_websocket_acceptor_bad_request(
            request! {
                "CONNECT" "HTTP/2" "/"
                "Sec-WebSocket-Version": "13"
                "Sec-WebSocket-Protocol": "test"
                w/ [
                    Protocol::from_static("websocket"),
                ]
            },
            &acceptor,
        )
        .await;
    }
}
