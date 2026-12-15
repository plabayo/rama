use std::fmt;

use rama::{
    extensions::Extension,
    http::{
        Version,
        client::{
            BindBodyToConnLayer, EasyHttpWebClient, HttpConnId, HttpConnIdentifier,
            HttpConnectRequestAdapter, HttpPooledConnectorConfig,
        },
        layer::version_adapter::RequestVersionAdapter,
    },
    net::{
        Protocol,
        client::{
            ConnectRequest, ProxyRoutesConnector,
            pool::{ConnID, ReqToConnID},
        },
    },
    quic::{
        ClientConfig as QuicClientConfig,
        tls::{BoringTlsProvider, TlsOptions},
    },
    tcp::client::service::TcpConnector,
    telemetry::tracing,
    tls::{
        boring::client::BoringClientConfigExt as _,
        client::{ClientHello, TlsClientConfig},
    },
};
use tokio::io::AsyncReadExt as _;

use crate::cmd::serve::proxy::upstream_proxies;

use super::*;

/// Captured connections may have different TLS profiles even for the same route.
/// Reuse connections only within one source; untracked exchanges stay isolated.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Extension)]
enum ReplaySource {
    Connection(u64),
    Exchange(u64),
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct ReplayPoolId {
    http: HttpConnId,
    source: ReplaySource,
}

impl ConnID for ReplayPoolId {}

fn replay_pool_id(input: &ConnectRequest) -> Result<ReplayPoolId, BoxError> {
    Ok(ReplayPoolId {
        http: HttpConnIdentifier::new().id(input)?,
        source: input
            .extensions()
            .get_ref::<ReplaySource>()
            .copied()
            .context("missing replay source")?,
    })
}

/// The client replaying captured requests, verifying origins with `tls_config`.
///
/// HTTP/3 captures replay over QUIC: directly, or in a CONNECT-UDP tunnel through a MASQUE
/// upstream proxy. Any other upstream proxy refuses them, so it is never bypassed.
pub(super) fn replay_client(
    capture: CaptureStore,
    tcp_options: Arc<SocketOptions>,
    upstream: &UpstreamProxyConfig,
    tls_config: TlsClientConfig,
) -> Result<BoxService<Request, Response, BoxError>, BoxError> {
    let transport = TcpConnector::new().with_connector(tcp_options.clone());
    let config = HttpPooledConnectorConfig::default();
    let pool = config.build_pool();
    let client = EasyHttpWebClient::connector_builder(WeakScope::detached())
        .with_custom_tcp_connector(transport)
        .with_default_quic_connector()
        .with_default_dns_connector()
        .with_proxy_support(upstream_proxies(
            upstream,
            WeakScope::detached(),
            tcp_options,
        )?)
        .with_tls_support_using_boringssl(tls_config)
        .with_quic_tls_provider(Arc::new(BoringTlsProvider::new()))
        .with_default_http_connector()
        .with_custom_connection_pool(pool, replay_pool_id, config.wait_for_pool_timeout)
        .map_connector(|connector| {
            let connector = BindBodyToConnLayer::new().into_layer(connector);
            let connector = ProxyRoutesConnector::new(connector);
            let connector = HttpConnectRequestAdapter::new(connector);
            RequestVersionAdapter::new(connector)
        })
        .build_client()
        .with_tunnel_plaintext_http(upstream.tunnel_plaintext_http());
    let client = upstream.http_service(client);
    let client = RemoveRequestHeaderLayer::hop_by_hop().into_layer(client);
    let client = CaptureHttpLayer::new(Some(capture)).into_layer(client);
    Ok(client.boxed())
}

#[derive(Debug, Clone, Copy)]
enum RequestFormat {
    Curl,
    HttpFile,
}

pub(super) async fn request_curl(
    State(state): State<DashboardState>,
    Path(IdPath { id }): Path<IdPath>,
) -> Response {
    export_request(state, id, RequestFormat::Curl).await
}

pub(super) async fn request_http_file(
    State(state): State<DashboardState>,
    Path(IdPath { id }): Path<IdPath>,
) -> Response {
    export_request(state, id, RequestFormat::HttpFile).await
}

pub(super) async fn inline_request(
    capture: &CaptureStore,
    id: u64,
) -> Result<(rama::http::request::Parts, Vec<u8>), (StatusCode, BoxError)> {
    let captured = capture
        .replay_request(id)
        .await
        .map_err(|error| (StatusCode::BAD_REQUEST, error))?;
    if matches!(captured.protocol, Protocol::WS | Protocol::WSS)
        || captured.headers.contains_key("upgrade")
    {
        return Err((
            StatusCode::BAD_REQUEST,
            "WebSocket handshakes cannot be exported as HTTP requests".into(),
        ));
    }
    let (request, body) = build_captured_request(captured, false)
        .map_err(|error| (StatusCode::INTERNAL_SERVER_ERROR, error))?;

    let mut payload = Vec::new();
    body.reader()
        .take(MAX_BODY_PREVIEW_LIMIT + 1)
        .read_to_end(&mut payload)
        .await
        .map_err(|error| (StatusCode::INTERNAL_SERVER_ERROR, error.into()))?;
    if payload.len() as u64 > MAX_BODY_PREVIEW_LIMIT {
        return Err((
            StatusCode::UNPROCESSABLE_ENTITY,
            "Request body exceeds the inline export limit, use HAR or download the body".into(),
        ));
    }

    let (mut parts, ()) = request.into_parts();
    remove_hop_by_hop_request_headers(&mut parts.headers);
    remove_proxy_auth_request_headers(&mut parts.headers);
    Ok((parts, payload))
}

async fn export_request(state: DashboardState, id: u64, format: RequestFormat) -> Response {
    let (parts, payload) = match inline_request(&state.capture, id).await {
        Ok(request) => request,
        Err((status, error)) => return error_response(status, error),
    };

    match format {
        RequestFormat::HttpFile => {
            let mut encoder = rama::http::convert::http_file::Encoder::new(Vec::new());
            if let Err(error) = encoder.write_request(&parts, &payload) {
                return error_response(StatusCode::UNPROCESSABLE_ENTITY, error);
            }
            (
                Headers((
                    CacheControl::new().with_no_store(),
                    ContentDisposition::attachment(&format!("request-{id}.http")),
                )),
                encoder.into_inner(),
            )
                .into_response()
        }
        RequestFormat::Curl => {
            let compatibility = if cfg!(windows) {
                curl::CurlScriptCompatibility::PowerShell
            } else {
                curl::CurlScriptCompatibility::Unix
            };
            match curl::try_cmd_string_for_request_parts_and_payload_with_options(
                &parts,
                &Bytes::from(payload),
                curl::CurlExportOptions::default().with_script_compatibility(compatibility),
                &curl::CurlScriptPayloadMode::Inline,
            ) {
                Ok(command) => (
                    Headers::single(CacheControl::new().with_no_store()),
                    command,
                )
                    .into_response(),
                Err(error) => error_response(StatusCode::INTERNAL_SERVER_ERROR, error),
            }
        }
    }
}

pub(super) async fn replay(
    State(state): State<DashboardState>,
    Path(IdPath { id }): Path<IdPath>,
    ReadSignals(signals): ReadSignals<UiSignals>,
) -> Response {
    if signals
        .session
        .as_deref()
        .is_some_and(|session| !state.has_session(session))
    {
        return StatusCode::NOT_FOUND.into_response();
    }
    let result = replay_captured(&state, id).await;
    state
        .capture
        .record_replay_result(
            id,
            result
                .as_ref()
                .map(|status| *status)
                .map_err(ToString::to_string),
        )
        .await;
    state.notify();
    match result {
        Ok(status) => Json(serde_json::json!({ "status": status })).into_response(),
        Err(error) => error_response(StatusCode::BAD_GATEWAY, error),
    }
}

pub(super) async fn replay_captured(
    state: &DashboardState,
    id: u64,
) -> Result<StatusCode, BoxError> {
    let exchange = state.capture.exchange_capture(id)?;
    let connection_id = exchange.snapshot().connection_id;
    let source = if connection_id == 0 {
        ReplaySource::Exchange(id)
    } else {
        ReplaySource::Connection(connection_id)
    };
    let captured = state.capture.replay_request(id).await?;
    let (request, body) = build_captured_request(captured, true)?;
    let (parts, ()) = request.into_parts();
    let mut request = Request::from_parts(parts, Body::from_stream(body.stream(None)));
    request.extensions().insert(source);
    let connection = &exchange.metadata().connection;
    if let Some(client_hello) = connection
        .get_ref::<TlsObservation>()
        .and_then(|tls| tls.client_hello.as_ref())
    {
        // Replay the captured connection's offer, including its extension order.
        if request.version() == Version::HTTP_3 {
            let offer = connection.get_or_insert(|| CapturedQuicOffer(quic_offer(client_hello)));
            if let Some(config) = &offer.0 {
                config.write_to(request.extensions());
            }
        } else {
            TlsClientConfig::new_from_client_hello(client_hello).write_to(request.extensions());
        }
    }
    let replay_connection = state.capture.begin_connection_if_enabled(
        None,
        REPLAY_PROTOCOL,
        Some(format!("Replay of request #{id}")),
    );
    if let Some(replay_connection) = replay_connection {
        state
            .capture
            .confirm_connection_if_enabled(replay_connection);
        request.extensions().insert(ConnectionId(replay_connection));
    }
    let _connection_guard = replay_connection
        .map(|replay_connection| state.capture.connection_guard(replay_connection));
    // Scrub the original hop metadata, including the headers its `Connection` field names.
    remove_hop_by_hop_request_headers(request.headers_mut());
    let response = state
        .replay_client
        .serve(request)
        .await
        .context("replay request")?;
    let status = response.status();
    let mut body = response.into_body();
    while let Some(frame) = body.frame().await {
        frame.context("drain replay response")?;
    }
    Ok(status)
}

/// The result of checking the captured connection's QUIC offer, shared by all its exchanges.
#[derive(Debug)]
pub(super) struct CapturedQuicOffer(Option<TlsClientConfig>);

/// A captured QUIC ClientHello as the QUIC MITM relay mirrors it to an origin, or `None`
/// when the native engine cannot reproduce it and the replay client's own offer is used.
fn quic_offer(client_hello: &ClientHello) -> Option<TlsClientConfig> {
    let offer = BoringTlsProvider::new().mirror_client_hello(client_hello);
    match QuicClientConfig::try_from_rama_tls_with_provider(
        &offer,
        TlsOptions::default(),
        &BoringTlsProvider::new(),
    ) {
        Ok(_) => Some(offer),
        Err(error) => {
            tracing::debug!(%error, "replay uses its own QUIC ClientHello: the captured one is not reproducible");
            None
        }
    }
}

pub(super) fn build_captured_request<B>(
    captured: ReplayRequest<B>,
    strip_transport_headers: bool,
) -> Result<(Request<()>, B), BoxError> {
    let mut request = Request::builder()
        .method(captured.method)
        .version(captured.version)
        .uri(captured.url)
        .body(())?;
    *request.headers_mut() = captured.headers;
    if strip_transport_headers {
        for name in ["host", "content-length", "proxy-authorization"] {
            request.headers_mut().remove(name);
        }
    }
    Ok((request, captured.body))
}

pub(super) fn error_response(status: StatusCode, error: impl fmt::Display) -> Response {
    (status, error.to_string()).into_response()
}
