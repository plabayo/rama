//! Streaming HTTP proxy to a fixed pool. Routing and TLS identity are independent.
//! No request is replayed. A lease covers the response body or upgraded stream.

#[cfg(feature = "tls")]
use crate::tls::SecureTransport;

use super::metrics::{MeasureDial, ProxyMetrics};
#[cfg(any(feature = "boring", feature = "rustls"))]
use crate::{net::address::Domain, tls::client::TlsClientConfig};

use crate::{
    Layer, Service,
    bytes::Bytes,
    combinators::Either,
    error::{BoxError, BoxErrorExt as _, CauseExt as _},
    extensions::ExtensionsRef as _,
    graceful::WeakScope,
    http::{
        Body, HeaderValue, Method, Request, Response, StatusCode, StreamingBody, Version,
        body::{Frame, SizeHint},
        client::EasyHttpWebClient,
        header,
        layer::{
            remove_header::{
                remove_forwarding_metadata_request_headers, sanitize_hop_by_hop_request_headers,
                sanitize_hop_by_hop_response,
            },
            timeout::TimeoutBody,
            upgrade::mitm::UpgradeDispatch,
        },
        service::web::response::IntoResponse,
    },
    layer::timeout::Timeout,
    net::{
        Protocol,
        address::{HostWithOptPort, SocketAddress},
        client::ConnectorTarget,
        client_ip::ClientIp as _,
        forwarded::ForwardedClientExt as _,
        proxy::IoForwardService,
        stream::layer::OutgoingThrottleLayer,
    },
    tcp::{client::service::TcpConnector, proxy::TcpBalancer},
};
use std::time::Instant;
use std::{
    convert::Infallible,
    fmt,
    io::{self, ErrorKind},
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    task::{Context, Poll},
    time::Duration,
};
use tokio::sync::Semaphore;

#[derive(Debug, Clone)]
struct DialTimeout;

impl fmt::Display for DialTimeout {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("origin TCP dial timed out")
    }
}

impl std::error::Error for DialTimeout {}

struct Upload {
    body: Body,
    complete: Arc<AtomicBool>,
    remaining: Option<u64>,
}

impl StreamingBody for Upload {
    type Data = Bytes;

    type Error = BoxError;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
        let frame = Pin::new(&mut self.body).poll_frame(cx);
        let complete = match &frame {
            Poll::Ready(None) => true,
            Poll::Ready(Some(Ok(chunk))) => {
                if let Some(data) = chunk.data_ref()
                    && let Some(n) = self.remaining.as_mut()
                {
                    *n = n.saturating_sub(data.len() as u64);
                }
                self.remaining == Some(0) || self.body.is_end_stream()
            }
            _ => false,
        };
        if complete {
            self.complete.store(true, Ordering::Release);
        }
        frame
    }

    fn is_end_stream(&self) -> bool {
        self.body.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.body.size_hint()
    }
}

/// HTTP settings applied to the data path and readiness probes alike.
#[derive(Clone)]
pub struct Upstream {
    /// Enable histograms and status counters on this upstream.
    pub metrics: Option<Arc<ProxyMetrics>>,
    /// Maximum duration of a new TCP dial.
    pub connect_timeout: Duration,
    /// Overall exchange deadline through receipt of the response headers.
    pub header_timeout: Duration,
    /// Time between response frames or progress on a WebSocket tunnel.
    pub idle_timeout: Option<Duration>,
    /// Refuse new work with 503 once this many exchanges hold leases.
    pub max_in_flight: Option<usize>,
    /// Use the downstream authority. Restrict allowed host names before enabling.
    pub preserve_host: bool,
    /// Replace forwarding headers using trusted Rama extensions and the transport.
    pub forward_client: bool,
    /// Allow HTTP/1.1 WebSocket protocol switches.
    pub websocket: bool,
    /// Use HTTP/2 prior knowledge or offer h2 over TLS.
    pub http2: bool,
    #[cfg(any(feature = "boring", feature = "rustls"))]
    tls: Option<(Domain, TlsClientConfig)>,
}

impl Default for Upstream {
    fn default() -> Self {
        Self {
            metrics: None,
            connect_timeout: Duration::from_secs(3),
            header_timeout: Duration::from_secs(30),
            idle_timeout: None,
            max_in_flight: None,
            preserve_host: false,
            forward_client: false,
            websocket: false,
            http2: false,
            #[cfg(any(feature = "boring", feature = "rustls"))]
            tls: None,
        }
    }
}

impl Upstream {
    /// Use the configured identity for certificate verification, SNI and default authority.
    /// The selected pool member still determines the socket.
    #[cfg(any(feature = "boring", feature = "rustls"))]
    pub fn set_tls(&mut self, name: Domain, config: TlsClientConfig) {
        self.tls = Some((name, config));
    }

    /// Check bounds and incompatible protocol settings without making a connection.
    pub fn validate(&self) -> Result<(), BoxError> {
        if self.connect_timeout.is_zero()
            || self.header_timeout.is_zero()
            || self.idle_timeout.is_some_and(|d| d.is_zero())
            || self
                .max_in_flight
                .is_some_and(|n| n == 0 || n > Semaphore::MAX_PERMITS)
        {
            return Err(BoxError::from_static_str(
                "invalid proxy deadline or capacity",
            ));
        }
        if self.http2 && self.websocket {
            return Err(BoxError::from_static_str(
                "WebSocket upgrades require HTTP/1.1 upstreams",
            ));
        }
        Ok(())
    }

    fn client(
        &self,
        scope: WeakScope,
        throttle: Option<&OutgoingThrottleLayer>,
    ) -> impl Service<Request, Output = Response, Error: Into<BoxError>> + Clone + use<> {
        let dial = MeasureDial(
            Timeout::with_error(TcpConnector::new(), self.connect_timeout, DialTimeout),
            self.metrics.clone(),
        );
        macro_rules! client {
            ($connector:expr) => {{
                let builder = EasyHttpWebClient::connector_builder(scope)
                    .with_custom_tcp_connector($connector)
                    .without_dns_connector()
                    .without_proxy_support();
                #[cfg(any(feature = "boring", feature = "rustls"))]
                let builder = {
                    let config = self
                        .tls
                        .as_ref()
                        .map(|(name, cfg)| cfg.clone().with_server_name(name.clone()))
                        .unwrap_or_default();
                    builder.with_default_tls_support(if self.http2 {
                        config.with_alpn_http_2()
                    } else {
                        config.with_alpn_http_1()
                    })
                };
                #[cfg(not(any(feature = "boring", feature = "rustls")))]
                let builder = builder.without_tls_support();
                builder
                    .with_default_http_connector()
                    .with_default_connection_pool()
                    .build_client()
            }};
        }

        match throttle {
            Some(layer) => Either::A(client!(layer.layer(dial))),
            None => Either::B(client!(dial)),
        }
    }

    fn route(&self, req: &mut Request, target: SocketAddress, authority: Option<HostWithOptPort>) {
        *req.version_mut() = if self.http2 {
            Version::HTTP_2
        } else {
            Version::HTTP_11
        };
        #[cfg(any(feature = "boring", feature = "rustls"))]
        let tls = self
            .tls
            .as_ref()
            .map(|(name, _)| HostWithOptPort::new(name.clone().into()));
        #[cfg(not(any(feature = "boring", feature = "rustls")))]
        let tls: Option<HostWithOptPort> = None;
        let scheme = if tls.is_some() {
            Protocol::HTTPS
        } else {
            Protocol::HTTP
        };
        req.uri_mut().set_scheme(scheme).set_user_info(None);
        if let Some(authority) = authority.or(tls) {
            req.uri_mut()
                .set_host(authority.host)
                .set_port(authority.port);
            req.extensions().insert(ConnectorTarget::Socket(target));
        } else {
            req.uri_mut()
                .set_host(target.ip_addr())
                .set_port(target.port());
        }
    }

    /// Build a probe using the same fixed address, protocol and trust configuration.
    pub fn readiness(
        &self,
        scope: WeakScope,
        path: String,
    ) -> Result<
        impl Fn(SocketAddress) -> Pin<Box<dyn Future<Output = bool> + Send>> + Send + Sync + use<>,
        BoxError,
    > {
        self.validate()?;
        if !path.starts_with('/') || path.starts_with("//") || path.contains('#') {
            return Err(BoxError::from_static_str(
                "expected an absolute HTTP readiness path",
            ));
        }
        let template = Request::builder()
            .uri(path)
            .body(Body::empty())?
            .uri()
            .clone();
        let client = self.client(scope, None);
        let settings = self.clone();
        Ok(move |address| {
            let client = client.clone();
            let mut req = Request::new(Body::empty());
            *req.uri_mut() = template.clone();
            settings.route(&mut req, address, None);
            Box::pin(async move {
                client
                    .serve(req)
                    .await
                    .is_ok_and(|r| r.status().is_success())
            }) as Pin<Box<dyn Future<Output = bool> + Send>>
        })
    }

    /// Prepare a single shared connection pool and admission limit.
    pub fn build(
        self,
        backends: Arc<TcpBalancer>,
        scope: WeakScope,
    ) -> Result<
        ReverseProxy<impl Service<Request, Output = Response, Error: Into<BoxError>>>,
        BoxError,
    > {
        self.validate()?;
        Ok(self.prepare(backends, scope))
    }

    fn prepare(
        self,
        backends: Arc<TcpBalancer>,
        scope: WeakScope,
    ) -> ReverseProxy<impl Service<Request, Output = Response, Error: Into<BoxError>>> {
        ReverseProxy {
            client: self.client(scope.clone(), backends.throttle()),
            capacity: self.max_in_flight.map(|n| Arc::new(Semaphore::new(n))),
            settings: self,
            scope,
            backends,
        }
    }
}

/// An HTTP service with a shared pool of connections to selected origins.
pub struct ReverseProxy<C> {
    backends: Arc<TcpBalancer>,
    client: C,
    settings: Upstream,
    capacity: Option<Arc<Semaphore>>,
    scope: WeakScope,
}

impl ReverseProxy<()> {
    /// Create a cleartext HTTP/1.1 proxy with the default settings.
    pub fn new(
        backends: Arc<TcpBalancer>,
        scope: WeakScope,
    ) -> ReverseProxy<impl Service<Request, Output = Response, Error: Into<BoxError>>> {
        Upstream::default().prepare(backends, scope)
    }
}

fn forwarded(req: &Request) -> Option<(HeaderValue, HeaderValue, HeaderValue)> {
    let ip = req.client_ip()?;
    let secure = req
        .forwarded_client_proto()
        .map(|p| p.is_secure())
        .unwrap_or_else(|| {
            #[cfg(feature = "tls")]
            {
                req.extensions().contains::<SecureTransport>()
            }
            #[cfg(not(feature = "tls"))]
            {
                false
            }
        });
    let proto = if secure { "https" } else { "http" };
    let value = match ip {
        std::net::IpAddr::V4(_) => format!("for={ip};proto={proto}"),
        std::net::IpAddr::V6(_) => format!("for=\"[{ip}]\";proto={proto}"),
    };
    Some((
        value.parse().ok()?,
        ip.to_string().parse().ok()?,
        HeaderValue::from_static(proto),
    ))
}

impl<C: Service<Request, Output = Response, Error: Into<BoxError>>> Service<Request>
    for ReverseProxy<C>
{
    type Output = Response;

    type Error = Infallible;

    async fn serve(&self, req: Request) -> Result<Response, Infallible> {
        let mut start = None;
        let res = self.exchange(req, &mut start).await?;
        if let Some((metrics, start)) = start {
            metrics.record(res.status().as_u16(), start.elapsed());
        }
        Ok(res)
    }
}

impl<C: Service<Request, Output = Response, Error: Into<BoxError>>> ReverseProxy<C> {
    async fn exchange<'a>(
        &'a self,
        mut req: Request,
        start: &mut Option<(&'a super::metrics::ProxyMetrics, Instant)>,
    ) -> Result<Response, Infallible> {
        let upgrade = if req.method() == Method::CONNECT {
            return Ok(StatusCode::NOT_IMPLEMENTED.into_response());
        } else if req.headers().contains_key(header::UPGRADE) {
            if !self.settings.websocket
                || req.version() != Version::HTTP_11
                || req.method() != Method::GET
                || req.headers().get_all(header::UPGRADE).iter().count() != 1
                || !req.headers()[header::UPGRADE]
                    .as_bytes()
                    .eq_ignore_ascii_case(b"websocket")
            {
                return Ok(StatusCode::NOT_IMPLEMENTED.into_response());
            }
            let Some(dispatch) = UpgradeDispatch::begin(&req) else {
                return Ok(StatusCode::BAD_REQUEST.into_response());
            };
            Some(dispatch)
        } else {
            None
        };
        let mut keep_host = false;
        let authority = if self.settings.preserve_host {
            let mut hosts = req.headers().get_all(header::HOST).iter();
            let host = hosts
                .next()
                .and_then(|v| HostWithOptPort::try_from(v.as_bytes()).ok());
            let target = req.uri().host_with_opt_port();
            keep_host = host.is_some() && (target.is_none() || target == host);
            let authority = target.or(host);
            if authority.is_none() || hosts.next().is_some() {
                return Ok(StatusCode::BAD_REQUEST.into_response());
            }
            authority
        } else {
            None
        };
        let permit = match &self.capacity {
            Some(capacity) => {
                let Ok(permit) = capacity.clone().try_acquire_owned() else {
                    if let Some(metrics) = &self.settings.metrics {
                        metrics.capacity.fetch_add(1, Ordering::Relaxed);
                    }
                    return Ok(StatusCode::SERVICE_UNAVAILABLE.into_response());
                };
                Some(permit)
            }
            None => None,
        };
        let Some(flow) = self.backends.assign(req.client_ip()) else {
            if let Some(metrics) = &self.settings.metrics {
                metrics.unavailable.fetch_add(1, Ordering::Relaxed);
            }
            return Ok(StatusCode::SERVICE_UNAVAILABLE.into_response());
        };
        let forwarding = self
            .settings
            .forward_client
            .then(|| forwarded(&req))
            .flatten();
        let context = sanitize_hop_by_hop_request_headers(&mut req);
        if upgrade.is_some() && !req.headers().contains_key(header::UPGRADE) {
            return Ok(StatusCode::BAD_REQUEST.into_response());
        }
        let (mut parts, body) = req.into_parts();
        parts.extensions = Default::default();
        remove_forwarding_metadata_request_headers(&mut parts.headers);
        if self.settings.http2 {
            // HTTP/2 carries the routed name in :authority.
            parts.headers.remove(header::HOST);
        }
        for name in ["x-forwarded-port", "proxy-authorization"] {
            parts.headers.remove(name);
        }
        if let Some((standard, ip, proto)) = forwarding {
            parts.headers.insert(header::FORWARDED, standard);
            parts.headers.insert(header::X_FORWARDED_FOR, ip);
            parts.headers.insert(header::X_FORWARDED_PROTO, proto);
        }
        // The exchange deadline includes the downstream upload. A stalled
        // upload is not evidence that an origin failed. Keep the empty-body
        // fast path free of tracking allocations.
        let complete = (!body.is_end_stream()).then(|| Arc::new(AtomicBool::new(false)));
        let body = match &complete {
            Some(done) => Body::new(Upload {
                remaining: body.size_hint().exact(),
                body,
                complete: done.clone(),
            }),
            None => body,
        };
        let mut req = Request::from_parts(parts, body);
        self.settings.route(&mut req, flow.target, authority);
        // Keep the original HTTP/1 line in place. If the route changes its
        // authority, replace its value rather than removing and recreating it.
        if !keep_host && req.headers().contains_key(header::HOST) {
            let Some(mut value) = req
                .uri()
                .authority()
                .and_then(|a| HeaderValue::try_from(a.to_string().into_bytes()).ok())
            else {
                return Ok(StatusCode::BAD_REQUEST.into_response());
            };
            let mut hosts = req.headers_mut().entry(header::HOST);
            if let header::Entry::Occupied(ref mut entry) = hosts {
                value.set_sensitive(entry.get().is_sensitive());
                entry.insert(value);
            }
        }
        // A local rejection never reached the origin. Do not mix it into
        // response times or status counts for attempted exchanges.
        *start = self
            .settings
            .metrics
            .as_deref()
            .map(|m| (m, Instant::now()));
        let mut response = match tokio::time::timeout(
            self.settings.header_timeout,
            self.client.serve(req),
        )
        .await
        {
            Err(_) => {
                if complete
                    .as_ref()
                    .is_none_or(|done| done.load(Ordering::Acquire))
                {
                    flow.record_failure();
                }
                return Ok(StatusCode::GATEWAY_TIMEOUT.into_response());
            }
            Ok(Err(error)) => {
                let error: BoxError = error.into();
                let timed_out = error.find_cause::<DialTimeout>().is_some();
                if timed_out
                    || error.find_cause::<io::Error>().is_some_and(|e| {
                        matches!(
                            e.kind(),
                            ErrorKind::ConnectionRefused
                                | ErrorKind::HostUnreachable
                                | ErrorKind::NetworkUnreachable
                        )
                    })
                {
                    self.backends.report_failure(&flow);
                } else {
                    flow.record_failure();
                }
                crate::telemetry::tracing::debug!(target = %flow.target, %error, "upstream request failed");
                return Ok(if timed_out {
                    StatusCode::GATEWAY_TIMEOUT
                } else {
                    StatusCode::BAD_GATEWAY
                }
                .into_response());
            }
            Ok(Ok(response)) => response,
        };
        response.headers_mut().remove(header::PROXY_AUTHENTICATE);
        if response.status() == StatusCode::SWITCHING_PROTOCOLS {
            let Some(bridge) = upgrade.and_then(|dispatch| dispatch.finish(&mut response)) else {
                flow.record_failure();
                return Ok(StatusCode::BAD_GATEWAY.into_response());
            };
            let Ok(guard) = self.scope.try_hold() else {
                return Ok(StatusCode::SERVICE_UNAVAILABLE.into_response());
            };
            let forward = IoForwardService::new(self.scope.clone())
                .maybe_with_idle_timeout(self.settings.idle_timeout);
            guard.into_spawn_task(async move {
                let _permit = permit;
                let streams = match bridge.await {
                    Ok(streams) => streams,
                    Err(error) => {
                        flow.record_failure();
                        crate::telemetry::tracing::debug!(%error, "WebSocket stream handoff failed");
                        return;
                    }
                };
                if let Err(error) = forward.serve(streams).await {
                    flow.record_failure();
                    crate::telemetry::tracing::debug!(%error, "WebSocket forwarding failed");
                }
            });
            return Ok(response);
        }
        sanitize_hop_by_hop_response(&mut response, &context);
        if response.status().is_server_error() {
            flow.record_failure();
        }
        let idle = self.settings.idle_timeout;
        Ok(response.map(move |body| {
            let body = match idle {
                Some(limit) => Body::new(TimeoutBody::new(limit, body)),
                None => body,
            };
            body.on_drop(move || drop((flow, permit)))
        }))
    }
}

/// Snapshot for a private diagnostics route. Contains backend socket addresses.
pub fn metrics(pool: &TcpBalancer) -> Response {
    let rows = pool
        .metrics()
        .into_iter()
        .map(|m| {
            serde_json::json!({
                "target": m.target.to_string(),
                "ready": m.ready,
                "active": m.active,
                "assignments": m.assignments,
                "failures": m.failures,
            })
        })
        .collect::<Vec<_>>();
    let mut res = serde_json::Value::Array(rows).to_string().into_response();
    res.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    res.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    res
}
