//! Echo service that echos the http request and tls client config

use crate::utils::tls::{configure_server_ech_from_env, service_tls_config};
use rama::serve::service::tls_acceptor_layers;
use rama::tls::acme::Identity;
use std::env;
use std::{
    convert::Infallible,
    fmt,
    sync::Arc,
    time::{Duration, SystemTime},
};

use clap::Args;
use itertools::Itertools;
use rama::http::server::{HttpVersions, TcpHttpVersion};
use rama::utils::rate::Rate;
use rama::{
    Service,
    combinators::{Either, Either7},
    error::{BoxError, ErrorContext},
    extensions::{Extension, ExtensionsRef},
    graceful::WeakScope,
    http::{
        BodyLimitLayer, HeaderName, HeaderValue, Request,
        header::COOKIE,
        headers::{
            AcceptCh, AltSvc, ClientHint, Cookie, CriticalCh, HeaderMapExt, ReferrerPolicy,
            SecWebSocketProtocol, Vary, all_client_hint_header_names, all_client_hints,
            exotic::XClacksOverhead,
            forwarded::{CFConnectingIp, ClientIp, TrueClientIp, XClientIp, XRealIp},
            sec_websocket_extensions,
        },
        layer::{
            catch_panic::CatchPanicLayer, compression::CompressionLayer,
            forwarded::GetForwardedHeaderLayer, required_header::AddRequiredResponseHeadersLayer,
            set_header::SetResponseHeaderLayer, trace::TraceLayer,
        },
        matcher::{HttpMatcher, MethodMatcher},
        server::HttpServer,
        service::web::{
            Router,
            response::{IntoResponse, Redirect},
        },
        ws::handshake::server::{ServerWebSocket, WebSocketAcceptor},
    },
    layer::{
        ConsumeErrLayer, Layer, LimitLayer,
        limit::policy::{ConcurrentPolicy, RateLimitReached, RatePolicy, UnlimitedPolicy},
    },
    net::{
        address::{Domain, SocketAddress},
        stream::layer::{ThrottleLayer, ThrottleMode},
        tls::ApplicationProtocol,
    },
    proxy::haproxy::server::HaProxyLayer,
    serve::{ForwardKind, connection_scope},
    service::service_fn,
    telemetry::tracing,
    tls::{
        boring::core::memcmp,
        server::{StoreOuterClientHelloLayer, TlsServerConfig},
    },
    ua::layer::classifier::UserAgentClassifierLayer,
    utils::{
        backoff::ExponentialBackoff,
        collections::{NonEmptySmallVec, NonEmptyVec, non_empty_smallvec},
        octets::mib,
        str::non_empty_str,
    },
};

mod collection;
mod data;
mod endpoints;
mod plaintext;
mod sites;
mod state;
mod storage;
pub(crate) use storage::{
    CountedProfileSource, ReadBudget, compact_profile_archive, export_counted_profiles,
};

use sites::{SiteTokens, Sites, site_cors_layer};
#[doc(inline)]
pub(super) use state::State;

use crate::utils::{
    connection::ConnectionGraceArgs,
    http3::{
        Http3Args, Http3BootstrapCleanupLayer, Http3Endpoints, HttpListeners, OBSERVATION_LIMITS,
    },
};

const REPORT_METHODS: MethodMatcher = MethodMatcher::GET
    .or_method(MethodMatcher::HEAD)
    .or_method(MethodMatcher::POST)
    .or_method(MethodMatcher::PUT)
    .or_method(MethodMatcher::PATCH)
    .or_method(MethodMatcher::DELETE)
    .or_method(MethodMatcher::OPTIONS);

const REQUEST_BODY_LIMIT: usize = mib(1);

fn http1_request_body_drain() -> rama::http::core::server::conn::http1::RequestBodyDrain {
    rama::http::core::server::conn::http1::RequestBodyDrain::new(
        REQUEST_BODY_LIMIT as u64,
        Duration::from_secs(1),
    )
}

#[derive(Debug, Clone, Copy, Default, Extension)]
pub struct StorageAuthorized;

/// Positive provenance installed only by the plaintext TCP listener.
#[derive(Debug, Clone, Copy, Extension)]
struct CleartextConnection;

fn redacted_storage_auth(storage_auth: Option<&str>) -> Option<&'static str> {
    storage_auth.map(|_| "<redacted>")
}

#[derive(Debug, Args)]
/// rama fp service (used for FP collection in purpose of UA emulation)
pub struct CliCommandFingerprint {
    /// the address to bind to
    #[arg(long, default_value_t = SocketAddress::local_ipv4(8080))]
    bind: SocketAddress,

    #[arg(short = 'c', long, default_value_t = 0)]
    /// the number of concurrent connections to allow
    ///
    /// (0 = no limit)
    concurrent: usize,

    #[arg(value_name = "SECONDS", short = 't', long, default_value_t = 60.)]
    /// the age in seconds at which each connection starts draining, give or take a tenth
    ///
    /// It is dropped `--timeout-grace` later. (<= 0.0 = no limit)
    timeout: f64,

    #[command(flatten)]
    connection_grace: ConnectionGraceArgs,

    #[arg(long, default_value_t = 0)]
    /// rate limit the service in requests per second
    ///
    /// (0 = no limit)
    rate: u64,

    #[arg(long, default_value_t = 0)]
    /// throttle each connection at the given byte rate
    /// (bytes per second, both directions)
    ///
    /// (0 = no throttling)
    throttle: u64,

    #[arg(long, short = 'f')]
    /// enable support for one of the following "forward" headers or protocols
    ///
    /// Supported headers:
    ///
    /// Forwarded ("for="), X-Forwarded-For
    ///
    /// X-Client-IP Client-IP, X-Real-IP
    ///
    /// CF-Connecting-IP, True-Client-IP
    ///
    /// Or using HaProxy protocol.
    forward: Option<ForwardKind>,

    /// http versions to serve: `auto` or a comma separated list of h1, h2 and h3
    ///
    /// `auto` serves HTTP/1.1 and h2 over TCP and, in secure mode, HTTP/3 over QUIC.
    /// HTTP/3 observations use the configured bounded profile store.
    #[arg(long, default_value = "auto")]
    http_version: HttpVersions,

    #[command(flatten)]
    http3: Http3Args,

    #[arg(long, short = 's')]
    /// run service in secure mode (enable TLS)
    secure: bool,

    #[arg(long, requires = "secure")]
    /// another host of this service sharing the page's registrable domain,
    /// such as `h2.fp.ss.ramaproxy.org`
    ///
    /// The report page loads subresources, API calls and navigations from it,
    /// so their same-site requests are recorded. Secure mode only: browsers send
    /// no Fetch metadata in plain text.
    same_site_domain: Option<Domain>,

    #[arg(long, requires = "secure")]
    /// another host of this service with its own registrable domain,
    /// such as `h2.fp.xss.ramaproxy.com`
    ///
    /// As `--same-site-domain`, for cross-site requests.
    cross_site_domain: Option<Domain>,
}

use rama::serve::ConnectionLimits;
use rama::serve::service::roto::startup::Fingerprint;

impl From<CliCommandFingerprint> for Fingerprint {
    fn from(args: CliCommandFingerprint) -> Self {
        Self::default()
            .with_limits(
                ConnectionLimits::default()
                    .with_concurrent(args.concurrent)
                    .with_timeout(Duration::try_from_secs_f64(args.timeout).unwrap_or_default())
                    .with_connection_grace(args.connection_grace.grace())
                    .with_rate(args.rate)
                    .with_throttle(args.throttle),
            )
            .with_bind(args.bind)
            .maybe_with_forward(args.forward)
            .with_http_version(args.http_version)
            .with_http3(args.http3.into())
            .with_secure(args.secure)
            .maybe_with_same_site_domain(args.same_site_domain)
            .maybe_with_cross_site_domain(args.cross_site_domain)
    }
}

/// run the rama FP service
pub(super) async fn run(
    scope: WeakScope,
    http3_endpoints: Http3Endpoints,
    identity: Option<Identity>,
    shared: &mut Option<State>,
    cfg: Fingerprint,
) -> Result<(), BoxError> {
    let (tcp_forwarded_layer, http_forwarded_layer) = match cfg.forward() {
        None => (None, None),
        Some(ForwardKind::Forwarded) => {
            (None, Some(Either7::A(GetForwardedHeaderLayer::forwarded())))
        }
        Some(ForwardKind::XForwardedFor) => (
            None,
            Some(Either7::B(GetForwardedHeaderLayer::x_forwarded_for())),
        ),
        Some(ForwardKind::XClientIp) => (
            None,
            Some(Either7::C(GetForwardedHeaderLayer::<XClientIp>::new())),
        ),
        Some(ForwardKind::ClientIp) => (
            None,
            Some(Either7::D(GetForwardedHeaderLayer::<ClientIp>::new())),
        ),
        Some(ForwardKind::XRealIp) => (
            None,
            Some(Either7::E(GetForwardedHeaderLayer::<XRealIp>::new())),
        ),
        Some(ForwardKind::CFConnectingIp) => (
            None,
            Some(Either7::F(GetForwardedHeaderLayer::<CFConnectingIp>::new())),
        ),
        Some(ForwardKind::TrueClientIp) => (
            None,
            Some(Either7::G(GetForwardedHeaderLayer::<TrueClientIp>::new())),
        ),
        Some(ForwardKind::HaProxy) => (Some(HaProxyLayer::default()), None),
    };

    let mut maybe_tls_server_config = cfg
        .secure()
        .then(|| {
            service_tls_config(
                identity,
                Some(match cfg.http_version().tcp() {
                    Some(TcpHttpVersion::H1) => vec![ApplicationProtocol::HTTP_11],
                    Some(TcpHttpVersion::H2) => vec![ApplicationProtocol::HTTP_2],
                    Some(TcpHttpVersion::Auto) | None => {
                        vec![ApplicationProtocol::HTTP_2, ApplicationProtocol::HTTP_11]
                    }
                }),
                scope.clone(),
            )
        })
        .transpose()?;
    let store_outer_client_hello = match maybe_tls_server_config.as_mut() {
        Some(config) => configure_server_ech_from_env(config, &scope)?,
        None => false,
    };
    let listeners = HttpListeners::bind_observed(
        scope.clone(),
        cfg.bind(),
        cfg.http_version(),
        maybe_tls_server_config.as_ref(),
        &cfg.http3(),
    )
    .await
    .context("bind fp service")?;

    // Each listener has its own probe policy, but all write through one
    // collection worker, migration and database pool per serve program.
    let mut state = if let Some(state) = shared {
        state.clone()
    } else {
        let pg_url = env::var("DATABASE_URL").ok();
        let storage_auth = env::var("RAMA_FP_STORAGE_COOKIE").ok();
        let state = State::new(pg_url, storage_auth.as_deref(), &scope)
            .await
            .context("create state")?;
        *shared = Some(state.clone());
        state
    };
    state.probe_http3 = listeners.http3.is_some() && listeners.tcp.is_some();
    state.sites = Sites::try_new(
        cfg.same_site_domain().cloned(),
        cfg.cross_site_domain().cloned(),
        state.storage_auth.as_deref(),
    )
    .context("configure site probes")?;

    let ws_service = ConsumeErrLayer::default().into_layer(
        WebSocketAcceptor::new()
            .with_protocols(SecWebSocketProtocol(non_empty_smallvec![
                non_empty_str!("a"),
                non_empty_str!("b"),
            ]))
            .with_protocols_flex(true)
            .with_extensions(
                sec_websocket_extensions::SecWebSocketExtensions::per_message_deflate(),
            )
            .into_service(service_fn({
                // TODO: once service_fn (or something similar)
                // is also possible with state, we can unify the state API (usage) here
                let state = state.clone();
                move |ws: ServerWebSocket| {
                    let state = state.clone();
                    endpoints::ws_api(state, ws)
                }
            })),
    );

    // advertise (and mark critical) every client hint we know about, encoded
    // via each hint's canonical `Sec-CH-` name.
    let client_hints: NonEmptySmallVec<16, ClientHint> =
        NonEmptySmallVec::collect(all_client_hints()).context("collect known client hints")?;

    // `Vary` lists the request header names the response depends on, so it keeps
    // every advertised client-hint name (incl. legacy aliases).
    let vary_client_hints = Vary::headers(
        NonEmptyVec::collect(all_client_hint_header_names())
            .context("collect client hint header names")?,
    );

    // --- defence-in-depth response headers ---
    //
    // Even though the FP HTML pipeline now goes through the `html!`
    // macros (which escape all interpolated content), we layer on a
    // strict Content-Security-Policy plus the usual hardening headers
    // so any future regression or third-party reverse-proxy injection
    // is contained. We widen the strict-self baseline by:
    //   * allowing the banner image hosted on raw.githubusercontent.com
    //     and the favicon's inline `data:` SVG, and
    //   * permitting the same-origin WebSocket on `/api/ws` (the bare
    //     `'self'` keyword is scheme-aware in CSP3 and covers `ws:` /
    //     `wss:` to the same origin, so no scheme wildcard is needed).
    let fp_csp = rama::serve::service::http_security::rama_html_csp()
        .with_connect_src(rama::http::headers::SourceList::self_origin());
    let fp_csp = match &state.sites {
        Some(sites) => sites.extend_csp(fp_csp),
        None => fp_csp,
    };
    let (csp_layer, nosniff_layer, _referrer_layer, frame_layer) =
        rama::serve::service::http_security::defence_in_depth_layer(fp_csp);
    // The browser default: captures then hold the Referer field where browsers send it.
    let referrer_layer = SetResponseHeaderLayer::if_not_present_typed(
        ReferrerPolicy::STRICT_ORIGIN_WHEN_CROSS_ORIGIN,
    );

    // Attribution header, derived from the loaded databases' notices.
    let geo_attribution = {
        let notices: Vec<_> = state
            .geo_db
            .as_ref()
            .map(|db| db.attributions().collect())
            .unwrap_or_default();
        (!notices.is_empty()).then(|| rama::serve::service::geo::geo_attribution_layer(notices))
    };

    let middlewares = (
        TraceLayer::new_for_http(),
        CompressionLayer::new(),
        Rate::try_per_sec(cfg.limits().rate()).map(|rate| {
            LimitLayer::new(RatePolicy::abort(rate)).with_error_into_response_fn(
                |err: RateLimitReached| Ok::<_, Infallible>(err.into_response()),
            )
        }),
        CatchPanicLayer::new(),
        SetResponseHeaderLayer::<XClacksOverhead>::if_not_present_default_typed(),
        // nested with the attribution layer to keep the outer tuple arity low
        (
            AddRequiredResponseHeadersLayer::default(),
            geo_attribution,
            SetResponseHeaderLayer::overriding_typed(listeners.alt_svc()?.unwrap_or(AltSvc::Clear)),
        ),
        SetResponseHeaderLayer::overriding(
            HeaderName::from_static("x-sponsored-by"),
            HeaderValue::from_static("fly.io"),
        ),
        csp_layer,
        nosniff_layer,
        referrer_layer,
        frame_layer,
        (
            state
                .storage
                .as_ref()
                .and_then(storage::Storage::capture_layer),
            StorageAuthLayer::new(&state),
            site_cors_layer(),
        ),
        SetResponseHeaderLayer::if_not_present_typed(AcceptCh(client_hints.clone())),
        SetResponseHeaderLayer::if_not_present_typed(CriticalCh(client_hints)),
        SetResponseHeaderLayer::if_not_present_typed(vary_client_hints),
        UserAgentClassifierLayer::new(),
        ConsumeErrLayer::trace_as(tracing::Level::WARN),
        http_forwarded_layer,
    );

    let collection_layer = state
        .storage
        .as_ref()
        .and_then(storage::Storage::capture_layer)
        .map(|_| collection::CollectionLayer);
    let router = Router::new_with_state(state)
        .with_get("/", Redirect::temporary("/consent"))
        .with_get("/consent", endpoints::get_consent)
        // Assets
        .with_get("/assets/style.css", endpoints::get_assets_style)
        .with_get("/assets/script.js", endpoints::get_assets_script)
        .with_get("/assets/llama.svg", endpoints::get_assets_llama)
        .with_get("/assets/banner.jpeg", endpoints::get_assets_banner)
        .with_get("/assets/site.js", endpoints::get_assets_site_script)
        .with_get("/frame", endpoints::get_frame)
        .with_get("/landing", endpoints::get_landing)
        .with_get("/disconnect", endpoints::get_disconnect)
        // Report and API
        .with_match_route(
            "/api/ws",
            HttpMatcher::method_get().or_method_connect(),
            ws_service,
        )
        .with_post(
            "/api/fetch/number/{number}",
            endpoints::post_api_fetch_number,
        )
        // Consume uploads without buffering before the metadata-only handlers respond.
        .with_endpoint_layer((
            rama::http::layer::drain_request_body::DrainRequestBodyLayer::new(),
            rama::http::service::web::router::DefaultEndpointLayer::default(),
        ))
        .with_match_route(
            "/report",
            HttpMatcher::method(REPORT_METHODS),
            endpoints::get_report,
        )
        .with_post(
            "/api/xml/number/{number}",
            endpoints::post_api_xml_http_request_number,
        )
        .with_match_route(
            "/form",
            HttpMatcher::method_get().or_method_post().and_path("/form"),
            endpoints::form,
        )
        .with_default_endpoint_layer()
        .with_not_found(async || {
            tracing::debug!("redirecting to consent: fallback");
            Redirect::temporary("/consent")
        });

    let http_service = Arc::new(middlewares.into_layer(router));

    serve_http(
        &scope,
        &http3_endpoints,
        &cfg,
        listeners,
        maybe_tls_server_config,
        http_service,
        (
            tcp_forwarded_layer,
            collection_layer,
            store_outer_client_hello.then_some(StoreOuterClientHelloLayer::new()),
        ),
    )
}

fn serve_http<Response>(
    scope: &WeakScope,
    http3_endpoints: &Http3Endpoints,
    cfg: &Fingerprint,
    listeners: HttpListeners,
    maybe_tls_server_config: Option<TlsServerConfig>,
    http_service: impl Service<Request, Output = Response, Error = Infallible> + Clone,
    connection_layers: (
        Option<HaProxyLayer>,
        Option<collection::CollectionLayer>,
        Option<StoreOuterClientHelloLayer>,
    ),
) -> Result<(), BoxError>
where
    Response: IntoResponse + Send + 'static,
{
    let (maybe_ha_proxy_layer, collection_layer, outer_hello_layer) = connection_layers;
    let connection_timeout = connection_scope(
        scope,
        cfg.limits().max_age(),
        cfg.limits().connection_grace(),
    );
    let connection_limit = LimitLayer::new(if cfg.limits().concurrent() > 0 {
        Either::A(ConcurrentPolicy::max_with_backoff(
            cfg.limits().concurrent(),
            ExponentialBackoff::default(),
        ))
    } else {
        Either::B(UnlimitedPolicy::new())
    });
    // Limit the body size to 1MB for both request and response
    let body_limit = BodyLimitLayer::symmetric(REQUEST_BODY_LIMIT);
    // One layer for both: QUIC paces all streams of a connection against one budget.
    let throttle = Rate::try_per_sec(cfg.limits().throttle())
        .map(|rate| ThrottleLayer::symmetric(ThrottleMode::per_conn(rate)));

    if let Some(endpoint) = listeners.http3 {
        let mut http3 = HttpServer::new_http3(scope.clone());
        // RFC 9220: WebSockets over HTTP/3 use Extended CONNECT — see the `/api/ws` route.
        http3.http3_mut().observation = Some(Box::new(OBSERVATION_LIMITS));
        http3.http3_mut().extended_connect = true;
        let http3_service = (
            ConsumeErrLayer::trace_as(tracing::Level::WARN),
            connection_timeout.clone(),
            connection_limit.clone(),
            throttle.clone(),
            body_limit.clone(),
            collection_layer,
        )
            .into_layer(
                http3.service(
                    Http3BootstrapCleanupLayer::new(cfg.http3().h3_bootstrap_bind())
                        .into_layer(http_service.clone()),
                ),
            );
        http3_endpoints.serve(scope, "FP", endpoint, Arc::new(http3_service))?;
    }

    let Some((tcp_listener, tcp_version)) = listeners.tcp.zip(cfg.http_version().tcp()) else {
        return Ok(());
    };
    let bind_address = tcp_listener
        .local_addr()
        .context("get local addr of tcp listener")?;

    let cleartext = maybe_tls_server_config
        .is_none()
        .then(|| rama::layer::AddInputExtensionLayer::new(CleartextConnection));
    let tcp_service_builder = (
        ConsumeErrLayer::trace_as(tracing::Level::WARN),
        maybe_ha_proxy_layer,
        connection_timeout,
        connection_limit,
        throttle,
        body_limit,
        collection_layer,
        cleartext,
        outer_hello_layer,
        maybe_tls_server_config.map(|cfg| tls_acceptor_layers(cfg, true)),
    );

    let bind = cfg.bind();
    crate::cmd::serve::startup::defer_spawn(scope.try_hold()?, {
        let scope = scope.clone();
        async move {
            match tcp_version {
                TcpHttpVersion::Auto => {
                    tracing::info!(
                        network.local.address = %bind_address.ip(),
                        network.local.port = %bind_address.port(),
                        "FP Service (auto) listening: bind interface = {}", bind,
                    );
                    let mut http_server = HttpServer::auto(scope);
                    http_server
                        .http1_mut()
                        .set_request_body_drain(http1_request_body_drain());
                    // Advertise RFC 8441 so h2 clients can open WebSockets
                    // (Extended CONNECT) — see the `/api/ws` route.
                    http_server.h2_mut().set_enable_connect_protocol();
                    http_server.h2_mut().set_observe_early_frames(true);
                    http_server.h2_mut().set_observe_local_settings(true);
                    tcp_listener
                        .serve(tcp_service_builder.into_layer(http_server.service(http_service)))
                        .await;
                }
                TcpHttpVersion::H1 => {
                    tracing::info!(
                        network.local.address = %bind_address.ip(),
                        network.local.port = %bind_address.port(),
                        "FP Service (HTTP/1.1) listening: bind interface = {}", bind,
                    );
                    let mut http_server = HttpServer::new_http1(scope);
                    http_server
                        .http1_mut()
                        .set_request_body_drain(http1_request_body_drain());
                    tcp_listener
                        .serve(tcp_service_builder.into_layer(http_server.service(http_service)))
                        .await;
                }
                TcpHttpVersion::H2 => {
                    tracing::info!(
                        network.local.address = %bind_address.ip(),
                        network.local.port = %bind_address.port(),
                        "FP Service (H2) listening: bind interface = {}", bind,
                    );
                    let mut http_server = HttpServer::new_h2(scope);
                    // Advertise RFC 8441 so h2 clients can open WebSockets
                    // (Extended CONNECT) — see the `/api/ws` route.
                    http_server.h2_mut().set_enable_connect_protocol();
                    http_server.h2_mut().set_observe_early_frames(true);
                    http_server.h2_mut().set_observe_local_settings(true);
                    tcp_listener
                        .serve(tcp_service_builder.into_layer(http_server.service(http_service)))
                        .await;
                }
            }
        }
    })?;

    Ok(())
}

#[derive(Clone)]
struct StorageAuthLayer {
    storage_auth: Option<String>,
    site_tokens: Option<SiteTokens>,
}

impl fmt::Debug for StorageAuthLayer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StorageAuthLayer")
            .field(
                "storage_auth",
                &redacted_storage_auth(self.storage_auth.as_deref()),
            )
            .field("site_tokens", &self.site_tokens)
            .finish()
    }
}

impl StorageAuthLayer {
    fn new(state: &State) -> Self {
        Self {
            storage_auth: state.storage_auth.clone(),
            site_tokens: state.sites.as_ref().map(|sites| sites.tokens().clone()),
        }
    }
}

impl<S> Layer<S> for StorageAuthLayer {
    type Service = StorageAuthService<S>;

    fn layer(&self, inner: S) -> Self::Service {
        StorageAuthService {
            inner,
            storage_auth: self.storage_auth.clone(),
            site_tokens: self.site_tokens.clone(),
        }
    }

    fn into_layer(self, inner: S) -> Self::Service {
        StorageAuthService {
            inner,
            storage_auth: self.storage_auth,
            site_tokens: self.site_tokens,
        }
    }
}

#[derive(ExtensionsRef)]
struct StorageAuthService<S> {
    inner: S,
    storage_auth: Option<String>,
    site_tokens: Option<SiteTokens>,
}

impl<S: fmt::Debug> fmt::Debug for StorageAuthService<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StorageAuthService")
            .field("inner", &self.inner)
            .field(
                "storage_auth",
                &redacted_storage_auth(self.storage_auth.as_deref()),
            )
            .field("site_tokens", &self.site_tokens)
            .finish()
    }
}

impl<S, Body> Service<Request<Body>> for StorageAuthService<S>
where
    Body: Send + 'static,
    S: Service<Request<Body>>,
{
    type Output = S::Output;
    type Error = S::Error;

    async fn serve(&self, mut req: Request<Body>) -> Result<Self::Output, Self::Error> {
        let cleartext = req.extensions().contains::<CleartextConnection>();
        let now = SystemTime::now();
        if cleartext
            && self
                .storage_auth
                .as_deref()
                .is_some_and(|secret| plaintext::authorized(&req, secret, None, now))
        {
            req.extensions().insert(StorageAuthorized);
        }
        // A site host receives no storage cookie: a page's site token authorizes it.
        if !cleartext
            && let Some(grant) = self
                .site_tokens
                .as_ref()
                .and_then(|tokens| tokens.grant(&req, now))
        {
            if grant.authorized {
                req.extensions().insert(StorageAuthorized);
            }
            req.extensions().insert(grant);
        }
        if let Some(cookie) = req.headers().typed_get::<Cookie>() {
            let cookie = cookie
                .iter()
                .filter_map(|(k, v)| {
                    if k.eq_ignore_ascii_case("rama-storage-auth") {
                        if self.storage_auth.as_deref().is_some_and(|expected| {
                            if cleartext {
                                return plaintext::authorized(&req, expected, Some(v), now);
                            }
                            !expected.is_empty()
                                && expected.len() == v.len()
                                && memcmp::eq(expected.as_bytes(), v.as_bytes())
                        }) {
                            req.extensions().insert(StorageAuthorized);
                        }
                        Some("rama-storage-auth=xxx".to_owned())
                    } else if !k.starts_with("source-") {
                        Some(format!("{k}={v}"))
                    } else {
                        None
                    }
                })
                .join("; ");
            if !cookie.is_empty() {
                match HeaderValue::try_from(cookie) {
                    Ok(value) => {
                        _ = req.headers_mut().insert(COOKIE, value);
                    }
                    Err(err) => {
                        tracing::error!(
                            "failed to re-insert modified cookie due to creation error: {err}; drop cookie header for security"
                        );
                        while req.headers_mut().remove(COOKIE).is_some() {
                            tracing::debug!("removed cookie header (for security reasons)");
                        }
                    }
                }
            }
        }

        self.inner.serve(req).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use rama::graceful::Scope;
    use tokio::{
        io::{AsyncReadExt as _, AsyncWriteExt as _},
        net::TcpStream,
    };

    fn plaintext_h1_config() -> Fingerprint {
        Fingerprint::default()
            .with_limits(ConnectionLimits::default().with_timeout(Duration::from_secs(2)))
            .with_bind(SocketAddress::local_ipv4(0))
            .with_http_version("h1".parse().unwrap())
    }

    #[tokio::test]
    async fn disconnect_drains_only_the_connection_that_asked() {
        tokio::time::timeout(Duration::from_secs(5), async {
            let scope = Scope::new();
            let cfg = plaintext_h1_config();
            let listeners = HttpListeners::bind(
                scope.clone_weak(),
                cfg.bind(),
                cfg.http_version(),
                None,
                &cfg.http3(),
            )
            .await
            .unwrap();
            let address = listeners.tcp.as_ref().unwrap().local_addr().unwrap();
            serve_http(
                &scope.clone_weak(),
                &Http3Endpoints::default(),
                &cfg,
                listeners,
                None,
                Arc::new(
                    ConsumeErrLayer::trace_as(tracing::Level::WARN).into_layer(
                        Router::new()
                            .with_get("/disconnect", endpoints::get_disconnect)
                            .with_get("/kept", "kept"),
                    ),
                ),
                (None, None, None),
            )
            .unwrap();
            let mut asked = TcpStream::connect(address).await.unwrap();
            let mut other = TcpStream::connect(address).await.unwrap();
            asked
                .write_all(b"GET /disconnect HTTP/1.1\r\nHost: localhost\r\n\r\n")
                .await
                .unwrap();
            // A persistent connection reads to its end only once the server closes it.
            let mut response = String::new();
            asked.read_to_string(&mut response).await.unwrap();
            assert!(response.starts_with("HTTP/1.1 200"), "{response}");
            // A subresource would be fetched over a new connection, ahead of the next navigation.
            assert!(!response.contains("src=") && !response.contains("/assets/"));

            other
                .write_all(b"GET /kept HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
                .await
                .unwrap();
            let mut response = String::new();
            other.read_to_string(&mut response).await.unwrap();
            assert!(response.ends_with("kept"), "{response}");
            assert!(!scope.is_cancelled());
        })
        .await
        .expect("bounded disconnect exchange");
    }

    #[tokio::test]
    async fn plaintext_fp_listener_attaches_positive_connection_provenance() {
        tokio::time::timeout(Duration::from_secs(5), async {
            let scope = WeakScope::detached();
            let cfg = plaintext_h1_config();
            let listeners = HttpListeners::bind(
                scope.clone(),
                cfg.bind(),
                cfg.http_version(),
                None,
                &cfg.http3(),
            )
            .await
            .unwrap();
            let address = listeners.tcp.as_ref().unwrap().local_addr().unwrap();
            serve_http(
                &scope,
                &Http3Endpoints::default(),
                &cfg,
                listeners,
                None,
                service_fn(|request: Request| async move {
                    Ok::<_, Infallible>(if request.extensions().contains::<CleartextConnection>() {
                        "positive-cleartext-provenance"
                    } else {
                        "missing"
                    })
                }),
                (None, None, None),
            )
            .unwrap();
            let mut stream = TcpStream::connect(address).await.unwrap();
            stream
                .write_all(b"GET /report HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
                .await
                .unwrap();
            let mut response = String::new();
            stream.read_to_string(&mut response).await.unwrap();
            assert!(
                response.contains("positive-cleartext-provenance"),
                "{response}"
            );
        })
        .await
        .expect("bounded plaintext fp listener");
    }

    #[test]
    fn storage_auth_layer_debug_redacts_secret() {
        let layer = StorageAuthLayer {
            storage_auth: Some("super-secret-cookie".to_owned()),
            site_tokens: None,
        };

        let formatted = format!("{layer:?}");

        assert!(
            !formatted.contains("super-secret-cookie"),
            "debug leaked storage auth: {formatted}"
        );
        assert!(
            formatted.contains("<redacted>"),
            "debug missing storage auth redaction marker: {formatted}"
        );
    }

    #[test]
    fn storage_auth_service_debug_redacts_secret() {
        let service = StorageAuthService {
            inner: "inner-service",
            storage_auth: Some("super-secret-cookie".to_owned()),
            site_tokens: None,
        };

        let formatted = format!("{service:?}");

        assert!(
            !formatted.contains("super-secret-cookie"),
            "debug leaked storage auth: {formatted}"
        );
        assert!(
            formatted.contains("<redacted>"),
            "debug missing storage auth redaction marker: {formatted}"
        );
    }
}
