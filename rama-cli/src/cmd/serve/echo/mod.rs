//! Echo service that echos the http request and tls client config
//! when using in HTTP(S) mode or else when using in udp/tcp/tls mode
//! it simply echos the bytes back.

use crate::utils::tls::{configure_server_ech_from_env, service_tls_config};
use rama::tls::acme::Identity;
use std::sync::Arc;

use clap::{
    Args,
    builder::{PossibleValuesParser, TypedValueParser as _},
};
use rama::http::server::{HttpVersions, TcpHttpVersion};
use rama::{
    error::{BoxError, BoxErrorExt, ErrorContext, ErrorExt as _},
    graceful::WeakScope,
    http::headers::{AltSvc, AlternativeService},
    net::{address::SocketAddress, tls::ApplicationProtocol},
    serve::ForwardKind,
    telemetry::tracing::{self, Instrument},
    tls::server::TlsServerConfig,
    ua::profile::selection::database::UserAgentDatabase,
    udp::bind_udp_with_address,
};
use std::time::Duration;
use tokio::sync::mpsc::Sender;

use crate::utils::{
    connection::ConnectionGraceArgs,
    http3::{Http3Args, Http3Endpoints, HttpListeners, OBSERVATION_LIMITS},
};

#[derive(Debug, Clone, Args)]
/// rama echo service (rich https echo or else raw tcp/udp bytes)
pub struct CliCommandEcho {
    /// the address to bind to
    #[arg(long, default_value_t = SocketAddress::local_ipv4(8080))]
    bind: SocketAddress,

    #[arg(short = 'c', long)]
    /// the number of concurrent connections to allow
    ///
    /// (0 = no limit),
    /// not supppoted in UDP mode
    concurrent: Option<usize>,

    #[arg(value_name = "SECONDS", short = 't', long)]
    /// the age in seconds at which each connection starts draining, give or take a tenth
    ///
    /// It is dropped `--timeout-grace` later. (0 = no limit)
    /// Default is 300s, unless in UDP mode, there no timeout is supported.
    timeout: Option<u64>,

    #[command(flatten)]
    connection_grace: ConnectionGraceArgs,

    #[arg(long)]
    /// rate limit the service, in requests per second for http(s) mode
    /// or new connections per second for tcp/tls mode
    ///
    /// (0 = no limit),
    /// not supported in UDP mode
    rate: Option<u64>,

    #[arg(long)]
    /// throttle each connection at the given byte rate
    /// (bytes per second, both directions)
    ///
    /// (0 = no throttling),
    /// not supported in UDP mode
    throttle: Option<u64>,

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
    ///
    /// Headers only available in http(s) mode.
    forward: Option<ForwardKind>,

    /// The transport mode to use.
    #[arg(long, default_value = "http", value_parser = PossibleValuesParser::new(["tcp", "udp", "tls", "http", "https"]).try_map(|s| s.parse::<EchoMode>()))]
    mode: EchoMode,

    /// http versions to serve: `auto` or a comma separated list of h1, h2 and h3
    /// (only in http(s) mode)
    ///
    /// `auto` serves HTTP/1.1 and h2 over TCP and, in https mode, HTTP/3 over QUIC.
    #[arg(long, default_value = "auto")]
    http_version: HttpVersions,

    #[command(flatten)]
    http3: Http3Args,

    #[arg(long)]
    /// enable ws support (only in http(s) mode)
    ws: bool,

    #[arg(long, value_name = "ADDRESS")]
    /// (https mode) also serve on this address, with the same certificate, and advertise
    /// it as an `h2` Alt-Svc alternative of the origin
    alt_svc_h2_bind: Option<SocketAddress>,
}

use rama::serve::ConnectionLimits;
use rama::serve::service::roto::startup::EchoMode;

use rama::serve::service::echo::EchoServiceBuilder;
use rama::serve::service::roto::startup::{Echo, HttpBind, Listener};

impl TryFrom<CliCommandEcho> for Listener<Echo> {
    type Error = BoxError;

    fn try_from(args: CliCommandEcho) -> Result<Self, BoxError> {
        let limits = ConnectionLimits::default()
            .with_concurrent(args.concurrent.unwrap_or_default())
            .maybe_with_timeout(args.timeout.map(Duration::from_secs))
            .with_connection_grace(args.connection_grace.grace())
            .with_rate(args.rate.unwrap_or_default())
            .with_throttle(args.throttle.unwrap_or_default());
        args.mode.listener(
            args.bind,
            limits,
            HttpBind::new(args.http_version, args.http3.into())
                .maybe_with_alternative(args.alt_svc_h2_bind),
            args.ws,
            args.forward,
        )
    }
}

/// run the rama echo service
pub async fn run(
    scope: WeakScope,
    etx: Sender<BoxError>,
    http3_endpoints: Http3Endpoints,
    identity: Option<Identity>,
    cfg: Listener<Echo>,
) -> Result<(), BoxError> {
    let secure = cfg.is_secure();
    let (address, service) = cfg.into_parts();
    let mut maybe_tls_server_config = secure
        .then(|| {
            tracing::info!("create tls server config...");
            service_tls_config(
                identity,
                match &service {
                    Echo::Http { bind, .. } => Some(match bind.versions().tcp() {
                        Some(TcpHttpVersion::H1) => vec![ApplicationProtocol::HTTP_11],
                        Some(TcpHttpVersion::H2) => vec![ApplicationProtocol::HTTP_2],
                        Some(TcpHttpVersion::Auto) | None => {
                            vec![ApplicationProtocol::HTTP_2, ApplicationProtocol::HTTP_11]
                        }
                    }),
                    _ => None,
                },
                scope.clone(),
            )
        })
        .transpose()?;

    let store_outer_client_hello = match maybe_tls_server_config.as_mut() {
        Some(config) => configure_server_ech_from_env(config, &scope)?,
        None => false,
    };

    match service {
        Echo::Tcp {
            limits,
            proxy_protocol,
        } => {
            bind_echo_tcp_service(
                scope,
                address,
                limits,
                proxy_protocol,
                maybe_tls_server_config,
            )
            .await?
        }
        Echo::Udp { concurrent } => bind_echo_udp_service(scope, address, concurrent, etx).await?,
        Echo::Http { bind, builder } => {
            bind_echo_http_service(
                scope,
                &http3_endpoints,
                address,
                bind,
                *builder,
                maybe_tls_server_config,
                store_outer_client_hello,
            )
            .await?
        }
    }

    Ok(())
}

async fn bind_echo_http_service(
    scope: WeakScope,
    http3_endpoints: &Http3Endpoints,
    address: SocketAddress,
    bind: HttpBind,
    builder: EchoServiceBuilder<()>,
    maybe_tls_config: Option<TlsServerConfig>,
    store_outer_client_hello: bool,
) -> Result<(), BoxError> {
    // opt-in IP geolocation, configured via the RAMA_IP_GEO_DB env var
    let geo_db = crate::utils::geo::load_geo_db_from_env();
    // Finish expensive initialization before exposing the listening sockets.
    let ua_db = Arc::new(UserAgentDatabase::try_embedded()?);

    tracing::info!(
        "starting http(s) echo service: bind interface = {:?}",
        address
    );
    let listeners = HttpListeners::bind_observed(
        scope.clone(),
        address,
        bind.versions(),
        maybe_tls_config.as_ref(),
        &bind.http3(),
    )
    .await
    .context("bind http(s) echo service")?;

    // The same certificate authenticates the origin on the alternative port.
    let alt_h2_listener = match bind.alternative() {
        Some(_) if maybe_tls_config.is_none() => {
            return Err(BoxError::from_static_str(
                "an h2 Alt-Svc alternative is only possible in https mode",
            ));
        }
        Some(address) => Some(
            crate::cmd::serve::startup::bind(address, scope.clone())
                .await
                .context("bind h2 Alt-Svc alternative")?,
        ),
        None => None,
    };
    let mut alt_svc = listeners.alt_svc()?;
    if let Some(listener) = &alt_h2_listener {
        let port = listener
            .local_addr()
            .context("h2 Alt-Svc alternative address")?
            .port();
        let h2 = AlternativeService::new(ApplicationProtocol::HTTP_2, port)?;
        alt_svc = Some(match alt_svc {
            Some(AltSvc::Alternatives(mut services)) => {
                services.push(h2);
                AltSvc::Alternatives(services)
            }
            _ => AltSvc::new(h2),
        });
    }

    let (tcp_service, http3_service) = builder
        .with_store_outer_client_hello(store_outer_client_hello)
        .with_http2_observation(true)
        .with_http3_observation(OBSERVATION_LIMITS)
        .maybe_with_tls_server_config(maybe_tls_config)
        .maybe_with_alt_svc(alt_svc)
        .with_user_agent_database(ua_db)
        .maybe_with_geo_db(geo_db)
        .build_with_http3(scope.clone())
        .context("build http(s) echo service")?;

    if let Some(endpoint) = listeners.http3 {
        http3_endpoints.serve(&scope, "echo", endpoint, Arc::new(http3_service))?;
    }

    let tcp_service = Arc::new(tcp_service);
    if let Some(listener) = alt_h2_listener {
        let service = tcp_service.clone();
        crate::cmd::serve::startup::defer_spawn(scope.try_hold()?, async move {
            listener.serve(service).await
        })?;
    }

    let Some(tcp_listener) = listeners.tcp else {
        return Ok(());
    };
    let bind_address = tcp_listener
        .local_addr()
        .context("get local addr of tcp listener")?;

    let span =
        tracing::trace_root_span!("echo", otel.kind = "server", network.protocol.name = "http");

    crate::cmd::serve::startup::defer_spawn(scope.try_hold()?, async move {
        tracing::info!(
            network.local.address = %bind_address.ip(),
            network.local.port = %bind_address.port(),
            "http(s) echo service ready: bind interface = {}", address,
        );

        tcp_listener.serve(tcp_service).instrument(span).await;
    })?;

    Ok(())
}

async fn bind_echo_tcp_service(
    scope: WeakScope,
    address: SocketAddress,
    limits: ConnectionLimits,
    proxy_protocol: bool,
    maybe_tls_config: Option<TlsServerConfig>,
) -> Result<(), BoxError> {
    let echo_svc = limits.echo_service(proxy_protocol, &scope, maybe_tls_config);

    tracing::info!("starting TCP echo service: bind interface = {:?}", address);
    let tcp_listener = crate::cmd::serve::startup::bind(address, scope.clone())
        .await
        .context("bind TCP echo service socket")?;

    let bind_address = tcp_listener
        .local_addr()
        .context("get local addr of tcp listener")?;

    let span =
        tracing::trace_root_span!("echo", otel.kind = "server", network.protocol.name = "tcp");

    crate::cmd::serve::startup::defer_spawn(scope.try_hold()?, async move {
        tracing::info!(
            network.local.address = %bind_address.ip(),
            network.local.port = %bind_address.port(),
            "tcp echo service ready: bind interface = {}", address,
        );

        tcp_listener.serve(echo_svc).instrument(span).await;
    })?;

    Ok(())
}

async fn bind_echo_udp_service(
    weak_scope: WeakScope,
    address: SocketAddress,
    concurrent: usize,
    etx: tokio::sync::mpsc::Sender<BoxError>,
) -> Result<(), BoxError> {
    tracing::info!("starting UDP echo service: bind interface = {:?}", address);
    let udp_socket = bind_udp_with_address(address)
        .await
        .context("bind UDP echo service socket")?;

    let bind_address = udp_socket
        .local_addr()
        .context("get local addr of udp socket")?;

    let span =
        tracing::trace_root_span!("echo", otel.kind = "server", network.protocol.name = "udp");

    let task_scope = weak_scope.clone();
    // The receive loop ends at cancel; replies in flight still drain.
    crate::cmd::serve::startup::datagram()?;
    let hold = weak_scope.try_hold()?;
    crate::cmd::serve::startup::defer(move || {
        hold.into_spawn_cancellable_task({
        tracing::info!(
            network.local.address = %bind_address.ip(),
            network.local.port = %bind_address.port(),
            "udp echo service ready: bind interface = {}", address,
        );

        let shared_udp_socket = Arc::new(udp_socket);


        // Unset, or above what a semaphore holds: as many as it holds.
        let semaphore = tokio::sync::Semaphore::new(if concurrent == 0 {
            tokio::sync::Semaphore::MAX_PERMITS
        } else {
            concurrent.min(tokio::sync::Semaphore::MAX_PERMITS)
        });

        async move {
            let mut buf = [0; 1024];

            loop {
                let permit = match semaphore.acquire().await {
                    Ok(permit) => permit,
                    Err(err) => {
                        let err_str = err.to_string();
                        if let Err(err) = etx.send(err.context("acquire concurrency permit")).await
                        {
                            tracing::error!(
                                "failed to send 'concurrency permit' error ('{err_str}') over channel: err = {err}"
                            );
                        }
                        return;
                    }
                };

                let (len, addr) = match shared_udp_socket.recv_from(&mut buf).await {
                    Ok((len, addr)) => {
                        tracing::trace!("{len} bytes received from {addr}");
                        (len, addr)
                    }
                    Err(err) => {
                        let err_str = err.to_string();
                        if let Err(err) = etx.send(err.context("receive bytes from udp socket"))
                            .await {
                                tracing::error!(
                                    "failed to send 'udp socket I/O on recv' error ('{err_str}') over channel: err = {err}"
                                );
                            }
                        return;
                    }
                };

                let socket = shared_udp_socket.clone();
                let data = buf[..len].to_vec();
                // This loop's task holds the scope, so a reply is never refused.
                let Ok(scope) = task_scope.try_hold() else {
                    return;
                };
                scope.into_spawn_task(async move {
                    _ = permit;
                    match socket.send_to(&data, addr).await {
                        Ok(len) => {
                            tracing::trace!("sent {len} bytes sent to {addr}");
                        }
                        Err(err) => {
                            tracing::debug!("failed to send bytes sent to {addr}: {err}");
                        }
                    }
                });
            }
        }
        .instrument(span)
    });
    })?;

    Ok(())
}
