//! rama ip service

use crate::utils::tls::service_tls_config;
use rama::tls::acme::Identity;
use std::{convert::Infallible, sync::Arc};

use clap::Args;
use rama::http::server::{HttpVersions, TcpHttpVersion};
use rama::{
    Service,
    error::{BoxError, ErrorContext},
    graceful::WeakScope,
    net::{
        address::{SocketAddress, ip::geo::IpGeoDb},
        tls::ApplicationProtocol,
    },
    serve::ForwardKind,
    tcp::{TcpStream, server::TcpListener},
    telemetry::tracing,
};
use std::time::Duration;

use crate::utils::{
    connection::ConnectionGraceArgs,
    http3::{Http3Args, Http3Endpoints, HttpListeners},
};

#[derive(Debug, Args)]
/// rama ip service (returns the ip address of the client)
pub struct CliCommandIp {
    /// the address to bind to
    #[arg(long, default_value_t = SocketAddress::local_ipv4(8080))]
    bind: SocketAddress,

    #[arg(long, short = 'c', default_value_t = 0)]
    /// the number of concurrent connections to allow
    ///
    /// (0 = no limit)
    concurrent: usize,

    #[arg(value_name = "SECONDS", long, short = 't', default_value = "300")]
    /// the age in seconds at which each connection starts draining, give or take a tenth;
    /// it is dropped `--timeout-grace` later (0 = no limit)
    timeout: u64,

    #[command(flatten)]
    connection_grace: ConnectionGraceArgs,

    #[arg(long, default_value_t = 0)]
    /// rate limit the service, in requests per second (http mode)
    /// or new connections per second (transport mode)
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

    #[arg(long, short = 'T')]
    /// operate the IP service on transport layer (tcp)
    transport: bool,

    #[arg(long, short = 's')]
    /// run IP service in secure mode (enable TLS)
    secure: bool,

    /// http versions to serve: `auto` or a comma separated list of h1, h2 and h3
    /// (http mode only)
    ///
    /// `auto` serves HTTP/1.1 and h2 over TCP and, in secure mode, HTTP/3 over QUIC.
    #[arg(long, default_value = "auto")]
    http_version: HttpVersions,

    #[command(flatten)]
    http3: Http3Args,
}

use rama::serve::ConnectionLimits;
use rama::serve::service::ip::{IpServiceBuilder, mode};
use rama::serve::service::roto::startup::{ClientIp, HttpBind, Listener};

impl TryFrom<CliCommandIp> for Listener<ClientIp> {
    type Error = BoxError;

    fn try_from(args: CliCommandIp) -> Result<Self, BoxError> {
        let limits = ConnectionLimits::default()
            .with_concurrent(args.concurrent)
            .with_timeout(Duration::from_secs(args.timeout))
            .with_connection_grace(args.connection_grace.grace())
            .with_rate(args.rate)
            .with_throttle(args.throttle);
        ClientIp::listener(
            args.bind,
            limits,
            HttpBind::new(args.http_version, args.http3.into()),
            args.transport,
            args.secure,
            args.forward,
        )
    }
}

/// run the rama ip service
pub async fn run(
    scope: WeakScope,
    http3_endpoints: Http3Endpoints,
    identity: Option<Identity>,
    cfg: Listener<ClientIp>,
) -> Result<(), BoxError> {
    // opt-in IP geolocation, configured via the RAMA_IP_GEO_DB env var
    let geo_db = crate::utils::geo::load_geo_db_from_env();

    let secure = cfg.is_secure();
    let (address, service) = cfg.into_parts();
    let (bind, builder) = match service {
        ClientIp::Tcp { builder } => {
            return run_transport(scope, identity, address, secure, builder, geo_db).await;
        }
        ClientIp::Http { bind, builder } => (bind, builder),
    };

    let tcp_version = bind.versions().tcp();
    let maybe_tls_server_config = secure
        .then(|| {
            service_tls_config(
                identity,
                Some(match tcp_version {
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

    tracing::info!("starting ip service: bind interface = {}", address);
    let listeners = HttpListeners::bind(
        scope.clone(),
        address,
        bind.versions(),
        maybe_tls_server_config.as_ref(),
        &bind.http3(),
    )
    .await
    .context("bind ip service")?;

    let (tcp_service, http3_service) = builder
        .maybe_with_geo_db(geo_db)
        .maybe_with_tls_server_config(maybe_tls_server_config)
        .maybe_with_http_version(tcp_version.and_then(Into::into))
        .maybe_with_alt_svc(listeners.alt_svc()?)
        .build_with_http3(scope.clone())
        .context("build ip HTTP service")?;

    if let Some(endpoint) = listeners.http3 {
        http3_endpoints.serve(&scope, "ip", endpoint, Arc::new(http3_service))?;
    }
    if let Some(tcp_listener) = listeners.tcp {
        serve_tcp(&scope, address, tcp_listener, tcp_service)?;
    }

    Ok(())
}

async fn run_transport(
    scope: WeakScope,
    identity: Option<Identity>,
    address: SocketAddress,
    secure: bool,
    builder: IpServiceBuilder<mode::Transport>,
    geo_db: Option<Arc<IpGeoDb>>,
) -> Result<(), BoxError> {
    let maybe_tls_server_config = secure
        .then(|| service_tls_config(identity, None, scope.clone()))
        .transpose()?;

    let tcp_service = builder
        .maybe_with_geo_db(geo_db)
        .maybe_with_tls_server_config(maybe_tls_server_config)
        .build(scope.clone())
        .context("build ip TCP service")?;

    tracing::info!("starting ip service: bind interface = {}", address);
    let tcp_listener = crate::cmd::serve::startup::bind(address, scope.clone())
        .await
        .context("bind ip service")?;
    serve_tcp(&scope, address, tcp_listener, tcp_service)
}

fn serve_tcp(
    scope: &WeakScope,
    bind: SocketAddress,
    tcp_listener: TcpListener,
    tcp_service: impl Service<TcpStream, Output = (), Error = Infallible>,
) -> Result<(), BoxError> {
    let bind_address = tcp_listener
        .local_addr()
        .context("get local addr of tcp listener")?;

    crate::cmd::serve::startup::defer_spawn(scope.try_hold()?, async move {
        tracing::info!(
            network.local.address = %bind_address.ip(),
            network.local.port = %bind_address.port(),
            "ip service ready: bind interface = {}", bind
        );

        tcp_listener.serve(Arc::new(tcp_service)).await;
    })?;

    Ok(())
}
