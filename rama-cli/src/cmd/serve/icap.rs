//! Streaming ICAP echo service.

use crate::utils::{connection::ConnectionGraceArgs, tls::try_new_server_config_with_auth_files};
use clap::Args;
use rama::{
    error::{BoxError, ErrorContext as _},
    graceful::WeakScope,
    icap::http::DEFAULT_MAX_REPLAY_BYTES,
    net::address::SocketAddress,
    telemetry::tracing::{self, Instrument as _},
};
use std::path::PathBuf;
use std::time::Duration;

#[derive(Debug, Args)]
/// ICAP echo service for REQMOD and RESPMOD
pub struct CliCommandIcap {
    /// address to listen on
    #[arg(long, default_value_t = SocketAddress::local_ipv4(1344))]
    bind: SocketAddress,

    /// maximum concurrent connections (0 = no limit)
    #[arg(short = 'c', long, default_value_t = 0)]
    concurrent: usize,

    /// the age in seconds at which each connection starts draining, give or take a tenth;
    /// it is dropped `--timeout-grace` later (0 = no limit)
    #[arg(value_name = "SECONDS", short = 't', long, default_value_t = 300)]
    timeout: u64,

    #[command(flatten)]
    connection_grace: ConnectionGraceArgs,

    /// rate limit new connections per second (0 = no limit)
    #[arg(long, default_value_t = 0)]
    rate: u64,

    /// throttle each connection in bytes per second, both directions
    /// (0 = no throttling)
    #[arg(long, default_value_t = 0)]
    throttle: u64,

    /// number of body bytes advertised for Preview
    #[arg(long, default_value_t = 1024)]
    preview: u64,

    /// OPTIONS response lifetime in seconds
    #[arg(value_name = "SECONDS", long, default_value_t = 3600)]
    options_ttl: u64,

    /// maximum encapsulated body size retained for each echo
    #[arg(long, default_value_t = DEFAULT_MAX_REPLAY_BYTES)]
    body_limit: usize,

    /// enable TLS before ICAP protocol handling
    ///
    /// A self-signed certificate is generated unless `--cert` and `--key`,
    /// `RAMA_TLS_CRT` and `RAMA_TLS_KEY`, or a remote issuer are configured.
    #[arg(long)]
    secure: bool,

    /// PEM certificate chain; providing it also enables TLS
    #[arg(long, requires = "key")]
    cert: Option<PathBuf>,

    /// PEM private key; providing it also enables TLS
    #[arg(long, requires = "cert")]
    key: Option<PathBuf>,
}

use rama::serve::ConnectionLimits;
use rama::serve::service::roto::startup::Listener;
use rama::{
    icap::{http::EchoService, proto::Preview},
    serve::service::icap::IcapEchoBuilder,
};

impl From<CliCommandIcap> for Listener<IcapEchoBuilder> {
    fn from(args: CliCommandIcap) -> Self {
        let limits = ConnectionLimits::default()
            .with_concurrent(args.concurrent)
            .with_timeout(Duration::from_secs(args.timeout))
            .with_connection_grace(args.connection_grace.grace())
            .with_rate(args.rate)
            .with_throttle(args.throttle);
        let service = EchoService {
            preview: Preview::new(args.preview),
            options_ttl: args.options_ttl,
            body_limit: args.body_limit,
            max_connections: None,
        };
        Self::new(args.bind, IcapEchoBuilder::new(service).with_limits(limits))
            .with_secure(args.secure)
            .with_identity_files(args.cert, args.key)
    }
}

/// Run the ICAP echo service.
pub async fn run(scope: WeakScope, cfg: Listener<IcapEchoBuilder>) -> Result<(), BoxError> {
    let tls = cfg
        .is_secure()
        .then(|| try_new_server_config_with_auth_files(cfg.cert(), cfg.key(), None, scope.clone()))
        .transpose()?;
    let service = cfg.service().build(&scope, tls)?;

    let listener = crate::cmd::serve::startup::bind(cfg.address(), scope.clone())
        .await
        .context("bind ICAP echo service")?;
    let bind_address = listener
        .local_addr()
        .context("get ICAP echo service address")?;
    let secure = cfg.is_secure();
    let span = tracing::trace_root_span!(
        "icap_echo",
        otel.kind = "server",
        network.protocol.name = "icap"
    );

    crate::cmd::serve::startup::defer_spawn(scope.try_hold()?, async move {
        tracing::info!(
            network.local.address = %bind_address.ip(),
            network.local.port = %bind_address.port(),
            transport.secure = secure,
            "ICAP echo service ready: bind interface = {bind_address}"
        );
        listener.serve(service).instrument(span).await;
    })?;

    Ok(())
}
