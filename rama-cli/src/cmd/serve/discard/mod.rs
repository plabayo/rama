//! Discard [RFC 863] service which discards incoming TCP/UDP bytes and
//! sends no response back.
//!
//! [RFC 863]: https://github.com/plabayo/rama/blob/main/rama-net/specifications/misc/rfc863.txt

use rama::utils::rate::Rate;
use rama::{
    Layer, Service, ServiceInput,
    error::{BoxError, ErrorContext},
    futures::TryStreamExt,
    graceful::WeakScope,
    layer::ConsumeErrLayer,
    net::{
        address::SocketAddress,
        stream::layer::{ThrottleLayer, ThrottleMode},
        stream::service::DiscardService,
    },
    stream::{codec::BytesCodec, io::StreamReader},
    telemetry::tracing::{self, Instrument},
    udp::{UdpFramed, bind_udp_with_address},
};
use std::time::Duration;

use clap::{
    Args,
    builder::{PossibleValuesParser, TypedValueParser as _},
};

use crate::utils::{connection::ConnectionGraceArgs, tls::try_new_server_config};

#[derive(Debug, Args)]
/// rama discard (rfc863) service
pub struct CliCommandDiscard {
    /// the address to bind to
    #[arg(long, default_value_t = SocketAddress::local_ipv4(9))]
    bind: SocketAddress,

    #[arg(short = 'c', long, default_value_t = 0)]
    /// the number of concurrent TCP/TLS connections to allow
    ///
    /// (0 = no limit)
    concurrent: usize,

    /// The transport mode to use.
    #[arg(long, default_value = "tcp", value_parser = PossibleValuesParser::new(["tcp", "udp", "tls"]).try_map(|s| s.parse::<DiscardMode>()))]
    mode: DiscardMode,

    #[arg(value_name = "SECONDS", short = 't', long, default_value_t = 300)]
    /// the age in seconds at which each TCP/TLS connection starts draining, give or take a tenth
    ///
    /// It is dropped `--timeout-grace` later. (0 = no limit)
    timeout: u64,

    #[command(flatten)]
    connection_grace: ConnectionGraceArgs,

    #[arg(long, default_value_t = 0)]
    /// rate limit the service in new connections per second (tcp/tls)
    ///
    /// (0 = no limit)
    rate: u64,

    #[arg(long, default_value_t = 0)]
    /// throttle the discarded ingress at the given byte rate
    /// (bytes per second, per TCP/TLS connection or aggregate UDP socket)
    ///
    /// (0 = no throttling)
    throttle: u64,
}

use rama::serve::ConnectionLimits;
use rama::serve::service::roto::startup::DiscardMode;

use rama::serve::service::roto::startup::{Discard, Listener};

impl TryFrom<CliCommandDiscard> for Listener<Discard> {
    type Error = BoxError;

    fn try_from(args: CliCommandDiscard) -> Result<Self, BoxError> {
        let limits = ConnectionLimits::default()
            .with_concurrent(args.concurrent)
            .with_timeout(Duration::from_secs(args.timeout))
            .with_connection_grace(args.connection_grace.grace())
            .with_rate(args.rate)
            .with_throttle(args.throttle);
        args.mode.listener(args.bind, limits)
    }
}

/// Run the rama discard service.
pub async fn run(scope: WeakScope, cfg: Listener<Discard>) -> Result<(), BoxError> {
    let secure = cfg.is_secure();
    let (address, service) = cfg.into_parts();
    match service {
        Discard::Tcp { limits } => {
            let maybe_tls_cfg = if secure {
                tracing::info!("create tls server config...");
                Some(try_new_server_config(None, scope.clone())?)
            } else {
                None
            };
            let discard_svc = limits.discard_service(&scope, maybe_tls_cfg);

            tracing::info!(
                "starting TCP discard service: bind interface = {:?}",
                address
            );
            let tcp_listener = crate::cmd::serve::startup::bind(address, scope.clone())
                .await
                .context("bind TCP discard service socket")?;

            let bind_address = tcp_listener
                .local_addr()
                .context("get local addr of tcp listener")?;

            let span = tracing::trace_root_span!(
                "discard",
                otel.kind = "server",
                network.protocol.name = "tcp"
            );

            crate::cmd::serve::startup::defer_spawn(scope.try_hold()?, async move {
                tracing::info!(
                    network.local.address = %bind_address.ip(),
                    network.local.port = %bind_address.port(),
                    "discard service ready: bind interface = {}", address,
                );

                tcp_listener.serve(discard_svc).instrument(span).await;
            })?;
        }
        Discard::Udp { throttle } => {
            let discard_svc = (
                ConsumeErrLayer::trace_as(tracing::Level::DEBUG),
                Rate::try_per_sec(throttle)
                    .map(|rate| ThrottleLayer::read_only(ThrottleMode::per_conn(rate))),
            )
                .into_layer(DiscardService::new());

            tracing::info!(
                "starting UDP discard service: bind interface = {:?}",
                address
            );
            let udp_socket = bind_udp_with_address(address)
                .await
                .context("bind UDP discard service socket")?;

            let bind_address = udp_socket
                .local_addr()
                .context("get local addr of udp socket")?;

            let span = tracing::trace_root_span!(
                "discard",
                otel.kind = "server",
                network.protocol.name = "udp"
            );

            crate::cmd::serve::startup::datagram()?;
            let hold = scope.try_hold()?;
            crate::cmd::serve::startup::defer(move || {
                hold.into_spawn_cancellable_task(async move {
                    tracing::info!(
                        network.local.address = %bind_address.ip(),
                        network.local.port = %bind_address.port(),
                        "discard service ready: bind interface = {}", address,
                    );

                    let reader = StreamReader::new(
                        UdpFramed::new(udp_socket, BytesCodec::new()).map_ok(|(bytes, addr)| {
                            tracing::trace!("read bytes for addr {addr}");
                            bytes
                        }),
                    );
                    let stream = tokio::io::join(reader, tokio::io::empty());
                    let input = ServiceInput::new(stream);

                    if let Err(err) = discard_svc.serve(input).instrument(span).await {
                        tracing::error!("discard UDP svc ended with an error: {err}");
                    }
                });
            })?;
        }
    }

    Ok(())
}
