use std::{path::PathBuf, time::Duration};

use clap::{Args, Subcommand};
use rama::{
    error::{BoxError, BoxErrorExt as _},
    graceful::{self, Scope},
    telemetry::tracing::{self, subscriber::filter::LevelFilter},
};

use crate::utils::http3::Http3Endpoints;

pub mod discard;
pub mod echo;
pub mod fp;
pub mod fs;
pub mod httptest;
pub mod icap;
pub mod ip;
pub mod proxy;
pub mod roto;
pub(crate) mod startup;
pub mod stunnel;

pub async fn run(cfg: ServeCommand) -> Result<(), BoxError> {
    let _tracing = if cfg.verbose {
        crate::trace::init_tracing(LevelFilter::DEBUG)?
    } else {
        // The compiler logs complete function bodies at INFO.
        crate::trace::init_tracing_with_overrides(
            LevelFilter::INFO,
            [
                "cranelift_jit=warn".parse()?,
                "cranelift_codegen=warn".parse()?,
                "roto=warn".parse()?,
            ],
        )?
    };

    let graceful_timeout = (cfg.graceful > 0.).then(|| Duration::from_secs_f64(cfg.graceful));

    let (etx, mut erx) = tokio::sync::mpsc::channel::<BoxError>(1);
    let scope = Scope::new()
        .with_signal(async move {
            let mut signal = Box::pin(graceful::default_signal());
            tokio::select! {
                _ = signal.as_mut() => {
                    tracing::debug!("default signal triggered: init graceful shutdown");
                }
                err = erx.recv() => {
                    if let Some(err) = err {
                        tracing::error!("fatal err received: {err}; abort");
                    } else {
                        signal.await;
                        tracing::debug!("default signal triggered: init graceful shutdown");
                    }
                }
            }
        })
        .maybe_with_grace(graceful_timeout);

    let weak_scope = scope.clone_weak();
    let http3_endpoints = Http3Endpoints::default();
    let endpoints = http3_endpoints.clone();
    let started = Box::pin(startup::prepare(
        weak_scope.clone(),
        #[cfg(unix)]
        cfg.handoff.then_some(cfg.handoff_child),
        async move {
            match (cfg.file, cfg.commands) {
                (Some(path), None) => roto::start(path, weak_scope, etx, endpoints.clone()).await,
                (None, Some(command)) => {
                    start_service(command.try_into()?, weak_scope, etx, endpoints.clone()).await
                }
                _ => Err(BoxError::from_static_str(
                    "choose a serve command or --file",
                )),
            }
        },
    ))
    .await;
    if let Err(error) = started {
        scope.cancel(graceful::Cause::Owner);
        let _joined = scope.join().await;
        return Err(error);
    }
    // Serve until cancelled, then wait for in-flight work to drain.
    scope.cancelled().await;
    let delay = match scope.join().await {
        Ok(delay) => delay,
        Err(error) => {
            // Drained or not, HTTP/3 peers learn of the exit now instead of at their idle timeout.
            http3_endpoints.shutdown(Duration::from_millis(100)).await;
            return Err(error.into());
        }
    };

    tracing::info!("gracefully shutdown with a delay of: {delay:?}");
    Ok(())
}

#[derive(Debug, Args)]
/// run server(s) with rama
#[command(subcommand_negates_reqs = true)]
pub struct ServeCommand {
    /// Start a trusted local Roto program
    ///
    /// The script runs native code in this process. All services are prepared
    /// before the first accept loop starts. Startup errors cancel the shared scope.
    /// Connections queued by the kernel during preparation may reset on failure.
    #[arg(short = 'f', long, required = true)]
    file: Option<PathBuf>,

    /// Replace this process on SIGUSR2 using the installed executable and current arguments.
    /// Supports up to 16 TCP and QUIC relay sockets combined. The old process drains after successor readiness.
    /// Pending ACME maintenance can delay transfer by up to 11 minutes.
    /// The serving PID changes. Use only if your supervisor supports this and send stop
    /// signals to the current PID. Unsuitable for a container entrypoint that must remain PID 1.
    /// Accepted connections can finish TLS and send their first HTTP request within
    /// the protocol and shutdown deadlines. The default --graceful allows one second.
    /// Increase it for slow clients. Silent HTTP connections still have a ten-second
    /// first-request timeout by default. Idle HTTP/1 keep-alives close immediately.
    /// Established streams drain in the old process. TLS sessions are not shared.
    /// Bind changes that overlap old sockets fail without stopping the current server.
    #[cfg(unix)]
    #[arg(long, global = true)]
    handoff: bool,

    // The parent connects stdin to the private handoff stream. It becomes
    // EOF on commit and is never read again by the server.
    #[cfg(unix)]
    #[arg(long, global = true, hide = true, requires = "handoff")]
    handoff_child: bool,

    #[command(subcommand)]
    pub commands: Option<ServeSubcommand>,

    #[arg(long, global = true, default_value_t = 1.)]
    /// the graceful shutdown timeout in seconds (<= 0.0 = no timeout)
    pub graceful: f64,

    /// enable debug logs for tracing (possible via RUST_LOG env as well)
    #[arg(long, short = 'v', global = true, default_value_t = false)]
    verbose: bool,
}

#[derive(Debug, Subcommand)]
// deferred variants only get their about (the args struct doc) when built, so `rama serve --help` lists them blank
#[command(defer = false)]
pub enum ServeSubcommand {
    Discard(discard::CliCommandDiscard),
    Echo(echo::CliCommandEcho),
    Fp(fp::CliCommandFingerprint),
    HttpTest(httptest::CliCommandHttpTest),
    Icap(icap::CliCommandIcap),
    Fs(fs::CliCommandFs),
    Ip(ip::CliCommandIp),
    Proxy(Box<proxy::CliCommandProxy>),
    Stunnel(stunnel::StunnelCommand),
}

use rama::serve::{
    service::roto::{
        Services,
        startup::{self as script, Listener},
    },
    service::{
        fs::FsServiceBuilder,
        icap::IcapEchoBuilder,
        stunnel::{StunnelEntryBuilder, StunnelExitBuilder},
    },
};

#[derive(Debug, Clone)]
enum Standalone {
    Discard(Listener<script::Discard>),
    Echo(Listener<script::Echo>),
    Files(Listener<FsServiceBuilder<()>>),
    IpService(Listener<script::ClientIp>),
    Fingerprint(script::Fingerprint),
    HttpTest(script::HttpTest),
    Icap(Listener<IcapEchoBuilder>),
    StunnelEntry(Listener<StunnelEntryBuilder>),
    StunnelExit(Listener<StunnelExitBuilder>),
    Proxy(Box<script::Proxy>),
}

impl Standalone {
    fn collect(services: Services) -> Vec<Self> {
        let mut commands = Vec::new();
        commands.extend(services.discard.into_iter().map(Self::Discard));
        commands.extend(services.echo.into_iter().map(Self::Echo));
        commands.extend(services.fs.into_iter().map(Self::Files));
        commands.extend(services.ip.into_iter().map(Self::IpService));
        commands.extend(services.fp.into_iter().map(Self::Fingerprint));
        commands.extend(services.http_test.into_iter().map(Self::HttpTest));
        commands.extend(services.icap.into_iter().map(Self::Icap));
        commands.extend(services.stunnel_entry.into_iter().map(Self::StunnelEntry));
        commands.extend(services.stunnel_exit.into_iter().map(Self::StunnelExit));
        commands.extend(
            services
                .proxy
                .into_iter()
                .map(|cfg| Self::Proxy(Box::new(cfg))),
        );
        commands
    }
}

impl TryFrom<ServeSubcommand> for Standalone {
    type Error = BoxError;

    fn try_from(cmd: ServeSubcommand) -> Result<Self, BoxError> {
        Ok(match cmd {
            ServeSubcommand::Discard(cfg) => Self::Discard(cfg.try_into()?),
            ServeSubcommand::Echo(cfg) => Self::Echo(cfg.try_into()?),
            ServeSubcommand::Fp(cfg) => Self::Fingerprint(cfg.into()),
            ServeSubcommand::HttpTest(cfg) => Self::HttpTest(cfg.into()),
            ServeSubcommand::Icap(cfg) => Self::Icap(cfg.into()),
            ServeSubcommand::Fs(cfg) => Self::Files(cfg.into()),
            ServeSubcommand::Ip(cfg) => Self::IpService(cfg.try_into()?),
            ServeSubcommand::Proxy(cfg) => Self::Proxy(Box::map(cfg, Into::into)),
            ServeSubcommand::Stunnel(cfg) => match cfg.commands {
                stunnel::StunnelSubcommand::Entry(entry) => Self::StunnelEntry(entry.into()),
                stunnel::StunnelSubcommand::Exit(exit) => Self::StunnelExit(exit.into()),
            },
        })
    }
}

async fn start_service(
    command: Standalone,
    weak_scope: graceful::WeakScope,
    etx: tokio::sync::mpsc::Sender<BoxError>,
    http3_endpoints: Http3Endpoints,
) -> Result<(), BoxError> {
    match command {
        Standalone::Discard(cfg) => {
            cfg.validate()?;
            discard::run(weak_scope, cfg).await?
        }
        Standalone::Echo(cfg) => {
            cfg.validate()?;
            echo::run(weak_scope, etx, http3_endpoints, cfg).await?
        }
        Standalone::Fingerprint(cfg) => {
            cfg.validate()?;
            fp::run(weak_scope, http3_endpoints, cfg).await?
        }
        Standalone::HttpTest(cfg) => {
            cfg.validate()?;
            httptest::run(weak_scope, http3_endpoints, cfg).await?
        }
        Standalone::Icap(cfg) => {
            cfg.validate()?;
            icap::run(weak_scope, cfg).await?
        }
        Standalone::Files(cfg) => fs::run(weak_scope, cfg).await?,
        Standalone::IpService(cfg) => {
            cfg.validate()?;
            ip::run(weak_scope, http3_endpoints, cfg).await?
        }
        Standalone::Proxy(cfg) => {
            cfg.validate().map_err(proxy::validation_error)?;
            proxy::run(weak_scope, http3_endpoints, *cfg).await?
        }
        Standalone::StunnelEntry(cfg) => stunnel::run_entry_node(weak_scope, cfg).await?,
        Standalone::StunnelExit(cfg) => {
            cfg.validate()?;
            stunnel::run_exit_node(weak_scope, cfg).await?
        }
    }

    Ok(())
}
