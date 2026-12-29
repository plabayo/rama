use rama::tls::acme::Identity;
use std::{path::PathBuf, time::Duration};

use clap::{Args, Subcommand};
use rama::{
    error::{BoxError, BoxErrorExt as _},
    graceful::{self, Scope},
    telemetry::tracing::{self, subscriber::filter::LevelFilter},
};

use crate::utils::http3::Http3Endpoints;
#[cfg(unix)]
use tokio::signal::unix::{SignalKind, signal};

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

    let graceful_timeout = (cfg.graceful > 0.)
        .then(|| Duration::try_from_secs_f64(cfg.graceful))
        .transpose()?;
    #[cfg(any(unix, windows))]
    if cfg.handoff && graceful_timeout.is_none_or(|d| d.is_zero()) {
        return Err(BoxError::from_static_str(
            "--handoff requires a positive --graceful timeout",
        ));
    }

    // Subscribe before COMMIT so a stop racing the handoff cannot land
    // between the serving and draining phases.
    #[cfg(any(unix, windows))]
    let mut terminate = cfg
        .handoff
        .then(|| {
            cfg_select! {
                unix => signal(SignalKind::terminate()),
                windows => graceful::windows::Request::Stop.subscribe(),
            }
        })
        .transpose()?;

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
        #[cfg(any(unix, windows))]
        cfg.handoff.then_some((cfg.handoff_child, graceful_timeout)),
        async move {
            match (cfg.file, cfg.commands) {
                (Some(path), None) => roto::start(path, weak_scope, etx, endpoints.clone()).await,
                (None, Some(command)) => {
                    start_service(
                        command.try_into()?,
                        &mut ServiceResources::default(),
                        weak_scope,
                        etx,
                        endpoints.clone(),
                    )
                    .await
                }
                _ => Err(BoxError::from_static_str(
                    "choose a serve command or --file",
                )),
            }
        },
    ));
    #[cfg(windows)]
    let started = async {
        let Some(stop) = &mut terminate else {
            return started.await;
        };
        let mut started = started;
        tokio::select! {
            biased;
            Some(()) = stop.recv() => {
                // Let preparation tear down its staging batch. Never abandon
                // an in-flight READY/COMMIT decision on the blocking pool.
                scope.cancel(graceful::Cause::Signal);
                started.await
            }
            result = &mut started => result,
        }
    };
    if let Err(error) = started.await {
        scope.cancel(graceful::Cause::Owner);
        let _joined = scope.join().await;
        return Err(error);
    }
    // Serve until cancelled, then wait for in-flight work to drain.
    #[cfg(windows)]
    if let Some(signal) = &mut terminate {
        tokio::select! {
            biased;
            _ = scope.cancelled() => {},
            Some(()) = signal.recv() => {
                scope.cancel(graceful::Cause::Signal);
            },
        }
    }
    scope.cancelled().await;
    let replacing = matches!(scope.cause(), Some(graceful::Cause::Handoff));
    #[cfg(any(unix, windows))]
    let outcome = if replacing && let Some(signal) = &mut terminate {
        let control = scope.clone_weak();
        let mut join = std::pin::pin!(scope.join());
        tokio::select! {
            result = join.as_mut() => result,
            Some(()) = signal.recv() => {
                control.abort(graceful::Cause::Signal);
                join.await
            }
        }
    } else {
        scope.join().await
    };
    #[cfg(not(any(unix, windows)))]
    let outcome = scope.join().await;
    let delay = match outcome {
        Ok(delay) => delay,
        Err(error) => {
            tracing::warn!(replacing, drain_ms = error.elapsed().as_millis() as u64, %error, "forced shutdown");
            // Drained or not, HTTP/3 peers learn of the exit now instead of at their idle timeout.
            http3_endpoints.shutdown(Duration::from_millis(100)).await;
            return Err(error.into());
        }
    };

    tracing::info!(
        replacing,
        drain_ms = delay.elapsed().as_millis() as u64,
        "graceful shutdown complete"
    );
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

    /// Start a new worker and let existing connections finish on SIGUSR2
    /// (Unix) or the `Local\rama-handoff-<PID>` event (Windows).
    ///
    /// The new worker uses the installed executable and the same arguments.
    /// The serving PID changes. Your supervisor must keep the new worker alive
    /// when the original exits. Send SIGTERM or set
    /// `Local\rama-stop-<PID>` on Windows to end a drain.
    ///
    /// Set a positive --graceful (default 1 second). Built-in services also
    /// enforce --timeout-grace (default 5 seconds). The earlier deadline wins.
    ///
    /// Transfer up to 16 TCP, HTTP/3 and QUIC relay sockets in total. For HTTP/3,
    /// keep the same fixed addresses and set --graceful to at most 300 seconds.
    /// Up to three older workers can drain per HTTP/3 listener.
    #[cfg(any(unix, windows))]
    #[arg(long, global = true)]
    handoff: bool,

    // The parent supplies a private channel for this startup only.
    #[cfg(any(unix, windows))]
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

/// Shared for the lifetime of one serve program, including all its native listeners.
#[derive(Default)]
struct ServiceResources {
    identity: Option<Identity>,
    fingerprint: Option<fp::State>,
}

async fn start_service(
    command: Standalone,
    resources: &mut ServiceResources,
    weak_scope: graceful::WeakScope,
    etx: tokio::sync::mpsc::Sender<BoxError>,
    http3_endpoints: Http3Endpoints,
) -> Result<(), BoxError> {
    let identity = resources.identity.clone();
    match command {
        Standalone::Discard(cfg) => {
            cfg.validate()?;
            discard::run(weak_scope, cfg).await?
        }
        Standalone::Echo(cfg) => {
            cfg.validate()?;
            echo::run(weak_scope, etx, http3_endpoints, identity, cfg).await?
        }
        Standalone::Fingerprint(cfg) => {
            cfg.validate()?;
            fp::run(
                weak_scope,
                http3_endpoints,
                identity,
                &mut resources.fingerprint,
                cfg,
            )
            .await?
        }
        Standalone::HttpTest(cfg) => {
            cfg.validate()?;
            httptest::run(weak_scope, http3_endpoints, identity, cfg).await?
        }
        Standalone::Icap(cfg) => {
            cfg.validate()?;
            icap::run(weak_scope, cfg).await?
        }
        Standalone::Files(cfg) => fs::run(weak_scope, cfg).await?,
        Standalone::IpService(cfg) => {
            cfg.validate()?;
            ip::run(weak_scope, http3_endpoints, identity, cfg).await?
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
