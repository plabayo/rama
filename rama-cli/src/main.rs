//! entrypoint for rama-cli

// the send client and deeply layered services (e.g. fp with rate limiting)
// have nested generic types that exceed the default query depth
#![recursion_limit = "256"]
#![cfg_attr(docsrs, feature(doc_cfg))]
#![cfg_attr(test, allow(clippy::float_cmp))]
#![expect(
    clippy::allow_attributes,
    reason = "CLI: a few `#[allow]` annotations stay because their underlying lints (e.g. clippy::exit) only fire on some cfgs"
)]

use clap::{CommandFactory, FromArgMatches, Parser, Subcommand};
use rama::{
    error::{BoxError, CauseExt as _, ErrorContext as _},
    rt::OwnedRuntime,
};

use crate::utils::{error::ErrorWithExitCode, terminal::display_text};

#[cfg(test)]
#[path = "../tests/fixtures/captured.rs"]
mod captured_fixture;

pub mod cmd;
pub mod trace;
pub mod utils;

#[cfg(target_family = "unix")]
#[global_allocator]
static ALLOC: jemallocator::Jemalloc = jemallocator::Jemalloc;

#[cfg(target_os = "windows")]
#[global_allocator]
static ALLOC: mimalloc::MiMalloc = mimalloc::MiMalloc;

#[derive(Debug, Parser)]
#[command(name = "rama")]
#[command(bin_name = "rama")]
#[command(version, about, long_about = None)]
#[command(args_conflicts_with_subcommands = true)]
struct Cli {
    #[command(subcommand)]
    cmds: Option<CliCommands>,

    #[command(flatten)]
    send: Option<cmd::send::SendCommand>,
}

#[derive(Debug, Subcommand)]
// deferred variants only get their about (the args struct doc) when built, so `rama --help` lists them blank
#[command(defer = false)]
#[expect(
    clippy::large_enum_variant,
    reason = "Subcommand variants vary in size; reordering would change CLI semantics"
)]
enum CliCommands {
    Ua(cmd::ua::UaCommand),
    Inspect(cmd::inspect::InspectCommand),
    Pac(cmd::pac::PacCommand),
    Resolve(cmd::resolve::ResolveCommand),
    Send(cmd::send::SendCommand),
    Serve(cmd::serve::ServeCommand),
    /// Inspect or check local Rama scripts
    Roto(cmd::serve::roto::Command),
    Probe(cmd::probe::ProbeCommand),
}

/// re-parse argv against the subcommands alone: a typo'd subcommand is
/// otherwise swallowed as `<URI>`, hiding clap's "did you mean" tip
fn with_subcommand_typo_tip(err: clap::Error) -> clap::Error {
    let probe = CliCommands::augment_subcommands(
        clap::Command::new("rama")
            .bin_name("rama")
            .subcommand_required(true),
    );
    match probe.try_get_matches() {
        Err(sub_err)
            if sub_err
                .get(clap::error::ContextKind::SuggestedSubcommand)
                .is_some() =>
        {
            sub_err
        }
        _ => err,
    }
}

/// Parse argv; without a subcommand the arguments are the default `send` command.
fn parse_commands<I, T>(argv: I) -> Result<CliCommands, clap::Error>
where
    I: IntoIterator<Item = T>,
    T: Into<std::ffi::OsString> + Clone,
{
    let matches = Cli::command().try_get_matches_from(argv)?;
    match Cli::from_arg_matches(&matches)?.cmds {
        Some(cmds) => Ok(cmds),
        // Option<flatten> only sees SendCommand's direct args, not its nested request args.
        None => cmd::send::SendCommand::from_arg_matches(&matches).map(CliCommands::Send),
    }
}

const WORKER_THREAD_NAME: &str = "rama-worker";

/// The CLI's runtime: a multi-thread scheduler built explicitly so its workers
/// are recognisable in process listings and, with the `dial9` feature and
/// `DIAL9_ENABLED` set, a recorder is attached for runtime telemetry.
fn build_runtime() -> std::io::Result<OwnedRuntime> {
    #[cfg(feature = "dial9")]
    if dial9_enabled_from_env() {
        let (recorder, runtime) = dial9::recorder_from_env_with(|builder| {
            builder.enable_all().thread_name(WORKER_THREAD_NAME);
        })?;
        if recorder.handle().is_connected() {
            return Ok(OwnedRuntime::from_dial9((recorder, runtime)));
        }
        // the environment resolved to telemetry-off after all
        drop((recorder, runtime));
    }

    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .thread_name(WORKER_THREAD_NAME)
        .build()?;
    Ok(OwnedRuntime::from_tokio(runtime))
}

#[cfg(feature = "dial9")]
fn dial9_enabled_from_env() -> bool {
    std::env::var("DIAL9_ENABLED").is_ok_and(|value| {
        !matches!(
            value.trim().to_ascii_lowercase().as_str(),
            "" | "f" | "false" | "0" | "n" | "no" | "off"
        )
    })
}

fn main() -> Result<(), BoxError> {
    let cmds = match parse_commands(std::env::args_os()) {
        Ok(cmds) => cmds,
        Err(err) => match err.kind() {
            clap::error::ErrorKind::DisplayHelp | clap::error::ErrorKind::DisplayVersion => {
                err.exit()
            }
            _ => with_subcommand_typo_tip(err).exit(),
        },
    };

    let runtime = build_runtime().context("build tokio runtime")?;
    // Keep command futures off Windows' smaller process-main stack.
    let result = runtime
        .block_on(async { rama::rt::spawn(run(cmds)).await })
        .context("join CLI command task");

    // Finalize traces on both successful and explicit error-code exits.
    runtime.shutdown_bounded(std::time::Duration::from_secs(5));
    let result = result?;

    #[allow(clippy::exit, reason = "CLI: explicit exit code propagation")]
    if let Err(err) = result {
        eprintln!("🚩 exit with error: {}", display_text(&err.to_string()));
        let exit_code = err
            .find_cause::<ErrorWithExitCode>()
            .map(|err| err.code)
            .unwrap_or(1);
        std::process::exit(exit_code);
    }

    Ok(())
}

async fn run(cmds: CliCommands) -> Result<(), BoxError> {
    match cmds {
        CliCommands::Ua(cfg) => Box::pin(cmd::ua::run(cfg)).await,
        CliCommands::Inspect(cfg) => Box::pin(cmd::inspect::run(cfg)).await,
        CliCommands::Pac(cfg) => Box::pin(cmd::pac::run(cfg)).await,
        CliCommands::Resolve(cfg) => Box::pin(cmd::resolve::run(cfg)).await,
        CliCommands::Send(cfg) => Box::pin(cmd::send::run(cfg)).await,
        CliCommands::Roto(cfg) => cmd::serve::roto::run(cfg).await,
        CliCommands::Serve(cfg) => Box::pin(cmd::serve::run(cfg)).await,
        CliCommands::Probe(cfg) => Box::pin(cmd::probe::run(cfg)).await,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(any(target_vendor = "apple", target_os = "linux"))]
    #[test]
    fn tcp_probe_accepts_a_named_zone() {
        let target = if cfg!(target_vendor = "apple") {
            "[fe80::1%lo0]:443"
        } else {
            "[fe80::1%lo]:443"
        };
        parse_commands(["rama", "probe", "tcp", target]).unwrap();
    }

    #[cfg(any(target_vendor = "apple", target_os = "linux"))]
    #[test]
    fn tls_probe_accepts_a_named_zone() {
        let target = if cfg!(target_vendor = "apple") {
            "[fe80::1%lo0]:443"
        } else {
            "[fe80::1%lo]:443"
        };
        parse_commands(["rama", "probe", "tls", target]).unwrap();
    }

    #[cfg(any(target_vendor = "apple", target_os = "linux"))]
    #[test]
    fn stunnel_accepts_a_named_zone() {
        let target = if cfg!(target_vendor = "apple") {
            "[fe80::1%lo0]:443"
        } else {
            "[fe80::1%lo]:443"
        };
        parse_commands(["rama", "serve", "stunnel", "entry", "--connect", target]).unwrap();
    }

    #[test]
    fn cli_arguments_are_well_formed() {
        Cli::command().debug_assert();
    }

    #[test]
    fn bare_uri_selects_send() {
        for argv in [
            &["rama", "https://example.com"][..],
            &["rama", "-k", "https://example.com"],
            &[
                "rama",
                "https://example.com",
                "--next",
                "https://example.com/next",
            ],
        ] {
            assert!(
                matches!(parse_commands(argv), Ok(CliCommands::Send(_))),
                "{argv:?}"
            );
        }
    }

    #[test]
    fn every_subcommand_is_described_in_its_parent_help() {
        fn check(cmd: &mut clap::Command, path: &str) {
            let help = cmd.render_help().to_string();
            for sub in cmd.get_subcommands_mut() {
                let name = sub.get_name().to_owned();
                if name == "help" {
                    continue;
                }
                let path = format!("{path} {name}");
                let described = help.lines().any(|line| {
                    let mut words = line.split_whitespace();
                    words.next() == Some(name.as_str()) && words.next().is_some()
                });
                assert!(
                    described,
                    "`{path}` has no description in its parent's help"
                );
                check(sub, &path);
            }
        }
        check(&mut Cli::command(), "rama");
    }

    #[test]
    fn subcommands_and_bare_invocation_still_parse() {
        assert!(matches!(
            parse_commands(["rama", "resolve", "example.com"]),
            Ok(CliCommands::Resolve(_))
        ));
        parse_commands(["rama"]).unwrap_err();
    }
}
