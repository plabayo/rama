//! # Stunnel for Rama
//!
//! ## With auto-generated self-signed certificate (development & testing only)
//!
//! 1. rama serve echo
//! 2. rama serve stunnel exit --bind 127.0.0.1:8002 --forward 127.0.0.1:8080
//! 3. rama serve stunnel entry --bind 127.0.0.1:8003 --connect 127.0.0.1:8002 --insecure
//!
//! Test:
//!
//! 4. rama :8003
//!
//! ## Explicitily provided certificates
//!
//! 1. rama serve echo
//! 2. rama serve stunnel exit --bind 127.0.0.1:8002 \
//!    --forward 127.0.0.1:8080 \
//!    --cert server-cert.pem \
//!    --key server-key.pem
//! 3. rama serve stunnel entry --bind 127.0.0.1:8003 \
//!    --connect 127.0.0.1:8002 \
//!    --cacert cacert.pem
//!
//! Test:
//!
//! 4. rama :8003

use rama::{
    error::{BoxError, ErrorContext as _},
    graceful::WeakScope,
    net::{address::SocketAddress, client::ConnectorTarget},
    telemetry::tracing,
};

use clap::{Args, Subcommand};
use std::path::PathBuf;

use crate::utils::tls::try_new_server_config_with_auth_files;

#[derive(Debug, Args)]
/// rama stunnel service
pub struct StunnelCommand {
    #[command(subcommand)]
    pub commands: StunnelSubcommand,
}

#[derive(Debug, Subcommand)]
pub enum StunnelSubcommand {
    /// run as TLS exit node (decrypt incoming TLS and forward plaintext)
    Exit(ExitNodeArgs),

    /// run as TLS entry node (encrypt outgoing connections)
    Entry(EntryNodeArgs),
}

#[derive(Debug, Args)]
pub struct ExitNodeArgs {
    #[arg(long, default_value_t = SocketAddress::local_ipv4(8002))]
    /// address to listen on for incoming TLS connections
    pub bind: SocketAddress,

    #[arg(long, default_value_t = SocketAddress::local_ipv4(8080))]
    /// backend address to forward decrypted connections to
    pub forward: SocketAddress,

    #[arg(long, requires = "key")]
    /// path to TLS certificate file (PEM format)
    ///
    /// if not provided, a self-signed certificate will be auto-generated.
    /// can also be set via RAMA_TLS_CRT environment variable (base64-encoded).
    pub cert: Option<PathBuf>,

    #[arg(long, requires = "cert")]
    /// path to TLS private key file (PEM format)
    ///
    /// if not provided, a private key will be auto-generated.
    /// can also be set via RAMA_TLS_KEY environment variable (base64-encoded).
    pub key: Option<PathBuf>,
}

use rama::serve::{
    service::roto::startup::Listener,
    service::stunnel::{StunnelEntryBuilder, StunnelExitBuilder},
};

impl From<ExitNodeArgs> for Listener<StunnelExitBuilder> {
    fn from(args: ExitNodeArgs) -> Self {
        Self::new(args.bind, StunnelExitBuilder::new(args.forward))
            .with_secure(true)
            .with_identity_files(args.cert, args.key)
    }
}

#[derive(Debug, Args)]
pub struct EntryNodeArgs {
    #[arg(long, default_value_t = SocketAddress::local_ipv4(8003))]
    /// address to listen on
    pub bind: SocketAddress,

    #[arg(long, default_value = "127.0.0.1:8002", value_name = "HOST:PORT")]
    /// server to connect to
    ///
    /// examples:
    ///   localhost:8443
    ///   example.com:8443
    ///   192.168.1.100:8443
    #[arg(value_parser = crate::cmd::parse_connector_target)]
    pub connect: ConnectorTarget,

    #[arg(long, conflicts_with = "insecure")]
    /// path to CA certificate bundle for server verification (PEM format)
    ///
    /// use this to trust a specific CA or self-signed certificate.
    /// if not provided, the system trust store will be used.
    pub cacert: Option<PathBuf>,

    #[arg(short = 'k', long)]
    /// skip TLS certificate verification (INSECURE - testing only!)
    ///
    /// this disables all certificate validation and should NEVER be use in production.
    /// use --cacert instead for self-signed certificates
    /// or ensure that your system keychain has the cert or one of its root certs as a trusted cert.
    pub insecure: bool,
}

impl From<EntryNodeArgs> for Listener<StunnelEntryBuilder> {
    fn from(args: EntryNodeArgs) -> Self {
        Self::new(
            args.bind,
            StunnelEntryBuilder::new(args.connect)
                .maybe_with_ca_cert(args.cacert)
                .with_insecure(args.insecure),
        )
    }
}

pub(super) async fn run_exit_node(
    scope: WeakScope,
    cfg: Listener<StunnelExitBuilder>,
) -> Result<(), BoxError> {
    let server_config =
        try_new_server_config_with_auth_files(cfg.cert(), cfg.key(), None, scope.clone())?;

    let tcp_listener = crate::cmd::serve::startup::bind(cfg.address(), scope.clone())
        .await
        .context("bind stunnel exit node")?;

    let bind_address = tcp_listener
        .local_addr()
        .context("get local addr of tcp listener")?;
    let tcp_service = cfg.service().build(scope.clone(), server_config);
    let forward_addr = cfg.service().forward();

    crate::cmd::serve::startup::defer_spawn(scope.try_hold()?, {
        async move {
            tracing::info!("Stunnel exit node is running...");
            tracing::info!(
                "Listening on {} and forwarding to {}",
                bind_address,
                forward_addr
            );

            tcp_listener.serve(tcp_service).await;
        }
    })?;

    Ok(())
}

pub(super) async fn run_entry_node(
    scope: WeakScope,
    cfg: Listener<StunnelEntryBuilder>,
) -> Result<(), BoxError> {
    let tcp_service = cfg.service().build(scope.clone())?;

    let tcp_listener = crate::cmd::serve::startup::bind(cfg.address(), scope.clone())
        .await
        .context("bind stunnel entry node")?;

    let bind_address = tcp_listener
        .local_addr()
        .context("get local addr of tcp listener")?;
    let connect_authority = cfg.service().target().clone();

    crate::cmd::serve::startup::defer_spawn(scope.try_hold()?, {
        async move {
            tracing::info!("Stunnel entry node is running...");
            tracing::info!(
                "Listening on {} and connecting to {}",
                bind_address,
                connect_authority
            );

            tcp_listener.serve(tcp_service).await;
        }
    })?;

    Ok(())
}
