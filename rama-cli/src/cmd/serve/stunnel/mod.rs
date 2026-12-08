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
    Layer,
    error::{BoxError, ErrorContext as _},
    graceful::WeakScope,
    net::{address::SocketAddress, client::ConnectorTarget, proxy::IoForwardService},
    tcp::{client::service::TcpConnector, proxy::IoToProxyBridgeIoLayer, server::TcpListener},
    telemetry::tracing,
    tls::boring::{
        client::{BoringClientConfigExt as _, TlsConnectorLayer},
        core::x509::{X509, store::X509StoreBuilder},
        server::TlsAcceptorLayer,
    },
    tls::client::{ServerVerifyMode, TlsClientConfig},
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

pub async fn run(scope: WeakScope, cfg: StunnelCommand) -> Result<(), BoxError> {
    match cfg.commands {
        StunnelSubcommand::Exit(cfg) => run_exit_node(scope, cfg).await,
        StunnelSubcommand::Entry(cfg) => run_entry_node(scope, cfg).await,
    }
}

async fn run_exit_node(scope: WeakScope, cfg: ExitNodeArgs) -> Result<(), BoxError> {
    let server_config = try_new_server_config_with_auth_files(
        cfg.cert.as_deref(),
        cfg.key.as_deref(),
        None,
        scope.clone(),
    )?;

    let tcp_listener = TcpListener::bind_address(cfg.bind, scope.clone())
        .await
        .context("bind stunnel exit node")?;

    let bind_address = tcp_listener
        .local_addr()
        .context("get local addr of tcp listener")?;
    let forward_addr = cfg.forward;

    scope.try_hold()?.into_spawn_task({
        let scope = scope.clone();
        async move {
            tracing::info!("Stunnel exit node is running...");
            tracing::info!(
                "Listening on {} and forwarding to {}",
                bind_address,
                forward_addr
            );

            let tcp_service = TlsAcceptorLayer::new(server_config).into_layer(
                IoToProxyBridgeIoLayer::new(forward_addr)
                    .with_connector(rama::dns::client::DnsConnector::new(TcpConnector::new()))
                    .into_layer(IoForwardService::new(scope)),
            );
            tcp_listener.serve(tcp_service).await;
        }
    });

    Ok(())
}

async fn run_entry_node(scope: WeakScope, cfg: EntryNodeArgs) -> Result<(), BoxError> {
    let tls_connector_data = build_tls_connector(&cfg)?;

    let tcp_listener = TcpListener::bind_address(cfg.bind, scope.clone())
        .await
        .context("bind stunnel entry node")?;

    let bind_address = tcp_listener
        .local_addr()
        .context("get local addr of tcp listener")?;
    let connect_authority = cfg.connect;

    scope.try_hold()?.into_spawn_task({
        let scope = scope.clone();
        async move {
            tracing::info!("Stunnel entry node is running...");
            tracing::info!(
                "Listening on {} and connecting to {}",
                bind_address,
                connect_authority
            );

            let bridge = match connect_authority {
                ConnectorTarget::Authority(authority) => IoToProxyBridgeIoLayer::new(authority),
                ConnectorTarget::Socket(address) => {
                    IoToProxyBridgeIoLayer::new_socket_address(address)
                }
            };
            let tcp_service = bridge
                .with_connector(
                    TlsConnectorLayer::secure()
                        .with_base_config(tls_connector_data)
                        .into_layer(rama::dns::client::DnsConnector::new(TcpConnector::new())),
                )
                .into_layer(IoForwardService::new(scope));

            tcp_listener.serve(tcp_service).await;
        }
    });

    Ok(())
}

fn build_tls_connector(cfg: &EntryNodeArgs) -> Result<TlsClientConfig, BoxError> {
    let mut tls_config = TlsClientConfig::new();

    if cfg.insecure {
        tls_config.set_server_verify(ServerVerifyMode::Disable);
        tracing::warn!("TLS certificate verification disabled (--insecure flag)");
        tracing::warn!("This is insecure and should only be used for testing!");
    } else if let Some(cacert_path) = &cfg.cacert {
        load_ca_certificate(&mut tls_config, cacert_path)?;
    } else {
        tracing::info!("Using system trust store for certificate verification");
    }

    Ok(tls_config)
}

fn load_ca_certificate(
    tls_config: &mut TlsClientConfig,
    cacert_path: &PathBuf,
) -> Result<(), BoxError> {
    tracing::info!(
        cacert.path = ?cacert_path,
        "Loading CA certificate for server verification"
    );

    let ca_pem = std::fs::read_to_string(cacert_path).context("read CA certificate file")?;

    let ca_cert = X509::from_pem(ca_pem.as_bytes()).context("parse CA certificate")?;

    let mut store_builder = X509StoreBuilder::new().context("create certificate store")?;

    store_builder
        .add_cert(ca_cert)
        .context("add CA certificate to store")?;

    tls_config.set_server_verify_cert_store(store_builder.build().into());
    tracing::info!("CA certificate loaded and added to trust store");

    Ok(())
}
