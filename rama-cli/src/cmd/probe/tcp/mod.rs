#![allow(clippy::print_stdout)]

use clap::Args;
use rama::{
    dns::client::DnsConnector,
    error::{BoxError, ErrorContext},
    extensions::Extensions,
    net::{
        client::{ConnectRequest, ConnectorService, ConnectorTarget, EstablishedClientConnection},
        stream::Socket,
    },
    tcp::{TcpStream, client::service::TcpConnector},
    telemetry::tracing,
};

#[derive(Args, Debug, Clone)]
/// rama tcp probe command
pub struct CliCommandTcp {
    /// The target to connect to
    ///
    /// e.g. "127.0.0.1:443", "example.com:8443" or "[fe80::1%3]:443"
    #[arg(value_parser = crate::cmd::parse_connector_target)]
    authority: ConnectorTarget,
}

/// Run the tcp command
pub async fn run(cfg: CliCommandTcp) -> Result<(), BoxError> {
    tracing::info!(
        server.address = %cfg.authority.host(),
        server.port = cfg.authority.port(),
        "connecting to server",
    );

    let EstablishedClientConnection { conn, .. }: EstablishedClientConnection<TcpStream, _> =
        DnsConnector::new(TcpConnector::new())
            .connect(ConnectRequest::for_target(cfg.authority, Extensions::new()))
            .await
            .context("tcp connect")?;

    let addr = conn.peer_addr().context("get connected peer address")?;

    // The probe's result, as `probe tls` prints its own: no log level hides it.
    println!("connected to: {addr}");

    Ok(())
}
