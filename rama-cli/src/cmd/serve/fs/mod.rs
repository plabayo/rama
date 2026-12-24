//! Serve service that serves a file, directory or placeholder page.

use rama::{
    error::{BoxError, ErrorContext},
    graceful::WeakScope,
    http::service::fs::{DirectoryServeMode, ServeDirSymlinkPolicy},
    net::{address::SocketAddress, tls::ApplicationProtocol},
    serve::ForwardKind,
    telemetry::tracing,
};
use std::time::Duration;

use clap::Args;
use std::{path::PathBuf, sync::Arc};

use crate::utils::{connection::ConnectionGraceArgs, tls::try_new_server_config};

#[derive(Debug, Args)]
/// rama serve service (serves a file, directory or placeholder page)
pub struct CliCommandFs {
    /// The path to the file or directory to serve
    ///
    /// If not provided, a placeholder page will be served.
    #[arg()]
    path: Option<PathBuf>,

    /// the address to bind to
    #[arg(long, default_value_t = SocketAddress::local_ipv4(8080))]
    bind: SocketAddress,

    #[arg(short = 'c', long, default_value_t = 0)]
    /// the number of concurrent connections to allow
    ///
    /// (0 = no limit)
    concurrent: usize,

    #[arg(value_name = "SECONDS", short = 't', long, default_value_t = 8)]
    /// the age in seconds at which each connection starts draining, give or take a tenth
    ///
    /// It is dropped `--timeout-grace` later. (0 = no limit)
    timeout: u64,

    #[command(flatten)]
    connection_grace: ConnectionGraceArgs,

    #[arg(long, default_value_t = 0)]
    /// rate limit the service in requests per second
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

    #[arg(long, short = 's')]
    /// run serve service in secure mode (enable TLS)
    secure: bool,

    #[arg(long, default_value_t = DirectoryServeMode::HtmlFileList)]
    /// define how to serve directories
    ///
    /// 'append-index': only serve directories if it contains an index.html
    ///
    /// 'not-found': return 404 for directories
    ///
    /// 'html-file-list': render directory file structure as a html page (default)
    dir_serve: DirectoryServeMode,

    #[arg(long)]
    /// when set, requests for a path without a file extension that
    /// doesn't resolve to anything will be retried with `.html` appended
    /// (e.g. `/about` will serve `/about.html`)
    ///
    /// only applies when serving a directory
    html_as_default_extension: bool,

    #[arg(long, default_value_t = ServeDirSymlinkPolicy::default())]
    /// how to handle filesystem symlinks in requested paths
    ///
    /// 'reject-all': reject any symlinked request path component (default)
    ///
    /// 'allow-final-component': allow only the final requested component to be a symlink
    ///
    /// 'allow-all': follow all symlinks (historical behavior)
    symlink_policy: ServeDirSymlinkPolicy,
}

use rama::serve::ConnectionLimits;
use rama::serve::service::fs::FsServiceBuilder;
use rama::serve::service::roto::startup::Listener;

impl From<CliCommandFs> for Listener<FsServiceBuilder<()>> {
    fn from(args: CliCommandFs) -> Self {
        let limits = ConnectionLimits::default()
            .with_concurrent(args.concurrent)
            .with_timeout(Duration::from_secs(args.timeout))
            .with_connection_grace(args.connection_grace.grace())
            .with_rate(args.rate)
            .with_throttle(args.throttle);
        let service = limits
            .file_server()
            .maybe_with_content_path(args.path)
            .maybe_with_forward(args.forward)
            .with_directory_serve_mode(args.dir_serve)
            .with_html_as_default_extension(args.html_as_default_extension)
            .with_symlink_policy(args.symlink_policy);
        Self::new(args.bind, service).with_secure(args.secure)
    }
}

/// run the rama serve service
pub async fn run(scope: WeakScope, cfg: Listener<FsServiceBuilder<()>>) -> Result<(), BoxError> {
    let maybe_tls_server_config = cfg
        .is_secure()
        .then(|| {
            try_new_server_config(
                Some(vec![
                    ApplicationProtocol::HTTP_2,
                    ApplicationProtocol::HTTP_11,
                ]),
                scope.clone(),
            )
        })
        .transpose()?;

    let (address, builder) = cfg.into_parts();
    let tcp_service = builder
        .maybe_with_tls_server_config(maybe_tls_server_config)
        .build(scope.clone())
        .context("build serve service")?;

    tracing::info!("starting serve service on: bind interface = {}", address);
    let tcp_listener = crate::cmd::serve::startup::bind(address, scope.clone())
        .await
        .context("bind serve service")?;

    let bind_address = tcp_listener
        .local_addr()
        .context("get local addr of tcp listener")?;

    crate::cmd::serve::startup::defer_spawn(scope.try_hold()?, async move {
        tracing::info!(
            network.local.address = %bind_address.ip(),
            network.local.port = %bind_address.port(),
            "ready to serve: bind interface = {}", address,
        );
        tcp_listener.serve(Arc::new(tcp_service)).await;
    })?;

    Ok(())
}
