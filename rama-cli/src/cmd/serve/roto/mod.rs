//! Compile trusted startup programs off the async worker threads.

mod binds;
mod catalog;
mod examples;
mod lsp;
mod manual;
#[cfg(test)]
mod utilities;

use super::Http3Endpoints;
use super::Standalone;
use binds::Binds;
use clap::{Args, Subcommand};
use rama::{
    Layer,
    error::{BoxError, BoxErrorExt as _},
    graceful::{Scope, WeakScope},
    http::{roto::Endpoint, server::HttpServer},
    net::{address::SocketAddress, rate::Traffic},
    roto::{LibraryBuilder, Object, Startup},
    serve::service::{metrics::observe_pem_bundle, quic_ingress::QuicIngress},
    tcp::{
        proxy::Readiness,
        roto::{Listener as TcpListener, Pool},
    },
    telemetry::tracing,
    tls::{
        acme::roto::Managed,
        boring::server::{
            TlsAcceptorLayer,
            pem::{from_pem_bundle, from_pem_files, watch_pem_bundle},
        },
        server::TlsServerConfig,
    },
};
use std::{io::Write as _, path::PathBuf, sync::Arc};

#[derive(Debug, Args)]
pub struct Command {
    #[command(subcommand)]
    action: Action,
}

#[derive(Debug, Subcommand)]
enum Action {
    /// Print available bindings for this build
    Docs {
        /// Module, type, function, examples, examples.NAME or examples.NAME.middleware
        topic: Option<String>,

        /// Resolve native links using a local Cargo documentation directory
        #[arg(long)]
        rustdoc: Option<PathBuf>,

        /// Render a standalone HTML reference
        #[arg(long, conflicts_with = "man")]
        html: bool,

        /// Write the API reference and individual example pages to a directory
        #[arg(long, conflicts_with_all = ["topic", "html", "man", "json", "snippets"])]
        site: Option<PathBuf>,

        /// Write one section 7 manual with examples and API reference.
        /// Pipe to `man -l -` (Linux) or `mandoc -Tutf8 | less` (macOS).
        #[arg(long)]
        man: bool,

        /// Export a versioned API catalog for editor tooling
        #[arg(long, conflicts_with_all = ["topic", "html", "man", "snippets"])]
        json: bool,

        /// Export VS Code snippets for this build
        #[arg(long, conflicts_with_all = ["topic", "html", "man"])]
        snippets: bool,
    },

    /// Serve editor completions over LSP on stdin/stdout. Never execute the buffer.
    Lsp,

    /// Compile and validate a trusted program without starting listeners
    Check { file: PathBuf },
}

type Relay = (SocketAddress, SocketAddress, QuicIngress);

enum Identity {
    Managed(Arc<Managed>),
    Static(TlsServerConfig),
    Watched(PathBuf),
}

struct HttpPlan {
    address: SocketAddress,
    service: Endpoint,
    identity: Option<Identity>,
    capture_client_hello: bool,
    capture_http2: bool,
    traffic: Traffic,
}

struct Plan {
    readiness: Readiness,
    quic: Vec<Relay>,
    startup: Startup,
    tcp: Vec<(SocketAddress, TcpListener, Object<Pool>)>,
    http: Vec<HttpPlan>,
    services: Vec<Standalone>,
}

async fn compile(path: PathBuf, scope: Option<WeakScope>) -> Result<Plan, BoxError> {
    tokio::task::spawn_blocking(move || {
        let path = path.canonicalize()?;
        let base = path
            .parent()
            .ok_or_else(|| BoxError::from_static_str("missing program directory"))?;
        let host = LibraryBuilder::default()
            .with_base_dir(base)
            .maybe_with_scope(scope)
            .build()?;

        let mut program = host.library.compile(&path)?;
        program.run()?;
        let listeners = host.declarations.take_listeners();
        let mut tcp = Vec::new();
        for (listener, pool) in listeners.tcp {
            pool.validate()?;
            for (_, route) in &listener.sni {
                route.validate()?;
            }
            tcp.push((listener.address.parse::<SocketAddress>()?, listener, pool))
        }
        let mut http = Vec::new();
        for (listener, svc) in listeners.http {
            let managed = listener.extensions.get_arc::<Managed>();
            let identity = match (managed, listener.identity, listener.watched_bundle) {
                (Some(config), None, None) => {
                    config.resolve(&mut program)?;
                    Some(Identity::Managed(config))
                }
                (None, Some((cert, key)), None) => Some(Identity::Static(
                    from_pem_files(&cert, &key)?.with_alpn_http_auto(),
                )),
                (None, None, Some(path)) => {
                    from_pem_bundle(&std::fs::read_to_string(&path)?)?;
                    Some(Identity::Watched(path))
                }
                (None, None, None) if listener.capture_client_hello => {
                    return Err(BoxError::from_static_str(
                        "capture_client_hello requires tls",
                    ));
                }
                (None, None, None) => None,
                (None, Some(_), Some(_)) => {
                    return Err(BoxError::from_static_str("choose tls or watch_tls"));
                }
                _ => {
                    return Err(BoxError::from_static_str(
                        "choose only one TLS certificate source",
                    ));
                }
            };

            http.push(HttpPlan {
                address: listener.address.parse()?,
                service: svc.resolve(&mut program)?,
                identity,
                capture_client_hello: listener.capture_client_hello,
                capture_http2: listener.capture_http2,
                traffic: listener.traffic,
            });
        }
        let mut binds = Binds::default();
        for addr in tcp
            .iter()
            .map(|p| p.0)
            .chain(http.iter().map(|p| p.address))
        {
            binds.add(addr, false)?;
        }
        let quic = listeners.quic;
        for (public, private, _) in &quic {
            binds.add(*public, true)?;
            binds.add(*private, true)?;
        }
        let services = Standalone::collect(listeners.services);
        for service in &services {
            binds.service(service)?;
        }
        if quic.is_empty() && tcp.is_empty() && http.is_empty() && services.is_empty() {
            return Err(BoxError::from_static_str("program declares no listeners"));
        }
        Ok(Plan {
            readiness: host.declarations.readiness().clone(),
            startup: program.take_startup(),
            quic,
            tcp,
            http,
            services,
        })
    })
    .await?
}

fn decorate_html(reference: &str, site: bool) -> String {
    let logo = include_str!("../../../../assets/rama_logo.svg");
    let logo = logo.split_once('\n').map_or(logo, |(_, svg)| svg);
    let usage = include_str!("usage.html");
    let page = reference.replacen("<!--logo-->", logo, 1);
    if site {
        page.replacen("<!--usage-->", &usage.replace("#examples", "examples/"), 1)
            .replacen(
                "<!--favicon-->",
                r#"<link rel="icon" href="/static/old_logo.svg">"#,
                1,
            )
    } else {
        page.replacen("<!--usage-->", usage, 1)
    }
}

pub async fn run(cmd: Command) -> Result<(), BoxError> {
    let scope = Scope::new();
    let result = match cmd.action {
        Action::Docs {
            topic,
            rustdoc,
            html,
            site,
            man,
            json,
            snippets,
        } => {
            let mut lib = rama::roto::library()?;
            if let Some(root) = rustdoc {
                lib.resolve_rustdoc(&root)?;
            }
            if let Some(root) = site {
                let write_page = |path: PathBuf, topic: Option<&str>| -> Result<(), BoxError> {
                    let html = lib
                        .reference()
                        .render_site_page(topic, examples::EXAMPLES)?;
                    std::fs::create_dir_all(&path)?;
                    std::fs::write(path.join("index.html"), decorate_html(&html, true))?;
                    Ok(())
                };
                write_page(root.clone(), None)?;
                let catalog = root.join("examples");
                write_page(catalog.clone(), Some("examples"))?;
                for example in examples::EXAMPLES {
                    write_page(
                        catalog.join(example.name),
                        Some(&format!("examples.{}", example.name)),
                    )?;
                }
                return Ok(());
            }
            let reference = if json || snippets {
                catalog::render(lib.reference(), snippets)?
            } else {
                lib.reference()
                    .render_with_examples(topic.as_deref(), html, examples::EXAMPLES)?
            };
            let reference = if html {
                decorate_html(&reference, false)
            } else if man {
                manual::render(topic.as_deref(), &reference)
            } else {
                reference
            };
            std::io::stdout().lock().write_all(reference.as_bytes())?;
            Ok(())
        }
        Action::Lsp => {
            let lib = rama::roto::library()?;
            lsp::run(
                lib.reference(),
                std::io::stdin().lock(),
                std::io::stdout().lock(),
            )
        }
        Action::Check { file } => compile(file, None).await.and_then(|p| {
            writeln!(
                std::io::stdout().lock(),
                "OK  {} TCP listeners, {} HTTP listeners, {} built-in services, {} QUIC relays",
                p.tcp.len(),
                p.http.len(),
                p.services.len(),
                p.quic.len()
            )?;
            Ok(())
        }),
    };
    scope.cancel(rama::graceful::Cause::Owner);
    scope.join().await?;
    result
}

pub(super) async fn start(
    file: PathBuf,
    scope: WeakScope,
    etx: tokio::sync::mpsc::Sender<BoxError>,
    endpoints: Http3Endpoints,
) -> Result<(), BoxError> {
    // Leave the transport completely untouched when no listener limits are installed.
    macro_rules! serve {
        ($listener:expr, $traffic:expr, $service:expr) => {{
            let service = $service;
            let hold = scope.try_hold()?;
            if $traffic.is_empty() {
                super::startup::defer_spawn(hold, $listener.serve(service))?;
            } else {
                super::startup::defer_spawn(hold, $listener.serve($traffic.into_layer(service)))?;
            }
        }};
    }

    let plan = compile(file, Some(scope.clone())).await?;
    plan.startup.prepare().await?;
    super::startup::require_ready(plan.readiness)?;
    let mut listeners = Vec::with_capacity(plan.http.len());
    for http in plan.http {
        let listener = super::startup::bind(http.address, scope.clone()).await?;
        listeners.push((listener, http));
    }

    let mut pools = rama::serve::service::roto::Pools::default();
    for (addr, config, pool) in plan.tcp {
        let fallback = pools.resolve(pool, &scope).await?;
        let listener = crate::cmd::serve::startup::bind(addr, scope.clone()).await?;
        tracing::info!(address = %listener.local_addr()?, "prepared TCP listener");
        if config.sni.is_empty() {
            serve!(listener, config.traffic, fallback);
        } else {
            let mut routes = rama::serve::service::sni::SniBalancer::new(fallback);
            for (name, target) in config.sni {
                routes.insert(name, pools.resolve(target, &scope).await?);
            }
            serve!(listener, config.traffic, routes.into_service());
        }
    }
    for (public, private, relay) in plan.quic {
        use super::startup;
        let ingress = startup::bind_relay(public).await?;
        let egress = startup::bind_relay(private).await?;
        let run = relay.prepare(ingress, egress, scope.clone()).await?;
        #[cfg(windows)]
        let run = startup::guard_relay(run);
        let hold = scope.try_hold()?;
        let errors = etx.clone();
        startup::defer(move || {
            hold.into_spawn_cancellable_task(async move {
                if let Err(error) = run.await {
                    let _sent = errors.send(error).await;
                }
            });
        })?;
    }
    for command in plan.services {
        Box::pin(super::start_service(
            command,
            scope.clone(),
            etx.clone(),
            endpoints.clone(),
        ))
        .await?;
    }
    for (listener, http) in listeners {
        let HttpPlan {
            service: svc,
            identity: tls,
            capture_client_hello: capture,
            capture_http2,
            traffic,
            ..
        } = http;
        tracing::info!(address = %listener.local_addr()?, "listening for HTTP requests");
        let mut server = HttpServer::auto(scope.clone());
        server.h2_mut().set_observe_early_frames(capture_http2);
        let server = server.service(svc);
        if let Some(Identity::Managed(managed)) = tls {
            #[cfg(any(unix, windows))]
            super::startup::track_identity(&managed.identity)?;

            if !managed.restore().await? && super::startup::is_successor() {
                return Err(BoxError::from_static_str(
                    "handoff requires a cached valid ACME certificate",
                ));
            }
            let worker = scope.clone();
            let server =
                rama::serve::service::acme::ManagedTls::new(managed.identity.clone(), server)
                    .with_store_client_hello(capture);
            super::startup::defer_spawn(scope.try_hold()?, async move {
                rama::serve::service::acme::maintain(managed, worker).await;
            })?;
            serve!(listener, traffic, Arc::new(server));
        } else if let Some(Identity::Watched(path)) = tls {
            let watch = scope.clone();
            let server = tokio::task::spawn_blocking(move || {
                watch_pem_bundle(
                    &path,
                    watch,
                    move |tls| {
                        TlsAcceptorLayer::new(tls.with_alpn_http_auto())
                            .with_store_client_hello(capture)
                            .into_layer(server.clone())
                    },
                    observe_pem_bundle(),
                )
            })
            .await??;
            serve!(listener, traffic, server);
        } else if let Some(Identity::Static(tls)) = tls {
            let server = TlsAcceptorLayer::new(tls)
                .with_store_client_hello(capture)
                .into_layer(server);
            serve!(listener, traffic, server);
        } else {
            serve!(listener, traffic, server);
        }
    }
    Ok(())
}
