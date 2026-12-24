//! Embed Roto in your application.
//!
//! Choose which Rust services, layers and helper functions a trusted script
//! can use. Roto scripts run native code in your process and are not sandboxed.
//!
//! - **Extend Rama.** Start with [`library()`] for the bindings enabled by your
//!   Cargo features. Add your own namespace with [`module!`] before compilation.
//! - **Define your own API.** Start with [`Library::default()`](Library) and
//!   register just the functions and types you want to expose.
//!
//! The [Rust example](https://github.com/plabayo/rama/blob/main/examples/src/roto_custom.rs)
//! registers a health service, a response header layer and a greeting helper.
//! Its [Roto script](https://github.com/plabayo/rama/blob/main/examples/src/roto_custom.roto)
//! applies the same layer to a Rust service and a scripted endpoint.
//!
//! Before compiling, use [`Library::reference`] to document your own API.
//! Compilation and script execution are synchronous. Run them off async workers.
//!
//! # Collect listener declarations
//!
//! [`LibraryBuilder::build`] returns a [`RegisteredLibrary`]. Compile the
//! script with its `library` field. Keep `declarations` until [`Program::run`]
//! finishes, then call [`Declarations::take_listeners`]. The host decides
//! when to bind sockets and start serving.
//!
//! [`LibraryBuilder::with_base_dir`] sets the directory used for relative
//! file arguments. For example, with `/etc/rama` as the base, `http.file("public/index.html")`
//! reads `/etc/rama/public/index.html`. The `rama serve` CLI uses the directory
//! containing the resolved script.
//!
//! File-backed IP and domain sets are snapshots by default. To follow changes,
//! supply a scope with [`LibraryBuilder::with_scope`] and call `.watch()` in
//! the script. Compile and run it inside Tokio's `spawn_blocking` so the
//! watcher can start its background task.

#[doc(inline)]
pub use ::rama_roto::*;

use crate::{error::BoxError, graceful::WeakScope};
use parking_lot::Mutex;
use rama_utils::macros::generate_set_and_with;
use std::{
    path::{Path, PathBuf},
    sync::Arc,
};

#[cfg(any(feature = "tcp", feature = "http"))]
use std::sync::Weak;

#[cfg(feature = "http")]
use crate::http::roto::{HttpService, Listener as HttpListener};

#[cfg(feature = "tcp")]
use crate::tcp::{
    proxy::Readiness,
    roto::{Listener as TcpListener, Pool},
};

#[cfg(feature = "serve")]
use crate::serve::service::roto::Services;

#[cfg(all(feature = "serve", feature = "quic"))]
use crate::{net::address::SocketAddress, serve::service::quic_ingress::QuicIngress};

/// Native declarations produced during script execution. No sockets are bound.
#[derive(Default)]
#[non_exhaustive]
pub struct Listeners {
    #[cfg(feature = "serve")]
    pub services: Services,

    #[cfg(feature = "tcp")]
    pub tcp: Vec<(TcpListener, Object<Pool>)>,

    /// Resolve each [`HttpService`] with the script's [`Program`]. Use
    /// [`HttpService::native`] and [`HttpLayer::native`](crate::http::roto::HttpLayer::native)
    /// to expose your own services and layers.
    #[cfg(feature = "http")]
    pub http: Vec<(HttpListener, Object<HttpService>)>,

    #[cfg(all(feature = "serve", feature = "quic"))]
    pub quic: Vec<(SocketAddress, SocketAddress, QuicIngress)>,
}

/// Listener declarations and startup conditions collected by a script.
/// Keep this handle while [`Library::compile`] consumes the library.
#[derive(Default)]
#[non_exhaustive]
pub struct Declarations {
    listeners: Arc<Mutex<Listeners>>,

    #[cfg(feature = "tcp")]
    readiness: Readiness,
}

impl Declarations {
    #[cfg(any(feature = "tcp", feature = "http"))]
    fn sink(&self, library: &Library) -> ListenerSink {
        ListenerSink {
            listeners: Arc::downgrade(&self.listeners),
            diagnostics: library.diagnostics(),
        }
    }

    /// Startup conditions shared by the declared backend pools.
    #[cfg(feature = "tcp")]
    pub fn readiness(&self) -> &Readiness {
        &self.readiness
    }

    /// Drain declarations after [Program::run]. Resolve HTTP services against
    /// that same program before taking its deferred startup work.
    pub fn take_listeners(&self) -> Listeners {
        std::mem::take(&mut *self.listeners.lock())
    }
}

// Only the host owns the collected listeners. A script must not silently
// queue services after the host drops its declarations, including in `library()`.
#[cfg(any(feature = "tcp", feature = "http"))]
#[derive(Clone)]
pub(crate) struct ListenerSink {
    listeners: Weak<Mutex<Listeners>>,
    diagnostics: Diagnostics,
}

#[cfg(any(feature = "tcp", feature = "http"))]
impl ListenerSink {
    pub(crate) fn push(&self, add: impl FnOnce(&mut Listeners)) {
        if let Some(listeners) = self.listeners.upgrade() {
            add(&mut listeners.lock());
        } else {
            self.diagnostics.error(
                "listener declarations require LibraryBuilder::build() and a live declarations handle",
            );
        }
    }
}

/// Build the enabled Rama bindings for scripts that return values or services.
///
/// Extend the library with [`module!`]. Use [`LibraryBuilder`] for scripts
/// that declare listeners. Running such a script without a [`Declarations`]
/// handle returns an error.
///
/// Relative paths use the process working directory. File-backed domain and
/// IP sets keep their initial snapshot. Background tasks started by services
/// use a detached scope unless you supply one with [`LibraryBuilder::with_scope`].
pub fn library() -> Result<Library, BoxError> {
    Ok(LibraryBuilder::default().build()?.library)
}

/// A script library and the declarations its host can collect after execution.
#[non_exhaustive]
pub struct RegisteredLibrary {
    /// Extend the API with [`module!`] or compile a trusted script.
    pub library: Library,

    /// Read the listeners after [`Program::run`].
    pub declarations: Declarations,
}

/// Configure the environment for Rama's built-in bindings.
#[derive(Default)]
pub struct LibraryBuilder {
    base_dir: PathBuf,
    scope: Option<WeakScope>,
}

impl LibraryBuilder {
    generate_set_and_with! {
        /// Resolve relative file arguments, such as a TLS certificate or an IP
        /// list, against this directory. By default the working directory at
        /// file access time is used. Pass an absolute path for a fixed base.
        /// This does not change where [`Library::compile`] finds the script.
        pub fn base_dir(mut self, path: impl Into<PathBuf>) -> Self {
            self.base_dir = path.into();
            self
        }
    }

    generate_set_and_with! {
        /// Tie background work to the host scope. File-backed domain and IP
        /// sets subscribe to changes only when the script calls `.watch()`.
        /// Starting a watcher requires a Tokio runtime. Compile and run
        /// the script in `tokio::task::spawn_blocking`.
        /// Without a scope, they keep their initial snapshot and service
        /// tasks such as backend probes use a detached scope.
        pub fn scope(mut self, scope: Option<WeakScope>) -> Self {
            self.scope = scope;
            self
        }
    }

    /// Register the enabled protocols. No script is run or socket bound.
    pub fn build(self) -> Result<RegisteredLibrary, BoxError> {
        let mut library = Library::default();
        let declarations = register(&mut library, &self.base_dir, self.scope.as_ref())?;

        Ok(RegisteredLibrary {
            library,
            declarations,
        })
    }
}

fn register(
    lib: &mut Library,
    base: &Path,
    scope: Option<&WeakScope>,
) -> Result<Declarations, BoxError> {
    let declarations = Declarations::default();
    lib.register_time()?;
    lib.register_octets()?;

    #[cfg(not(feature = "net"))]
    let _ = (base, scope);

    #[cfg(feature = "net")]
    if let Some(scope) = scope {
        crate::net::roto::register(lib, base.to_owned(), scope.clone())?;
    } else {
        crate::net::roto::register_snapshot(lib, base.to_owned())?;
    }

    #[cfg(feature = "tcp")]
    {
        let listeners = declarations.sink(lib);
        crate::tcp::roto::register_with_readiness(
            lib,
            declarations.readiness.clone(),
            move |listener, pool| {
                listeners.push(|out| out.tcp.push((listener, pool)));
            },
        )?;
    }

    #[cfg(feature = "http")]
    {
        let listeners = declarations.sink(lib);
        crate::http::roto::register(lib, base.to_owned(), move |listener, service| {
            listeners.push(|out| out.http.push((listener, service)));
        })?;
    }

    #[cfg(all(feature = "http", feature = "acme"))]
    crate::tls::acme::roto::register(lib, base.to_owned())?;

    #[cfg(all(feature = "http", feature = "fastcgi"))]
    crate::gateway::fastcgi::roto::register(lib)?;

    #[cfg(all(feature = "serve", feature = "quic"))]
    {
        let listeners = declarations.sink(lib);
        crate::serve::service::quic_ingress::roto::register(lib, move |public, private, relay| {
            listeners.push(|out| out.quic.push((public, private, relay)));
        })?;
    }

    #[cfg(feature = "serve")]
    {
        let scope = scope.cloned().unwrap_or_else(WeakScope::detached);
        #[cfg(all(feature = "acme", feature = "boring"))]
        {
            let dns_scope = scope.clone();
            crate::tls::acme::roto::register_dns_providers(lib, move || {
                crate::http::client::EasyHttpWebClient::connector_builder(dns_scope.clone())
                    .with_default_transport_connector()
                    .with_default_dns_connector()
                    .without_proxy_support()
                    .with_tls_support_using_boringssl(
                        crate::tls::client::TlsClientConfig::default_http(),
                    )
                    .with_default_http_connector()
                    .with_default_connection_pool()
                    .build_client()
            })?;
        }
        crate::serve::service::roto::register_upstreams(lib, base, scope.clone())?;
        crate::serve::service::roto::register(lib, scope)?;
        let listeners = declarations.sink(lib);
        crate::serve::service::roto::register_standalone(lib, base.to_owned(), listeners)?;
    }

    Ok(declarations)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(feature = "net")]
    use std::time::Duration;

    #[cfg(feature = "net")]
    use tokio::time::{sleep, timeout};

    #[cfg(feature = "net")]
    use crate::{
        graceful::{Cause, Scope},
        net::{address::Domain, roto::Domains},
    };

    #[cfg(feature = "net")]
    #[test]
    fn watching_outside_tokio_reports_a_script_error() -> Result<(), BoxError> {
        let directory = crate::utils::fs::tempdir()?;
        std::fs::write(directory.path().join("sites.txt"), "example.org\n")?;
        let scope = Scope::new();
        let host = LibraryBuilder::default()
            .with_base_dir(directory.path())
            .with_scope(scope.clone_weak())
            .build()?;
        let source = r#"fn main() {
    let sites = net.domains_from_file("sites.txt").watch();
}"#;
        let mut program = host.library.compile_str("sites.roto", source)?;
        let error = program.run().unwrap_err().to_string();
        assert!(error.contains("sites.roto"), "{error}");
        assert!(error.contains("Tokio runtime"), "{error}");
        Ok(())
    }

    #[cfg(feature = "net")]
    #[tokio::test]
    async fn only_explicit_watches_in_a_live_scope_follow_file_changes() -> Result<(), BoxError> {
        let directory = crate::utils::fs::tempdir()?;
        let path = directory.path().join("sites.txt");
        std::fs::write(&path, "old.example\n")?;

        let source = r#"
fn snapshot() -> Domains {
    net.domains_from_file("sites.txt")
}

fn follow() -> Domains {
    snapshot().watch()
}
"#;
        let builder = || LibraryBuilder::default().with_base_dir(directory.path());
        let mut offline = builder()
            .build()?
            .library
            .compile_str("embedded.roto", source)?;
        let frozen = offline.call::<Object<Domains>>("follow")?;
        assert!(matches!(&*frozen, Domains::Static(..)));

        let scope = Scope::new();
        let host = builder().with_scope(scope.clone_weak()).build()?;
        let mut program = host.library.compile_str("embedded.roto", source)?;
        let snapshot = program.call::<Object<Domains>>("snapshot")?;
        let live = program.call::<Object<Domains>>("follow")?;
        assert!(matches!(&*snapshot, Domains::Static(..)));
        assert!(matches!(&*live, Domains::Live(_)));

        // The script name is just a diagnostic label. The configured directory
        // selects the policy file, including for the initial snapshot.
        let old = "old.example".parse::<Domain>()?;
        let new = "new.example".parse::<Domain>()?;
        assert!(live.contains(&old));

        std::fs::write(&path, "new.example\n")?;
        timeout(Duration::from_secs(8), async {
            while !live.contains(&new) {
                sleep(Duration::from_millis(10)).await;
            }
        })
        .await?;

        assert!(frozen.contains(&old));
        assert!(snapshot.contains(&old));
        assert!(!live.contains(&old));

        scope.cancel(Cause::Owner);
        timeout(Duration::from_secs(5), scope.join()).await??;
        Ok(())
    }

    #[cfg(any(feature = "tcp", feature = "http"))]
    #[test]
    fn declaring_a_listener_requires_a_host() -> Result<(), BoxError> {
        fn check(statement: &str) -> Result<(), BoxError> {
            let source = format!("fn main() {{ {statement} }}");
            let mut program = library()?.compile_str("listener.roto", source)?;
            let error = program.run().unwrap_err();
            assert!(
                error.to_string().contains("LibraryBuilder"),
                "{statement}: {error}"
            );
            Ok(())
        }

        #[cfg(feature = "http")]
        check(r#"http.listen("127.0.0.1:8080").serve(http.status(200));"#)?;

        #[cfg(feature = "tcp")]
        check(r#"tcp.listen("127.0.0.1:8080").serve(tcp.pool(["127.0.0.1:9090"]));"#)?;

        #[cfg(feature = "serve")]
        check("serve.echo().start();")?;

        Ok(())
    }

    #[cfg(feature = "http")]
    #[tokio::test]
    async fn application_bindings_and_listeners_share_a_program() -> Result<(), BoxError> {
        use crate::{
            Service,
            http::{Body, Request},
        };

        let base = crate::utils::fs::tempdir()?;
        let path = base.path().join("test.roto");
        std::fs::write(
            &path,
            r#"fn main() {
    let service = http.status(app.success());

    http.listen("127.0.0.1:8080").serve(service);
    http.listen("[::1]:8080").serve(service);
}"#,
        )?;
        let RegisteredLibrary {
            mut library,
            declarations,
        } = LibraryBuilder::default()
            .with_base_dir(base.path())
            .build()?;
        library.module("app", "Application", |m| {
            m.function("success()", "Success status", || 204u64)
        })?;
        let mut program = library.compile(&path)?;
        program.run()?;
        let listeners = declarations.take_listeners();
        assert_eq!(listeners.http.len(), 2);
        assert!(declarations.take_listeners().http.is_empty());

        for (_, service) in listeners.http {
            let endpoint = service.resolve(&mut program)?;
            let response = endpoint.serve(Request::new(Body::empty())).await?;
            assert_eq!(response.status().as_u16(), 204);
        }
        Ok(())
    }

    #[cfg(feature = "serve")]
    #[test]
    fn standalone_services_need_no_cli() -> Result<(), BoxError> {
        use crate::serve::service::roto::startup::{Discard, Echo};

        let base = crate::utils::fs::tempdir()?;
        let source = r#"fn main() {
    serve.echo()
        .bind("127.0.0.1:8082")
        .mode("tcp")
        .timeout(time.seconds(7))
        .start();

    serve.discard()
        .bind("127.0.0.1:8082")
        .mode("udp")
        .start();

    serve.fs().bind("127.0.0.1:8083").path("files").start();
}"#;
        let RegisteredLibrary {
            library,
            declarations,
        } = LibraryBuilder::default()
            .with_base_dir(base.path())
            .build()?;
        library.compile_str("services.roto", source)?.run()?;
        let services = declarations.take_listeners().services;
        let [echo] = services.echo.as_slice() else {
            panic!("expected one echo")
        };
        let [discard] = services.discard.as_slice() else {
            panic!("expected one discard")
        };
        let [files] = services.fs.as_slice() else {
            panic!("expected one file service")
        };
        assert_eq!(
            files.service().content_path(),
            Some(base.path().join("files").as_path())
        );
        let Echo::Tcp { limits, .. } = echo.service() else {
            panic!("expected TCP echo")
        };
        assert_eq!(limits.timeout(), Some(Duration::from_secs(7)));
        assert!(matches!(discard.service(), Discard::Udp { .. }));
        assert_eq!(echo.address(), discard.address());
        assert_eq!(echo.address().port(), 8082);

        let drained = declarations.take_listeners().services;
        assert!(drained.echo.is_empty() && drained.discard.is_empty() && drained.fs.is_empty());
        Ok(())
    }

    #[cfg(feature = "serve")]
    #[test]
    fn invalid_services_never_reach_the_host() -> Result<(), BoxError> {
        for statement in [
            r#"serve.echo().mode("tcp").ws().start();"#,
            r#"serve.echo().mode("udp").timeout(time.millis(5)).start();"#,
            r#"serve.discard().mode("udp").concurrent(2).start();"#,
            r#"serve.ip().transport().http_version("h2").start();"#,
            r#"serve.echo().http_version("h3").start();"#,
            #[cfg(all(feature = "inspect", feature = "pac"))]
            r#"serve.proxy().icap("icap://localhost/echo").icap_allow_206().start();"#,
        ] {
            let RegisteredLibrary {
                library,
                declarations,
            } = LibraryBuilder::default().build()?;
            let mut program =
                library.compile_str("invalid.roto", format!("fn main() {{ {statement} }}"))?;
            assert!(program.run().is_err(), "{statement}");
            let services = declarations.take_listeners().services;
            #[cfg(all(feature = "inspect", feature = "pac"))]
            assert!(services.proxy.is_empty(), "{statement}");
            assert!(
                services.echo.is_empty() && services.discard.is_empty() && services.ip.is_empty(),
                "{statement}"
            );
        }
        Ok(())
    }

    #[test]
    fn registry_matches_enabled_features() -> Result<(), BoxError> {
        let library = library()?;
        let api = library.reference();
        for (module, function, enabled) in [
            ("time", "seconds", true),
            ("octets", "mib", true),
            ("net", "rate", cfg!(feature = "net")),
            ("tcp", "pool", cfg!(feature = "tcp")),
            ("http", "listen", cfg!(feature = "http")),
            ("serve", "echo_endpoint", cfg!(feature = "serve")),
            (
                "fastcgi",
                "php_fpm",
                cfg!(all(feature = "fastcgi", feature = "http")),
            ),
            (
                "quic",
                "listen",
                cfg!(all(feature = "quic", feature = "serve")),
            ),
        ] {
            assert_eq!(
                api.has_function(module, function),
                enabled,
                "{module}.{function}"
            );
        }
        Ok(())
    }
}
