#[cfg(any(feature = "boring", feature = "rustls"))]
use crate::{net::address::Domain, tls::client::TlsClientConfig};

use crate::{
    error::BoxError,
    graceful::WeakScope,
    http::{Request, roto::HttpService, service::web::response::IntoResponse},
    roto::{Declaration, Library, Object},
    serve::service::{
        metrics::ProxyMetrics,
        reverse_proxy::{self, Upstream},
    },
    service::service_fn,
    tcp::{proxy::TcpBalancer, roto::Pool},
};
use std::{
    path::Path,
    sync::{Arc, OnceLock},
    time::Duration,
};

struct Config {
    pool: Object<Pool>,
    upstream: Upstream,
    probe: Option<String>,
    ready: OnceLock<Arc<TcpBalancer>>,
    counters: OnceLock<Arc<ProxyMetrics>>,
    attached: OnceLock<Declaration>,
    #[cfg(any(feature = "boring", feature = "rustls"))]
    name: Option<Domain>,
    #[cfg(any(feature = "boring", feature = "rustls"))]
    tls: TlsClientConfig,
}

impl AsMut<Pool> for Config {
    fn as_mut(&mut self) -> &mut Pool {
        self.pool.make_mut()
    }
}

impl Clone for Config {
    fn clone(&self) -> Self {
        Self {
            pool: self.pool.clone(),
            upstream: self.upstream.clone(),
            probe: self.probe.clone(),
            ready: OnceLock::new(),
            counters: OnceLock::new(),
            attached: OnceLock::new(),
            #[cfg(any(feature = "boring", feature = "rustls"))]
            name: self.name.clone(),
            #[cfg(any(feature = "boring", feature = "rustls"))]
            tls: self.tls.clone(),
        }
    }
}

crate::roto::types! {
    fn register_types {
        /// HTTP origin settings. Readiness probes use the same protocol and TLS identity.
        type HttpUpstream = Config;
    }
}

/// Add HTTP forwarding to a host with TCP and HTTP bindings.
pub fn register_upstreams(
    lib: &mut Library,
    base: &Path,
    scope: WeakScope,
) -> Result<(), BoxError> {
    register_types(lib)?;
    crate::tcp::roto::register_health_options::<Config>(lib)?;
    #[cfg(feature = "boring")]
    {
        let base = base.to_owned();
        crate::roto::methods!(lib, crate::http::roto::Listener, {
            /// Follow a renewed PEM chain and key published together by atomic rename.
            /// New connections use the last valid bundle. Paths are relative to the script.
            #[rust = "rama::tls::boring::server::pem::watch_pem_bundle"]
            fn watch_tls(mut l, bundle: String) {
                l.make_mut().watched_bundle = Some(base.join(bundle));
                l
            }
        })?;
    }
    let invalid = lib.diagnostics();
    crate::roto::methods!(lib, Pool, {
        /// Configure HTTP forwarding to this TCP pool. Plain HTTP/1.1 by default.
        #[rust = Upstream]
        fn http(p) {
            if p.sends_proxy_protocol() {
                invalid.error_at("http", "HTTP upstreams do not send PROXY protocol");
            }
            Object::new(Config {
                pool: p,
                upstream: Upstream::default(),
                probe: None,
                ready: OnceLock::new(),
                counters: OnceLock::new(),
                attached: OnceLock::new(),
                #[cfg(any(feature = "boring", feature = "rustls"))]
                name: None,
                #[cfg(any(feature = "boring", feature = "rustls"))]
                tls: Default::default(),
            })
        }
    })?;

    #[cfg(any(feature = "boring", feature = "rustls"))]
    {
        let base = base.to_owned();
        let invalid = lib.diagnostics();
        let bad_roots = invalid.clone();
        #[cfg(feature = "boring")]
        let missing_tls = invalid.clone();
        crate::roto::methods!(lib, Config, {
            /// Enable verified HTTPS. The DNS name selects the certificate and SNI.
            /// Connections always go to the configured socket addresses.
            #[rust = "rama::serve::service::reverse_proxy::Upstream::set_tls"]
            fn tls(mut p, server_name: String) {
                match server_name.parse() {
                    Ok(name) => p.make_mut().name = Some(name),
                    Err(err) => invalid.error_at("tls", format!("invalid upstream name: {err}")),
                }
                p
            }

            /// Replace the system trust store with a PEM bundle relative to this script.
            /// Call after tls() for private origins.
            #[rust = "rama::tls::client::TlsServerTrustAnchors::from_pem_file"]
            fn trust_roots(mut p, file: String) {
                use crate::tls::client::{TlsServerTrust, TlsServerTrustAnchors};
                if p.name.is_none() {
                    bad_roots.error_at("trust_roots", "trust_roots requires tls first");
                } else {
                    match TlsServerTrustAnchors::from_pem_file(base.join(file)) {
                        Ok(anchors) => { p.make_mut().tls.set_server_trust(TlsServerTrust::custom(anchors)); }
                        Err(err) => bad_roots.error_at("trust_roots", err.to_string()),
                    }
                }
                p
            }

            #[cfg(feature = "boring")]
            /// Capture upstream TLS metadata for Response.ja3s() and Response.ja4s().
            fn capture_server_hello(mut p) {
                if p.name.is_none() {
                    missing_tls.error_at("capture_server_hello", "capture_server_hello requires tls first");
                } else {
                    p.make_mut().tls.set_store_server_hello(true);
                }
                p
            }
        })?;
    }
    #[cfg(not(any(feature = "boring", feature = "rustls")))]
    let _ = base;

    let errors = lib.diagnostics();
    let metrics = errors.clone();
    let in_flight = errors.clone();
    let export = errors.clone();
    crate::roto::methods!(lib, Config, {
        /// Forward the incoming authority after request hooks run. An absolute
        /// request URI takes precedence over Host. Validate names before forwarding.
        fn preserve_host(mut p) {
            p.make_mut().upstream.preserve_host = true;
            p
        }

        /// Rebuild Forwarded, X-Forwarded-For and X-Forwarded-Proto from the resolved client.
        /// Apply trusted_proxies before the proxy if another proxy is in front.
        fn forward_client(mut p) {
            p.make_mut().upstream.forward_client = true;
            p
        }

        /// Use HTTP/2 with prior knowledge on cleartext or h2 ALPN over TLS.
        fn http2(mut p) {
            p.make_mut().upstream.http2 = true;
            p
        }

        /// Allow HTTP/1.1 WebSocket upgrades and relay both streams.
        /// Set idle_timeout to bound silent tunnels. The default has no idle deadline.
        fn websocket(mut p) {
            p.make_mut().upstream.websocket = true;
            p
        }

        /// Limit concurrent exchanges through the end of each response or tunnel.
        /// Return 503 immediately at capacity.
        fn max_in_flight(mut p, limit: u64) {
            if let Some(n) = in_flight.count("max_in_flight", limit) {
                p.make_mut().upstream.max_in_flight = Some(n.get() as usize);
            }
            p
        }

        /// Limit a new TCP dial. Defaults to three seconds.
        fn connect_timeout(mut p, duration: Duration) {
            p.make_mut().upstream.connect_timeout = duration;
            p
        }

        /// Bound the complete exchange through response headers,
        /// including the request upload. Defaults to 30 seconds. Allow more for large uploads.
        fn header_timeout(mut p, duration: Duration) {
            p.make_mut().upstream.header_timeout = duration;
            p
        }

        /// Close idle response bodies and WebSocket tunnels after this duration.
        fn idle_timeout(mut p, duration: Duration) {
            p.make_mut().upstream.idle_timeout = Some(duration);
            p
        }

        /// Admit only origins returning 2xx. Probe on startup and wait five seconds between rounds by default.
        #[rust = "rama::serve::service::reverse_proxy::Upstream::readiness"]
        fn health_check(mut p, path: String) {
            p.make_mut().pool.make_mut().enable_checks();
            p.make_mut().probe = Some(path);
            p
        }

        /// Return per-origin JSON counters. Keep this route private and use the same
        /// configured upstream as reverse_proxy().
        #[rust = "rama::tcp::proxy::TcpBalancer::metrics"]
        fn metrics(p) {
            p.attached.get_or_init(|| metrics.declaration("metrics requires reverse_proxy on the same configured HTTP upstream"));
            HttpService::native(service_fn(move |_: Request| {
                let response = p.ready.get().map_or_else(
                    || crate::http::StatusCode::SERVICE_UNAVAILABLE.into_response(),
                    |pool| reverse_proxy::metrics(pool),
                );
                std::future::ready(Ok(response))
            }))
        }

        /// Private Prometheus endpoint for this upstream and worker. Use the same configured
        /// value for reverse_proxy(). Includes dial and response-header histograms, HTTP status
        /// classes, rejections and each backend address, readiness, active leases and failures.
        /// Use a distinct scrape job per upstream. Worker counters are process-wide and
        /// repeated on each endpoint. Scrape them once per process.
        #[rust = "rama::serve::service::metrics::ProxyMetrics::prometheus"]
        fn prometheus(p) {
            p.attached.get_or_init(|| export.declaration("prometheus requires reverse_proxy on the same configured HTTP upstream"));
            let counters = p.counters.get_or_init(Default::default).clone();
            HttpService::native(service_fn(move |_: Request| {
                let response = p.ready.get().map_or_else(
                    || crate::http::StatusCode::SERVICE_UNAVAILABLE.into_response(),
                    |pool| counters.prometheus(pool),
                );
                std::future::ready(Ok(response))
            }))
        }

        /// Stream requests to the configured pool. Discard incoming forwarding headers.
        /// By default use the selected origin authority and refuse upgrades and CONNECT.
        #[rust = "rama::serve::service::reverse_proxy::Upstream::build"]
        fn reverse_proxy(p) {
            p.attached.get_or_init(Declaration::default).complete();
            let config = p.upstream.clone();
            #[cfg(any(feature = "boring", feature = "rustls"))]
            let config = {
                let mut config = config;
                if let Some(name) = p.name.clone() {
                    config.set_tls(name, p.tls.clone());
                }
                config
            };
            let mut pool = p.pool.clone();
            if let (Some(path), Some(interval)) = (&p.probe, pool.interval()) {
                match config.readiness(scope.clone(), path.clone()) {
                    Ok(check) => pool.make_mut().set_probe(interval, check),
                    Err(err) => errors.error_at("reverse_proxy", err.to_string()),
                }
            }
            if let Err(err) = config.validate().and_then(|_| pool.validate()) {
                errors.error_at("reverse_proxy", err.to_string());
            }
            let scope = scope.clone();
            HttpService::deferred(move || async move {
                let backends = if let Some(existing) = p.ready.get() {
                    existing.clone()
                } else {
                    let balancer = Arc::new(pool.build(scope.clone()).await?);
                    p.ready.get_or_init(|| balancer).clone()
                };
                let mut config = config;
                config.metrics = p.counters.get().cloned();
                config.build(backends, scope)
            })
        }
    })
}
