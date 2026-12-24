//! Typed TCP listener and backend declarations.

use crate::proxy::{Readiness, TcpBalancer};
use rama_core::{
    error::{BoxError, BoxErrorExt as _},
    graceful::WeakScope,
};
use rama_net::{address::Domain, rate::Traffic};
use rama_net::{
    address::SocketAddress,
    proxy::backend::{BalancePolicy, ProbePolicy},
    rate::Bandwidth,
    stream::layer::OutgoingThrottleLayer,
};
use rama_roto::{Declaration, Type};
use rama_roto::{Library, Object};
use std::{num::NonZeroUsize, pin::Pin, sync::Arc, time::Duration};

type Probe = Arc<dyn Fn(SocketAddress) -> Pin<Box<dyn Future<Output = bool> + Send>> + Send + Sync>;

rama_roto::types! {
    fn register_types {
        /// A shared backend pool for TCP streams.
        type TcpPool = Pool;

        /// A TCP listener address.
        type TcpListener = Listener;
    }
}

#[derive(Clone)]
pub struct Pool {
    targets: Vec<String>,
    upload: Option<Bandwidth>,
    download: Option<Bandwidth>,
    check: Option<Probe>,
    affinity_key: Option<[u8; 16]>,
    policy: BalancePolicy,
    enabled: bool,
    customized: bool,
    probe: Option<Duration>,
    health: ProbePolicy,
    minimum: usize,
    readiness: Readiness,
    #[cfg(feature = "haproxy")]
    proxy_protocol: bool,
}

impl AsMut<Self> for Pool {
    fn as_mut(&mut self) -> &mut Self {
        self
    }
}

impl Pool {
    /// Enable periodic checks with the default interval unless already configured.
    pub fn enable_checks(&mut self) {
        self.enabled = true;
        self.probe.get_or_insert(Duration::from_secs(5));
    }

    /// Keep a configured interval when changing from TCP to an application probe.
    pub fn interval(&self) -> Option<Duration> {
        self.probe
    }

    /// Let a host attach an application-specific readiness check.
    pub fn set_probe<F, Fut>(&mut self, interval: Duration, check: F)
    where
        F: Fn(SocketAddress) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = bool> + Send + 'static,
    {
        self.enabled = true;
        self.probe = Some(interval);
        self.check = Some(Arc::new(move |address| Box::pin(check(address))));
    }

    pub fn sends_proxy_protocol(&self) -> bool {
        #[cfg(feature = "haproxy")]
        {
            self.proxy_protocol
        }

        #[cfg(not(feature = "haproxy"))]
        {
            false
        }
    }

    pub fn validate(&self) -> Result<(), BoxError> {
        if let (Some(a), Some(b)) = (
            self.upload.as_ref().and_then(|b| b.quantum),
            self.download.as_ref().and_then(|b| b.quantum),
        ) && a != b
        {
            return Err(BoxError::from_static_str(
                "backend reads and writes share one quantum",
            ));
        }
        let mut unique = std::collections::BTreeSet::new();
        if self.customized && !self.enabled {
            return Err(BoxError::from_static_str(
                "health options require health_check",
            ));
        }
        if self.targets.is_empty() || self.probe == Some(Duration::ZERO) {
            return Err(BoxError::from_static_str(
                "tcp.pool requires backends and a positive health_check_interval",
            ));
        }
        if self.probe.is_some() && self.minimum > self.targets.len() {
            return Err(BoxError::from_static_str(
                "minimum_healthy exceeds backend count",
            ));
        }
        if self.affinity_key.is_some() && !self.policy.requires_client_ip() {
            return Err(BoxError::from_static_str(
                "affinity_key_from_env requires net.client_ip_hash()",
            ));
        }
        for target in &self.targets {
            let addr = target.parse::<SocketAddress>()?;
            if !addr.is_concrete_endpoint() || !unique.insert(addr) {
                return Err(format!("invalid or duplicate backend {addr}").into());
            }
        }
        Ok(())
    }

    pub async fn build(&self, scope: WeakScope) -> Result<TcpBalancer, BoxError> {
        self.validate()?;
        let addresses = self
            .targets
            .iter()
            .map(|s| s.parse())
            .collect::<Result<Vec<_>, _>>()?;
        let balancer = match self.check.clone() {
            Some(check) => {
                TcpBalancer::fixed_with_policy(
                    addresses,
                    self.probe,
                    self.health,
                    scope,
                    move |addr| check(addr),
                )
                .await?
            }
            None => TcpBalancer::fixed_tcp(addresses, self.probe, self.health, scope).await?,
        }
        .with_balance_policy(self.policy.clone());
        let balancer = if self.upload.is_some() || self.download.is_some() {
            let quantum = self
                .upload
                .as_ref()
                .and_then(|b| b.quantum)
                .or_else(|| self.download.as_ref().and_then(|b| b.quantum));
            let layer = OutgoingThrottleLayer::new(
                self.download.as_ref().map(|b| b.mode.clone()),
                self.upload.as_ref().map(|b| b.mode.clone()),
            )
            .maybe_with_quantum(quantum);
            balancer.with_throttle(layer)
        } else {
            balancer
        };
        let balancer = match self.affinity_key {
            Some(key) => balancer.with_affinity_key(key),
            None => balancer,
        };

        #[cfg(feature = "haproxy")]
        let balancer = balancer.with_proxy_protocol_v2(self.proxy_protocol);
        if self.probe.is_some() {
            self.readiness.require(&balancer, self.minimum);
        }
        Ok(balancer)
    }
}

#[derive(Clone)]
pub struct Listener {
    pub traffic: Traffic,
    pub address: String,
    pub sni: Vec<(Domain, Object<Pool>)>,
    declaration: Declaration,
}

pub fn register(
    lib: &mut Library,
    listen: impl Fn(Listener, Object<Pool>) + Send + Sync + 'static,
) -> Result<(), BoxError> {
    register_with_readiness(lib, Readiness::default(), listen)
}

/// Collect startup conditions for each resolved pool with active checks.
pub fn register_with_readiness(
    lib: &mut Library,
    readiness: Readiness,
    listen: impl Fn(Listener, Object<Pool>) + Send + Sync + 'static,
) -> Result<(), BoxError> {
    rama_net::roto::register_listener_limits::<Listener>(lib)?;
    rama_net::roto::register_balance(lib)?;
    register_types(lib)?;
    let listeners = lib.diagnostics();

    rama_roto::module!(
        lib,
        tcp,
        "Balance TCP connections across healthy backends.",
        {
            /// Declare a TCP listener.
            #[rust = "rama::tcp::server::TcpListener::bind_address"]
            fn listen(address: String) {
                let declaration =
                    listeners.declaration(format!("TCP listener {address} requires serve"));
                Object::new(Listener {
                    traffic: Default::default(),
                    address,
                    declaration,
                    sni: Vec::new(),
                })
            }

            /// Round robin across IP and port pairs. All targets receive traffic by default.
            /// No background probes or failed-dial retries run until checks are enabled.
            #[rust = "rama::tcp::proxy::TcpBalancer::fixed"]
            fn pool(backends: Vec<String>) {
                Object::new(Pool {
                    targets: backends,
                    upload: None,
                    download: None,
                    check: None,
                    affinity_key: None,
                    policy: BalancePolicy::default(),
                    enabled: false,
                    customized: false,
                    probe: None,
                    health: ProbePolicy::default(),
                    minimum: 1,
                    readiness: readiness.clone(),
                    #[cfg(feature = "haproxy")]
                    proxy_protocol: false,
                })
            }
        }
    )?;
    let errors = lib.diagnostics();

    rama_roto::methods!(lib, Pool, {
        /// Keep client-IP placement stable across instances with a shared key of 32 hex
        /// digits.
        #[rust = "rama::tcp::proxy::TcpBalancer::with_affinity_key"]
        fn affinity_key_from_env(mut p, name: String) {
            let key = std::env::var(&name).ok().and_then(|v| rama_utils::hex::decode::<[u8; 16]>(v).ok());
            if key.is_none() {
                errors.error_at("affinity_key_from_env", format!("expected 32 hex digits in affinity key variable {name}"));
            }
            p.make_mut().affinity_key = key;
            p
        }

        /// Pace writes to backends, including upstream HTTP and TLS framing. Set before http().
        /// Each backend connection has its own budget unless shared(). Both directions share one quantum.
        #[rust = "rama::tcp::proxy::TcpBalancer::with_throttle"]
        fn upload(mut p, budget: Object<Bandwidth>) {
            p.make_mut().upload = Some(budget.into_inner());
            p
        }

        /// Pace reads from backends, excluding readiness probes. Set before http().
        /// Each backend connection has its own budget unless shared(). Both directions share one quantum.
        #[rust = "rama::tcp::proxy::TcpBalancer::with_throttle"]
        fn download(mut p, budget: Object<Bandwidth>) {
            p.make_mut().download = Some(budget.into_inner());
            p
        }

        /// Override round robin.
        #[rust = "rama::tcp::proxy::TcpBalancer::with_balance_policy"]
        fn balance_policy(mut p, policy: Object<BalancePolicy>) {
            p.make_mut().policy = policy.into_inner();
            p
        }

        #[cfg(feature = "haproxy")]
        /// Send original socket addresses to a trusted backend.
        #[rust = "rama::tcp::proxy::TcpBalancer::with_proxy_protocol_v2"]
        fn proxy_protocol_v2(mut p) {
            p.make_mut().proxy_protocol = true;
            p
        }

        /// Probe each target with a TCP connection on startup and every five seconds by default.
        /// A failed dial withdraws that target and allows one retry before forwarding.
        #[rust = "rama::net::proxy::backend::BackendPool::probe"]
        fn health_check(mut p) {
            p.make_mut().check = None;
            p.make_mut().enable_checks();
            p
        }
    })?;

    register_health_options::<Pool>(lib)?;

    let invalid = lib.diagnostics();
    rama_roto::methods!(lib, Listener, {
        /// Route encrypted TLS by the server name (SNI) in the ClientHello.
        /// The pool passed to `serve` handles absent or unmatched names.
        /// This listener rejects non-TLS traffic and never terminates TLS.
        fn route_by_tls_server_name(mut l, server_name: String, pool: Object<Pool>) {
            match server_name.parse::<Domain>() {
                Ok(name) if l.sni.iter().any(|(domain, _)| *domain == name) => invalid.error_at("route_by_tls_server_name", "duplicate SNI route"),
                Ok(name) => l.make_mut().sni.push((name, pool)),
                Err(error) => invalid.error_at("route_by_tls_server_name", error.to_string()),
            }
            l
        }

        /// Forward streams to the pool.
        #[rust = "rama::tcp::server::TcpListener::serve"]
        fn serve(l, pool: Object<Pool>) {
            l.declaration.complete();
            listen(l.into_inner(), pool)
        }
    })
}

/// Reuse the same policy and bindings for TCP and application-specific checks.
pub fn register_health_options<T: Type + AsMut<Pool> + Clone>(
    lib: &mut Library,
) -> Result<(), BoxError> {
    let interval_error = lib.diagnostics();
    let timeout_error = interval_error.clone();
    let success_error = interval_error.clone();
    let failure_error = interval_error.clone();
    let minimum_error = interval_error.clone();

    rama_roto::methods!(lib, T, {
        /// Wait between probe rounds. Defaults to five seconds.
        fn health_check_interval(mut p, interval: Duration) {
            let pool = p.make_mut().as_mut();
            pool.customized = true;
            if interval.is_zero() {
                interval_error.error_at("health_check_interval", "health_check_interval requires a positive interval");
            }
            pool.probe = Some(interval);
            p
        }

        /// Bound each individual probe. Defaults to three seconds.
        fn health_check_timeout(mut p, timeout: Duration) {
            let pool = p.make_mut().as_mut();
            pool.customized = true;
            if timeout.is_zero() {
                timeout_error.error_at("health_check_timeout", "health_check_timeout requires a positive duration");
            }
            pool.health.timeout = timeout;
            p
        }

        /// Require consecutive successful checks before admission. Defaults to one.
        /// Startup probes run consecutively until the first failure or admission.
        /// Subsequent rounds use the configured interval.
        fn healthy_after(mut p, successes: u64) {
            let pool = p.make_mut().as_mut();
            pool.customized = true;
            if let Some(n) = usize::try_from(successes).ok().and_then(NonZeroUsize::new).filter(|n| n.get() <= 64) {
                pool.health.successes = n;
            } else {
                success_error.error_at("healthy_after", "healthy_after requires 1 to 64 successes");
            }
            p
        }

        /// Withdraw after consecutive failed probes. Defaults to one. Dial failures withdraw immediately.
        fn unhealthy_after(mut p, failures: u64) {
            let pool = p.make_mut().as_mut();
            pool.customized = true;
            if let Some(n) = failure_error.count("unhealthy_after", failures).and_then(|n| NonZeroUsize::new(n.get() as usize)) {
                pool.health.failures = n;
            }
            p
        }

        /// Minimum ready backends at process replacement. Checked pools require one by default.
        /// Set zero for an optional pool. Cold startup can recover while serving other routes.
        fn minimum_healthy(mut p, count: u64) {
            let pool = p.make_mut().as_mut();
            pool.customized = true;
            if let Ok(n) = u32::try_from(count) {
                pool.minimum = n as usize;
            } else {
                minimum_error.error_at("minimum_healthy", "minimum_healthy exceeds u32");
            }
            p
        }
    })
}

impl AsMut<Traffic> for Listener {
    fn as_mut(&mut self) -> &mut Traffic {
        &mut self.traffic
    }
}
