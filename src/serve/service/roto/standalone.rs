//! Native standalone service declarations for trusted startup scripts.

use super::settings::{Discard, Echo, Files, IpService};
use super::startup;
use crate::serve::service::fs::FsServiceBuilder;
#[cfg(all(feature = "acme", feature = "boring"))]
use crate::tls::acme::{
    proto::server::ChallengeType,
    roto::{Binding, Managed},
};
use crate::utils::collections::smallvec::SmallVec;
use crate::{
    error::{BoxError, BoxErrorExt as _},
    roto::{Declaration, Diagnostics, Library, ListenerSink, Object, Type},
    serve::service::roto::startup::{Fingerprint, HttpTest, Listener},
};
use std::{
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};

#[cfg(feature = "icap")]
use crate::{icap::proto::Preview, serve::service::icap::IcapEchoBuilder};

#[cfg(any(feature = "boring", feature = "rustls"))]
use crate::{
    net::{client::ConnectorTarget, socket::interface_index_by_name},
    serve::service::stunnel,
};

#[cfg(feature = "icap")]
use super::settings::Icap;

#[cfg(any(feature = "boring", feature = "rustls"))]
use super::settings::{StunnelEntry, StunnelExit};

#[cfg(all(feature = "inspect", feature = "pac"))]
use crate::{
    js::JsBackend,
    net::address::{ProxyPathTemplate, ProxyProtocolKind},
    serve::service::roto::startup::{IcapRequires204, MitmBindAddress, Proxy},
};

#[derive(Clone)]
struct Pending<T> {
    settings: T,
    invalid: bool,
    declaration: Declaration,
    assigned: SmallVec<&'static str, 4>,
}

impl<T> Pending<T> {
    fn assign(
        &mut self,
        errors: &Diagnostics,
        name: &'static str,
        set: impl FnOnce(&mut T) -> Result<(), BoxError>,
    ) {
        if self.assigned.contains(&name) {
            self.invalid = true;
            errors.error_at(name, format!("duplicate option {name}"));
        } else if let Err(error) = set(&mut self.settings) {
            self.invalid = true;
            errors.error_at(name, format!("invalid {name}: {error}"));
        } else {
            self.assigned.push(name);
        }
    }
}

#[cfg(feature = "icap")]
fn seconds(value: Duration) -> Result<u64, BoxError> {
    if value.subsec_nanos() != 0 {
        return Err(BoxError::from_static_str("expected whole seconds"));
    }
    Ok(value.as_secs())
}

fn mtu(value: u64) -> Result<u16, BoxError> {
    u16::try_from(value)
        .ok()
        .filter(|v| *v >= 1200)
        .ok_or_else(|| BoxError::from_static_str("expected MTU between 1200 and 65535"))
}

#[cfg(all(feature = "inspect", feature = "pac"))]
fn backend(value: &str) -> Result<JsBackend, BoxError> {
    match value {
        #[cfg(not(target_os = "ios"))]
        "native" => Ok(JsBackend::Native),
        #[cfg(all(not(target_os = "ios"), feature = "js-cranelift"))]
        "cranelift" => Ok(JsBackend::Cranelift),
        #[cfg(any(target_os = "ios", feature = "js-interpreter"))]
        "interpreter" => Ok(JsBackend::Interpreter),
        _ => Err(BoxError::from_static_str("unavailable PAC runtime")),
    }
}

// Include scalar defaults directly from the native settings. Compound
// values such as paths and credentials are deliberately excluded.
macro_rules! option_doc {
    ($help:literal, $default:ident.limits.timeout, $format:literal) => {
        format!(
            concat!($help, " Default: ", $format, "."),
            $default.limits.max_age()
        )
        .as_str()
    };

    ($help:literal, $value:expr) => {
        $help
    };
    ($help:literal, $value:expr, $format:literal) => {
        format!(concat!($help, " Default: ", $format, "."), $value).as_str()
    };
}

macro_rules! options {
    ($lib:ident, $ty:ident, $($name:ident ($($value:ident : $kind:ty)?) $help:literal $(, $format:literal)? => $($field:ident).+ = $setter:expr;)+) => {
        let defaults = $ty::default();
        $(
            let errors = $lib.diagnostics();
            $lib.function(
                concat!(stringify!($name), "(self", $(", ", stringify!($value),)? ")"),
                option_doc!($help, defaults.$($field).+ $(, $format)?),
                move |mut input: Object<Pending<$ty>>, $($value: $kind)?| {
                    input.make_mut().assign(&errors, stringify!($name), |settings| {
                        settings.$($field).+ = $setter;
                        Ok(())
                    });
                    input
                },
            )?;
        )+
    };
}

macro_rules! service {
    ($lib:ident, $start:ident, $ty:ident, $name:literal, $description:literal, $register:ident) => {{
        $lib.register::<Pending<$ty>>($description)?;
        let errors = $lib.diagnostics();
        $lib.module("serve", "Standalone services.", |m| {
            m.function(concat!($name, "()"), $description, move || {
                Object::new(Pending {
                    settings: $ty::default(),
                    invalid: false,
                    declaration: errors.declaration(concat!("serve.", $name, " requires start")),
                    assigned: Default::default(),
                })
            })
        })?;

        let (base, listeners) = $start.clone();
        let errors = $lib.diagnostics();
        $lib.methods::<Pending<$ty>>(|m| {
            $register(m)?;
            m.function(
                "start(self)",
                "Declare this service for startup.",
                move |input: Object<Pending<$ty>>| {
                    let pending = input.into_inner();
                    pending.declaration.complete();

                    // A failed setter leaves the old value in place. Never publish
                    // that fallback to a host, even if it is valid on its own.
                    if pending.invalid {
                        return;
                    }

                    let service = match pending.prepare(&base) {
                        Ok(service) => service,
                        Err(error) => {
                            errors.error_at($name, error.to_string());
                            return;
                        }
                    };
                    listeners.push(|out| out.services.$register.push(service));
                },
            )
        })?;
    }};
}

/// Typed startup declarations, grouped by the service the host will start.
/// Each list preserves declaration order within that service.
#[derive(Default)]
#[non_exhaustive]
pub struct Services {
    /// Shared DNS-01 or TLS-ALPN-01 identity for secure echo, fp, ip and http_test servers.
    #[cfg(all(feature = "acme", feature = "boring"))]
    pub managed: Option<Arc<Managed>>,
    pub echo: Vec<Listener<startup::Echo>>,
    pub discard: Vec<Listener<startup::Discard>>,
    pub fs: Vec<Listener<FsServiceBuilder<()>>>,
    pub ip: Vec<Listener<startup::ClientIp>>,
    pub fp: Vec<Fingerprint>,
    pub http_test: Vec<HttpTest>,
    #[cfg(feature = "icap")]
    pub icap: Vec<Listener<IcapEchoBuilder>>,
    #[cfg(any(feature = "boring", feature = "rustls"))]
    pub stunnel_entry: Vec<Listener<stunnel::StunnelEntryBuilder>>,
    #[cfg(any(feature = "boring", feature = "rustls"))]
    pub stunnel_exit: Vec<Listener<stunnel::StunnelExitBuilder>>,
    #[cfg(all(feature = "inspect", feature = "pac"))]
    pub proxy: Vec<Proxy>,
}

fn resolve(base: &Path, path: &mut Option<PathBuf>) {
    if let Some(path) = path
        && path.is_relative()
    {
        *path = base.join(&*path);
    }
}

impl Pending<Files> {
    fn prepare(mut self, base: &Path) -> Result<Listener<FsServiceBuilder<()>>, BoxError> {
        resolve(base, &mut self.settings.path);
        Ok(self.settings.finish())
    }
}

macro_rules! prepare {
    ($ty:ident => $service:ty $(, $first:ident $(, $path:ident)*)?) => {
        impl Pending<$ty> {
            fn prepare(self, _base: &Path) -> Result<Listener<$service>, BoxError> {
                let settings = self.settings;
                $(
                    let mut settings = settings;
                    resolve(_base, &mut settings.$first);
                    $(resolve(_base, &mut settings.$path);)*
                )?
                settings.finish()
            }
        }
    };
}

prepare!(Echo => startup::Echo);
prepare!(Discard => startup::Discard);
prepare!(IpService => startup::ClientIp);

impl Pending<HttpTest> {
    fn prepare(self, _: &Path) -> Result<HttpTest, BoxError> {
        self.settings.validate()?;
        Ok(self.settings)
    }
}

impl Pending<Fingerprint> {
    fn prepare(self, _: &Path) -> Result<Fingerprint, BoxError> {
        self.settings.validate()?;
        Ok(self.settings)
    }
}

#[cfg(any(feature = "boring", feature = "rustls"))]
prepare!(StunnelEntry => stunnel::StunnelEntryBuilder, cacert);

#[cfg(any(feature = "boring", feature = "rustls"))]
prepare!(StunnelExit => stunnel::StunnelExitBuilder, cert, key);

#[cfg(feature = "icap")]
prepare!(Icap => IcapEchoBuilder, cert, key);

#[cfg(all(feature = "inspect", feature = "pac"))]
impl Pending<Proxy> {
    fn prepare(mut self, base: &Path) -> Result<Proxy, BoxError> {
        let s = &mut self.settings;
        let assigned = &self.assigned;
        if s.icap.is_none() && assigned.iter().any(|k| k.starts_with("icap_")) {
            return Err(BoxError::from_static_str("ICAP options require icap"));
        }
        if s.mitm.is_none()
            && assigned
                .iter()
                .any(|k| k.starts_with("mitm_") || matches!(*k, "inspect_json" | "intercept"))
        {
            return Err(BoxError::from_static_str("inspection options require mitm"));
        }
        resolve(base, &mut s.mitm_ca_cert);
        s.validate().map_err(|error| {
            if error.is::<IcapRequires204>() {
                BoxError::from_static_str("icap_allow_206 requires icap_allow_204")
            } else {
                error
            }
        })?;
        Ok(self.settings)
    }
}

/// Register standalone services, resolving relative file arguments against the script directory.
pub(crate) fn register_standalone(
    lib: &mut Library,
    base: PathBuf,
    listeners: ListenerSink,
) -> Result<(), BoxError> {
    #[cfg(all(feature = "acme", feature = "boring"))]
    {
        let sink = listeners.clone();
        let errors = lib.diagnostics();
        lib.module("serve", "Standalone services.", |m| {
            m.function(
                "tls_managed(identity)",
                "Share a DNS-01 or TLS-ALPN-01 certificate across secure echo, fp, ip and http_test services. For TLS-ALPN-01, public TCP port 443 for every name must reach a secure listener in this process.",
                move |cert: Object<Binding>| match cert.managed() {
                    Ok(managed) if !matches!(
                        managed.identity.challenge_type(),
                        ChallengeType::Dns01 | ChallengeType::TlsAlpn01
                    ) => errors.error_at(
                        "tls_managed",
                        "standalone services require DNS-01 or TLS-ALPN-01",
                    ),
                    Ok(managed) => sink.push(|out| {
                        if out.services.managed.is_some() {
                            errors.error_at("tls_managed", "duplicate standalone identity");
                        } else {
                            out.services.managed = Some(managed);
                        }
                    }),
                    Err(err) => errors.error_at("tls_managed", err.to_string()),
                },
            )
        })?;
    }
    let start = (Arc::new(base), listeners);

    service!(
        lib,
        start,
        Discard,
        "discard",
        "Receive and discard bytes over TCP, TLS or UDP.",
        discard
    );
    service!(
        lib,
        start,
        Echo,
        "echo",
        "Echo bytes or inspect requests over HTTP and HTTPS.",
        echo
    );
    service!(lib, start, Files, "fs", "Serve files or a directory.", fs);
    service!(
        lib,
        start,
        IpService,
        "ip",
        "Report the client address.",
        ip
    );
    service!(
        lib,
        start,
        Fingerprint,
        "fp",
        "Collect protocol fingerprints.",
        fp
    );
    service!(
        lib,
        start,
        HttpTest,
        "http_test",
        "Run HTTP diagnostics.",
        http_test
    );
    #[cfg(feature = "icap")]
    service!(lib, start, Icap, "icap", "Echo ICAP requests.", icap);
    #[cfg(any(feature = "boring", feature = "rustls"))]
    service!(
        lib,
        start,
        StunnelEntry,
        "stunnel_entry",
        "Wrap outgoing TCP streams in TLS.",
        stunnel_entry
    );
    #[cfg(any(feature = "boring", feature = "rustls"))]
    service!(
        lib,
        start,
        StunnelExit,
        "stunnel_exit",
        "Terminate TLS and forward the stream.",
        stunnel_exit
    );
    #[cfg(all(feature = "inspect", feature = "pac"))]
    service!(lib, start, Proxy, "proxy", "Run a forward proxy.", proxy);
    Ok(())
}

impl Type for Pending<Discard> {
    const NAME: &'static str = "Discard";
}

impl Type for Pending<Echo> {
    const NAME: &'static str = "Echo";
}

impl Type for Pending<Files> {
    const NAME: &'static str = "Files";
}

impl Type for Pending<IpService> {
    const NAME: &'static str = "IpService";
}

impl Type for Pending<Fingerprint> {
    const NAME: &'static str = "Fingerprint";
}

impl Type for Pending<HttpTest> {
    const NAME: &'static str = "HttpTest";
}

#[cfg(feature = "icap")]
impl Type for Pending<Icap> {
    const NAME: &'static str = "Icap";
}

#[cfg(any(feature = "boring", feature = "rustls"))]
impl Type for Pending<StunnelEntry> {
    const NAME: &'static str = "StunnelEntry";
}

#[cfg(any(feature = "boring", feature = "rustls"))]
impl Type for Pending<StunnelExit> {
    const NAME: &'static str = "StunnelExit";
}

#[cfg(all(feature = "inspect", feature = "pac"))]
impl Type for Pending<Proxy> {
    const NAME: &'static str = "Proxy";
}

fn discard(lib: &mut Library) -> Result<(), BoxError> {
    options!(lib, Discard,
        bind(value: String) "The address to bind to.", "{}" => bind = value.parse()?;
        concurrent(value: u64) "The number of concurrent TCP/TLS connections to allow.", "{}" => limits.concurrent = value.try_into()?;
        mode(value: String) "Transport mode. Values: tcp, udp, tls. Default: tcp." => mode = value.parse()?;
        timeout(duration: Duration) "Start draining each TCP or TLS connection after this duration.", "{:?}" => limits.timeout = Some(duration);
        timeout_grace(duration: Duration) "How long a draining connection may finish work.", "{:?}" => limits.connection_grace = duration;
        rate(value: u64) "Rate limit the service in new connections per second (tcp/tls).", "{}" => limits.rate = value;
        throttle(value: u64) "Throttle the discarded ingress at the given byte rate (bytes per second, per TCP/TLS connection or aggregate UDP socket).", "{}" => limits.throttle = value;
    );
    Ok(())
}

fn echo(lib: &mut Library) -> Result<(), BoxError> {
    options!(lib, Echo,
        bind(value: String) "The address to bind to.", "{}" => bind = value.parse()?;
        concurrent(value: u64) "The number of concurrent connections to allow." => limits.concurrent = value.try_into()?;
        timeout(duration: Duration) "Start draining each connection after this duration, for example `time.seconds(30)`." => limits.timeout = Some(duration);
        timeout_grace(duration: Duration) "How long a draining connection may finish work.", "{:?}" => limits.connection_grace = duration;
        rate(value: u64) "Rate limit the service, in requests per second for http(s) mode or new connections per second for tcp/tls mode." => limits.rate = value;
        throttle(value: u64) "Throttle each connection at the given byte rate (bytes per second, both directions)." => limits.throttle = value;
        forward(value: String) "Enable support for one of the following \"forward\" headers or protocols." => forward = Some(value.parse()?);
        mode(value: String) "Transport mode. Values: tcp, udp, tls, http, https. Default: http." => mode = value.parse()?;
        http_version(value: String) "Http versions to serve: `auto` or a comma separated list of h1, h2 and h3 (only in http(s) mode)." => http_version = value.parse()?;
        h3_bind(value: String) "UDP address for HTTP/3." => http3.h3_bind = Some(value.parse()?);
        h3_mtu_upper_bound(value: u64) "Largest UDP payload for HTTP/3 path MTU discovery." => http3.h3_mtu_upper_bound = Some(mtu(value)?);
        h3_bootstrap_bind(value: String) "TCP address for HTTP/3 bootstrap." => http3.h3_bootstrap_bind = Some(value.parse()?);
        h3_no_session_resumption() "Disable HTTP/3 session tickets.", "{}" => http3.h3_no_session_resumption = true;
        ws() "Enable ws support (only in http(s) mode).", "{}" => ws = true;
        alt_svc_h2_bind(value: String) "(https mode) also serve on this address, with the same certificate, and advertise it as an `h2` Alt-Svc alternative of the origin." => alt_svc_h2_bind = Some(value.parse()?);
    );
    Ok(())
}

fn fs(lib: &mut Library) -> Result<(), BoxError> {
    options!(lib, Files,
        path(value: String) "The path to the file or directory to serve." => path = Some(value.into());
        bind(value: String) "The address to bind to.", "{}" => bind = value.parse()?;
        concurrent(value: u64) "The number of concurrent connections to allow.", "{}" => limits.concurrent = value.try_into()?;
        timeout(duration: Duration) "Start draining each connection after this duration, for example `time.seconds(30)`.", "{:?}" => limits.timeout = Some(duration);
        timeout_grace(duration: Duration) "How long a draining connection may finish work.", "{:?}" => limits.connection_grace = duration;
        rate(value: u64) "Rate limit the service in requests per second.", "{}" => limits.rate = value;
        throttle(value: u64) "Throttle each connection at the given byte rate (bytes per second, both directions).", "{}" => limits.throttle = value;
        forward(value: String) "Enable support for one of the following \"forward\" headers or protocols." => forward = Some(value.parse()?);
        secure() "Run serve service in secure mode (enable TLS).", "{}" => secure = true;
        dir_serve(value: String) "Define how to serve directories." => dir_serve = value.parse()?;
        html_as_default_extension() "When set, requests for a path without a file extension that doesn't resolve to anything will be retried with `.html` appended (e.g. `/about` will serve `/about.html`).", "{}" => html_as_default_extension = true;
        symlink_policy(value: String) "How to handle filesystem symlinks in requested paths." => symlink_policy = value.parse()?;
    );
    Ok(())
}

fn ip(lib: &mut Library) -> Result<(), BoxError> {
    options!(lib, IpService,
        bind(value: String) "The address to bind to.", "{}" => bind = value.parse()?;
        concurrent(value: u64) "The number of concurrent connections to allow.", "{}" => limits.concurrent = value.try_into()?;
        timeout(duration: Duration) "Start draining each connection after this duration, for example `time.seconds(30)`.", "{:?}" => limits.timeout = Some(duration);
        timeout_grace(duration: Duration) "How long a draining connection may finish work.", "{:?}" => limits.connection_grace = duration;
        rate(value: u64) "Rate limit the service, in requests per second (http mode) or new connections per second (transport mode).", "{}" => limits.rate = value;
        throttle(value: u64) "Throttle each connection at the given byte rate (bytes per second, both directions).", "{}" => limits.throttle = value;
        forward(value: String) "Enable support for one of the following \"forward\" headers or protocols." => forward = Some(value.parse()?);
        transport() "Operate the IP service on transport layer (tcp).", "{}" => transport = true;
        secure() "Run IP service in secure mode (enable TLS).", "{}" => secure = true;
        http_version(value: String) "Http versions to serve: `auto` or a comma separated list of h1, h2 and h3 (http mode only)." => http_version = value.parse()?;
        h3_bind(value: String) "UDP address for HTTP/3." => http3.h3_bind = Some(value.parse()?);
        h3_mtu_upper_bound(value: u64) "Largest UDP payload for HTTP/3 path MTU discovery." => http3.h3_mtu_upper_bound = Some(mtu(value)?);
        h3_bootstrap_bind(value: String) "TCP address for HTTP/3 bootstrap." => http3.h3_bootstrap_bind = Some(value.parse()?);
        h3_no_session_resumption() "Disable HTTP/3 session tickets.", "{}" => http3.h3_no_session_resumption = true;
    );
    Ok(())
}

fn fp(lib: &mut Library) -> Result<(), BoxError> {
    options!(lib, Fingerprint,
        bind(value: String) "The address to bind to.", "{}" => bind = value.parse()?;
        concurrent(value: u64) "The number of concurrent connections to allow.", "{}" => limits.concurrent = value.try_into()?;
        timeout(duration: Duration) "Start draining each connection after this duration, for example `time.seconds(30)`.", "{:?}" => limits.timeout = Some(duration);
        timeout_grace(duration: Duration) "How long a draining connection may finish work.", "{:?}" => limits.connection_grace = duration;
        rate(value: u64) "Rate limit the service in requests per second.", "{}" => limits.rate = value;
        throttle(value: u64) "Throttle each connection at the given byte rate (bytes per second, both directions).", "{}" => limits.throttle = value;
        forward(value: String) "Enable support for one of the following \"forward\" headers or protocols." => forward = Some(value.parse()?);
        http_version(value: String) "Http versions to serve: `auto` or a comma separated list of h1, h2 and h3." => http_version = value.parse()?;
        h3_bind(value: String) "UDP address for HTTP/3." => http3.h3_bind = Some(value.parse()?);
        h3_mtu_upper_bound(value: u64) "Largest UDP payload for HTTP/3 path MTU discovery." => http3.h3_mtu_upper_bound = Some(mtu(value)?);
        h3_bootstrap_bind(value: String) "TCP address for HTTP/3 bootstrap." => http3.h3_bootstrap_bind = Some(value.parse()?);
        h3_no_session_resumption() "Disable HTTP/3 session tickets.", "{}" => http3.h3_no_session_resumption = true;
        secure() "Run service in secure mode (enable TLS).", "{}" => secure = true;
        same_site_domain(value: String) "Another host of this service sharing the page's registrable domain, such as `h2.fp.ss.ramaproxy.org`." => same_site_domain = Some(value.parse()?);
        cross_site_domain(value: String) "Another host of this service with its own registrable domain, such as `h2.fp.xss.ramaproxy.com`." => cross_site_domain = Some(value.parse()?);
    );
    Ok(())
}

fn http_test(lib: &mut Library) -> Result<(), BoxError> {
    options!(lib, HttpTest,
        bind(value: String) "The address to bind to.", "{}" => bind = value.parse()?;
        concurrent(value: u64) "The number of concurrent connections to allow.", "{}" => limits.concurrent = value.try_into()?;
        http_version(value: String) "Http versions to serve: `auto` or a comma separated list of h1, h2 and h3." => http_version = value.parse()?;
        h3_bind(value: String) "UDP address for HTTP/3." => http3.h3_bind = Some(value.parse()?);
        h3_mtu_upper_bound(value: u64) "Largest UDP payload for HTTP/3 path MTU discovery." => http3.h3_mtu_upper_bound = Some(mtu(value)?);
        h3_bootstrap_bind(value: String) "TCP address for HTTP/3 bootstrap." => http3.h3_bootstrap_bind = Some(value.parse()?);
        h3_no_session_resumption() "Disable HTTP/3 session tickets.", "{}" => http3.h3_no_session_resumption = true;
        timeout(duration: Duration) "Start draining each connection after this duration, for example `time.seconds(30)`.", "{:?}" => limits.timeout = Some(duration);
        timeout_grace(duration: Duration) "How long a draining connection may finish work.", "{:?}" => limits.connection_grace = duration;
        rate(value: u64) "Rate limit the service in requests per second.", "{}" => limits.rate = value;
        throttle(value: u64) "Throttle each connection at the given byte rate (bytes per second, both directions).", "{}" => limits.throttle = value;
        secure() "Run service in secure mode (enable TLS).", "{}" => secure = true;
    );
    Ok(())
}

#[cfg(feature = "icap")]
fn icap(lib: &mut Library) -> Result<(), BoxError> {
    options!(lib, Icap,
        bind(value: String) "Address to listen on.", "{}" => bind = value.parse()?;
        concurrent(value: u64) "Maximum concurrent connections (0 = no limit).", "{}" => limits.concurrent = value.try_into()?;
        timeout(duration: Duration) "Start draining each connection after this duration, for example `time.seconds(30)`.", "{:?}" => limits.timeout = Some(duration);
        timeout_grace(duration: Duration) "How long a draining connection may finish work.", "{:?}" => limits.connection_grace = duration;
        rate(value: u64) "Rate limit new connections per second (0 = no limit).", "{}" => limits.rate = value;
        throttle(value: u64) "Throttle each connection in bytes per second, both directions (0 = no throttling).", "{}" => limits.throttle = value;
        preview(value: u64) "Number of body bytes advertised for Preview.", "{}" => service.preview = Preview::new(value);
        options_ttl(duration: Duration) "OPTIONS response lifetime in seconds." => service.options_ttl = seconds(duration)?;
        body_limit(value: u64) "Maximum encapsulated body size retained for each echo.", "{}" => service.body_limit = value.try_into()?;
        secure() "Enable TLS before ICAP protocol handling.", "{}" => secure = true;
        cert(value: String) "PEM certificate chain." => cert = Some(value.into());
        key(value: String) "PEM private key." => key = Some(value.into());
    );
    Ok(())
}

#[cfg(any(feature = "boring", feature = "rustls"))]
fn stunnel_entry(lib: &mut Library) -> Result<(), BoxError> {
    options!(lib, StunnelEntry,
        bind(value: String) "Address to listen on.", "{}" => bind = value.parse()?;
        connect(value: String) "Server to connect to." => connect = ConnectorTarget::parse_with_zone_lookup(&value, interface_index_by_name)?;
        cacert(value: String) "Path to CA certificate bundle for server verification (PEM format)." => cacert = Some(value.into());
        insecure() "Skip TLS certificate verification (INSECURE - testing only!).", "{}" => insecure = true;
    );
    Ok(())
}

#[cfg(any(feature = "boring", feature = "rustls"))]
fn stunnel_exit(lib: &mut Library) -> Result<(), BoxError> {
    options!(lib, StunnelExit,
        bind(value: String) "Address to listen on for incoming TLS connections.", "{}" => bind = value.parse()?;
        forward(value: String) "Backend address to forward decrypted connections to.", "{}" => forward = value.parse()?;
        cert(value: String) "Path to TLS certificate file (PEM format)." => cert = Some(value.into());
        key(value: String) "Path to TLS private key file (PEM format)." => key = Some(value.into());
    );
    Ok(())
}

#[cfg(all(feature = "inspect", feature = "pac"))]
fn rules(values: Vec<String>) -> Vec<String> {
    if !values.iter().any(|v| v.contains(',')) {
        return values;
    }
    values
        .iter()
        .flat_map(|v| v.split(','))
        .map(str::to_owned)
        .collect()
}

#[cfg(all(feature = "inspect", feature = "pac"))]
fn proxy(lib: &mut Library) -> Result<(), BoxError> {
    options!(lib, Proxy,
        bind(value: String) "Shared proxy bind address. Defaults to 127.0.0.1:8080 when no protocol-specific bind is supplied." => bind = Some(value.parse()?);
        protocol(values: Vec<String>) "Protocols on the shared bind. Choose from `http`, `https`, `socks5` and `masque`." => protocol = values
            .iter()
            .flat_map(|v| v.split(','))
            .map(|s| ProxyProtocolKind::strict_parse(s).ok_or_else(|| {
                let allowed = ProxyProtocolKind::ALL.iter().map(ProxyProtocolKind::as_str).collect::<Vec<_>>();
                format!("unknown protocol {s:?}, expected {}", allowed.join(", "))
            }))
            .collect::<Result<_, _>>()?;
        http_bind(values: Vec<String>) "Additional HTTP proxy bind. Supply all addresses in one list." => http_bind = values.iter().map(|v| v.parse()).collect::<Result<_, _>>()?;
        https_bind(values: Vec<String>) "Additional HTTPS (HTTP-over-TLS) proxy bind. Supply all addresses in one list." => https_bind = values.iter().map(|v| v.parse()).collect::<Result<_, _>>()?;
        socks5_bind(values: Vec<String>) "Additional SOCKS5/SOCKS5H bind. Supply all addresses in one list." => socks5_bind = values.iter().map(|v| v.parse()).collect::<Result<_, _>>()?;
        masque_bind(values: Vec<String>) "Additional MASQUE bind: TLS on TCP and HTTP/3 on UDP, on one port (port 0 picks one free for both). Supply all addresses in one list." => masque_bind = values.iter().map(|v| v.parse()).collect::<Result<_, _>>()?;
        masque_template(value: String) "The URI path template of MASQUE CONNECT-UDP requests (RFC 9298)." => masque_template = Some(ProxyPathTemplate::try_new(&value)?);
        masque_tunnels(values: Vec<String>) "Tunnel methods MASQUE ingress serves: connect for TCP targets, connect-udp for UDP targets." => masque_tunnels = values.iter().flat_map(|v| v.split(',')).map(str::parse).collect::<Result<_, _>>()?;
        masque_allow_private() "Let MASQUE CONNECT-UDP reach private, loopback and link-local targets, refused by default.", "{}" => masque_allow_private = true;
        masque_initial_mtu(value: u64) "Initial QUIC MTU of MASQUE HTTP/3 connections: room for a tunneled QUIC packet in each datagram.", "{}" => masque_initial_mtu = mtu(value)?;
        mitm(value: String) "Enable MITM inspection and its live web UI. Pass `\"inherit\"` to share the effective proxy bind, or supply an address." => mitm = Some(value.parse::<MitmBindAddress>()?);
        mitm_ca_cert(value: String) "Write the ephemeral MITM CA certificate in PEM form so clients can trust it. The same certificate is downloadable from the web UI." => mitm_ca_cert = Some(value.into());
        capture_body_limit(value: u64) "Maximum body bytes retained per request and response in encrypted capture storage. Traffic continues streaming after this limit.", "{}" => capture_body_limit = value;
        capture_total_limit(value: u64) "Maximum encrypted capture bytes retained across all connections (0 = no aggregate limit). Traffic continues without capture when full.", "{}" => capture_total_limit = value;
        capture_connections(value: u64) "Maximum connections kept in the live inspector. Connection summaries and TLS observations use memory in addition to the capture storage byte limit.", "{}" => capture_connections = value.try_into()?;
        capture_exchanges(value: u64) "Maximum HTTP exchanges retained in the live inspector. Exchange summaries use memory in addition to the capture storage byte limit.", "{}" => capture_exchanges = value.try_into()?;
        capture_websocket_messages(value: u64) "Maximum messages captured per WebSocket exchange.", "{}" => capture_websocket_messages = value.try_into()?;
        body_limit(value: u64) "Maximum HTTP request body size accepted by the proxy (0 = no limit).", "{}" => body_limit = value.try_into()?;
        concurrent(value: u64) "Number of concurrent connections to allow (0 = no limit).", "{}" => concurrent = value.try_into()?;
        inspect_export_concurrency(value: u64) "Maximum simultaneous inspector HAR/profile exports, including downloads (0 = no limit). Shared across both export formats.", "{}" => inspect_export_concurrency = value.try_into()?;
        timeout(duration: Duration) "Start draining each proxy connection after this duration.", "{:?}" => timeout = duration;
        timeout_grace(duration: Duration) "How long a draining connection may finish work.", "{:?}" => connection_grace = duration;
        connect_timeout(duration: Duration) "Timeout for establishing an egress connection (0 = no timeout).", "{:?}" => connect_timeout = duration;
        icap(value: String) "Adapt visible HTTP requests and responses through this ICAP or ICAPS service. CONNECT and SOCKS5 streams bypass adaptation unless mitm() classifies them as HTTP." => icap = Some(value.parse()?);
        icap_reqmod(value: bool) "Enable ICAP request adaptation.", "{}" => icap_reqmod = value;
        icap_respmod(value: bool) "Enable ICAP response adaptation.", "{}" => icap_respmod = value;
        icap_preview(value: u64) "Body bytes offered to the ICAP service as a Preview (0 = disabled).", "{}" => icap_preview = value;
        icap_allow_204() "Permit ICAP 204 responses after the Preview phase. This retains the original body within Rama's bounded replay limits.", "{}" => icap_allow_204 = true;
        icap_allow_206() "Permit the ICAP 206 partial-content extension when advertised by the service.", "{}" => icap_allow_206 = true;
        icap_connections(value: u64) "Maximum persistent connections to the configured ICAP service.", "{}" => icap_connections = value.try_into()?;
        icap_timeout(duration: Duration) "Maximum ICAP read, write, and pool-wait inactivity.", "{:?}" => icap_timeout = duration;
        icap_idle_timeout(duration: Duration) "Idle time before a pooled ICAP connection is discarded (0 = no reuse).", "{:?}" => icap_idle_timeout = duration;
        icap_insecure() "Disable certificate verification for an ICAPS service.", "{}" => icap_insecure = true;
        rate(value: u64) "Rate-limit new connections per second (0 = no limit).", "{}" => rate = value;
        throttle(value: u64) "Throttle each connection at this byte rate in both directions (0 = no throttling).", "{}" => throttle = value;
        lazy_connect() "Acknowledge HTTP CONNECT before establishing the egress connection.", "{}" => lazy_connect = true;
        proxy_auth(value: String) "Require this `user:pass` on every proxy ingress: 407 for HTTP(S) requests and CONNECT, an authentication failure for SOCKS5. It is never forwarded upstream." => proxy_auth = Some(value.parse().map_err(|_secret| BoxError::from_static_str("invalid proxy credentials or address"))?);
        upstream_proxy(value: String) "Route egress through this proxy: `[scheme://][user:pass@]host[:port][/template]`." => upstream_proxy = Some(value.parse().map_err(|_secret| BoxError::from_static_str("invalid proxy credentials or address"))?);
        upstream_proxy_insecure() "Skip verifying the TLS certificate of an HTTPS or MASQUE upstream_proxy(), such as a self-signed one. The origin's own TLS is still verified.", "{}" => upstream_proxy_insecure = true;
        no_upstream_proxy_forward_auth() "Disable automatic configured credentials on plaintext HTTP requests forwarded to an HTTP(S) upstream proxy.", "{}" => no_upstream_proxy_forward_auth = true;
        upstream_proxy_tunnel() "Use HTTP CONNECT even for plaintext HTTP requests sent through an HTTP(S) upstream proxy. This does not encrypt origin traffic.", "{}" => upstream_proxy_tunnel = true;
        system_proxy() "Respect the operating system proxy configuration, including PAC and native bypass rules.", "{}" => system_proxy = true;
        pac_backend(value: String) "Backend for system PAC JavaScript execution." => pac_backend = backend(&value)?;
        proxy_bypass(values: Vec<String>) "Destination rules that bypass upstream_proxy() or system_proxy(). Use a list of NO_PROXY-style rules." => proxy_bypass = rules(values);
        mitm_allow(values: Vec<String>) "Domain rules eligible for TLS interception. Once supplied, unmatched domains pass through. Browser policy can narrow but not widen this scope. Plain domains include subdomains." => mitm_allow = rules(values);
        mitm_deny(values: Vec<String>) "Domain rules that must pass through without TLS interception. Deny rules override allow rules." => mitm_deny = rules(values);
        mitm_scope(value: String) "Initial MITM scope. Selected starts with no hosts until selected in the UI." => mitm_scope = value.parse()?;
        inspect_json() "Print one JSON readiness record to stdout with the inspector link, API URL, and bearer token. Diagnostics continue through the configured logger.", "{}" => inspect_json = true;
        intercept() "Require approval for all supported protocols (HTTP and WebSocket) from startup.", "{}" => intercept = true;
        tcp_keepalive(value: bool) "Enable TCP keepalive on ingress and egress sockets.", "{}" => tcp_keepalive = value;
        tcp_keepalive_idle(duration: Duration) "Idle time before the first TCP keepalive probe.", "{:?}" => tcp_keepalive_idle = duration;
        tcp_keepalive_interval(duration: Duration) "Interval between TCP keepalive probes where supported.", "{:?}" => tcp_keepalive_interval = duration;
        tcp_keepalive_probes(value: u64) "Failed TCP keepalive probes before disconnect where supported.", "{}" => tcp_keepalive_probes = value.try_into()?;
        tcp_recv_buffer(value: u64) "TCP receive buffer bytes for ingress and egress (0 = OS autotuning).", "{}" => tcp_recv_buffer = value.try_into()?;
        tcp_send_buffer(value: u64) "TCP send buffer bytes for ingress and egress (0 = OS autotuning).", "{}" => tcp_send_buffer = value.try_into()?;
    );
    Ok(())
}
