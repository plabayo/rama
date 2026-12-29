//! ACME declarations for trusted startup programs. No sockets or orders
//! are opened by compiling or checking a script.

mod dns;

pub use dns::{DnsProvider, register_dns_providers};

use crate::{
    Identity, Issuer,
    store::{Directory, Encrypted},
};
use rama_core::{
    Service,
    error::{BoxError, BoxErrorExt as _},
    extensions::Extension,
    graceful::WeakScope,
};
use rama_http::roto::Endpoint;
use rama_http::{
    Request, Response,
    roto::{HttpService, Listener},
};
use rama_roto::{Diagnostics, Program};
use rama_roto::{Library, Object};
use rama_tls::client::{TlsClientConfig, TlsServerTrust, TlsServerTrustAnchors};
use std::{path::PathBuf, sync::Arc};
use zeroize::Zeroizing;

#[derive(Clone)]
struct Secret(Zeroizing<Vec<u8>>);

#[derive(Clone)]
struct Config {
    issuer: Issuer,
    encryption: Option<Object<Secret>>,
    tls: TlsClientConfig,
}

impl Config {
    fn new(issuer: Issuer) -> Object<Self> {
        Object::new(Self {
            issuer,
            encryption: None,
            tls: TlsClientConfig::default_http(),
        })
    }
}

#[derive(Clone)]
/// Roto certificate declaration shared between native and scripted listeners.
pub struct Binding {
    dns: Option<Object<DnsProvider>>,
    config: Object<Config>,
    id: Option<Identity>,
}

impl Binding {
    /// Prepare a managed identity without opening the store or contacting the CA.
    pub fn managed(&self) -> Result<Arc<Managed>, BoxError> {
        let identity = self
            .id
            .clone()
            .ok_or_else(|| BoxError::from_static_str("invalid ACME identity"))?;
        let issuer = self.config.issuer.clone();
        let issuer = match &self.config.encryption {
            Some(secret) => Storage::Encrypted(issuer.encrypted(&secret.0)?),
            None => Storage::Plain(issuer),
        };
        Ok(Arc::new(Managed {
            identity,
            dns: self.dns.clone(),
            tls: self.config.tls.clone(),
            issuer,
        }))
    }

    fn new(
        config: Object<Config>,
        result: Result<Identity, BoxError>,
        diagnostics: &Diagnostics,
    ) -> Object<Self> {
        let id = match result {
            Ok(id) => Some(id),
            Err(err) => {
                diagnostics.error_at("acme", err.to_string());
                None
            }
        };
        Object::new(Self {
            config,
            id,
            dns: None,
        })
    }
}

enum Storage {
    Plain(Issuer),
    Encrypted(Issuer<Encrypted<Directory>>),
}

/// Prepared listener extension. One maintenance worker serves all clones.
pub struct Managed {
    dns: Option<Object<DnsProvider>>,
    pub identity: Identity,
    pub tls: TlsClientConfig,
    issuer: Storage,
}

impl std::fmt::Debug for Managed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Managed")
            .field("identifiers", &self.identity.names)
            .finish_non_exhaustive()
    }
}

impl Extension for Managed {}

impl Managed {
    /// Resolve named DNS callbacks while the host still owns the program.
    pub fn resolve(&self, program: &mut Program) -> Result<(), BoxError> {
        if let Some(provider) = self.dns.as_ref() {
            provider.resolve(program, &self.identity)?;
        }
        Ok(())
    }

    pub async fn restore(&self) -> Result<bool, BoxError> {
        match &self.issuer {
            Storage::Plain(i) => i.restore(&self.identity).await,
            Storage::Encrypted(i) => i.restore(&self.identity).await,
        }
    }

    pub async fn run<C>(&self, scope: WeakScope, transport: C)
    where
        C: Service<Request, Output = Response, Error: std::error::Error + Send + Sync + 'static>
            + Clone,
    {
        match &self.issuer {
            Storage::Plain(i) => i.run(&self.identity, scope, transport).await,
            Storage::Encrypted(i) => i.run(&self.identity, scope, transport).await,
        }
    }
}

rama_roto::types! {
    fn register_types{
        /// Opaque bytes from an operator-controlled source.
        type AcmeSecret = Secret;

        /// Certificate authority, account and storage settings.
        #[rust = "rama::tls::acme::Issuer"]
        type AcmeIssuer = Config;

        /// Share one certificate and renewal schedule across listeners.
        #[rust = "rama::tls::acme::Identity"]
        type AcmeIdentity = Binding;
    }
}

fn names(input: Vec<String>) -> Result<Vec<crate::proto::common::Identifier>, BoxError> {
    input.into_iter().map(|name| name.parse()).collect()
}

pub fn register(lib: &mut Library, base: PathBuf) -> Result<(), BoxError> {
    register_types(lib)?;
    dns::register(lib)?;
    let dir = base.clone();
    let errors = lib.diagnostics();
    let files = errors.clone();
    lib.module("secret", "Read opaque credentials at startup.", |m| {
        rama_roto::functions!(m, {
            /// Read a binary key without stripping whitespace.
            fn file(path: String) {
                let bytes = std::fs::read(dir.join(path)).unwrap_or_else(|err| {
                    files.error_at("file", err.to_string());
                    Vec::new()
                });
                Object::new(Secret(Zeroizing::new(bytes)))
            }

            /// Read a secret from the environment.
            fn env(name: String) {
                let value = std::env::var(name).unwrap_or_else(|_err| {
                    errors.error_at("env", "missing secret");
                    String::new()
                });
                Object::new(Secret(Zeroizing::new(value.into_bytes())))
            }
        })
    })?;
    let production = base.clone();
    let custom = base.clone();
    let invalid = lib.diagnostics();
    lib.module("acme", "Issue, share and renew TLS certificates.", |m| {
        rama_roto::functions!(m, {
            /// Use the production directory with a private account and certificate store.
            #[rust = "rama::tls::acme::Issuer::lets_encrypt"]
            fn lets_encrypt(store: String) {
                Config::new(Issuer::lets_encrypt(production.join(store)))
            }

            /// Use a custom HTTPS directory and a private storage directory.
            #[rust = "rama::tls::acme::Issuer::new"]
            fn issuer(directory: String, store: String) {
                if !crate::issuer::valid_directory(&directory) {
                    invalid.error_at("issuer", "expected an HTTPS directory URL");
                }
                Config::new(Issuer::new(directory, custom.join(store)))
            }
        })
    })?;
    let http = lib.diagnostics();
    let tls = http.clone();
    let anchors = http.clone();
    let binding = http.clone();
    let encryption = http.clone();
    rama_roto::methods!(lib, Config, {
        /// Confirm agreement to this CA's terms when creating an account.
        #[rust = "rama::tls::acme::Issuer::with_terms_accepted"]
        fn accept_terms(mut c) {
            c.make_mut().issuer.set_terms_accepted(true);
            c
        }

        /// Add a contact URI such as mailto:admin@example.org.
        #[rust = "rama::tls::acme::Issuer::add_contact"]
        fn contact(mut c, uri: String) {
            c.make_mut().issuer.add_contact(uri);
            c
        }

        /// Provide a key ID and a base64url MAC key for account registration.
        #[rust = "rama::tls::acme::Issuer::try_set_external_account"]
        fn external_account(mut c, kid: String, key: Object<Secret>) {
            if !std::str::from_utf8(&key.0).is_ok_and(|s|
                c.make_mut().issuer.try_set_external_account(kid, s.trim()).is_ok()
            ) {
                binding.error_at("external_account", "invalid external account key");
            }
            c
        }

        /// Encrypt account and certificate records with a separate 32-byte binary key.
        fn encrypted(mut c, key: Object<Secret>) {
            if key.0.len() != 32 {
                encryption.error_at("encrypted", "expected 32 binary bytes");
            }
            c.make_mut().encryption = Some(key);
            c
        }

        /// Use a private trust bundle for the issuer's HTTPS endpoints.
        #[rust = "rama::tls::client::TlsServerTrustAnchors::from_pem_file"]
        fn trust_roots(mut c, file: String) {
            match TlsServerTrustAnchors::from_pem_file(base.join(file)) {
                Ok(roots) => {
                    c.make_mut()
                        .tls
                        .set_server_trust(TlsServerTrust::custom(roots));
                }
                Err(err) => anchors.error_at("trust_roots", err.to_string()),
            }
            c
        }

        /// Serve challenges() on port 80 for these identifiers.
        #[rust = "rama::tls::acme::Identity::http01"]
        fn http01(c, identifiers: Vec<String>) {
            Binding::new(c, names(identifiers).and_then(Identity::http01), &http)
        }

        /// Validate on the HTTPS listener using acme-tls/1 on port 443.
        #[rust = "rama::tls::acme::Identity::tls_alpn01"]
        fn tls_alpn01(c, identifiers: Vec<String>) {
            Binding::new(c, names(identifiers).and_then(Identity::tls_alpn01), &tls)
        }
    })?;
    let errors = lib.diagnostics();
    rama_roto::methods!(lib, Binding, {
        /// Serve active HTTP-01 proofs. Other requests receive 404.
        #[rust = "rama::tls::acme::Identity"]
        fn challenges(b) {
            HttpService::build(move |_| {
                let id =
                    b.id.clone()
                        .filter(|id| id.kind == crate::proto::server::ChallengeType::Http01)
                        .ok_or_else(|| BoxError::from_static_str("challenges requires HTTP-01"))?;
                Ok(Endpoint::new(id))
            })
        }
    })?;
    rama_roto::methods!(lib, Listener, {
        /// Use an automatically renewed certificate. Reuse the identity on other listeners.
        /// New handshakes fail until a valid certificate is available and after expiry.
        #[rust = "rama::tls::acme::Identity"]
        fn tls_managed(mut l, cert: Object<Binding>) {
            if l.extensions.get_ref::<Managed>().is_some() {
                errors.error_at("tls_managed", "listener already has a managed identity");
            } else {
                match cert.managed() {
                    Ok(managed) => {
                        let ext = l.extensions.fork();
                        ext.insert_arc(managed);
                        l.make_mut().extensions = ext;
                    }
                    Err(err) => errors.error_at("tls_managed", err.to_string()),
                }
            }
            l
        }
    })?;
    Ok(())
}
