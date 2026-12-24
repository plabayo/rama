use super::{Binding, Config, Secret, names};
use crate::{
    Identity,
    dns::{
        CloudflareDnsProvider, NamecheapCredentials, NamecheapDnsProvider, Provider, TxtChallenge,
        TxtLease,
    },
};
use rama_core::{
    Service,
    error::{BoxError, BoxErrorExt as _, ErrorContext as _},
};
use rama_http::{Request, Response};
use rama_net::address::Domain;
use rama_roto::{Diagnostics, Library, Object, Program};
use std::{collections::BTreeMap, sync::Arc};

type Routes = Arc<parking_lot::Mutex<BTreeMap<Domain, Provider>>>;

/// Native providers are also usable from host-defined Roto constructors.
#[derive(Clone)]
pub struct DnsProvider(Source);

#[derive(Clone)]
enum Source {
    Native(Provider),
    Script {
        name: String,
        routes: Routes,
        diagnostics: Diagnostics,
    },
    Invalid,
}

impl DnsProvider {
    pub fn new(
        service: impl Service<TxtChallenge, Output = TxtLease, Error: Into<BoxError>>,
    ) -> Self {
        Self(Source::Native(Provider::new(service)))
    }

    pub(super) fn resolve(&self, program: &mut Program, id: &Identity) -> Result<(), BoxError> {
        if let Source::Script {
            name,
            routes,
            diagnostics,
        } = &self.0
        {
            let select = program.function::<String, Object<Self>>(name)?;
            for identifier in id.names.iter() {
                let domain = identifier.as_domain().context("expected DNS identifier")?;
                let parent = domain
                    .as_wildcard_parent()
                    .unwrap_or_else(|| domain.clone());
                let owner: Domain = format!("_acme-challenge.{parent}").parse()?;
                if routes.lock().contains_key(&owner) {
                    continue;
                }
                let selected = select(owner.to_string());
                diagnostics.check()?;
                let Source::Native(provider) = &selected.0 else {
                    return Err(BoxError::from_static_str(
                        "expected a concrete DNS provider",
                    ));
                };
                routes.lock().insert(owner, provider.clone());
            }
        }
        Ok(())
    }
}

impl From<DnsProvider> for Provider {
    fn from(binding: DnsProvider) -> Self {
        match binding.0 {
            Source::Native(provider) => provider,
            Source::Script { ref routes, .. } => {
                let routes = routes.clone();
                let mut provider = Self::new(binding);
                provider.zones = Some(Arc::new(move |owner| {
                    let selected = routes.lock().get(owner)?.clone();
                    selected.zones.as_ref()?(owner)
                }));
                provider
            }
            Source::Invalid => Self::new(binding),
        }
    }
}

impl Service<TxtChallenge> for DnsProvider {
    type Output = TxtLease;
    type Error = BoxError;

    async fn serve(&self, challenge: TxtChallenge) -> Result<TxtLease, BoxError> {
        let provider = match &self.0 {
            Source::Native(provider) => provider.clone(),
            Source::Script { routes, .. } => routes
                .lock()
                .get(&challenge.name)
                .cloned()
                .context("unresolved DNS provider")?,
            Source::Invalid => return Err(BoxError::from_static_str("invalid DNS provider")),
        };
        provider.serve(challenge).await
    }
}

rama_roto::types! {
    fn types{
        /// A service that publishes one TXT value and owns its cleanup.
        #[rust = "rama::tls::acme::roto::DnsProvider"]
        type DnsProvider = DnsProvider;
    }
}

pub(super) fn register(lib: &mut Library) -> Result<(), BoxError> {
    types(lib)?;
    let invalid = lib.diagnostics();
    rama_roto::methods!(lib, Config, {
        /// Validate a certificate including wildcard DNS names through a provider.
        #[rust = "rama::tls::acme::Identity::dns01"]
        fn dns01(c, identifiers: Vec<String>, provider: Object<DnsProvider>) {
            let identity =
                names(identifiers).and_then(|names| Identity::dns01(names, (*provider).clone()));
            let mut binding = Binding::new(c, identity, &invalid);
            binding.make_mut().dns = Some(provider);
            binding
        }
    })?;
    let diagnostics = lib.diagnostics();
    lib.module("dns", "ACME DNS-01 providers.", |m| {
        rama_roto::functions!(m, {
            /// Select a provider at startup for each TXT owner using a function from String to DnsProvider.
            fn provider(function: String) {
                Object::new(DnsProvider(Source::Script {
                    name: function,
                    routes: Arc::default(),
                    diagnostics: diagnostics.clone(),
                }))
            }
        })
    })
}

/// Register built-in providers with a dedicated HTTPS transport. It must not
/// follow redirects or share an ACME directory's custom trust anchors.
pub fn register_dns_providers<C>(
    lib: &mut Library,
    client: impl Fn() -> C + Clone + Send + Sync + 'static,
) -> Result<(), BoxError>
where
    C: Service<Request, Output = Response, Error: Into<BoxError>> + Clone,
{
    let cf = client.clone();
    let err = lib.diagnostics();
    let invalid = err.clone();
    lib.module("dns", "ACME DNS-01 providers.", |m| {
        rama_roto::functions!(m, {
            /// Present and remove a single TXT record with a zone-scoped token.
            #[rust = "rama::tls::acme::dns::CloudflareDnsProvider"]
            fn cloudflare(zone_id: String, token: Object<Secret>) {
                if let Some(service) = std::str::from_utf8(&token.0).ok().and_then(|s| {
                    Some(CloudflareDnsProvider::new(
                        cf(),
                        zone_id.parse().ok()?,
                        s.trim().parse().ok()?,
                    ))
                }) {
                    Object::new(DnsProvider(Source::Native(service.into())))
                } else {
                    invalid.error_at("cloudflare", "invalid zone ID or API token");
                    Object::new(DnsProvider(Source::Invalid))
                }
            }

            /// Requires exclusive control of the zone. Supply the API allowlisted IPv4 address.
            #[rust = "rama::tls::acme::dns::NamecheapDnsProvider"]
            fn namecheap(zone: String, user: String, api_key: Object<Secret>, client_ip: String) {
                match (
                    zone.parse(),
                    std::str::from_utf8(&api_key.0),
                    client_ip.parse(),
                ) {
                    (Ok(domain), Ok(key), Ok(ip)) if !key.trim().is_empty() => {
                        Object::new(DnsProvider(Source::Native(
                            NamecheapDnsProvider::new(
                                client(),
                                domain,
                                NamecheapCredentials {
                                    user,
                                    api_key: Box::<str>::from(key.trim()).into(),
                                    client_ip: ip,
                                },
                            )
                            .into(),
                        )))
                    }
                    _ => {
                        err.error_at(
                            "namecheap",
                            "invalid Namecheap zone, API key or IPv4 address",
                        );
                        Object::new(DnsProvider(Source::Invalid))
                    }
                }
            }
        })
    })
}
