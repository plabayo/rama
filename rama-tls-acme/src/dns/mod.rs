//! DNS-01 providers are Rama services from [TxtChallenge] to [TxtLease].
//! Return a lease as soon as the TXT record is installed. The issuer waits
//! for propagation and releases the lease even when authorization fails.
//!
//! The default check polls the global recursive resolver for three minutes.
//! Negative caching and divergent authoritative servers can delay validation.
//! Supply [TxtLease::with_propagation] for provider-specific checks. The
//! built-ins require direct control of the owner, without CNAME delegation.
//! Share one store across writers. Built-in providers record ownership there
//! and retry incomplete cleanup on the next presentation in the same zone.
//! A multi-zone order needs all its zones together. Retries are not FIFO,
//! so prefer separate identities for independently busy zones.

use rama_core::{
    Service,
    error::{BoxError, BoxErrorExt as _},
    futures::StreamExt as _,
    telemetry::tracing,
};
use rama_dns::client::{GlobalDnsResolver, resolver::DnsTxtResolver};
use rama_net::address::Domain;
use std::{pin::Pin, sync::Arc, time::Duration};
use tokio::time::{sleep, timeout};

mod journal;

pub(crate) use journal::JournalStore;

mod cloudflare;

pub use cloudflare::{CloudflareDnsProvider, CloudflareZoneId};

mod namecheap;

pub use namecheap::{NamecheapCredentials, NamecheapDnsProvider};

#[derive(Clone, Debug)]
pub struct TxtChallenge {
    journal: Option<journal::JournalStore>,
    /// Fully qualified owner, including the _acme-challenge label.
    pub name: Domain,
    /// Exact TXT value. Never remove other values at this name.
    pub value: Box<str>,
}

impl TxtChallenge {
    pub fn new(name: Domain, value: impl Into<Box<str>>) -> Self {
        Self {
            name,
            value: value.into(),
            journal: None,
        }
    }
}

type Task = Pin<Box<dyn Future<Output = Result<(), BoxError>> + Send>>;

pub struct TxtLease {
    release: Option<Task>,
    ready: Option<Task>,
}

impl TxtLease {
    /// The record existed before this operation. Leave it intact.
    pub fn borrowed() -> Self {
        Self {
            release: None,
            ready: None,
        }
    }

    /// Only remove the record created for this authorization.
    pub fn owned(release: impl Future<Output = Result<(), BoxError>> + Send + 'static) -> Self {
        Self {
            release: Some(Box::pin(release)),
            ready: None,
        }
    }

    /// Override recursive TXT observation for delegated or private zones.
    #[must_use]
    pub fn with_propagation(
        mut self,
        ready: impl Future<Output = Result<(), BoxError>> + Send + 'static,
    ) -> Self {
        self.ready = Some(Box::pin(ready));
        self
    }

    pub(crate) fn ready(&mut self, challenge: TxtChallenge) -> Task {
        self.ready
            .take()
            .unwrap_or_else(|| Box::pin(wait_for_txt(GlobalDnsResolver::new(), challenge)))
    }

    pub async fn release(mut self) -> Result<(), BoxError> {
        if let Some(task) = self.release.as_mut() {
            let result = timeout(Duration::from_secs(30), task).await;
            self.release = None;
            result??;
        }
        Ok(())
    }
}

impl Drop for TxtLease {
    fn drop(&mut self) {
        if let Some(task) = self.release.take()
            && let Ok(handle) = tokio::runtime::Handle::try_current()
        {
            handle.spawn(async move {
                if !matches!(timeout(Duration::from_secs(30), task).await, Ok(Ok(()))) {
                    tracing::warn!("DNS-01 fallback cleanup failed");
                }
            });
        }
    }
}

async fn wait_for_txt(
    resolver: impl DnsTxtResolver,
    challenge: TxtChallenge,
) -> Result<(), BoxError> {
    loop {
        let mut results = std::pin::pin!(resolver.lookup_txt(challenge.name.clone()));
        while let Some(Ok(txt)) = results.next().await {
            if txt.iter().flatten().copied().eq(challenge.value.bytes()) {
                return Ok(());
            }
        }
        sleep(Duration::from_secs(5)).await;
    }
}

type Present = Pin<Box<dyn Future<Output = Result<TxtLease, BoxError>> + Send>>;

type ZoneKey = dyn Fn(&Domain) -> Option<String> + Send + Sync;

/// Share a native DNS service with multiple identities or an embedded program.
#[derive(Clone)]
pub struct Provider {
    present: Arc<dyn Fn(TxtChallenge) -> Present + Send + Sync>,
    pub(crate) zones: Option<Arc<ZoneKey>>,
}

impl Provider {
    /// Wrap a custom service. Pass built-in providers to [`crate::Identity::dns01`]
    /// directly so the issuer can reserve their zones before ordering.
    pub fn new(
        service: impl Service<TxtChallenge, Output = TxtLease, Error: Into<BoxError>>,
    ) -> Self {
        let service = Arc::new(service);
        Self {
            zones: None,
            present: Arc::new(move |challenge| {
                let service = service.clone();
                Box::pin(async move { service.serve(challenge).await.map_err(Into::into) })
            }),
        }
    }

    fn in_zone(mut self, key: String) -> Self {
        self.zones = Some(Arc::new(move |_| Some(key.clone())));
        self
    }

    pub(crate) fn zone_keys(&self, id: &crate::Identity) -> Result<Vec<String>, BoxError> {
        let mut keys = Vec::new();
        if let Some(zone) = &self.zones {
            for identifier in id.names.iter() {
                let Some(domain) = identifier.as_domain() else {
                    return Err(BoxError::from_static_str("DNS-01 requires a domain"));
                };
                let parent = domain
                    .as_wildcard_parent()
                    .unwrap_or_else(|| domain.clone());
                let owner = format!("_acme-challenge.{parent}").parse()?;
                if let Some(key) = zone(&owner) {
                    keys.push(key);
                }
            }
        }
        Ok(keys)
    }
}

impl Service<TxtChallenge> for Provider {
    type Output = TxtLease;
    type Error = BoxError;

    async fn serve(&self, input: TxtChallenge) -> Result<TxtLease, BoxError> {
        (self.present)(input).await
    }
}

impl crate::Identity {
    pub(crate) async fn validate_dns(
        &self,
        order: &crate::Order<'_>,
        identifier: &crate::proto::common::Identifier,
        challenge: &mut crate::proto::server::Challenge,
        journal: &JournalStore,
    ) -> Result<(), BoxError> {
        let Some(domain) = identifier.as_domain() else {
            return Err(BoxError::from_static_str("DNS-01 requires a domain"));
        };
        let Some(provider) = self.provider.as_ref() else {
            return Err(BoxError::from_static_str("DNS-01 requires a provider"));
        };
        let txt = TxtChallenge {
            journal: Some(journal.clone()),
            name: format!("_acme-challenge.{domain}").parse()?,
            value: order.create_dns_challenge_value(challenge, identifier)?,
        };
        let mut lease = provider.serve(txt.clone()).await?;
        let ready = lease.ready(txt);
        // Apex and wildcard authorizations share a TXT owner. Complete
        // each authorization before installing the next lease.
        debug_assert!(self.lease.lock().is_none());
        *self.lease.lock() = Some(lease);
        let result = async {
            timeout(Duration::from_secs(180), ready).await??;
            order.finish_challenge(challenge).await?;
            Ok::<_, BoxError>(())
        }
        .await;
        self.release_dns().await;
        result
    }

    pub(crate) async fn release_dns(&self) {
        let lease = self.lease.lock().take();
        if let Some(lease) = lease
            && let Err(error) = lease.release().await
        {
            tracing::warn!(%error,"DNS-01 record cleanup failed");
        }
    }
}

#[cfg(test)]
mod tests;
