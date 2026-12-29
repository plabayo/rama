use std::{convert::Infallible, net::IpAddr, sync::Arc};

use arc_swap::ArcSwapOption;
use jiff::Timestamp;
use rama_core::{
    Service,
    error::{BoxError, BoxErrorExt as _, ErrorContext as _},
};
use rama_crypto::{
    cert,
    dep::{
        rcgen::KeyPair,
        x509_parser::{
            certificate::X509Certificate, extensions::GeneralName, prelude::FromDer as _,
        },
    },
    pki_types::{CertificateDer, PrivatePkcs8KeyDer},
};
use rama_http::{Body, Method, Request, Response};
use rama_net::address::{Domain, DomainLabels as _, HostWithOptPort};
use rama_tls::server::{CertificateIssuanceContext, DynamicCertIssuer, ServerAuthData};
use serde::{Deserialize, Serialize};
use tokio::sync::Mutex;
use zeroize::Zeroize as _;

use crate::{
    proto::{common::Identifier, server::ChallengeType},
    renewal::{Schedule, certificate_id},
};

// Accept modest CA clock skew when saving a generation. Never serve it
// before its actual validity interval.
const MAX_FUTURE_START_SECS: i64 = 300;

/// An immutable leaf-first chain and matching PKCS#8 key.
pub struct Credential {
    pub chain: Vec<CertificateDer<'static>>,
    pub key: PrivatePkcs8KeyDer<'static>,
    pub(crate) start: i64,
    pub(crate) expires: i64,
}

impl From<&Credential> for ServerAuthData {
    fn from(value: &Credential) -> Self {
        Self::new(value.chain.clone(), value.key.clone_key().into())
    }
}

impl Drop for Credential {
    fn drop(&mut self) {
        self.key.zeroize();
    }
}

impl Credential {
    pub(crate) fn valid_at(&self, time: i64) -> bool {
        self.start <= time && time < self.expires
    }

    /// End of the validity interval, in Unix seconds.
    pub fn expires_at(&self) -> i64 {
        self.expires
    }
}

#[derive(Serialize, Deserialize)]
pub(crate) struct Record {
    pub chain: Vec<Vec<u8>>,
    pub key: Vec<u8>,
    pub schedule: Schedule,
}

impl Drop for Record {
    fn drop(&mut self) {
        self.key.zeroize();
    }
}

impl Record {
    pub(crate) fn validate(
        &self,
        names: &[Identifier],
    ) -> Result<(Credential, Option<String>), BoxError> {
        for der in &self.chain {
            cert::validate_certificate_der(der)?;
        }
        let der = self
            .chain
            .first()
            .context("missing ACME leaf certificate")?;
        let (_, leaf) = X509Certificate::from_der(der).context("invalid ACME leaf")?;
        let key = PrivatePkcs8KeyDer::from(self.key.clone());
        let pair = KeyPair::try_from(&key)?;
        if pair.public_key_raw() != leaf.public_key().subject_public_key.data.as_ref()
            || leaf.is_ca()
        {
            return Err(BoxError::from_static_str(
                "invalid ACME leaf or mismatched key",
            ));
        }
        let san = leaf
            .subject_alternative_name()?
            .context("missing certificate names")?;
        let mut found = Vec::new();
        for name in &san.value.general_names {
            found.push(match name {
                GeneralName::DNSName(name) => Identifier::dns(name.parse::<Domain>()?),
                GeneralName::IPAddress(bytes) if bytes.len() == 4 => {
                    Identifier::ip(IpAddr::from(<[u8; 4]>::try_from(*bytes)?))
                }
                GeneralName::IPAddress(bytes) => {
                    Identifier::ip(IpAddr::from(<[u8; 16]>::try_from(*bytes)?))
                }
                _ => {
                    return Err(BoxError::from_static_str(
                        "unexpected ACME subject alternative name",
                    ));
                }
            });
        }
        if !same_names(names, &found) {
            return Err(BoxError::from_static_str(
                "unexpected certificate identifiers",
            ));
        }
        let start = leaf.validity().not_before.timestamp();
        let expires = leaf.validity().not_after.timestamp();
        if start > now() + MAX_FUTURE_START_SECS || start >= expires {
            return Err(BoxError::from_static_str(
                "invalid ACME certificate validity interval",
            ));
        }
        Ok((
            Credential {
                chain: self
                    .chain
                    .iter()
                    .cloned()
                    .map(CertificateDer::from)
                    .collect(),
                key,
                start,
                expires,
            },
            certificate_id(&leaf),
        ))
    }
}

pub(crate) fn same_names(expected: &[Identifier], actual: &[Identifier]) -> bool {
    expected.len() == actual.len() && expected.iter().all(|n| actual.contains(n))
}

pub(crate) fn now() -> i64 {
    Timestamp::now().as_second()
}

pub(crate) enum Proof {
    Http(Identifier, String, String),
    Tls(Domain, Arc<Credential>),
}

/// Clone this handle across listeners. Its HTTP service only serves active
/// HTTP-01 challenges. The certificate is swapped once per generation.
#[derive(Clone)]
pub struct Identity {
    pub(crate) provider: Option<crate::dns::Provider>,
    pub(crate) lease: Arc<parking_lot::Mutex<Option<crate::dns::TxtLease>>>,
    pub(crate) names: Arc<[Identifier]>,
    pub(crate) kind: ChallengeType,
    pub(crate) current: Arc<ArcSwapOption<Credential>>,
    pub(crate) proof: Arc<ArcSwapOption<Proof>>,
    pub(crate) running: Arc<Mutex<()>>,
    pub(crate) maintenance: Arc<Mutex<()>>,
}

/// Serve the current credential for a covered DNS SNI. Disable the backend's
/// issuer cache so that a renewal takes effect on the next handshake.
/// TLS-ALPN-01 proofs are served separately on the validating TCP listener.
impl DynamicCertIssuer for Identity {
    async fn issue_cert(
        &self,
        ctx: CertificateIssuanceContext,
    ) -> Result<ServerAuthData, BoxError> {
        let name = ctx
            .client_hello
            .ext_server_domain()
            .context("missing managed TLS SNI")?;
        if !self.matches_dns_name(name) {
            return Err(BoxError::from_static_str("unrecognized managed TLS name"));
        }
        let cert = self.current().context("no valid managed TLS certificate")?;
        Ok(cert.as_ref().into())
    }
}

impl Identity {
    /// Challenge selected when creating this identity.
    pub fn challenge_type(&self) -> &ChallengeType {
        &self.kind
    }

    /// Match a DNS identifier, with a wildcard covering exactly one label.
    pub fn matches_dns_name(&self, name: &Domain) -> bool {
        if name.is_wildcard() {
            return false;
        }
        self.names
            .iter()
            .filter_map(Identifier::as_domain)
            .any(|id| {
                if !id.is_wildcard() {
                    return id == name;
                }
                id.labels().skip(1).eq(name.labels().skip(1))
            })
    }

    /// Present DNS-01 records with a built-in provider or wrap a custom
    /// Rama service with [`crate::dns::Provider::new`].
    pub fn dns01(
        names: impl IntoIterator<Item = Identifier>,
        provider: impl Into<crate::dns::Provider>,
    ) -> Result<Self, BoxError> {
        let mut identity = Self::new(names, ChallengeType::Dns01)?;
        identity.provider = Some(provider.into());
        Ok(identity)
    }

    pub fn http01(names: impl IntoIterator<Item = Identifier>) -> Result<Self, BoxError> {
        Self::new(names, ChallengeType::Http01)
    }

    pub fn tls_alpn01(names: impl IntoIterator<Item = Identifier>) -> Result<Self, BoxError> {
        Self::new(names, ChallengeType::TlsAlpn01)
    }

    fn new(
        names: impl IntoIterator<Item = Identifier>,
        kind: ChallengeType,
    ) -> Result<Self, BoxError> {
        let mut names: Vec<_> = names.into_iter().collect();
        names.sort_by_cached_key(|n| n.to_string().to_ascii_lowercase());
        names.dedup();
        if names.is_empty()
            || names.iter().any(|id| {
                !kind.validates(id)
                    || (kind != ChallengeType::Dns01
                        && id.as_domain().is_some_and(Domain::is_wildcard))
            })
        {
            return Err(BoxError::from_static_str(
                "expected identifiers valid for this ACME challenge",
            ));
        }
        Ok(Self {
            provider: None,
            lease: Arc::default(),
            names: names.into(),
            kind,
            current: Arc::default(),
            proof: Arc::default(),
            running: Arc::default(),
            maintenance: Arc::default(),
        })
    }

    /// True for clones maintained by the same worker. Use this to avoid
    /// pausing one worker twice when multiple listeners share it.
    pub fn shares_worker(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.running, &other.running)
    }

    /// Wait for current issuance, persistence and DNS cleanup to finish.
    /// Hold this guard through replacement or rollback. Existing credentials
    /// and incoming handshakes remain available. Acquire once per worker.
    /// A due renewal or ARI query will wait until the guard is dropped.
    pub async fn pause_maintenance(&self) -> impl Drop + Send + '_ {
        self.maintenance.lock().await
    }

    pub fn current(&self) -> Option<Arc<Credential>> {
        self.current.load_full().filter(|c| c.valid_at(now()))
    }

    /// Check for an active TLS-ALPN-01 challenge before peeking a ClientHello.
    pub fn validating_tls(&self) -> bool {
        matches!(self.proof.load().as_deref(), Some(Proof::Tls(..)))
    }

    /// Use exclusively on a ClientHello offering only acme-tls/1.
    pub fn tls_challenge(&self, sni: &str) -> Option<Arc<Credential>> {
        match self.proof.load().as_deref() {
            Some(Proof::Tls(domain, cert)) if domain.as_str().eq_ignore_ascii_case(sni) => {
                Some(cert.clone())
            }
            _ => None,
        }
    }

    fn answer(&self, req: &Request) -> Option<String> {
        if req.method() != Method::GET || req.uri().query().is_some() {
            return None;
        }
        let proof = self.proof.load();
        let Proof::Http(name, token, value) = proof.as_deref()? else {
            return None;
        };
        let path = req.uri().path_or_root();
        if path.strip_prefix("/.well-known/acme-challenge/")? != token {
            return None;
        }
        let mut hosts = req.headers().get_all("host").iter();
        let host = match hosts.next() {
            Some(value) => HostWithOptPort::try_from(value.as_bytes()).ok()?.host,
            None => req.uri().host()?.into_owned(),
        };
        if hosts.next().is_some()
            || req.uri().host().is_some_and(|h| h.into_owned() != host)
            || &Identifier::try_from(host).ok()? != name
        {
            return None;
        }
        Some(value.clone())
    }
}

impl Service<Request> for Identity {
    type Output = Response;
    type Error = Infallible;

    async fn serve(&self, req: Request) -> Result<Response, Infallible> {
        let mut response = Response::new(Body::empty());
        if let Some(value) = self.answer(&req) {
            response.headers_mut().insert(
                rama_http::header::CONTENT_TYPE,
                rama_http::HeaderValue::from_static("application/octet-stream"),
            );
            *response.body_mut() = Body::from(value);
        } else {
            *response.status_mut() = rama_http::StatusCode::NOT_FOUND;
        }
        Ok(response)
    }
}
