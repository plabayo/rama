use std::{sync::Arc, time::Duration};

use base64::{Engine as _, prelude::BASE64_URL_SAFE_NO_PAD as B64};
use rama_core::telemetry::tracing;
use rama_core::{
    Service,
    error::{BoxError, BoxErrorExt as _, ErrorContext as _},
    graceful::WeakScope,
};
use rama_crypto::{
    cert::sha256,
    dep::aws_lc_rs::{hmac, rand::SystemRandom},
    jose::{EcdsaKey, JWA},
};
use rama_http::{Request, Response};
use rama_utils::macros::generate_set_and_with;
use serde_json::json;
use tokio::time::{sleep, timeout};
use zeroize::Zeroizing;

use crate::{
    AcmeClient, AcmeProvider, Credential, Identity,
    identity::{Proof, Record, now, same_names},
    proto::{
        client::{CreateAccountOptions, NewOrderPayload},
        server::{AuthorizationStatus, ChallengeType, OrderStatus},
    },
    renewal::Schedule,
    store::{Directory, IntoStore, Store},
};

pub(crate) fn valid_directory(url: &str) -> bool {
    rama_net::uri::AbsoluteUriRef::parse_strict(url.as_bytes()).is_ok_and(|uri| {
        uri.scheme().eq_ignore_ascii_case("https")
            && uri.host().is_some_and(|host| !host.is_empty())
            && !uri.port().is_empty()
            && uri.userinfo().is_none()
            && uri.fragment().is_none()
    })
}

/// Account configuration for a directory. Supply the HTTPS transport when
/// running the worker so private PKI can use its own trust configuration.
#[derive(Clone)]
pub struct Issuer<S = Directory> {
    directory: String,
    store: S,
    terms: bool,
    contact: Vec<String>,
    binding: Option<(String, Zeroizing<Vec<u8>>)>,
}

impl Issuer {
    pub fn new<T: IntoStore>(directory: impl Into<String>, store: T) -> Issuer<T::Storage> {
        Issuer {
            directory: directory.into(),
            store: store.into_store(),
            terms: false,
            contact: vec![],
            binding: None,
        }
    }

    pub fn lets_encrypt<T: IntoStore>(store: T) -> Issuer<T::Storage> {
        Self::new(
            AcmeProvider::LetsEncryptProduction.as_directory_url(),
            store,
        )
    }
}

impl<S: Store> Issuer<S> {
    /// Wrap this issuer's store in authenticated encryption.
    pub fn encrypted(self, key: &[u8]) -> Result<Issuer<crate::store::Encrypted<S>>, BoxError> {
        Ok(Issuer {
            directory: self.directory,
            store: crate::store::Encrypted::new(self.store, key)?,
            terms: self.terms,
            contact: self.contact,
            binding: self.binding,
        })
    }

    generate_set_and_with! {
        /// Confirm acceptance of the issuer's published terms for a new account.
        pub fn terms_accepted(mut self, accepted: bool) -> Self {
            self.terms = accepted;
            self
        }
    }

    /// Append a contact URI for the account.
    pub fn add_contact(&mut self, uri: impl Into<String>) -> &mut Self {
        self.contact.push(uri.into());
        self
    }

    generate_set_and_with! {
        /// Bind a new account to the CA's identifier and unpadded base64url MAC key.
        pub fn external_account(mut self, kid: impl Into<String>, key: &str) -> Result<Self, BoxError> {
            let key = Zeroizing::new(B64.decode(key)?);
            if key.is_empty() {
                return Err(BoxError::from_static_str("empty ACME external account key"));
            }

            self.binding = Some((kid.into(), key));
            Ok(self)
        }
    }

    fn key(&self, identity: Option<&Identity>) -> Result<String, BoxError> {
        let names = identity.map(|i| {
            i.names
                .iter()
                .map(|n| n.to_string().to_ascii_lowercase())
                .collect::<Vec<_>>()
        });
        let hash = sha256(&serde_json::to_vec(&(
            &self.directory,
            self.binding.as_ref().map(|(kid, _)| kid),
            names,
        ))?);
        Ok(format!(
            "{}-{}",
            if identity.is_some() {
                "identity"
            } else {
                "account"
            },
            B64.encode(hash)
        ))
    }

    async fn account<'a>(&self, client: &'a AcmeClient) -> Result<crate::Account<'a>, BoxError> {
        let name = self.key(None)?;
        let _lock = crate::store::lock(&self.store, &name).await?;
        let existing = self.store.read(&name).await.map_err(Into::into)?;
        if let Some(bytes) = existing.as_ref() {
            let key = EcdsaKey::from_pkcs8_der(JWA::ES256, bytes, SystemRandom::new())?;
            match client.load_account(key).await {
                Ok(account) => return Ok(account),
                Err(crate::ClientError::Problem(
                    crate::proto::server::Problem::AccountDoesNotExist(_),
                )) => {}
                Err(error) => return Err(error.into()),
            }
        }

        let directory = client.directory();
        if let Some(meta) = &directory.meta {
            if !self.terms
                && let Some(url) = &meta.terms_of_service
            {
                return Err(format!("review ACME terms at {url} before accepting them").into());
            }
            if meta.external_account_required == Some(true) && self.binding.is_none() {
                return Err(BoxError::from_static_str(
                    "issuer requires external account binding",
                ));
            }
        }

        let key = if let Some(bytes) = existing {
            EcdsaKey::from_pkcs8_der(JWA::ES256, &bytes, SystemRandom::new())?
        } else {
            // Persist first so an interrupted newAccount can reuse the same key.
            let key = EcdsaKey::generate()?;
            self.store
                .write(&name, key.pkcs8_der()?.as_ref())
                .await
                .map_err(Into::into)?;
            key
        };
        let external_account_binding = if let Some((kid, secret)) = &self.binding {
            let protected = B64.encode(serde_json::to_vec(
                &json!({"alg":"HS256","kid":kid,"url":directory.new_account}),
            )?);
            let payload = B64.encode(serde_json::to_vec(&key.create_jwk())?);
            let mac = hmac::Key::new(hmac::HMAC_SHA256, secret);
            let signature =
                B64.encode(hmac::sign(&mac, format!("{protected}.{payload}").as_bytes()).as_ref());
            Some(json!({"protected":protected,"payload":payload,"signature":signature}))
        } else {
            None
        };
        let account = client
            .create_or_load_account(
                key,
                CreateAccountOptions {
                    contact: (!self.contact.is_empty()).then(|| self.contact.clone()),
                    terms_of_service_agreed: self.terms.then_some(true),
                    external_account_binding,
                    ..Default::default()
                },
            )
            .await?;
        Ok(account)
    }

    async fn issue(
        &self,
        account: &crate::Account<'_>,
        id: &Identity,
        replaces: Option<String>,
        journal: Option<&crate::dns::JournalStore>,
    ) -> Result<Record, BoxError> {
        let request = |replaces| NewOrderPayload {
            identifiers: id.names.to_vec(),
            replaces,
            ..Default::default()
        };
        let mut order = match account.try_new_order(request(replaces.clone())).await {
            Err(crate::ClientError::Problem(crate::proto::server::Problem::AlreadyReplaced(_)))
                if replaces.is_some() =>
            {
                // A prior order may have succeeded before its generation was persisted.
                account.try_new_order(request(None)).await?
            }
            result => result?,
        };
        if !same_names(&id.names, &order.state().identifiers) {
            return Err(BoxError::from_static_str("unexpected order names"));
        }
        if order.state().status == OrderStatus::Pending {
            for auth in order.get_authorizations().await? {
                if auth.status == AuthorizationStatus::Valid {
                    continue;
                }
                let requested = if auth.wildcard == Some(true) {
                    crate::proto::common::Identifier::dns(
                        auth.identifier
                            .as_domain()
                            .context("wildcard requires DNS")?
                            .try_as_wildcard()?,
                    )
                } else {
                    auth.identifier.clone()
                };
                if auth.status != AuthorizationStatus::Pending || !id.names.contains(&requested) {
                    return Err(BoxError::from_static_str("unexpected ACME authorization"));
                }
                let mut challenge = auth
                    .challenges
                    .into_iter()
                    .find(|c| c.r#type == id.kind)
                    .context("ACME challenge unavailable")?;
                if challenge.token.len() < 22
                    || !challenge
                        .token
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
                {
                    return Err(BoxError::from_static_str("invalid ACME challenge token"));
                }
                if id.kind == ChallengeType::Dns01 {
                    id.validate_dns(
                        &order,
                        &auth.identifier,
                        &mut challenge,
                        journal.context("missing DNS journal")?,
                    )
                    .await?;
                    continue;
                }
                let proof = match id.kind {
                    ChallengeType::Http01 => Proof::Http(
                        auth.identifier,
                        challenge.token.clone(),
                        order
                            .create_key_authorization(&challenge)?
                            .as_str()
                            .to_owned(),
                    ),
                    ChallengeType::TlsAlpn01 => {
                        let (key, cert) =
                            order.create_tls_challenge_data(&challenge, &auth.identifier)?;
                        Proof::Tls(
                            auth.identifier.tls_alpn_server_name()?,
                            Arc::new(Credential {
                                key,
                                chain: vec![cert.der().clone()],
                                start: now(),
                                expires: now() + 600,
                            }),
                        )
                    }
                    _ => return Err(BoxError::from_static_str("unsupported challenge")),
                };
                id.proof.store(Some(Arc::new(proof)));
                let _clear = ClearProof(id);
                order.finish_challenge(&mut challenge).await?;
            }
            order.wait_until_all_authorizations_finished().await?;
        }
        if order.state().status != OrderStatus::Ready
            || !same_names(&id.names, &order.state().identifiers)
        {
            return Err(BoxError::from_static_str(
                "unexpected ACME order before finalization",
            ));
        }

        let (key, csr) = order.create_csr()?;
        order.finalize(csr.der()).await?;
        let chain = order.download_certificate_chain().await?;
        Ok(Record {
            key: key.secret_pkcs8_der().to_vec(),
            chain: chain.into_iter().map(|der| der.as_ref().to_vec()).collect(),
            schedule: Schedule::default(),
        })
    }

    /// Restore a cached credential without contacting the CA or starting a worker.
    pub async fn restore(&self, id: &Identity) -> Result<bool, BoxError> {
        let name = self.key(Some(id))?;
        let Some(bytes) = self.store.read(&name).await.map_err(Into::into)? else {
            return Ok(false);
        };
        let record: Record = serde_json::from_slice(&bytes).with_context(|| {
            format!("invalid ACME record {name}, restore from backup or move it aside to reissue")
        })?;
        let (credential, _) = record.validate(&id.names).with_context(|| {
            format!("check ACME generation {name}, restore from backup or move it aside to reissue")
        })?;
        if !credential.valid_at(now()) {
            return Ok(false);
        }
        id.current.store(Some(Arc::new(credential)));
        Ok(true)
    }

    /// Maintain one shared identity until cancellation. Multiple listeners
    /// can run this on clones. Only one clone will perform issuance.
    pub async fn run<C>(&self, id: &Identity, scope: WeakScope, transport: C)
    where
        C: Service<Request, Output = Response, Error: std::error::Error + Send + Sync + 'static>
            + Clone,
    {
        let _worker = tokio::select! {
            biased;
            _=scope.cancelled()=>return,
            guard=id.running.lock()=>guard,
        };
        let mut backoff = 30;
        let mut expiry_warning = None;
        loop {
            // Hold the barrier until the proof is withdrawn and DNS cleanup finishes.
            // Backoff and renewal sleeps must never delay a handoff.
            let maintenance = tokio::select! {
                biased;
                _ = scope.cancelled() => return,
                guard = id.maintenance.lock() => guard,
            };
            let result = tokio::select! {
                biased;
                _ = scope.cancelled() => {
                    id.release_dns().await;
                    return;
                }
                result = timeout(Duration::from_secs(600), self.step(id, transport.clone())) => {
                    result.map_err(BoxError::from).and_then(|v| v)
                }
            };
            id.release_dns().await;
            drop(maintenance);

            let wait = match result {
                Ok(delay) => {
                    backoff = 30;
                    delay
                }
                Err(error) => {
                    tracing::warn!(%error,"ACME maintenance failed, retaining last valid certificate");
                    let wait = backoff;
                    backoff = (backoff * 2).min(3600);
                    wait
                }
            };
            let wait = if let Some(cert) = id.current.load_full() {
                let left = cert.expires - now();
                if left <= 0 {
                    tracing::error!(
                        expires = cert.expires,
                        "managed certificate expired, refusing new handshakes"
                    );
                    id.current.store(None);
                    wait
                } else if left <= 86400 {
                    if expiry_warning != Some(cert.expires) {
                        expiry_warning = Some(cert.expires);
                        tracing::warn!(
                            expires = cert.expires,
                            "managed certificate expires within a day"
                        );
                    }
                    wait.min(left as u64)
                } else {
                    wait.min((left - 86400) as u64)
                }
            } else {
                wait
            };
            tokio::select! {
                _=scope.cancelled()=>return,
                _=sleep(Duration::from_secs(wait))=>{}
            }
        }
    }

    async fn step<C>(&self, id: &Identity, transport: C) -> Result<u64, BoxError>
    where
        C: Service<Request, Output = Response, Error: std::error::Error + Send + Sync + 'static>,
    {
        let name = self.key(Some(id))?;
        let Some(_lock) = self.store.try_lock(&name).await.map_err(Into::into)? else {
            return Ok(5);
        };
        let mut replaces = None;
        let mut cached = None;
        if let Some(bytes) = self.store.read(&name).await.map_err(Into::into)? {
            let record: Record = serde_json::from_slice(&bytes).with_context(|| {
                format!(
                    "invalid ACME record {name}, restore from backup or move it aside to reissue"
                )
            })?;
            let (cert, ari) = record.validate(&id.names).with_context(|| {
                format!(
                    "check ACME generation {name}, restore from backup or move it aside to reissue"
                )
            })?;
            let start = cert.start;
            let end = cert.expires;
            let time = now();
            if start > time {
                return Ok((start - time) as u64);
            }
            if cert.valid_at(time) {
                if id
                    .current
                    .load()
                    .as_ref()
                    .is_none_or(|old| old.chain != cert.chain)
                {
                    id.current.store(Some(Arc::new(cert)));
                }
                let wake = record.schedule.renew_at.min(record.schedule.check_at);
                if wake > now() {
                    return Ok((wake - now()).max(1) as u64);
                }
                cached = Some((record, end, start));
            }
            replaces = ari;
        }

        // Persist a retry deadline before submitting the order. Repeated
        // crashes, invalid responses and failed disk commits must not exhaust
        // the CA's issuance limits. The identity guard covers both records.
        let retry_key = format!("{name}-retry");
        let (deadline, failures): (i64, u32) =
            match self.store.read(&retry_key).await.map_err(Into::into)? {
                Some(bytes) => serde_json::from_slice(&bytes).with_context(|| {
                    format!("invalid retry state {retry_key}, restore from backup or move it aside")
                })?,
                None => (0, 0),
            };
        if deadline > now() {
            return Ok((deadline - now()).max(1) as u64);
        }
        if !valid_directory(&self.directory) {
            return Err(BoxError::from_static_str(
                "expected an HTTPS ACME directory URL",
            ));
        }

        // A busy zone should not cause directory requests on every retry.
        // Allow ARI-only refreshes to proceed without acquiring DNS locks.
        let needs_order = cached
            .as_ref()
            .is_none_or(|(record, _, _)| record.schedule.renew_at <= now());
        let journal = if needs_order && let Some(provider) = &id.provider {
            let keys = provider.zone_keys(id)?;
            let Some(journal) = crate::dns::JournalStore::reserve(self.store.clone(), keys).await?
            else {
                return Ok(5);
            };
            Some(journal)
        } else {
            None
        };

        let client = timeout(
            Duration::from_secs(30),
            AcmeClient::try_new(&self.directory, transport),
        )
        .await??;
        if client.directory().renewal_info.is_none() {
            replaces = None;
        }
        if let Some((mut record, end, start)) = cached
            && record.schedule.renew_at > now()
        {
            self.refresh(
                &client,
                replaces.as_deref(),
                &mut record.schedule,
                end,
                start,
            )
            .await;
            self.persist(&name, &record).await?;
            let wake = record.schedule.renew_at.min(record.schedule.check_at);
            if wake > now() {
                return Ok((wake - now()).max(1) as u64);
            }
        }

        // An ARI refresh may move renewal into the present. Start a new
        // cycle to acquire the required zones before creating an order.
        if id.provider.is_some() && journal.is_none() {
            return Ok(1);
        }

        let account = self.account(&client).await?;

        // Persist the retry deadline before submitting an order so a restart
        // cannot immediately create a duplicate order.
        let delay = (300_i64 << failures.min(7)).min(21600);
        self.store
            .write(
                &retry_key,
                &serde_json::to_vec(&(now() + delay, failures.saturating_add(1)))?,
            )
            .await
            .map_err(Into::into)?;

        let mut record = self.issue(&account, id, replaces, journal.as_ref()).await?;
        let (cert, ari) = record.validate(&id.names).with_context(|| {
            format!("check ACME generation {name}, restore from backup or move it aside to reissue")
        })?;
        let start = cert.start;
        let end = cert.expires;
        record.schedule = Schedule::fallback(start, end);
        if record.schedule.renew_at <= now() {
            return Err(BoxError::from_static_str(
                "issuer returned an already due certificate",
            ));
        }

        // Apply the issuance floor even when a CA repeatedly sends past
        // windows for brand new certificates. Never postpone the fallback.
        record.schedule.earliest = (now() + 21600).min(record.schedule.renew_at);
        self.persist(&name, &record).await?;
        self.store
            .write(&retry_key, b"[0,0]")
            .await
            .map_err(Into::into)?;
        let time = now();
        if !cert.valid_at(time) {
            return Ok((start - time).max(1) as u64);
        }
        // Publish only after the new generation has reached durable storage.
        id.current.store(Some(Arc::new(cert)));

        self.refresh(&client, ari.as_deref(), &mut record.schedule, end, start)
            .await;
        self.persist(&name, &record).await?;
        Ok((record.schedule.renew_at.min(record.schedule.check_at) - now()).max(1) as u64)
    }

    async fn persist(&self, name: &str, record: &Record) -> Result<(), BoxError> {
        self.store
            .write(name, &Zeroizing::new(serde_json::to_vec(record)?))
            .await
            .map_err(Into::into)
    }

    async fn refresh(
        &self,
        client: &AcmeClient,
        ari: Option<&str>,
        schedule: &mut Schedule,
        end: i64,
        start: i64,
    ) {
        if let Some(ari) = ari
            && end > now()
            && client.directory().renewal_info.is_some()
        {
            match timeout(Duration::from_secs(15), client.renewal_info(ari)).await {
                Ok(Ok(Some((info, delay)))) => {
                    if let Some(url) = info.explanation_url {
                        tracing::info!(%url,"ACME renewal explanation");
                    }
                    schedule.update(now(), end, info.suggested_window, delay);
                }
                Ok(Err(err)) => {
                    tracing::warn!(%err,"ACME renewal advice unavailable");
                    schedule.error(now(), crate::renewal::is_temporary(err.as_ref()));
                    schedule.renew_at = schedule
                        .renew_at
                        .min(Schedule::fallback(start, end).renew_at);
                }
                _ => {
                    schedule.error(now(), true);
                    schedule.renew_at = schedule
                        .renew_at
                        .min(Schedule::fallback(start, end).renew_at);
                }
            }
        } else {
            schedule.check_at = end;
            schedule.renew_at = schedule
                .renew_at
                .min(Schedule::fallback(start, end).renew_at);
        }
    }
}

struct ClearProof<'a>(&'a Identity);

impl Drop for ClearProof<'_> {
    fn drop(&mut self) {
        self.0.proof.store(None);
    }
}

#[cfg(test)]
mod tests;
