//! Coordinate a DNS writer across processes sharing the same ACME store.
//! A single outstanding receipt per zone also bounds recovery work.

use super::{Task, TxtChallenge};
use crate::store::Store;
use base64::{Engine as _, prelude::BASE64_URL_SAFE_NO_PAD as B64};
use rama_core::error::{BoxError, ErrorContext as _};
use rama_crypto::cert::sha256;
use rama_net::address::Domain;
use serde::{Deserialize, Serialize};
use std::{pin::Pin, sync::Arc};

#[derive(Serialize, Deserialize)]
pub(super) struct StoredTxt {
    pub(super) name: Domain,
    pub(super) value: Box<str>,
}

impl From<StoredTxt> for TxtChallenge {
    fn from(txt: StoredTxt) -> Self {
        Self::new(txt.name, txt.value)
    }
}

#[derive(Serialize, Deserialize)]
pub(super) struct Receipt {
    pub(super) txt: StoredTxt,
    pub(super) id: Option<String>,
}

type Open = Pin<Box<dyn Future<Output = Result<Journal, BoxError>> + Send>>;

#[derive(Clone)]
pub(crate) struct JournalStore(Arc<dyn Fn(String) -> Open + Send + Sync>);

impl std::fmt::Debug for JournalStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("JournalStore")
    }
}

pub(super) fn zone_key(provider: &str, zone: &str) -> String {
    let hash = B64.encode(sha256(zone.to_ascii_lowercase().as_bytes()));
    format!("dns-{provider}-{hash}")
}

type Guard = Arc<dyn Send + Sync>;

impl JournalStore {
    #[cfg(test)]
    pub(super) fn new<S: Store>(store: S) -> Self {
        Self::with_guards(store, Default::default())
    }

    /// Try all zone locks before creating an order. On contention, release
    /// any acquired locks so two multi-zone identities cannot deadlock.
    pub(crate) async fn reserve<S: Store>(
        store: S,
        keys: Vec<String>,
    ) -> Result<Option<Self>, BoxError> {
        let mut guards = std::collections::BTreeMap::new();
        for key in keys {
            if guards.contains_key(&key) {
                continue;
            }

            let Some(guard) = store.try_lock(&key).await.map_err(Into::into)? else {
                return Ok(None);
            };
            guards.insert(key, Arc::new(guard) as Guard);
        }

        Ok(Some(Self::with_guards(store, guards)))
    }

    fn with_guards<S: Store>(store: S, guards: std::collections::BTreeMap<String, Guard>) -> Self {
        Self(Arc::new(move |key| {
            let reserved = guards.get(&key).cloned();
            let store = store.clone();
            Box::pin(async move {
                // A custom service can delegate to a built-in provider
                // whose zone is known only at presentation time.
                let guard: Guard = match reserved {
                    Some(guard) => guard,
                    None => Arc::new(crate::store::lock(&store, &key).await?),
                };
                let pending = match store.read(&key).await.map_err(Into::into)? {
                    Some(bytes) => serde_json::from_slice(&bytes)
                        .with_context(|| format!("invalid DNS cleanup receipt {key}"))?,
                    None => None,
                };
                let save = Box::new(move |receipt: Option<Receipt>| -> Task {
                    let store = store.clone();
                    let key = key.clone();
                    Box::pin(async move {
                        store
                            .write(&key, &serde_json::to_vec(&receipt)?)
                            .await
                            .map_err(Into::into)
                    })
                });
                Ok(Journal {
                    pending,
                    save,
                    _guard: guard,
                })
            })
        }))
    }
}

pub(super) struct Journal {
    pub(super) pending: Option<Receipt>,
    save: Box<dyn Fn(Option<Receipt>) -> Task + Send + Sync>,
    _guard: Guard,
}

impl Journal {
    pub(super) async fn open(
        txt: &TxtChallenge,
        provider: &str,
        zone: &str,
    ) -> Result<Self, BoxError> {
        let Some(store) = &txt.journal else {
            return Ok(Self {
                pending: None,
                save: Box::new(|_| Box::pin(async { Ok(()) })),
                _guard: Arc::new(()),
            });
        };
        store.0(zone_key(provider, zone)).await
    }

    pub(super) async fn remember(
        &self,
        txt: &TxtChallenge,
        id: Option<String>,
    ) -> Result<(), BoxError> {
        (self.save)(Some(Receipt {
            txt: StoredTxt {
                name: txt.name.clone(),
                value: txt.value.clone(),
            },
            id,
        }))
        .await
    }

    pub(super) async fn clear(&self) -> Result<(), BoxError> {
        (self.save)(None).await
    }
}
