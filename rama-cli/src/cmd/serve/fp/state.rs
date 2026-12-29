use std::{fmt, sync::Arc};

use rama::net::address::ip::geo::IpGeoDb;
use rama::{
    error::{BoxError, BoxErrorExt, ErrorContext},
    graceful::WeakScope,
};

use super::{data::DataSource, redacted_storage_auth, sites::Sites, storage::Storage};

#[derive(Clone)]
#[non_exhaustive]
pub(in crate::cmd::serve) struct State {
    pub(super) data_source: DataSource,
    pub(super) probe_http3: bool,
    pub(super) storage: Option<Storage>,
    pub(super) storage_auth: Option<String>,
    /// Optional IP geolocation database, configured via `RAMA_IP_GEO_DB`.
    pub(super) geo_db: Option<Arc<IpGeoDb>>,
    /// Other hosts of this service whose requests the report page probes.
    pub(super) sites: Option<Sites>,
}

impl fmt::Debug for State {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("State")
            .field("data_source", &self.data_source)
            .field("storage", &self.storage)
            .field(
                "storage_auth",
                &redacted_storage_auth(self.storage_auth.as_deref()),
            )
            .field("geo_db", &self.geo_db)
            .field("sites", &self.sites)
            .finish()
    }
}

impl State {
    /// Create a new instance of [`State`].
    pub(super) async fn new(
        pg_url: Option<String>,
        storage_auth: Option<&str>,
        scope: &WeakScope,
    ) -> Result<Self, BoxError> {
        if storage_auth.is_some_and(str::is_empty) {
            return Err(BoxError::from_static_str(
                "RAMA_FP_STORAGE_COOKIE must not be empty",
            ));
        }
        let storage = match pg_url {
            Some(pg_url) => Some(
                Storage::try_new(pg_url, scope)
                    .await
                    .context("create storage")?,
            ),
            None => None,
        };

        let geo_db = crate::utils::geo::load_geo_db_from_env();

        Ok(Self {
            data_source: DataSource::default(),
            probe_http3: false,
            storage,
            storage_auth: storage_auth.map(|s| s.to_owned()),
            geo_db,
            sites: None,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn state_debug_redacts_storage_auth() {
        let state = State {
            data_source: DataSource::default(),
            probe_http3: false,
            storage: None,
            storage_auth: Some("super-secret-cookie".to_owned()),
            geo_db: None,
            sites: None,
        };

        let formatted = format!("{state:?}");

        assert!(
            !formatted.contains("super-secret-cookie"),
            "debug leaked storage auth: {formatted}"
        );
        assert!(
            formatted.contains("<redacted>"),
            "debug missing storage auth redaction marker: {formatted}"
        );
    }

    #[tokio::test]
    async fn empty_storage_secret_is_rejected_before_starting_storage() {
        State::new(None, Some(""), &WeakScope::detached())
            .await
            .unwrap_err();
    }
}
