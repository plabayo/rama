//! ACME Renewal Information (RFC 9773).

use rama_http::{Body, body::util::Limited};
use rama_utils::octets::kib;
use std::time::Duration;

use base64::{Engine as _, prelude::BASE64_URL_SAFE_NO_PAD as B64};
use jiff::Timestamp;
use rama_core::error::{BoxError, BoxErrorExt as _, ErrorContext as _};
use rama_crypto::dep::x509_parser::{certificate::X509Certificate, extensions::ParsedExtension};
use rama_http::{BodyExtractExt as _, service::client::HttpClientExt as _};
use serde::{Deserialize, Serialize};

use crate::{AcmeClient, client::get_retry_after_duration};

/// Preserve the sign octet of the DER INTEGER, including a leading zero.
pub fn certificate_id(cert: &X509Certificate<'_>) -> Option<String> {
    cert.extensions().iter().find_map(|ext| {
        let ParsedExtension::AuthorityKeyIdentifier(aki) = ext.parsed_extension() else {
            return None;
        };
        let key = aki.key_identifier.as_ref()?.0;
        (!key.is_empty()).then(|| format!("{}.{}", B64.encode(key), B64.encode(cert.raw_serial())))
    })
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct RenewalWindow {
    pub start: Timestamp,

    pub end: Timestamp,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RenewalInfo {
    pub suggested_window: RenewalWindow,
    #[serde(rename = "explanationURL")]
    pub explanation_url: Option<String>,
}

#[derive(Debug)]
struct TemporaryFailure;

impl std::fmt::Display for TemporaryFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("temporary ARI server failure")
    }
}

impl std::error::Error for TemporaryFailure {}

pub(crate) fn is_temporary(mut error: &(dyn std::error::Error + 'static)) -> bool {
    loop {
        if error.is::<TemporaryFailure>()
            || error.is::<tokio::time::error::Elapsed>()
            || error
                .downcast_ref::<std::io::Error>()
                .is_some_and(|e| e.kind() == std::io::ErrorKind::TimedOut)
        {
            return true;
        }
        let Some(source) = error.source() else {
            return false;
        };
        error = source;
    }
}

impl AcmeClient {
    /// Fetch the issuer's advice without a nonce or account signature.
    /// Call only for the current unexpired certificate.
    pub async fn renewal_info(
        &self,
        id: &str,
    ) -> Result<Option<(RenewalInfo, Duration)>, BoxError> {
        let Some(base) = &self.directory().renewal_info else {
            return Ok(None);
        };
        let (aki, serial) = id.split_once('.').context("invalid ARI identifier")?;
        for component in [aki, serial] {
            if component.is_empty() || B64.decode(component).is_err() {
                return Err(BoxError::from_static_str("invalid ARI identifier"));
            }
        }
        let url = format!("{}/{id}", base.trim_end_matches('/'));
        let response = self.https_client.get(url.as_str()).send().await?;
        if response.status().is_server_error() {
            return Err(TemporaryFailure.into());
        }
        if response.status() != 200 {
            return Err(BoxError::from_static_str("ARI request rejected"));
        }
        let delay =
            get_retry_after_duration(&response).context("missing or invalid ARI Retry-After")?;
        let response = response.map(|body| Body::new(Limited::new(body, kib(16))));
        let info = response.try_into_json::<RenewalInfo>().await?;
        if info.suggested_window.start >= info.suggested_window.end {
            return Err(BoxError::from_static_str("invalid ARI window"));
        }
        Ok(Some((
            info,
            delay.clamp(Duration::from_secs(60), Duration::from_secs(86400)),
        )))
    }
}

/// Persist the chosen instant together with the certificate so restarts and
/// repeated identical windows cannot move it further into the future.
#[derive(Debug, Default, Serialize, Deserialize)]
pub(crate) struct Schedule {
    pub window: Option<RenewalWindow>,
    #[serde(default)]
    pub earliest: i64,
    pub renew_at: i64,
    pub check_at: i64,
    failures: u8,
}

impl Schedule {
    pub(crate) fn fallback(start: i64, end: i64) -> Self {
        let lifetime = end - start;
        Self {
            renew_at: end - lifetime / if lifetime < 864000 { 2 } else { 3 },
            ..Self::default()
        }
    }

    pub(crate) fn update(&mut self, now: i64, end: i64, window: RenewalWindow, delay: Duration) {
        if self.window.as_ref() != Some(&window) {
            let at = rand::random_range(window.start.as_nanosecond()..window.end.as_nanosecond());
            self.renew_at = ((at.div_euclid(1_000_000_000)) as i64).min(end - 1);
            self.renew_at = self.renew_at.max(self.earliest);
            self.window = Some(window);
        }
        self.failures = 0;
        self.check_at = now + delay.as_secs() as i64;
    }

    pub(crate) fn error(&mut self, now: i64, temporary: bool) {
        let delay = if temporary && self.failures < 4 {
            self.failures += 1;
            30 << self.failures
        } else {
            self.failures = 0;
            21600
        };
        self.check_at = now + delay;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rama_crypto::{
        dep::x509_parser::prelude::FromDer as _,
        pki_types::{CertificateDer, pem::PemObject as _},
    };

    #[test]
    fn appendix_a_serial_has_a_sign_octet() {
        let der = CertificateDer::from_pem_slice(include_bytes!("../tests/ari.pem")).unwrap();
        let (_, cert) = X509Certificate::from_der(&der).unwrap();
        assert_eq!(
            certificate_id(&cert).unwrap(),
            "aYhba4dGQEHhs3uEe6CuLN4ByNQ.AIdlQyE"
        );
    }

    #[test]
    fn schedule_survives_restart_and_caps_retries() {
        let mut schedule = Schedule::fallback(0, 900);
        assert_eq!(schedule.renew_at, 450);
        let window = RenewalWindow {
            start: Timestamp::from_second(20).unwrap(),
            end: Timestamp::from_second(200).unwrap(),
        };
        schedule.update(0, 900, window.clone(), Duration::from_secs(90));
        let instant = schedule.renew_at;
        assert!((20..200).contains(&instant));
        let mut restored: Schedule =
            serde_json::from_slice(&serde_json::to_vec(&schedule).unwrap()).unwrap();
        restored.update(1, 900, window, Duration::from_secs(60));
        assert_eq!(instant, restored.renew_at);
        for delay in [60, 120, 240, 480, 21600] {
            restored.error(7, true);
            assert_eq!(restored.check_at, 7 + delay);
        }
        restored.error(9, false);
        assert_eq!(restored.check_at, 21609);
    }
}
