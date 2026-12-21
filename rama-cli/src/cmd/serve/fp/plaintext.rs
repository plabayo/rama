//! Only a short, host-bound runner grant can authorize a plaintext capture.
//! It grants neither site/CORS access nor authority to mint another grant.
use std::time::{SystemTime, UNIX_EPOCH};

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use rama::utils::collections::smallvec::SmallVec;
use rama::{
    extensions::ExtensionsRef,
    http::{Request, header::HOST},
};
use serde::Deserialize;

use super::CleartextConnection;

#[derive(Deserialize)]
struct GrantQuery<'a> {
    #[serde(rename = "rama-fp-http")]
    token: &'a str,
}

pub(super) fn authorized<B>(
    req: &Request<B>,
    secret: &str,
    cookie: Option<&str>,
    now: SystemTime,
) -> bool {
    if secret.is_empty() || !req.extensions().contains::<CleartextConnection>() {
        return false;
    }
    let Some(host) = req.headers().get(HOST).and_then(|v| v.to_str().ok()) else {
        return false;
    };
    let host = host.strip_suffix(":80").unwrap_or(host);
    let Some(token) = cookie.or_else(|| {
        req.uri()
            .query_params::<GrantQuery<'_>>()
            .ok()
            .map(|query| query.token)
    }) else {
        return false;
    };
    if token.len() != 54 {
        return false;
    }
    let mut buffer = [0; 40];
    let Ok(40) = URL_SAFE_NO_PAD.decode_slice(token, &mut buffer) else {
        return false;
    };
    let Ok(now) = now.duration_since(UNIX_EPOCH) else {
        return false;
    };
    let Some((expiry, mac)) = buffer.split_first_chunk::<8>() else {
        return false;
    };
    let expires = u64::from_be_bytes(*expiry);
    if !(1..=300).contains(&expires.saturating_sub(now.as_secs())) {
        return false;
    }
    let message = message(expiry, host);
    super::sites::storage_key(secret)
        .verify(&message, mac)
        .is_ok()
}

fn message(expiry: &[u8], host: &str) -> SmallVec<[u8; 64]> {
    let mut message = SmallVec::from_slice(b"rama-fp-http-v1\0");
    message.extend_from_slice(expiry);
    message.extend(host.bytes().map(|b| b.to_ascii_lowercase()));
    message
}

#[cfg(test)]
pub(super) fn test_grant(secret: &str, host: &str) -> String {
    let expiry = (SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
        + 300)
        .to_be_bytes();
    let mut mac = [0; 32];
    super::sites::storage_key(secret).sign(&message(&expiry, host), &mut mac);
    URL_SAFE_NO_PAD.encode([expiry.as_slice(), &mac].concat())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    // Cross-language fixtures from rama-fp/plaintext.py at 1800000000 UTC.
    const GRANT: &str = "AAAAAGtJ0yxR7w8B5vcTq96bEuPrhhGVgLhhxn_NZEcX4DFmD3OAog";

    #[test]
    fn grant_depends_only_on_host_transport_secret_and_five_minutes() {
        let now = UNIX_EPOCH + Duration::from_secs(1_800_000_000);
        let mut req = Request::builder()
            .header(HOST, "fp.ramaproxy.org:80")
            .uri(format!("/report?rama-fp-http={GRANT}"))
            .body(())
            .unwrap();
        assert!(!authorized(&req, "fixture", Some(GRANT), now));
        req.extensions().insert(CleartextConnection);
        for source in [None, Some(GRANT)] {
            assert!(authorized(&req, "fixture", source, now));
            assert!(authorized(
                &req,
                "fixture",
                source,
                now + Duration::from_secs(299)
            ));
            assert!(!authorized(
                &req,
                "fixture",
                source,
                now + Duration::from_secs(300)
            ));
            assert!(!authorized(
                &req,
                "fixture",
                source,
                now - Duration::from_secs(1)
            ));
            assert!(!authorized(&req, "other", source, now));
        }
        for value in ["fixture", "bad", "", &"A".repeat(54)] {
            assert!(!authorized(&req, "fixture", Some(value), now));
        }
        req.headers_mut()
            .insert(HOST, "h1.fp.ramaproxy.org".parse().unwrap());
        assert!(!authorized(&req, "fixture", None, now));
        assert!(!authorized(&req, "fixture", Some(GRANT), now));
    }
}
