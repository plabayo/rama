//! [List](https://developers.cloudflare.com/api/dns/records/methods/list/),
//! [create](https://developers.cloudflare.com/api/dns/records/methods/create/)
//! and [delete](https://developers.cloudflare.com/api/dns/records/methods/delete/)
//! individual TXT records. The API describes POST as “Create a new DNS record
//! for a zone.” Keep its record ID for cleanup and recheck ownership before
//! deleting. See also the [provider SDK](https://github.com/cloudflare/cloudflare-go/blob/main/dns/record.go).

use super::{
    Provider, TxtChallenge, TxtLease,
    journal::{Journal, Receipt, zone_key},
};
use rama_core::{
    Service,
    bytes::Bytes,
    error::{BoxError, BoxErrorExt as _, ErrorContext as _},
    telemetry::tracing,
};
use rama_http::{
    Request, Response, StatusCode,
    body::util::{BodyExt as _, Limited},
    headers::Authorization,
    service::client::HttpClientExt as _,
};
use rama_net::{uri::Uri, user::Bearer};
use rama_utils::octets::mib;
use serde::{Deserialize, Serialize, de::IgnoredAny};
use std::{borrow::Cow, str::FromStr, sync::LazyLock};

static ZONES: LazyLock<Uri> =
    LazyLock::new(|| Uri::from_static("https://api.cloudflare.com/client/v4/zones"));

/// A validated Cloudflare zone identifier. Only hexadecimal IDs may enter a path.
#[derive(Clone, Debug)]
pub struct CloudflareZoneId(Box<str>);

impl FromStr for CloudflareZoneId {
    type Err = BoxError;

    fn from_str(id: &str) -> Result<Self, BoxError> {
        if !valid_id(id) {
            return Err(BoxError::from_static_str("invalid Cloudflare zone ID"));
        }

        Ok(Self(id.into()))
    }
}

fn valid_id(id: &str) -> bool {
    id.len() == 32 && id.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Zone-scoped Cloudflare DNS API. Supply an HTTPS client without redirects.
#[derive(Clone)]
pub struct CloudflareDnsProvider<C> {
    client: C,
    endpoint: Uri,
    auth: Authorization<Bearer>,
}

impl<C> CloudflareDnsProvider<C> {
    pub fn new(client: C, zone: CloudflareZoneId, token: Bearer) -> Self {
        Self {
            client,
            endpoint: ZONES
                .clone()
                .with_additional_path_segment(String::from(zone.0))
                .with_additional_path_segment("dns_records"),
            auth: Authorization::new(token),
        }
    }

    fn record_url(&self, id: &str) -> Result<Uri, BoxError> {
        if !valid_id(id) {
            return Err(BoxError::from_static_str("invalid Cloudflare record ID"));
        }

        Ok(self.endpoint.clone().with_additional_path_segment(id))
    }
}

#[derive(Deserialize)]
struct Reply<T> {
    success: bool,
    result: Option<T>,
}

#[derive(Deserialize)]
struct Record<'a> {
    #[serde(borrow, default)]
    id: Cow<'a, str>,
    #[serde(borrow, default)]
    name: Cow<'a, str>,
    #[serde(borrow, default)]
    r#type: Cow<'a, str>,
    // Quoted TXT strings require unescaping. Plain strings borrow the body.
    #[serde(borrow)]
    content: Cow<'a, str>,
}

impl Record<'_> {
    fn matches(&self, txt: &TxtChallenge) -> bool {
        self.content
            .strip_prefix('"')
            .and_then(|v| v.strip_suffix('"'))
            .unwrap_or(&self.content)
            == txt.value.as_ref()
    }
}

#[derive(Deserialize)]
struct Created<'a> {
    #[serde(borrow)]
    id: Cow<'a, str>,
}

struct Existing {
    id: Option<String>,
}

#[derive(Serialize)]
struct Create<'a> {
    r#type: &'static str,
    name: &'a str,
    #[serde(serialize_with = "serialize_txt")]
    content: &'a str,
    ttl: u16,
}

// The [TXT create API](https://developers.cloudflare.com/api/dns/records/methods/create/)
// requires quoted character strings. An ACME proof is one unpadded
// base64url digest, so no DNS escaping or splitting is necessary.
fn serialize_txt<S: serde::Serializer>(proof: &str, serializer: S) -> Result<S::Ok, S::Error> {
    serializer.collect_str(&format_args!(r#""{proof}""#))
}

async fn body(response: Response) -> Result<Bytes, BoxError> {
    if !response.status().is_success() {
        return Err(BoxError::from_static_str("Cloudflare DNS request failed"));
    }

    Ok(Limited::new(response.into_body(), mib(1))
        .collect()
        .await?
        .to_bytes())
}

fn reply<'a, T: Deserialize<'a>>(bytes: &'a [u8]) -> Result<Option<T>, BoxError> {
    let reply: Reply<T> = serde_json::from_slice(bytes)?;
    if !reply.success {
        return Err(BoxError::from_static_str("Cloudflare DNS rejected change"));
    }

    Ok(reply.result)
}

fn checked<'a, T: Deserialize<'a>>(bytes: &'a [u8]) -> Result<T, BoxError> {
    reply(bytes)?.context("missing Cloudflare result")
}

impl<C: Service<Request, Output = Response, Error: Into<BoxError>> + Clone>
    CloudflareDnsProvider<C>
{
    async fn lookup(&self, txt: &TxtChallenge) -> Result<Option<Existing>, BoxError> {
        let name = txt.name.as_str().trim_end_matches('.');
        let mut list = self.endpoint.clone();
        {
            let mut query = list.query_mut();
            query.push_pair("type", "TXT");
            query.push_pair("name", name);
            query.push_pair("per_page", "100");
        }

        let bytes = body(
            self.client
                .get(list)
                .typed_header(self.auth.clone())
                .send()
                .await?,
        )
        .await?;
        let records = checked::<Vec<Record<'_>>>(&bytes)?;
        if records.len() >= 100 {
            return Err(BoxError::from_static_str(
                "incomplete Cloudflare TXT record set",
            ));
        }
        let mut matching = records.into_iter().filter(|r| r.matches(txt));
        let record = matching.next();
        if matching.next().is_some() {
            return Err(BoxError::from_static_str(
                "ambiguous Cloudflare TXT ownership",
            ));
        }
        Ok(record.map(|r| Existing {
            id: (!r.id.is_empty()).then(|| r.id.into_owned()),
        }))
    }

    async fn recover(&self, receipt: Receipt) -> Result<(), BoxError> {
        let txt = receipt.txt.into();
        let id = if let Some(id) = receipt.id {
            id
        } else {
            // A failed or interrupted POST may already have taken effect.
            let Some(id) = self.lookup(&txt).await? else {
                return Ok(());
            };
            id.id.context("missing Cloudflare cleanup ID")?
        };

        self.remove(self.record_url(&id)?, &txt).await
    }

    async fn remove(&self, url: Uri, txt: &TxtChallenge) -> Result<(), BoxError> {
        let res = self
            .client
            .get(url.clone())
            .typed_header(self.auth.clone())
            .send()
            .await?;
        if res.status() == StatusCode::NOT_FOUND {
            return Ok(());
        }

        let bytes = body(res).await?;
        let record: Record<'_> = checked(&bytes)?;
        if record.r#type != "TXT"
            || !record
                .name
                .eq_ignore_ascii_case(txt.name.as_str().trim_end_matches('.'))
            || !record.matches(txt)
        {
            tracing::warn!("Cloudflare challenge record changed, leaving it untouched");
            return Ok(());
        }

        let res = self
            .client
            .delete(url)
            .typed_header(self.auth.clone())
            .send()
            .await?;
        reply::<IgnoredAny>(&body(res).await?)?;
        Ok(())
    }
}

impl<C: Service<Request, Output = Response, Error: Into<BoxError>> + Clone>
    From<CloudflareDnsProvider<C>> for Provider
{
    fn from(provider: CloudflareDnsProvider<C>) -> Self {
        let key = zone_key("cloudflare", &provider.endpoint.as_str());
        Self::new(provider).in_zone(key)
    }
}

impl<C: Service<Request, Output = Response, Error: Into<BoxError>> + Clone> Service<TxtChallenge>
    for CloudflareDnsProvider<C>
{
    type Output = TxtLease;
    type Error = BoxError;

    async fn serve(&self, txt: TxtChallenge) -> Result<TxtLease, BoxError> {
        if txt.value.is_empty()
            || txt.value.len() > 255
            || !txt
                .value
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
        {
            return Err(BoxError::from_static_str("invalid DNS-01 proof"));
        }

        let mut journal = Journal::open(&txt, "cloudflare", &self.endpoint.as_str()).await?;
        if let Some(previous) = journal.pending.take() {
            self.recover(previous).await?;
            journal.clear().await?;
        }

        if self.lookup(&txt).await?.is_some() {
            return Ok(TxtLease::borrowed());
        }

        // Save intent before the POST. On a lost response, recover by TXT value.
        journal.remember(&txt, None).await?;
        let request = Create {
            r#type: "TXT",
            name: txt.name.as_str().trim_end_matches('.'),
            content: &txt.value,
            ttl: 60,
        };
        let res = self
            .client
            .post(self.endpoint.clone())
            .typed_header(self.auth.clone())
            .json(&request)
            .send()
            .await?;
        let bytes = body(res).await?;
        let Created { id } = checked(&bytes)?;
        let url = self.record_url(&id)?;

        if let Err(err) = journal.remember(&txt, Some(id.into_owned())).await {
            self.remove(url, &txt).await?;
            return Err(err);
        }

        let provider = self.clone();
        Ok(TxtLease::owned(async move {
            provider.remove(url, &txt).await?;
            journal.clear().await
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn escaped_fields_and_provider_errors() -> Result<(), BoxError> {
        let record: Record<'_> = checked(br#"{"success":true,"result":{"name":"\u005facme.example","type":"TXT","content":"\"proof\"","id":"abc"}}"#)?;
        assert_eq!(record.name, "_acme.example");
        assert_eq!(record.content, "\"proof\"");
        assert!(matches!(record.id, Cow::Borrowed("abc")));
        assert!(matches!(record.r#type, Cow::Borrowed("TXT")));

        let error = checked::<Vec<u8>>(br#"{"success":false,"result":null}"#).unwrap_err();
        assert_eq!(error.to_string(), "Cloudflare DNS rejected change");
        assert!(reply::<IgnoredAny>(br#"{"success":true}"#)?.is_none());
        Ok(())
    }
}
