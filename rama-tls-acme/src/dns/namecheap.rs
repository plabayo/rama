//! Read the zone with [getHosts](https://www.namecheap.com/support/api/methods/domains-dns/get-hosts/)
//! before [setHosts](https://www.namecheap.com/support/api/methods/domains-dns/set-hosts/).
//! The provider warns “All host records that are not included into the API call
//! will be deleted”. Refuse updates when a sibling cannot round-trip.
//! See the [provider SDK](https://github.com/namecheap/go-namecheap-sdk).

use super::{TxtChallenge, TxtLease};
use rama_core::bytes::Bytes;
use rama_core::{
    Service,
    error::{BoxError, BoxErrorExt as _, ErrorContext as _},
};
use rama_http::{
    Request, Response,
    body::util::{BodyExt as _, Limited},
    service::client::HttpClientExt as _,
};
use rama_net::{address::Domain, uri::Uri};
use rama_utils::octets::mib;
use serde::{Deserialize, Serialize, ser::SerializeMap as _};
use std::sync::LazyLock;
use std::{borrow::Cow, net::Ipv4Addr, sync::Arc};
use tokio::sync::Mutex as AsyncMutex;
use zeroize::Zeroizing;

static API: LazyLock<Uri> =
    LazyLock::new(|| Uri::from_static("https://api.namecheap.com/xml.response"));

/// Credentials for a single API user. Keep the key out of Debug output.
pub struct NamecheapCredentials {
    pub user: String,
    pub api_key: Zeroizing<Box<str>>,
    pub client_ip: Ipv4Addr,
}

/// Each update replaces the entire zone. All writers must share one ACME
/// store. Concurrent changes through the dashboard or another store can be
/// lost. For direct use outside an issuer, clone a single provider per zone
/// so every writer shares the same lock. Supply a non-redirecting
/// HTTPS client. The zone must use Namecheap DNS and contain a persistent host.
#[derive(Clone)]
pub struct NamecheapDnsProvider<C> {
    client: C,
    zone: Arc<Zone>,
}

struct Zone {
    // Direct users can share a provider even without an issuer's store.
    update: AsyncMutex<()>,
    user: String,
    key: Zeroizing<Box<str>>,
    ip: String,
    domain: Domain,
}

impl<C> NamecheapDnsProvider<C> {
    pub fn new(client: C, zone: Domain, credentials: NamecheapCredentials) -> Self {
        Self {
            client,
            zone: Arc::new(Zone {
                update: AsyncMutex::new(()),
                user: credentials.user,
                key: credentials.api_key,
                ip: credentials.client_ip.to_string(),
                domain: zone,
            }),
        }
    }
}

#[derive(Deserialize)]
struct Reply<'a> {
    #[serde(rename = "@Status", borrow)]
    status: Cow<'a, str>,
    #[serde(rename = "CommandResponse", borrow)]
    response: CommandResponse<'a>,
}

#[derive(Deserialize)]
struct CommandResponse<'a> {
    #[serde(
        rename = "DomainDNSGetHostsResult",
        alias = "DomainDnsGetHostsResult",
        borrow
    )]
    hosts: Option<Hosts<'a>>,
    #[serde(
        rename = "DomainDNSSetHostsResult",
        alias = "DomainDnsSetHostsResult",
        borrow
    )]
    changed: Option<Changed<'a>>,
}

#[derive(Deserialize)]
struct Changed<'a> {
    #[serde(rename = "@IsSuccess")]
    success: bool,
    #[serde(rename = "@Domain", borrow)]
    domain: Cow<'a, str>,
}

#[derive(Deserialize, PartialEq, Eq)]
struct Hosts<'a> {
    #[serde(rename = "@EmailType")]
    mail: Option<String>,
    #[serde(rename = "@Domain", borrow)]
    domain: Cow<'a, str>,
    #[serde(rename = "@IsUsingOurDNS")]
    active: bool,
    #[serde(rename = "host", alias = "Host", default, borrow)]
    records: Vec<Host<'a>>,
}

#[derive(Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct Host<'a> {
    #[serde(rename = "@HostId", alias = "@HostID")]
    id: Option<String>,
    #[serde(rename = "@AssociatedAppTitle", default, borrow)]
    app: Cow<'a, str>,
    #[serde(rename = "@FriendlyName", default, borrow)]
    label: Cow<'a, str>,
    #[serde(rename = "@Name", borrow)]
    name: Cow<'a, str>,
    #[serde(rename = "@Type", borrow)]
    kind: Cow<'a, str>,
    #[serde(rename = "@Address", borrow)]
    address: Cow<'a, str>,
    #[serde(rename = "@MXPref", default, borrow)]
    preference: Cow<'a, str>,
    #[serde(rename = "@TTL", borrow)]
    ttl: Cow<'a, str>,
    #[serde(rename = "@IsDDNSEnabled", default)]
    dynamic: bool,
    #[serde(rename = "@IsActive", default)]
    active: Option<bool>,
}

fn parse_reply(bytes: &[u8]) -> Result<CommandResponse<'_>, BoxError> {
    let xml = std::str::from_utf8(bytes)?;
    let reply: Reply<'_> = quick_xml::de::from_str(xml)
        .map_err(|_err| BoxError::from_static_str("invalid Namecheap response"))?;
    if reply.status != "OK" {
        return Err(BoxError::from_static_str("Namecheap DNS request failed"));
    }
    Ok(reply.response)
}

/// Stream numbered fields directly into the form encoder. XML attributes
/// borrow the response buffer unless unescaping is necessary.
struct Form<'a> {
    zone: &'a Zone,
    command: &'a str,
    hosts: &'a [Host<'a>],
}

impl Serialize for Form<'_> {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let zone = self.zone;
        let (sld, tld) = zone
            .domain
            .as_str()
            .split_once('.')
            .ok_or_else(|| serde::ser::Error::custom("expected DNS zone"))?;
        let mut fields = serializer.serialize_map(None)?;
        fields.serialize_entry("ApiUser", &zone.user)?;
        fields.serialize_entry("UserName", &zone.user)?;
        fields.serialize_entry("ApiKey", zone.key.as_ref())?;
        fields.serialize_entry("SLD", sld)?;
        fields.serialize_entry("TLD", tld)?;
        fields.serialize_entry("Command", self.command)?;
        fields.serialize_entry("ClientIp", &zone.ip)?;

        // Preserve the mode by omission for zones without mail records.
        if self.hosts.iter().any(|h| h.kind == "MX") {
            fields.serialize_entry("EmailType", "MX")?;
        }

        for (index, h) in self.hosts.iter().enumerate() {
            let n = index + 1;
            fields.serialize_entry(&format_args!("HostName{n}"), &h.name)?;
            fields.serialize_entry(&format_args!("RecordType{n}"), &h.kind)?;
            fields.serialize_entry(&format_args!("Address{n}"), &h.address)?;
            fields.serialize_entry(&format_args!("TTL{n}"), &h.ttl)?;
            if !h.preference.is_empty() {
                fields.serialize_entry(&format_args!("MXPref{n}"), &h.preference)?;
            }
        }
        fields.end()
    }
}

impl<C: Service<Request, Output = Response, Error: Into<BoxError>>> NamecheapDnsProvider<C> {
    async fn request(&self, command: &str, hosts: &[Host<'_>]) -> Result<Bytes, BoxError> {
        let res = self
            .client
            .post(API.clone())
            .form(&Form {
                zone: &self.zone,
                command,
                hosts,
            })
            .send()
            .await
            .map_err(|_err| BoxError::from_static_str("Namecheap transport failed"))?;
        if !res.status().is_success() {
            return Err(BoxError::from_static_str("Namecheap request rejected"));
        }
        let bytes = Limited::new(res.into_body(), mib(2))
            .collect()
            .await?
            .to_bytes();
        Ok(bytes)
    }

    fn hosts<'a>(&self, xml: &'a [u8]) -> Result<Hosts<'a>, BoxError> {
        let hosts = parse_reply(xml)?.hosts.context("missing Namecheap hosts")?;
        if !hosts.active
            || !hosts.domain.eq_ignore_ascii_case(self.zone.domain.as_str())
            || hosts.records.is_empty()
            || !matches!(hosts.mail.as_deref(), None | Some("NONE" | "MX"))
            || hosts.records.iter().any(|h| h.kind == "MX") != (hosts.mail.as_deref() == Some("MX"))
            || hosts.records.iter().any(|h| {
                h.dynamic
                    || !h.app.is_empty()
                    || !h.label.is_empty()
                    || !h
                        .ttl
                        .parse::<u32>()
                        .is_ok_and(|ttl| (60..=60000).contains(&ttl))
                    || h.active == Some(false)
                    || !matches!(
                        h.kind.as_ref(),
                        "A" | "AAAA" | "CNAME" | "TXT" | "MX" | "NS" | "ALIAS"
                    )
                    || (h.kind == "MX" && h.preference.is_empty())
            })
        {
            return Err(BoxError::from_static_str(
                "cannot safely round-trip Namecheap zone",
            ));
        }
        Ok(hosts)
    }

    async fn update(
        &self,
        txt: &TxtChallenge,
        create: Option<&super::journal::Journal>,
    ) -> Result<bool, BoxError> {
        let zone = self.zone.domain.as_str().trim_end_matches('.');
        let name = txt.name.as_str().trim_end_matches('.');
        let relative = name
            .split_at_checked(name.len().saturating_sub(zone.len()))
            .filter(|(_, suffix)| suffix.eq_ignore_ascii_case(zone))
            .and_then(|(prefix, _)| prefix.strip_suffix('.'))
            .filter(|prefix| !prefix.is_empty())
            .context("challenge outside Namecheap zone")?;

        let _guard = self.zone.update.lock().await;
        let xml = self.request("namecheap.domains.dns.getHosts", &[]).await?;
        let original = self.hosts(&xml)?;
        let mut matching = original.records.iter().enumerate().filter(|(_, h)| {
            h.kind == "TXT"
                && h.name.eq_ignore_ascii_case(relative)
                && h.address == txt.value.as_ref()
        });
        let index = matching.next().map(|(i, _)| i);
        if matching.next().is_some() {
            return Err(BoxError::from_static_str(
                "ambiguous Namecheap record ownership",
            ));
        }

        // An existing proof is borrowed. Removing an absent proof is a no-op.
        if matches!((index, create), (Some(_), Some(_)) | (None, None)) {
            return Ok(false);
        }

        // Re-read before taking ownership of the original vector. No need to
        // clone an entire zone to add or remove a single borrowed entry.
        let check = self.request("namecheap.domains.dns.getHosts", &[]).await?;
        if original != self.hosts(&check)? {
            return Err(BoxError::from_static_str(
                "Namecheap zone changed during update",
            ));
        }
        drop(check);

        let mut hosts = original.records;
        match (index, create.is_some()) {
            (Some(i), false) => {
                hosts.remove(i);
            }
            (None, true) => hosts.push(Host {
                id: None,
                app: Cow::Borrowed(""),
                label: Cow::Borrowed(""),
                name: Cow::Borrowed(relative),
                kind: Cow::Borrowed("TXT"),
                address: Cow::Borrowed(&txt.value),
                preference: Cow::Borrowed(""),
                ttl: Cow::Borrowed("300"),
                dynamic: false,
                active: None,
            }),
            _ => return Ok(false),
        }
        if hosts.is_empty() {
            return Err(BoxError::from_static_str(
                "Namecheap zone changed during update",
            ));
        }
        // Persist intent only after ruling out a borrowed TXT value.
        if let Some(journal) = create {
            journal.remember(txt, None).await?;
        }
        let reply = self
            .request("namecheap.domains.dns.setHosts", &hosts)
            .await?;
        let changed = parse_reply(&reply)?
            .changed
            .context("missing Namecheap update result")?;
        if !changed.success || !changed.domain.eq_ignore_ascii_case(zone) {
            return Err(BoxError::from_static_str("Namecheap DNS update failed"));
        }
        Ok(true)
    }
}

impl<C: Service<Request, Output = Response, Error: Into<BoxError>> + Clone>
    From<NamecheapDnsProvider<C>> for super::Provider
{
    fn from(provider: NamecheapDnsProvider<C>) -> Self {
        let key = super::journal::zone_key("namecheap", provider.zone.domain.as_str());
        Self::new(provider).in_zone(key)
    }
}

impl<C: Service<Request, Output = Response, Error: Into<BoxError>> + Clone> Service<TxtChallenge>
    for NamecheapDnsProvider<C>
{
    type Output = TxtLease;
    type Error = BoxError;

    async fn serve(&self, txt: TxtChallenge) -> Result<TxtLease, BoxError> {
        let mut journal =
            super::journal::Journal::open(&txt, "namecheap", self.zone.domain.as_str()).await?;
        if let Some(previous) = journal.pending.take() {
            self.update(&previous.txt.into(), None).await?;
            journal.clear().await?;
        }
        if !self.update(&txt, Some(&journal)).await? {
            return Ok(TxtLease::borrowed());
        }
        let config = self.clone();
        Ok(TxtLease::owned(async move {
            config.update(&txt, None).await?;
            journal.clear().await
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn xml_borrows_unescaped_fields() -> Result<(), BoxError> {
        let reply = parse_reply(br#"<ApiResponse Status="OK"><CommandResponse><DomainDNSGetHostsResult Domain="example.org" IsUsingOurDNS="true"><host Name="@" Type="TXT" Address="a&amp;b" TTL="300"/></DomainDNSGetHostsResult></CommandResponse></ApiResponse>"#)?;
        let hosts = reply.hosts.context("missing hosts")?;
        let host = &hosts.records[0];
        assert!(matches!(host.name, Cow::Borrowed("@")));
        assert!(matches!(host.kind, Cow::Borrowed("TXT")));
        assert_eq!(host.address, "a&b");
        Ok(())
    }
}
