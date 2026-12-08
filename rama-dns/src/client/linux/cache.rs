use crate::client::resolver::ServiceBindingRecord;
use std::{
    hash::{Hash, Hasher},
    sync::Arc,
    time::{Duration, Instant},
};

use moka::{Equivalent, Expiry, sync::Cache};
use rama_net::address::{Domain, Ipv6AddrWithOptZone};

use crate::wire::{Name, Txt};

/// Linux-only DNS response cache.
///
/// Stores positive and negative results keyed on `(domain, record-kind)`,
/// with per-entry expiry derived from the DNS response TTL (clamped to the
/// configured maxima).
#[derive(Debug, Clone)]
pub(super) struct LinuxDnsCache {
    entries: Cache<CacheKey, CacheEntry, ahash::RandomState>,
}

impl LinuxDnsCache {
    pub(super) fn new(max_capacity: u64, positive_ttl: Duration, negative_ttl: Duration) -> Self {
        Self {
            entries: Cache::builder()
                .max_capacity(max_capacity)
                .expire_after(EntryExpiry {
                    positive_ttl,
                    negative_ttl,
                })
                .build_with_hasher(ahash::RandomState::default()),
        }
    }

    pub(super) fn get_ipv4(&self, domain: &Domain) -> Option<CacheLookup<std::net::Ipv4Addr>> {
        self.lookup(domain, RecordKind::Ipv4, |value| match value {
            CacheValue::Ipv4(values) => Some(values.clone()),
            _ => None,
        })
    }

    pub(super) fn insert_ipv4(
        &self,
        domain: Domain,
        values: Vec<std::net::Ipv4Addr>,
        ttl: Option<Duration>,
    ) {
        self.insert(
            domain,
            RecordKind::Ipv4,
            CacheValue::Ipv4(Arc::<[std::net::Ipv4Addr]>::from(values)),
            ttl,
        );
    }

    pub(super) fn get_ipv6(&self, domain: &Domain) -> Option<CacheLookup<Ipv6AddrWithOptZone>> {
        self.lookup(domain, RecordKind::Ipv6, |value| match value {
            CacheValue::Ipv6(values) => Some(values.clone()),
            _ => None,
        })
    }

    pub(super) fn insert_ipv6(
        &self,
        domain: Domain,
        values: Vec<Ipv6AddrWithOptZone>,
        ttl: Option<Duration>,
    ) {
        self.insert(
            domain,
            RecordKind::Ipv6,
            CacheValue::Ipv6(Arc::<[Ipv6AddrWithOptZone]>::from(values)),
            ttl,
        );
    }

    pub(super) fn get_txt(&self, domain: &Domain) -> Option<CacheLookup<Txt>> {
        self.lookup(domain, RecordKind::Txt, |value| match value {
            CacheValue::Txt(values) => Some(values.clone()),
            _ => None,
        })
    }

    pub(super) fn insert_txt(&self, domain: Domain, values: Vec<Txt>, ttl: Option<Duration>) {
        self.insert(
            domain,
            RecordKind::Txt,
            CacheValue::Txt(Arc::<[Txt]>::from(values)),
            ttl,
        );
    }

    pub(super) fn get_cname(&self, domain: &Domain) -> Option<CacheLookup<Name>> {
        self.lookup(domain, RecordKind::Cname, |value| match value {
            CacheValue::Cname(values) => Some(values.clone()),
            _ => None,
        })
    }

    pub(super) fn insert_cname(&self, domain: Domain, values: Vec<Name>, ttl: Option<Duration>) {
        self.insert(
            domain,
            RecordKind::Cname,
            CacheValue::Cname(Arc::from(values)),
            ttl,
        );
    }

    pub(super) fn get_svcb(&self, domain: &Domain) -> Option<CacheLookup<ServiceBindingRecord>> {
        self.lookup(domain, RecordKind::Svcb, |value| match value {
            CacheValue::Svcb(values) => Some(values.clone()),
            _ => None,
        })
    }

    pub(super) fn insert_svcb(
        &self,
        domain: Domain,
        values: Vec<ServiceBindingRecord>,
        ttl: Option<Duration>,
    ) {
        self.insert(
            domain,
            RecordKind::Svcb,
            CacheValue::Svcb(Arc::from(values)),
            ttl,
        );
    }

    pub(super) fn get_https(&self, domain: &Domain) -> Option<CacheLookup<ServiceBindingRecord>> {
        self.lookup(domain, RecordKind::Https, |value| match value {
            CacheValue::Https(values) => Some(values.clone()),
            _ => None,
        })
    }

    pub(super) fn insert_https(
        &self,
        domain: Domain,
        values: Vec<ServiceBindingRecord>,
        ttl: Option<Duration>,
    ) {
        self.insert(
            domain,
            RecordKind::Https,
            CacheValue::Https(Arc::from(values)),
            ttl,
        );
    }

    /// Insert a negative entry with an SOA-derived TTL.
    ///
    /// Per RFC 2308 §5 the caller must only invoke this when the response
    /// carries an SOA: there is no "default-TTL" fallback path here. The
    /// stored TTL is still clamped by the configured `negative_ttl` ceiling
    /// in [`EntryExpiry`].
    pub(super) fn insert_negative(&self, domain: Domain, kind: RecordKind, ttl: Duration) {
        if !is_cacheable(Some(ttl)) {
            return;
        }
        self.entries.insert(
            CacheKey::new(domain, kind),
            CacheEntry {
                value: CacheValue::Negative,
                explicit_ttl: Some(ttl),
            },
        );
    }

    fn lookup<T, F>(&self, domain: &Domain, kind: RecordKind, extract: F) -> Option<CacheLookup<T>>
    where
        F: FnOnce(&CacheValue) -> Option<Arc<[T]>>,
    {
        let entry = self.entries.get(&CacheLookupKey::new(domain, kind))?;
        match &entry.value {
            CacheValue::Negative => Some(CacheLookup::Negative),
            value => extract(value).map(CacheLookup::Positive),
        }
    }

    fn insert(&self, domain: Domain, kind: RecordKind, value: CacheValue, ttl: Option<Duration>) {
        if !is_cacheable(ttl) {
            return;
        }
        self.entries.insert(
            CacheKey::new(domain, kind),
            CacheEntry {
                value,
                explicit_ttl: ttl,
            },
        );
    }
}

/// A zero TTL means "do not cache": storing it would only hold memory until
/// the cache's next housekeeping evicts it.
fn is_cacheable(ttl: Option<Duration>) -> bool {
    ttl.is_none_or(|ttl| !ttl.is_zero())
}

#[derive(Debug)]
pub(super) enum CacheLookup<T> {
    Positive(Arc<[T]>),
    Negative,
}

/// `Domain` equality ignores a trailing dot, but a rooted name skips the
/// resolv.conf search list, so it can resolve differently.
#[derive(Debug, Clone, Hash, PartialEq, Eq)]
pub(super) struct CacheKey {
    domain: Domain,
    rooted: bool,
    kind: RecordKind,
}

impl CacheKey {
    pub(super) fn new(domain: Domain, kind: RecordKind) -> Self {
        let rooted = domain.is_fqdn();
        Self {
            domain,
            rooted,
            kind,
        }
    }
}

struct CacheLookupKey<'a> {
    domain: &'a Domain,
    rooted: bool,
    kind: RecordKind,
}

impl<'a> CacheLookupKey<'a> {
    fn new(domain: &'a Domain, kind: RecordKind) -> Self {
        Self {
            domain,
            rooted: domain.is_fqdn(),
            kind,
        }
    }
}

impl Hash for CacheLookupKey<'_> {
    fn hash<H: Hasher>(&self, state: &mut H) {
        let Self {
            domain,
            rooted,
            kind,
        } = self;
        domain.hash(state);
        rooted.hash(state);
        kind.hash(state);
    }
}

impl Equivalent<CacheKey> for CacheLookupKey<'_> {
    fn equivalent(&self, key: &CacheKey) -> bool {
        let Self {
            domain: lookup_domain,
            rooted: lookup_rooted,
            kind: lookup_kind,
        } = self;
        let CacheKey {
            domain: key_domain,
            rooted: key_rooted,
            kind: key_kind,
        } = key;

        lookup_kind == key_kind && lookup_rooted == key_rooted && *lookup_domain == key_domain
    }
}

#[derive(Debug, Clone, Copy, Hash, PartialEq, Eq)]
pub(super) enum RecordKind {
    Ipv4,
    Ipv6,
    Cname,
    Txt,
    Svcb,
    Https,
}

#[derive(Debug, Clone)]
struct CacheEntry {
    value: CacheValue,
    /// Per-entry expiry derived from the DNS response TTL, capped at the
    /// configured positive max. `None` when the resolver back-end could not
    /// surface a positive-record TTL.
    explicit_ttl: Option<Duration>,
}

#[derive(Debug, Clone)]
enum CacheValue {
    Ipv4(Arc<[std::net::Ipv4Addr]>),
    Ipv6(Arc<[Ipv6AddrWithOptZone]>),
    Cname(Arc<[Name]>),
    Txt(Arc<[Txt]>),
    Svcb(Arc<[ServiceBindingRecord]>),
    Https(Arc<[ServiceBindingRecord]>),
    Negative,
}

#[derive(Debug, Clone)]
struct EntryExpiry {
    positive_ttl: Duration,
    negative_ttl: Duration,
}

impl Expiry<CacheKey, CacheEntry> for EntryExpiry {
    fn expire_after_create(
        &self,
        _key: &CacheKey,
        value: &CacheEntry,
        _created_at: Instant,
    ) -> Option<Duration> {
        let bound = match value.value {
            CacheValue::Negative => self.negative_ttl,
            _ => self.positive_ttl,
        };
        let chosen = value
            .explicit_ttl
            .map_or(bound, |explicit| explicit.min(bound));
        Some(chosen)
    }
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use super::*;

    #[test]
    fn zero_ttl_answers_are_not_stored() {
        assert!(!is_cacheable(Some(Duration::ZERO)));
        assert!(is_cacheable(Some(Duration::from_secs(1))));
        // no TTL: the configured default applies
        assert!(is_cacheable(None));
    }

    #[test]
    fn zero_ttl_answers_take_no_cache_entry() {
        let cache = LinuxDnsCache::new(64, Duration::from_mins(1), Duration::from_mins(1));
        let domain = Domain::from_static("example.com");
        cache.insert_ipv4(
            domain.clone(),
            vec![Ipv4Addr::LOCALHOST],
            Some(Duration::ZERO),
        );
        cache.insert_negative(domain, RecordKind::Ipv6, Duration::ZERO);
        cache.entries.run_pending_tasks();
        assert_eq!(cache.entries.entry_count(), 0);
    }
}
