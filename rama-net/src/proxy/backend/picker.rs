use super::{Backend, BackendId, BackendPicker};
use std::{
    hash::Hasher,
    net::IpAddr,
    sync::atomic::{AtomicUsize, Ordering},
};

/// Pick the eligible backend with the fewest active assignments.
///
/// Reuse one picker per pool and capability to rotate ties in eligible order.
/// A newly ready backend may receive a burst until its count catches up.
/// Counts include all capabilities of the backend, including connections still
/// being established. For multiplexed transports a single lease may cover an
/// entire endpoint, so this measures neither request load nor stream count.
#[derive(Debug, Default)]
pub struct LeastConnectionsPicker {
    next: AtomicUsize,
}

impl LeastConnectionsPicker {
    /// Create a shared cursor for one pool and capability.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            next: AtomicUsize::new(0),
        }
    }
}

impl<T, K> BackendPicker<T, K> for LeastConnectionsPicker {
    fn pick<'a>(
        &self,
        _: K,
        candidates: impl Iterator<Item = (&'a Backend<T, K>, usize)>,
    ) -> Option<BackendId>
    where
        T: 'a,
        K: 'a,
    {
        let start = self.next.load(Ordering::Relaxed);
        // Among ties prefer the next eligible index, wrapping at the end.
        let (index, (backend, _)) = candidates
            .enumerate()
            .min_by_key(|(i, (_, active))| (*active, i.wrapping_sub(start)))?;
        self.next.store(index + 1, Ordering::Relaxed);
        Some(backend.id)
    }
}

/// Pick a backend for one client IP using rendezvous hashing.
///
/// Pass the client address resolved by your ingress trust policy. Clients
/// sharing an IP also share affinity. IPv4-mapped IPv6 addresses use IPv4.
/// The score uses the logical backend ID, so inventory order and process
/// restarts preserve affinity when using the same key. For overlapping generations of one
/// backend, the largest eligible incarnation wins. Removing a backend only
/// remaps its clients. The exact address is used, including all IPv6 host bits.
/// By default placement is predictable. Use a private shared key across
/// instances when untrusted clients can choose from many source addresses.
#[derive(Clone, Copy)]
pub struct ClientIpHashPicker {
    hash: siphasher::sip::SipHasher13,
}

impl ClientIpHashPicker {
    /// Create a per-flow picker with deterministic placement.
    #[must_use]
    pub fn new(ip: IpAddr) -> Self {
        Self::with_key(ip, [0; 16])
    }

    /// Pre-hash the address before entering the pool lock.
    #[must_use]
    pub fn with_key(ip: IpAddr, key: [u8; 16]) -> Self {
        let mut hash = siphasher::sip::SipHasher13::new_with_key(&key);
        match ip.to_canonical() {
            IpAddr::V4(v) => hash.write(&v.octets()),
            IpAddr::V6(v) => hash.write(&v.octets()),
        }
        Self { hash }
    }
}

impl<T, K> BackendPicker<T, K> for ClientIpHashPicker {
    fn pick<'a>(
        &self,
        _: K,
        candidates: impl Iterator<Item = (&'a Backend<T, K>, usize)>,
    ) -> Option<BackendId>
    where
        T: 'a,
        K: 'a,
    {
        candidates.map(|(backend, _)| backend.id).max_by_key(|id| {
            (
                {
                    let mut h = self.hash;
                    h.write(&id.backend.to_be_bytes());
                    h.finish()
                },
                id.backend,
                id.incarnation,
            )
        })
    }
}
