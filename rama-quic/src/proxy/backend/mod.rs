//! Route QUIC datagrams by destination connection ID across client port changes.
//!
//! Register an independent generator per backend incarnation. Configure a clone
//! on that endpoint with [EndpointConfig::with_cid_generator](crate::EndpointConfig::with_cid_generator).
//! The edge pins client-chosen Initial IDs temporarily. Server-issued IDs carry
//! a random 12-byte nonce and the first eight bytes of an HMAC-SHA256 tag.
//! Retry and rotated IDs route without inspecting encrypted NEW_CONNECTION_ID
//! frames or revealing a stable server label. Restore the keys and live routes
//! to resume routing server-issued IDs after an edge restart.
//!
//! A small direct-mapped cache remembers validated server CIDs. A miss
//! tries each registered key. For large fleets prefer
//! indexed [QUIC-LB](https://www.ietf.org/archive/id/draft-ietf-quic-load-balancers-22.html)
//! routing or a bounded directory populated before CID issuance.
//! A tag only selects an endpoint. It never authenticates the peer or replaces
//! [QUIC path validation](https://www.rfc-editor.org/rfc/rfc9000#section-8).

mod issued;
mod relay;

pub(crate) use issued::{IssuedCids, destination};
pub use relay::QuicBackendRelay;

use crate::{ConnectionIdGenerator, RandomConnectionIdGenerator};
use ahash::HashMap;
use rama_core::error::BoxError;
use rama_crypto::hmac::HmacSha2;
use rama_net::proxy::backend::BackendId;
use rama_quic_proto::{ConnectionId, InvalidCid, MAX_CID_SIZE};
use std::{collections::VecDeque, time::Duration};
use tokio::time::Instant;

/// Generates and recognises the 20-byte server IDs for one incarnation.
#[derive(Clone)]
pub struct RoutedConnectionIdGenerator(HmacSha2);

impl RoutedConnectionIdGenerator {
    /// Create a new independent key for a backend incarnation.
    pub fn try_new() -> Result<Self, BoxError> {
        HmacSha2::try_rand_256().map(Self)
    }

    /// Restore the same routing configuration on another ingress or endpoint.
    /// Use a random secret unique to this incarnation.
    pub fn from_key(key: &[u8; 32]) -> Self {
        Self(HmacSha2::new_256(key))
    }

    fn tag(&self, nonce: &[u8]) -> [u8; 32] {
        let mut mac = [0; 32];
        self.0.sign(nonce, &mut mac);
        mac
    }
}

impl ConnectionIdGenerator for RoutedConnectionIdGenerator {
    fn generate_cid(&mut self) -> ConnectionId {
        let mut cid = RandomConnectionIdGenerator::of_max_size().generate_cid();
        let tag = self.tag(&cid[..12]);
        cid[12..].copy_from_slice(&tag[..8]);
        cid
    }

    fn validate(&self, id: &ConnectionId) -> Result<(), InvalidCid> {
        if id.len() == MAX_CID_SIZE && self.tag(&id[..12])[..8] == id[12..] {
            Ok(())
        } else {
            Err(InvalidCid::new())
        }
    }

    #[inline(always)]
    fn cid_len(&self) -> usize {
        MAX_CID_SIZE
    }

    #[inline(always)]
    fn cid_lifetime(&self) -> Option<Duration> {
        Some(Duration::from_secs(60))
    }
}

/// Bounded Initial affinity and CID routing for a small set of remote endpoints.
/// The caller owns backend leases and supplies admission only on a new Initial.
/// Use a single router for all peers on one public socket.
pub struct QuicBackendRouter {
    issuers: IssuedCids<BackendId>,
    pins: HashMap<ConnectionId, BackendId>,
    expiry: VecDeque<(Instant, ConnectionId)>,
    limit: usize,
    lifetime: Duration,
    expired: u64,
    denied: u64,
    misses: u64,
}

impl QuicBackendRouter {
    /// Limit the number and lifetime of client-chosen destination IDs. The
    /// timeout should cover handshake retransmissions, including Retry.
    /// Reserve between 1 and 1024 slots for validated server IDs, rounded
    /// up to a power of two from the Initial limit. Only exact hits route.
    pub fn new(limit: usize, lifetime: Duration) -> Self {
        Self {
            issuers: IssuedCids::new(limit),
            lifetime,
            pins: HashMap::default(),
            expiry: VecDeque::new(),
            limit,
            expired: 0,
            denied: 0,
            misses: 0,
        }
    }

    /// Install a key before the backend becomes eligible. Register a fresh
    /// identity and key for a replacement. Duplicate identities are rejected.
    pub fn register(&mut self, id: BackendId, issuer: RoutedConnectionIdGenerator) -> bool {
        self.issuers.register(id, issuer)
    }

    /// Forget the key only after endpoint completion or forced shutdown.
    /// Keep old Initial pins until expiry so a delayed retry cannot switch backends.
    pub fn retire(&mut self, id: BackendId) {
        self.issuers.retire(id)
    }

    /// Initial pins still occupying capacity, including retired tombstones.
    #[inline(always)]
    pub fn active(&self) -> usize {
        self.pins.len()
    }

    /// Cumulative counts of expired pins, refused Initials and unknown established packets.
    pub fn counters(&self) -> (u64, u64, u64) {
        (self.expired, self.denied, self.misses)
    }

    /// Release expired pins during idle periods. Routing also does this on demand.
    pub fn expire(&mut self, now: Instant) {
        while let Some(&(until, id)) = self.expiry.front() {
            if until > now {
                break;
            }
            self.expiry.pop_front();
            self.pins.remove(&id);
            self.expired += 1;
        }
    }

    /// Resolve a complete UDP payload. Drop it on `None`. Use a monotonic clock.
    ///
    /// The one-shot callback runs only for a new, supported Initial when space
    /// is available. Select a ready backend and retain its assignment until
    /// retirement. Returning `None` pauses admissions without breaking old routes.
    /// The caller must still check that the returned identity has a live route.
    pub fn route(
        &mut self,
        bytes: &[u8],
        now: Instant,
        admit: impl FnOnce() -> Option<BackendId>,
    ) -> Option<BackendId> {
        self.expire(now);
        let (id, initial) = destination(bytes)?;
        if let Some(generation) = self.issuers.lookup(id) {
            return Some(generation);
        }
        if let Some(generation) = self.pins.get(&id) {
            return self.issuers.contains(*generation).then_some(*generation);
        }
        if !initial {
            self.misses += 1;
            return None;
        }
        let Some(generation) = (self.active() < self.limit).then(admit).flatten() else {
            self.denied += 1;
            return None;
        };
        if !self.issuers.contains(generation) {
            self.denied += 1;
            return None;
        }
        self.pins.insert(id, generation);
        self.expiry.push_back((now + self.lifetime, id));
        Some(generation)
    }
}

#[cfg(test)]
mod tests;
