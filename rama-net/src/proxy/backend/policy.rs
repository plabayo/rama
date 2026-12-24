use super::{Assignment, BackendPicker, BackendPool, ClientIpHashPicker, LeastConnectionsPicker};
use crate::{address::SocketAddress, transport::TransportProtocol};
use std::{net::IpAddr, sync::Arc};

/// How to assign an eligible backend to one connection or HTTP exchange.
/// Built-ins use direct dispatch. Only a custom picker needs indirection.
pub struct BalancePolicy<T = SocketAddress, K = TransportProtocol>(Policy<T, K>);

type Select<T, K> = dyn Fn(&BackendPool<T, K>, K) -> Option<Assignment<T>> + Send + Sync;

enum Policy<T, K> {
    RoundRobin,
    LeastConnections(LeastConnectionsPicker),
    ClientIpHash,
    Custom(Arc<Select<T, K>>),
}

impl<T, K> Default for BalancePolicy<T, K> {
    fn default() -> Self {
        Self::round_robin()
    }
}

impl<T, K> Clone for BalancePolicy<T, K> {
    fn clone(&self) -> Self {
        // Each pool rotates ties independently. Custom pickers own their state.
        match &self.0 {
            Policy::RoundRobin => Self::round_robin(),
            Policy::LeastConnections(_) => Self::least_connections(),
            Policy::ClientIpHash => Self::client_ip_hash(),
            Policy::Custom(select) => Self(Policy::Custom(select.clone())),
        }
    }
}

impl<T, K> BalancePolicy<T, K> {
    /// Rotate eligible backends using the pool's round-robin cursor.
    pub const fn round_robin() -> Self {
        Self(Policy::RoundRobin)
    }

    /// Scan active assignments, rotating ties.
    pub const fn least_connections() -> Self {
        Self(Policy::LeastConnections(LeastConnectionsPicker::new()))
    }

    /// Select by client IP using the pool's affinity key.
    pub const fn client_ip_hash() -> Self {
        Self(Policy::ClientIpHash)
    }

    pub const fn requires_client_ip(&self) -> bool {
        matches!(self.0, Policy::ClientIpHash)
    }
}

impl<T: Clone + Eq, K: Copy + Eq> BalancePolicy<T, K> {
    /// Erase the picker once, keeping the candidate iterator monomorphized.
    /// The pool still rejects selections of unhealthy or draining members.
    /// Custom pickers see the pool candidates. For affinity based on the
    /// resolved client address, use [`Self::client_ip_hash`].
    pub fn custom(picker: impl BackendPicker<T, K> + 'static) -> Self {
        Self(Policy::Custom(Arc::new(move |pool, key| {
            pool.select_with(key, &picker)
        })))
    }

    /// Select a lease for the requested capability. Only client IP hashing
    /// requires an address. Release the lease when the assignment finishes.
    pub fn select(
        &self,
        pool: &BackendPool<T, K>,
        key: K,
        client: Option<IpAddr>,
        affinity_key: [u8; 16],
    ) -> Option<Assignment<T>> {
        match &self.0 {
            Policy::RoundRobin => pool.select(key),
            Policy::LeastConnections(picker) => pool.select_with(key, picker),
            Policy::ClientIpHash => {
                pool.select_with(key, &ClientIpHashPicker::with_key(client?, affinity_key))
            }
            Policy::Custom(select) => select(pool, key),
        }
    }
}
