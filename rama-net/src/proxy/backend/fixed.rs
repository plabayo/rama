use super::{Backend, BackendId, BackendPool, ProbePolicy};
use crate::address::SocketAddress;
use rama_core::{
    error::{BoxError, BoxErrorExt as _},
    futures::{StreamExt as _, stream},
    graceful::WeakScope,
};
use std::{num::NonZeroUsize, sync::Arc, time::Duration};

const PARALLEL: usize = 16;

impl<K: Copy + Eq + Send + Sync + 'static> BackendPool<SocketAddress, K> {
    /// Build a fixed pool for one capability and run initial readiness checks.
    /// With an interval, repeat checks until the scope closes or the last
    /// owner drops the pool. Without one, only the initial round runs.
    pub async fn fixed<F, Fut>(
        capability: K,
        addresses: impl IntoIterator<Item = SocketAddress>,
        probe: Option<Duration>,
        policy: ProbePolicy,
        scope: WeakScope,
        check: F,
    ) -> Result<Arc<Self>, BoxError>
    where
        F: Fn(SocketAddress) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = bool> + Send,
    {
        if policy.timeout.is_zero() {
            return Err(BoxError::from_static_str(
                "expected a positive probe timeout",
            ));
        }
        if probe == Some(Duration::ZERO) {
            return Err(BoxError::from_static_str(
                "expected backends and a positive probe interval",
            ));
        }
        let addresses = addresses.into_iter();
        let capacity = addresses.size_hint().0;
        let mut inventory = Vec::with_capacity(capacity);
        let mut ids = Vec::with_capacity(capacity);
        for address in addresses {
            if !address.is_concrete_endpoint() {
                return Err(format!("invalid backend: {address}").into());
            }
            // Stable IDs across inventory reordering. Reconcile rejects collisions.
            let mut id = 0xcbf29ce484222325u64;
            for byte in address.to_string().bytes() {
                id = (id ^ u64::from(byte)).wrapping_mul(0x100000001b3)
            }
            let id = BackendId {
                backend: id,
                incarnation: 1,
            };
            inventory.push(Backend {
                id,
                target: address,
                capabilities: vec![capability],
            });
            ids.push(id)
        }

        if inventory.is_empty() {
            return Err(BoxError::from_static_str("expected at least one backend"));
        }

        let pool = Arc::new(Self::new(
            NonZeroUsize::new(PARALLEL).unwrap_or(NonZeroUsize::MIN),
            policy,
        ));
        if !pool.reconcile(1, inventory) {
            return Err(BoxError::from_static_str(
                "duplicate backend address or identity",
            ));
        }

        // A healthy member can satisfy its initial threshold without waiting
        // through a full maintenance interval. Stop on the first failure.
        let checks = Arc::downgrade(&pool);
        let round = async move |attempts: usize| {
            let Some(pool) = checks.upgrade() else {
                return false;
            };
            stream::iter(ids.iter().copied())
                .for_each_concurrent(PARALLEL, |id| {
                    let pool = &pool;
                    let check = &check;
                    async move {
                        for _ in 0..attempts {
                            let mut passed = false;
                            let observed = &mut passed;
                            let result = pool
                                .probe(id, capability, |target| async move {
                                    *observed = check(target).await;
                                    *observed
                                })
                                .await;
                            if !passed || result != Some(false) {
                                break;
                            }
                        }
                    }
                })
                .await;
            true
        };

        tokio::select! {
            () = scope.cancelled() => {
                return Err(BoxError::from_static_str("scope closed during backend checks"));
            }
            _ = round(policy.successes.get()) => {}
        }

        if let Some(interval) = probe {
            scope.try_hold()?.into_spawn_cancellable_task(async move {
                loop {
                    tokio::time::sleep(interval).await;
                    if !round(1).await {
                        break;
                    }
                }
            });
        }

        Ok(pool)
    }
}
