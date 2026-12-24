use super::TcpBalancer;
use parking_lot::Mutex;
use rama_core::{
    error::{BoxError, BoxErrorExt as _, ErrorExt as _},
    graceful::WeakScope,
};
use rama_net::{
    address::SocketAddress, proxy::backend::BackendPool, transport::TransportProtocol::Tcp,
};
use std::{
    sync::{Arc, Weak},
    time::Duration,
};

struct RequiredPool {
    pool: Weak<BackendPool<SocketAddress>>,
    minimum: usize,
}

/// Readiness conditions for a set of independently probed pools.
/// Register during construction and check the whole set immediately before
/// releasing traffic to a replacement generation. No assignments are made.
#[derive(Clone, Default)]
pub struct Readiness(Arc<Mutex<Vec<RequiredPool>>>);

impl Readiness {
    /// A zero minimum makes this pool optional.
    pub fn require(&self, balancer: &TcpBalancer, minimum: usize) {
        if minimum > 0 {
            self.0.lock().push(RequiredPool {
                pool: balancer.weak_pool(),
                minimum,
            });
        }
    }

    /// Re-evaluate every pool, including those that were healthy on a previous call.
    pub fn check(&self) -> Result<(), BoxError> {
        for (index, required) in self.0.lock().iter().enumerate() {
            let Some(pool) = required.pool.upgrade() else {
                continue;
            };
            let count = pool.healthy_count(Tcp);
            if count < required.minimum {
                return Err(BoxError::from_static_str("insufficient healthy backends")
                    .context_str_field("pool", index.to_string())
                    .context_str_field(
                        "backends",
                        pool.metrics(Tcp)
                            .iter()
                            .take(4)
                            .map(|m| m.target.to_string())
                            .collect::<Vec<_>>()
                            .join(", "),
                    )
                    .context_str_field("ready", count.to_string())
                    .context_str_field("required", required.minimum.to_string()));
            }
        }
        Ok(())
    }

    /// Give background probes a bounded time to meet consecutive-success
    /// thresholds. Cancellation prevents a successor committing during shutdown.
    pub async fn wait(&self, scope: &WeakScope, budget: Duration) -> Result<(), BoxError> {
        let start = tokio::time::Instant::now();
        loop {
            if scope.is_cancelled() {
                return Err(BoxError::from_static_str(
                    "cancelled during readiness checks",
                ));
            }
            let Err(error) = self.check() else {
                return Ok(());
            };
            let remaining = budget.saturating_sub(start.elapsed());
            if remaining.is_zero() {
                return Err(error);
            }
            tokio::select! {
                () = scope.cancelled() => return Err(BoxError::from_static_str("cancelled during readiness checks")),
                () = tokio::time::sleep(remaining.min(Duration::from_millis(50))) => {}
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rama_core::graceful::{Cause, Scope};
    use rama_net::proxy::backend::ProbePolicy;
    use std::{
        num::NonZeroUsize,
        sync::atomic::{AtomicBool, Ordering},
    };

    #[tokio::test]
    async fn all_pools_must_be_ready_together() {
        let scope = Scope::new();
        let readiness = Readiness::default();
        let mut pools = Vec::new();
        let enabled = Arc::new(AtomicBool::new(false));
        for index in 0..2 {
            let switch = enabled.clone();
            let balancer = TcpBalancer::fixed_with_policy(
                vec!["127.0.0.1:8080".parse().unwrap()],
                Some(Duration::from_millis(5)),
                ProbePolicy {
                    successes: NonZeroUsize::new(2).unwrap(),
                    ..ProbePolicy::default()
                },
                scope.clone_weak(),
                move |_| std::future::ready(index == 0 || switch.load(Ordering::Acquire)),
            )
            .await
            .unwrap();
            readiness.require(&balancer, 1);
            pools.push(balancer);
        }

        assert!(
            readiness
                .wait(&scope.clone_weak(), Duration::from_millis(30))
                .await
                .is_err()
        );
        enabled.store(true, Ordering::Release);
        readiness
            .wait(&scope.clone_weak(), Duration::from_secs(2))
            .await
            .unwrap();
        enabled.store(false, Ordering::Release);
        tokio::time::timeout(Duration::from_secs(2), async {
            while readiness.check().is_ok() {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .unwrap();
        drop(pools);
        scope.cancel(Cause::Owner);
        assert!(
            readiness
                .wait(&scope.clone_weak(), Duration::from_secs(30))
                .await
                .is_err()
        );
        scope.join().await.unwrap();
    }
}
