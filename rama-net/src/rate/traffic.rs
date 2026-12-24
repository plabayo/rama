//! Rate and throughput settings shared by transport and application services.

use super::{ClientIpRateKey, KeyedRatePolicy};
use crate::stream::layer::{ThrottleBudget, ThrottleMode, ThrottledIo};
use rama_core::{
    Layer, Service,
    error::{BoxError, BoxErrorExt as _},
    extensions::ExtensionsRef,
    io::Io,
    layer::limit::policy::{ConcurrentCounter, ConcurrentPolicy, Policy, PolicyOutput, RatePolicy},
};
use rama_utils::rate::{Rate, RateLimiter};
use std::{
    net::IpAddr,
    num::{NonZeroU64, NonZeroUsize},
    sync::Arc,
    time::Duration,
};

/// Token bucket settings. Clones of the resulting policy share one budget.
#[derive(Clone, Copy, Debug)]
pub struct Quota {
    pub rate: Rate,
    pub burst: NonZeroU64,
    pub pace: bool,
    pub max_clients: NonZeroU64,
    pub idle: Duration,
    pub ipv6_prefix: u8,
}

impl Quota {
    pub fn new(rate: Rate) -> Self {
        Self {
            rate,
            burst: NonZeroU64::new(rate.units()).unwrap_or(NonZeroU64::MIN),
            pace: false,
            max_clients: NonZeroU64::new(65536).unwrap_or(NonZeroU64::MIN),
            idle: Duration::from_mins(1),
            ipv6_prefix: 64,
        }
    }

    pub fn shared(self) -> RatePolicy {
        let limiter = RateLimiter::new(self.rate, self.burst.get());
        if self.pace {
            RatePolicy::wait_with_limiter(limiter)
        } else {
            RatePolicy::abort_with_limiter(limiter)
        }
    }

    /// Missing client identity and exhausted tracking capacity fail closed.
    pub fn per_client(self) -> Arc<KeyedRatePolicy<ClientIpRateKey, IpAddr>> {
        let key = ClientIpRateKey::new().with_ipv6_prefix(self.ipv6_prefix);
        let mut policy = if self.pace {
            KeyedRatePolicy::wait(key, self.rate)
        } else {
            KeyedRatePolicy::abort(key, self.rate)
        };
        policy.set_burst(self.burst.get());
        policy.set_max_keys(self.max_clients.get());
        policy.set_idle_timeout(self.idle);
        policy.set_missing_key_allowed(false);
        Arc::new(policy)
    }
}

/// Byte budget for one direction. Shared modes spend from one bucket across clones.
#[derive(Clone, Debug)]
pub struct Bandwidth {
    pub mode: ThrottleMode,
    pub quantum: Option<u64>,
}

impl Bandwidth {
    pub fn budget(&self) -> ThrottleBudget {
        ThrottleBudget::new(self.mode.clone()).maybe_with_quantum(self.quantum)
    }

    pub fn new(mode: ThrottleMode) -> Self {
        Self {
            mode,
            quantum: None,
        }
    }
}

/// Admission and byte budgets for accepted byte streams. Each instance of this
/// layer shares its connection counter and rate policies across service clones.
#[derive(Clone, Debug, Default)]
pub struct Traffic {
    pub upload: Option<Bandwidth>,
    pub download: Option<Bandwidth>,
    pub connections: Option<RatePolicy>,
    pub per_client: Option<Arc<KeyedRatePolicy<ClientIpRateKey, IpAddr>>>,
    concurrent: Option<ConcurrentPolicy<(), ConcurrentCounter>>,
}

impl Traffic {
    pub fn set_max_connections(&mut self, max: NonZeroUsize) {
        self.concurrent = Some(ConcurrentPolicy::max(max.get()));
    }

    pub fn is_empty(&self) -> bool {
        self.upload.is_none()
            && self.download.is_none()
            && self.connections.is_none()
            && self.per_client.is_none()
            && self.concurrent.is_none()
    }
}

#[derive(Clone, Debug)]
pub struct TrafficService<S> {
    inner: S,
    limits: Arc<Traffic>,
}

impl<S> Layer<S> for Traffic {
    type Service = TrafficService<S>;

    fn layer(&self, inner: S) -> Self::Service {
        TrafficService {
            inner,
            limits: Arc::new(self.clone()),
        }
    }
}

// Retiring listeners stop queued admissions without interrupting admitted streams.
async fn admit_connection<I: ExtensionsRef + Send + 'static, P: Policy<I>>(
    policy: &P,
    input: I,
) -> Result<I, BoxError>
where
    P::Error: Into<BoxError>,
{
    let Some(scope) = rama_core::graceful::scope_context(input.extensions()) else {
        return Ok(admit(policy, input).await?.0);
    };
    tokio::select! {
        biased;
        _ = scope.cancelled() => Err(BoxError::from_static_str("connection admission cancelled")),
        result = admit(policy, input) => Ok(result?.0),
    }
}

async fn admit<I: Send + 'static, P: Policy<I>>(
    policy: &P,
    mut input: I,
) -> Result<(I, P::Guard), BoxError>
where
    P::Error: Into<BoxError>,
{
    loop {
        let checked = policy.check(input).await;
        input = checked.input;
        match checked.output {
            PolicyOutput::Ready(guard) => return Ok((input, guard)),
            PolicyOutput::Abort(error) => return Err(error.into()),
            PolicyOutput::Retry => tokio::task::yield_now().await,
        }
    }
}

impl<I, S> Service<I> for TrafficService<S>
where
    I: Io + ExtensionsRef,
    S: Service<ThrottledIo<I>, Error: Into<BoxError>>,
{
    type Output = S::Output;

    type Error = BoxError;

    async fn serve(&self, mut stream: I) -> Result<Self::Output, Self::Error> {
        let limits = &self.limits;
        let _slot = if let Some(policy) = &limits.concurrent {
            let (input, guard) = admit(policy, stream).await?;
            stream = input;
            Some(guard)
        } else {
            None
        };
        if let Some(policy) = &limits.per_client {
            stream = admit_connection(policy, stream).await?;
        }
        if let Some(policy) = &limits.connections {
            stream = admit_connection(policy, stream).await?;
        }
        let io = ThrottledIo::new(stream).with_budgets(
            limits.upload.as_ref().map(Bandwidth::budget),
            limits.download.as_ref().map(Bandwidth::budget),
        );
        self.inner.serve(io).await.map_err(Into::into)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rama_core::{
        extensions::Extensions,
        graceful::{Cause, Scope, attach_scope},
    };

    #[tokio::test]
    async fn cancellation_releases_a_paced_connection() {
        let scope = Scope::new();
        let input = Extensions::new();
        attach_scope(&input, &scope);
        let policy = RatePolicy::wait(Rate::per_sec(1));
        let input = admit_connection(&policy, input).await.unwrap();
        let mut queued = std::pin::pin!(admit_connection(&policy, input));
        tokio_test::assert_pending!(tokio_test::task::spawn(&mut queued).poll());
        scope.cancel(Cause::Owner);
        tokio::time::timeout(Duration::from_millis(100), queued)
            .await
            .unwrap()
            .unwrap_err();
    }
}
