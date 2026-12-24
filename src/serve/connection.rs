//! The scope every connection a service serves runs in.

use crate::{graceful::WeakScope, layer::ScopeLayer};
use rama_utils::macros::generate_set_and_with;
use std::time::Duration;

/// How long a connection may still run once it drains, unless configured otherwise.
pub const DEFAULT_CONNECTION_GRACE: Duration = Duration::from_secs(5);

/// The share either way by which a connection's max age is spread.
const MAX_AGE_JITTER: f64 = 0.1;

/// Runs each served connection in a scope below `parent` that starts draining once it is
/// `max_age` old, give or take a tenth so connections opened together do not drain together,
/// and is aborted at most `grace` after it starts draining for any reason, sooner when
/// `parent` reaches its own hard phase first; zero `max_age` sets no age.
#[must_use]
pub fn connection_scope(parent: &WeakScope, max_age: Duration, grace: Duration) -> ScopeLayer {
    ScopeLayer::new()
        .with_parent(parent.clone())
        .maybe_with_max_age((!max_age.is_zero()).then_some(max_age))
        .with_max_age_jitter(MAX_AGE_JITTER)
        .with_grace(grace)
}

use crate::{
    layer::{
        LimitLayer,
        limit::policy::{ConcurrentCounter, ConcurrentPolicy, RatePolicy},
    },
    net::stream::layer::{ThrottleLayer, ThrottleMode},
    utils::rate::Rate,
};

/// Admission, lifetime and throughput layers for a stream service.
/// Share a constructed stack to share its admission budget across listeners.
pub type ConnectionLayers = (
    Option<LimitLayer<RatePolicy>>,
    Option<LimitLayer<ConcurrentPolicy<(), ConcurrentCounter>>>,
    ScopeLayer,
    Option<ThrottleLayer>,
);

/// Compose transport limits outside protocol negotiation. For HTTP request
/// quotas, put a rate policy around the HTTP service instead.
pub fn connection_layers(
    scope: ScopeLayer,
    concurrent: usize,
    rate: Option<Rate>,
    throttle: Option<ThrottleLayer>,
) -> ConnectionLayers {
    (
        rate.map(|rate| LimitLayer::new(RatePolicy::abort(rate))),
        (concurrent > 0).then(|| LimitLayer::new(ConcurrentPolicy::max(concurrent))),
        scope,
        throttle,
    )
}

/// Admission, lifetime and throughput limits for new connections.
/// Zero disables the corresponding count, rate or timeout.
#[derive(Debug, Clone, Copy)]
pub struct ConnectionLimits {
    pub(super) concurrent: usize,
    pub(super) timeout: Option<Duration>,
    pub(super) connection_grace: Duration,
    pub(super) rate: u64,
    pub(super) throttle: u64,
}

impl Default for ConnectionLimits {
    fn default() -> Self {
        Self {
            concurrent: 0,
            timeout: None,
            connection_grace: DEFAULT_CONNECTION_GRACE,
            rate: 0,
            throttle: 0,
        }
    }
}

impl ConnectionLimits {
    /// An omitted lifetime uses the stream default. Zero disables expiry.
    pub fn max_age(&self) -> Duration {
        self.timeout.unwrap_or(Duration::from_secs(300))
    }

    /// Build reusable admission, scope and pacing layers for a stream service.
    /// Use `ThrottleLayer::symmetric` for duplex streams or `ThrottleLayer::read_only`
    /// for an ingress-only service.
    pub fn stream_layers(
        &self,
        scope: &WeakScope,
        throttle: fn(ThrottleMode) -> ThrottleLayer,
    ) -> ConnectionLayers {
        connection_layers(
            connection_scope(scope, self.max_age(), self.connection_grace),
            self.concurrent,
            Rate::try_per_sec(self.rate),
            Rate::try_per_sec(self.throttle).map(|rate| throttle(ThrottleMode::per_conn(rate))),
        )
    }

    generate_set_and_with! {
        /// Maximum number of active connections.
        pub fn concurrent(mut self, value: usize) -> Self {
            self.concurrent = value;
            self
        }
    }

    /// Active connection limit. Zero allows any number.
    pub fn concurrent(&self) -> usize {
        self.concurrent
    }

    generate_set_and_with! {
        /// Maximum connection age. None uses five minutes. Zero disables expiry.
        pub fn timeout(mut self, value: Option<Duration>) -> Self {
            self.timeout = value;
            self
        }
    }

    /// Configured connection age before applying the default. See [Self::max_age].
    pub fn timeout(&self) -> Option<Duration> {
        self.timeout
    }

    generate_set_and_with! {
        /// Drain time before a connection is aborted.
        pub fn connection_grace(mut self, value: Duration) -> Self {
            self.connection_grace = value;
            self
        }
    }

    /// Drain time before a connection is aborted.
    pub fn connection_grace(&self) -> Duration {
        self.connection_grace
    }

    generate_set_and_with! {
        /// Maximum new connections per second.
        pub fn rate(mut self, value: u64) -> Self {
            self.rate = value;
            self
        }
    }

    /// New connections per second. Zero disables rate limiting.
    pub fn rate(&self) -> u64 {
        self.rate
    }

    generate_set_and_with! {
        /// Bandwidth in bytes per second for each connection.
        pub fn throttle(mut self, value: u64) -> Self {
            self.throttle = value;
            self
        }
    }

    /// Bytes per second per connection. Zero disables throttling.
    pub fn throttle(&self) -> u64 {
        self.throttle
    }
}
