use crate::{
    rate::{Bandwidth, Quota, Traffic},
    stream::layer::ThrottleMode,
};
use rama_core::error::BoxError;
use rama_roto::{Library, Object, Type};
use rama_utils::rate::{Rate, RateLimiter};
use std::{num::NonZeroUsize, time::Duration};

rama_roto::types! {
    fn register_types {
        /// An event budget. Each use creates a policy. Reuse an HTTP layer to share its counters.
        #[rust = "rama::net::rate::Quota"]
        type Quota = Quota;

        /// Byte pacing, independent per stream by default.
        #[rust = "rama::net::rate::Bandwidth"]
        type Bandwidth = Bandwidth;
    }
}

fn rate(binding: &str, units: u64, period: Duration, errors: &rama_roto::Diagnostics) -> Rate {
    if units == u64::MAX {
        errors.error_at(binding, "bandwidth exceeds the supported byte count");
        return Rate::per_sec(1);
    }
    Rate::try_new(units, period).unwrap_or_else(|| {
        errors.error_at(
            binding,
            "expected a positive rate and a period representable in nanoseconds",
        );
        Rate::per_sec(1)
    })
}

/// Register rate and bandwidth constructors for both listeners and HTTP routes.
pub fn register_traffic(lib: &mut Library) -> Result<(), BoxError> {
    if lib.is_registered::<Quota>() {
        return Ok(());
    }
    lib.register_time()?;
    lib.register_octets()?;
    register_types(lib)?;
    let events = lib.diagnostics();
    let bytes = events.clone();
    rama_roto::module!(lib, net, super::NET_DOC, {
        /// Allow this many events per period with an initial burst of the same size.
        #[rust = "rama::net::rate::Quota::new"]
        fn rate(events_per_period: u64, period: Duration) {
            Object::new(Quota::new(rate(
                "rate",
                events
                    .count("rate", events_per_period)
                    .map_or(1, |n| u64::from(n.get())),
                period,
                &events,
            )))
        }

        /// Pace bytes per period. Defaults to a full period of burst credit.
        #[rust = "rama::net::rate::Bandwidth::new"]
        fn bandwidth(bytes_per_period: u64, period: Duration) {
            Object::new(Bandwidth::new(ThrottleMode::per_conn(rate(
                "bandwidth",
                bytes_per_period,
                period,
                &bytes,
            ))))
        }
    })?;

    let burst = lib.diagnostics();
    let clients = burst.clone();
    let prefix = burst.clone();
    let idle = burst.clone();
    rama_roto::methods!(lib, Quota, {
        /// Set the maximum number of accumulated events.
        #[rust = "rama::net::rate::Quota"]
        fn burst(mut r, events: u64) {
            if let Some(n) = burst.count("burst", events) {
                r.make_mut().burst = n.into();
            }
            r
        }

        /// Wait for a token instead of rejecting excess traffic. Bound waiting with an outer timeout or concurrency limit.
        #[rust = "rama::net::rate::Quota"]
        fn pace(mut r) {
            r.make_mut().pace = true;
            r
        }

        /// Bound active clients for per-client limits. New clients fail closed at capacity. Default 65536.
        #[rust = "rama::net::rate::Quota::per_client"]
        fn max_clients(mut r, count: u64) {
            if let Some(n) = clients.count("max_clients", count) {
                r.make_mut().max_clients = n.into();
            }
            r
        }

        /// Group IPv6 clients by network prefix. Defaults to 64 bits.
        #[rust = "rama::net::rate::Quota::per_client"]
        fn ipv6_prefix(mut r, bits: u64) {
            if let Ok(bits @ 1..=128) = u8::try_from(bits) {
                r.make_mut().ipv6_prefix = bits;
            } else {
                prefix.error_at("ipv6_prefix", "ipv6_prefix must be between 1 and 128");
            }
            r
        }

        /// Expire idle clients after at least a full refill. Defaults to one minute.
        #[rust = "rama::net::rate::Quota::per_client"]
        fn idle_timeout(mut r, duration: Duration) {
            if duration.is_zero() {
                idle.error_at("idle_timeout", "client idle_timeout requires a positive duration");
            }
            r.make_mut().idle = duration;
            r
        }
    })?;

    let bytes = lib.diagnostics();
    let quantum = bytes.clone();
    rama_roto::methods!(lib, Bandwidth, {
        /// Limit accumulated bytes. Set before shared().
        #[rust = "rama::net::rate::Bandwidth::budget"]
        fn burst(mut b, bytes_per_burst: u64) {
            if let ThrottleMode::PerConn { burst, .. } = &mut b.make_mut().mode && (1..u64::MAX).contains(&bytes_per_burst) {
                *burst = bytes_per_burst;
            } else {
                bytes.error_at("burst", "set a positive byte burst below u64::MAX before shared()");
            }
            b
        }

        /// Cap the byte grant per operation. Smaller grants smooth shared transfers.
        #[rust = "rama::net::rate::Bandwidth::budget"]
        fn quantum(mut b, bytes: u64) {
            if !(1..u64::MAX).contains(&bytes) {
                quantum.error_at("quantum", "quantum requires a positive byte count below u64::MAX");
            }
            b.make_mut().quantum = Some(bytes);
            b
        }

        /// Spend one aggregate budget across all uses of this value within the process.
        #[rust = "rama::net::rate::Bandwidth::budget"]
        fn shared(mut b) {
            if let ThrottleMode::PerConn { rate, burst } = b.mode {
                b.make_mut().mode = ThrottleMode::shared(RateLimiter::new(rate, burst));
            }
            b
        }
    })
}

/// Register the same transport controls on any stream listener.
pub fn register_listener_limits<T: Type + AsMut<Traffic> + Clone>(
    lib: &mut Library,
) -> Result<(), BoxError> {
    register_traffic(lib)?;
    let errors = lib.diagnostics();
    rama_roto::methods!(lib, T, {
        /// Cap simultaneous sockets including handshakes and idle keep-alives. Close excess connections.
        fn max_connections(mut l, count: u64) {
            if let Some(n) = errors.count("max_connections", count).and_then(|n| NonZeroUsize::new(n.get() as usize)) {
                l.make_mut().as_mut().set_max_connections(n);
            }
            l
        }

        /// Use max_connections to bound sockets waiting for paced admission.
        /// Limit new sockets across this listener. Excess sockets are closed unless the rate uses pace().
        fn connection_rate(mut l, rate: Object<Quota>) {
            l.make_mut().as_mut().connections = Some(rate.shared());
            l
        }

        /// Use max_connections to bound sockets waiting for paced admission.
        /// Limit new sockets per directly connected client before reading application headers.
        fn connection_rate_per_client(mut l, rate: Object<Quota>) {
            l.make_mut().as_mut().per_client = Some(rate.per_client());
            l
        }

        /// Pace bytes received from the client, including TLS and HTTP framing.
        fn upload(mut l, budget: Object<Bandwidth>) {
            l.make_mut().as_mut().upload = Some(budget.into_inner());
            l
        }

        /// Pace bytes sent to the client across all streams on the socket.
        fn download(mut l, budget: Object<Bandwidth>) {
            l.make_mut().as_mut().download = Some(budget.into_inner());
            l
        }
    })
}
