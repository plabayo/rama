//! Worker-local operational metrics. All names and status classes are bounded.
//! Only the configured socket addresses become labels. Keep scrapes private.

use crate::{
    Service,
    http::{HeaderValue, Response, header, service::web::response::IntoResponse},
    tcp::proxy::TcpBalancer,
};
use parking_lot::Mutex;
use std::{
    fmt::{self, Write as _},
    sync::{
        Arc, Weak,
        atomic::{AtomicI64, AtomicU64, Ordering::Relaxed},
    },
    time::{Duration, Instant},
};

const LIMITS_US: [u64; 12] = [
    100, 500, 1000, 5000, 10000, 25000, 50000, 100000, 250000, 500000, 1000000, 5000000,
];

#[derive(Default)]
struct Histogram {
    bins: [AtomicU64; LIMITS_US.len() + 1],
    sum_us: AtomicU64,
}

impl Histogram {
    fn observe(&self, elapsed: Duration) {
        let us = elapsed.as_micros().min(u64::MAX as u128) as u64;
        let index = LIMITS_US.partition_point(|limit| *limit < us);
        self.bins[index].fetch_add(1, Relaxed);
        self.sum_us.fetch_add(us, Relaxed);
    }

    fn render(&self, out: &mut String, name: &str) -> fmt::Result {
        writeln!(out, "# TYPE {name} histogram")?;
        // Concurrent observations can reach the sum and bins at slightly different
        // times. Derive count and +Inf from the same bucket snapshot.
        let mut count = 0;
        for (limit, bin) in LIMITS_US.iter().zip(&self.bins) {
            count += bin.load(Relaxed);
            let bound = *limit as f64 / 1e6;
            writeln!(out, "{name}_bucket{{le=\"{bound}\"}} {count}")?;
        }
        count += self.bins[LIMITS_US.len()].load(Relaxed);
        writeln!(out, "{name}_bucket{{le=\"+Inf\"}} {count}")?;
        writeln!(out, "{name}_count {count}")?;
        writeln!(out, "{name}_sum {}", self.sum_us.load(Relaxed) as f64 / 1e6)
    }
}

/// Optional instrumentation for one upstream. Share across clones, never across unrelated pools.
#[derive(Default)]
pub struct ProxyMetrics {
    pub(super) capacity: AtomicU64,
    pub(super) unavailable: AtomicU64,
    headers: Histogram,
    dial: Histogram,
    dial_failures: AtomicU64,
    classes: [AtomicU64; 6],
}

impl ProxyMetrics {
    pub(super) fn record(&self, status: u16, elapsed: Duration) {
        let class = match status / 100 {
            n @ 1..=5 => usize::from(n),
            _ => 0,
        };
        self.classes[class].fetch_add(1, Relaxed);
        self.headers.observe(elapsed);
    }

    fn render(&self, pool: &TcpBalancer, out: &mut String) -> fmt::Result {
        writeln!(
            out,
            "# HELP rama_proxy_response_headers_seconds Time from dispatch to headers or upstream error."
        )?;
        self.headers
            .render(out, "rama_proxy_response_headers_seconds")?;
        writeln!(
            out,
            "# HELP rama_proxy_connect_seconds Duration of all upstream connection attempts."
        )?;
        self.dial.render(out, "rama_proxy_connect_seconds")?;
        writeln!(
            out,
            "# HELP rama_proxy_connect_failures_total Failed upstream connection attempts including timeouts."
        )?;
        writeln!(out, "# TYPE rama_proxy_connect_failures_total counter")?;
        writeln!(
            out,
            "rama_proxy_connect_failures_total {}",
            self.dial_failures.load(Relaxed)
        )?;
        writeln!(
            out,
            "# HELP rama_proxy_requests_total Responses to dispatched requests by status class, including gateway errors."
        )?;
        writeln!(out, "# TYPE rama_proxy_requests_total counter")?;
        for (class, count) in ["other", "1xx", "2xx", "3xx", "4xx", "5xx"]
            .iter()
            .zip(&self.classes)
        {
            writeln!(
                out,
                "rama_proxy_requests_total{{class=\"{class}\"}} {}",
                count.load(Relaxed)
            )?;
        }
        writeln!(
            out,
            "# HELP rama_proxy_rejected_total Requests rejected before dispatch by capacity or availability."
        )?;
        writeln!(out, "# TYPE rama_proxy_rejected_total counter")?;
        for (kind, counter) in [
            ("capacity", &self.capacity),
            ("no_backend", &self.unavailable),
        ] {
            writeln!(
                out,
                "rama_proxy_rejected_total{{reason=\"{kind}\"}} {}",
                counter.load(Relaxed)
            )?;
        }
        let rows = pool.metrics();
        for (name, kind, key) in [
            ("ready", "gauge", 0),
            ("active", "gauge", 1),
            ("assignments_total", "counter", 2),
            ("failures_total", "counter", 3),
        ] {
            writeln!(out, "# TYPE rama_backend_{name} {kind}")?;
            for row in &rows {
                let value = match key {
                    0 => u64::from(row.ready),
                    1 => row.active as u64,
                    2 => row.assignments as u64,
                    _ => row.failures as u64,
                };
                writeln!(
                    out,
                    "rama_backend_{name}{{target=\"{}\"}} {value}",
                    row.target
                )?;
            }
        }
        render_worker(out)
    }

    /// Export Prometheus text format 0.0.4. Latency ends at response headers.
    pub fn prometheus(&self, pool: &TcpBalancer) -> Response {
        let mut text = String::new();
        let _written = self.render(pool, &mut text);
        response(text)
    }
}

fn response(text: String) -> Response {
    let mut res = text.into_response();
    res.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/plain; version=0.0.4; charset=utf-8"),
    );
    res.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    res
}

#[derive(Clone)]
pub(super) struct MeasureDial<S>(pub S, pub Option<Arc<ProxyMetrics>>);

impl<I: Send + 'static, S: Service<I>> Service<I> for MeasureDial<S> {
    type Output = S::Output;

    type Error = S::Error;

    async fn serve(&self, input: I) -> Result<Self::Output, Self::Error> {
        let Some(metrics) = &self.1 else {
            return self.0.serve(input).await;
        };
        let start = Instant::now();
        let output = self.0.serve(input).await;
        metrics.dial.observe(start.elapsed());
        if output.is_err() {
            metrics.dial_failures.fetch_add(1, Relaxed);
        }
        output
    }
}

static REPLACEMENTS: AtomicU64 = AtomicU64::new(0);
static ROLLBACKS: AtomicU64 = AtomicU64::new(0);
static RENEWAL_FAILURES: AtomicU64 = AtomicU64::new(0);
static EXPIRIES: Mutex<Vec<Weak<AtomicI64>>> = Mutex::new(Vec::new());

/// Call once on successful admission of a successor or on rollback in the surviving worker.
pub fn record_replacement(committed: bool) {
    if committed { &REPLACEMENTS } else { &ROLLBACKS }.fetch_add(1, Relaxed);
}

#[cfg(feature = "boring")]
/// Track a PEM watcher's published expiry and count rejected reloads.
pub fn observe_pem_bundle() -> impl Fn(Option<i64>) {
    let expiry = Arc::new(AtomicI64::new(0));
    let mut entries = EXPIRIES.lock();
    entries.retain(|v| v.strong_count() > 0);
    entries.push(Arc::downgrade(&expiry));
    move |published| match published {
        Some(seconds) => expiry.store(seconds, Relaxed),
        None => {
            RENEWAL_FAILURES.fetch_add(1, Relaxed);
        }
    }
}

fn render_worker(out: &mut String) -> fmt::Result {
    for (name, value) in [
        ("handoffs", &REPLACEMENTS),
        ("rollbacks", &ROLLBACKS),
        ("tls_bundle_errors", &RENEWAL_FAILURES),
    ] {
        writeln!(out, "# TYPE rama_worker_{name}_total counter")?;
        writeln!(out, "rama_worker_{name}_total {}", value.load(Relaxed))?;
    }
    let earliest = EXPIRIES
        .lock()
        .iter()
        .filter_map(Weak::upgrade)
        .map(|t| t.load(Relaxed))
        .filter(|n| *n > 0)
        .min();
    if let Some(expiry) = earliest {
        writeln!(
            out,
            "# TYPE rama_worker_tls_earliest_expiry_timestamp_seconds gauge"
        )?;
        writeln!(
            out,
            "rama_worker_tls_earliest_expiry_timestamp_seconds {expiry}"
        )?;
    }
    Ok(())
}

/// Process lifecycle counters and earliest watched chain expiry in Unix seconds.
pub fn worker() -> Response {
    let mut text = String::new();
    let _written = render_worker(&mut text);
    response(text)
}
