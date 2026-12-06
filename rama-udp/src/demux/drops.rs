//! The datagrams a demux drops, counted per cause and summarized in the log at most once per
//! interval across the process.

use std::{
    fmt,
    sync::{
        Arc, OnceLock,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};

use rama_core::telemetry::tracing;
use tokio::time::Instant;

/// Time between two drop summaries in the log.
pub(super) const SUMMARY_INTERVAL: Duration = Duration::from_mins(1);

/// Shared by every demux, so that demuxes opened per flow cannot multiply the summaries.
static GATE: SummaryGate = SummaryGate::new();

/// Admits one drop summary per interval to whichever of its demuxes drops first.
pub(super) struct SummaryGate {
    epoch: OnceLock<Instant>,
    /// Milliseconds from `epoch` to the last summary, plus one; zero before the first.
    last_summary: AtomicU64,
    /// Datagrams any demux on this gate dropped since the last summary.
    unreported: AtomicU64,
}

impl SummaryGate {
    /// A gate whose first drop is summarized at once.
    pub(super) const fn new() -> Self {
        Self {
            epoch: OnceLock::new(),
            last_summary: AtomicU64::new(0),
            unreported: AtomicU64::new(0),
        }
    }

    /// Note `datagrams` dropped, and take those dropped since the last summary if one is due.
    fn admit(&self, datagrams: u64) -> Option<u64> {
        self.unreported.fetch_add(datagrams, Ordering::Relaxed);
        let now = Instant::now();
        let elapsed = now.saturating_duration_since(*self.epoch.get_or_init(|| now));
        let now = u64::try_from(elapsed.as_millis())
            .unwrap_or(u64::MAX)
            .saturating_add(1);
        let last = self.last_summary.load(Ordering::Relaxed);
        let due = last == 0 || Duration::from_millis(now.saturating_sub(last)) >= SUMMARY_INTERVAL;
        // One recorder wins the interval, whichever demux or task it runs on.
        (due && self
            .last_summary
            .compare_exchange(last, now, Ordering::Relaxed, Ordering::Relaxed)
            .is_ok())
        .then(|| self.unreported.swap(0, Ordering::Relaxed))
    }
}

/// Why a demux dropped a datagram.
#[derive(Debug, Clone, Copy)]
pub(super) enum DropCause {
    AssociationLimit,
    AssociationBytes,
    AssociationQueue,
    AssociationClosed,
    QueuedBytes,
    SharedBudget,
    Invalid,
    Unanswerable,
    RedirectedFromHost,
    NoReplySocket,
    ReplyQueue,
    ReplyPending,
    RegistryBusy,
}

const CAUSES: usize = DropCause::RegistryBusy as usize + 1;

impl From<crate::channel::budget::AdmissionError> for DropCause {
    #[inline(always)]
    fn from(error: crate::channel::budget::AdmissionError) -> Self {
        use crate::channel::budget::AdmissionError;
        match error {
            AdmissionError::Full => Self::AssociationQueue,
            AdmissionError::AssociationBytes => Self::AssociationBytes,
            AdmissionError::DemuxBytes => Self::QueuedBytes,
            AdmissionError::SharedBytes => Self::SharedBudget,
            AdmissionError::Closed => Self::AssociationClosed,
            AdmissionError::Invalid => Self::Invalid,
        }
    }
}

/// Counts of the datagrams one or more [`DatagramDemux`](super::DatagramDemux)es dropped, per
/// cause, each datagram of a coalesced receive counted; clones count together.
#[derive(Clone)]
pub struct DemuxDrops(Arc<Counters>);

struct Counters {
    causes: [AtomicU64; CAUSES],
    gate: &'static SummaryGate,
}

impl fmt::Debug for DemuxDrops {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("DemuxDrops").field(&self.counts()).finish()
    }
}

impl Default for DemuxDrops {
    fn default() -> Self {
        Self::new()
    }
}

impl DemuxDrops {
    /// Counters at zero.
    #[must_use]
    pub fn new() -> Self {
        Self::with_gate(&GATE)
    }

    /// Counters at zero, summarized through `gate`.
    pub(super) fn with_gate(gate: &'static SummaryGate) -> Self {
        Self(Arc::new(Counters {
            causes: [const { AtomicU64::new(0) }; CAUSES],
            gate,
        }))
    }

    /// The datagrams dropped so far, per cause.
    #[must_use]
    pub fn counts(&self) -> DemuxDropCounts {
        let count = |cause: DropCause| self.0.causes[cause as usize].load(Ordering::Relaxed);
        DemuxDropCounts {
            association_limit: count(DropCause::AssociationLimit),
            association_bytes: count(DropCause::AssociationBytes),
            association_queue: count(DropCause::AssociationQueue),
            association_closed: count(DropCause::AssociationClosed),
            queued_bytes: count(DropCause::QueuedBytes),
            shared_budget: count(DropCause::SharedBudget),
            invalid: count(DropCause::Invalid),
            unanswerable: count(DropCause::Unanswerable),
            redirected_from_host: count(DropCause::RedirectedFromHost),
            no_reply_socket: count(DropCause::NoReplySocket),
            reply_queue: count(DropCause::ReplyQueue),
            reply_pending: count(DropCause::ReplyPending),
            registry_busy: count(DropCause::RegistryBusy),
        }
    }

    /// Count `datagrams` dropped for `cause`, and summarize the counts unless any demux did
    /// within the interval.
    pub(super) fn record(&self, cause: DropCause, datagrams: usize) {
        let datagrams = u64::try_from(datagrams).unwrap_or(u64::MAX);
        self.0.causes[cause as usize].fetch_add(datagrams, Ordering::Relaxed);
        if let Some(all_demuxes_since_last_summary) = self.0.gate.admit(datagrams) {
            let counts = self.counts();
            tracing::warn!(
                association_limit = counts.association_limit,
                association_bytes = counts.association_bytes,
                association_queue = counts.association_queue,
                association_closed = counts.association_closed,
                queued_bytes = counts.queued_bytes,
                shared_budget = counts.shared_budget,
                invalid = counts.invalid,
                unanswerable = counts.unanswerable,
                redirected_from_host = counts.redirected_from_host,
                no_reply_socket = counts.no_reply_socket,
                reply_queue = counts.reply_queue,
                reply_pending = counts.reply_pending,
                registry_busy = counts.registry_busy,
                all_demuxes_since_last_summary,
                "datagram demux dropped datagrams: per cause by this demux in total, and by all demuxes since the last summary"
            );
        }
    }
}

/// The datagrams a [`DemuxDrops`] counted, per cause.
#[derive(Debug, Clone, Copy, Default)]
#[non_exhaustive]
pub struct DemuxDropCounts {
    /// A new peer arrived while [`DemuxConfig::associations`](super::DemuxConfig::associations)
    /// were open.
    pub association_limit: u64,
    /// The association already held its [`DemuxBytes::association`](super::DemuxBytes::association)
    /// bytes.
    pub association_bytes: u64,
    /// The association already held [`DemuxConfig::queue`](super::DemuxConfig::queue) datagrams.
    pub association_queue: u64,
    /// The association was closing.
    pub association_closed: u64,
    /// The demux already held its [`DemuxBytes::queued`](super::DemuxBytes::queued) bytes.
    pub queued_bytes: u64,
    /// The [`SharedQueueBudget`](super::SharedQueueBudget) was full.
    pub shared_budget: u64,
    /// The receive was truncated or its metadata inconsistent; one per receive, as its
    /// datagrams are unknown.
    pub invalid: u64,
    /// A redirected datagram that no socket can answer from its original destination.
    pub unanswerable: u64,
    /// A datagram redirected from this host itself, which a reply socket would loop back.
    pub redirected_from_host: u64,
    /// No reply socket could be bound at the original destination.
    pub no_reply_socket: u64,
    /// The queue staging receives from reply sockets was full.
    pub reply_queue: u64,
    /// A cold destination check or reply bind was pending, or all such jobs were in use.
    pub reply_pending: u64,
    /// The association registry was busy.
    pub registry_busy: u64,
}

impl DemuxDropCounts {
    /// Datagrams dropped for any cause.
    #[must_use]
    pub fn total(&self) -> u64 {
        [
            self.association_limit,
            self.association_bytes,
            self.association_queue,
            self.association_closed,
            self.queued_bytes,
            self.shared_budget,
            self.invalid,
            self.unanswerable,
            self.redirected_from_host,
            self.no_reply_socket,
            self.reply_queue,
            self.reply_pending,
            self.registry_busy,
        ]
        .into_iter()
        .fold(0, u64::saturating_add)
    }
}
