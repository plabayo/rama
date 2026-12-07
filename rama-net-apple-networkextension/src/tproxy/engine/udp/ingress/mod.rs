use std::{
    collections::{BTreeMap, btree_map::Entry},
    future::{Future, poll_fn},
    ops::Bound,
    sync::{
        Arc, Weak,
        atomic::{AtomicBool, AtomicU8, AtomicU64, AtomicUsize, Ordering},
    },
    task::Poll,
    time::Duration,
};

use atomic_waker::AtomicWaker;
use rama_core::{bytes::Bytes, graceful::WeakScope};
use rama_utils::{
    octets::{kib, mib},
    try_add_bounded,
};

use crate::tproxy::engine::{TransparentProxyAsyncRuntime, UdpDemandSink};

pub const MAX_UDP_DATAGRAM_PAYLOAD_SIZE: usize = u16::MAX as usize;
pub const DEFAULT_UDP_INGRESS_PER_FLOW_MAX_BYTES: usize = kib(256);
pub const DEFAULT_UDP_INGRESS_GLOBAL_MAX_BYTES: usize = mib(16);
pub const DEFAULT_UDP_INGRESS_PROBE_LEASE: Duration = Duration::from_millis(10);
pub const MAX_UDP_INGRESS_PROBE_LEASE: Duration = Duration::from_mins(1);
/// Client datagrams one engine holds between Swift and its services, queued or
/// retained. About 112 bytes of channel slot and payload owner each, so the
/// ceiling bounds that metadata near 14 MiB even for zero-length datagrams.
pub const MAX_UDP_INGRESS_QUEUED_DATAGRAMS: usize = 131_072;

const INGRESS_OPEN: u8 = 0;
const INGRESS_PAUSED_COUNT: u8 = 1;
const INGRESS_PAUSED_FLOW_BYTES: u8 = 2;
const INGRESS_PAUSED_GLOBAL_BYTES: u8 = 3;
const INGRESS_CLOSED: u8 = 4;
const NO_GLOBAL_WAITER: u64 = u64::MAX;
const NO_RELEASE_WAITER: u64 = u64::MAX;

/// Maximum number of globally blocked flows allowed to issue a new read in
/// one coordinator turn. Admission still happens through the exact global
/// byte counter; this only bounds speculative read fanout when capacity is
/// released.
const GLOBAL_WAKE_BATCH: usize = 4;
/// Bound flow-byte recovery callbacks separately from global lease fanout.
const FLOW_RELEASE_WAKE_BATCH: usize = 4;
/// Bound cold-path FIFO rotation work independently from callback fanout.
/// At 8,192 waiters this caps a full no-fit pass at 256 paced turns while
/// keeping the coordinator mutex hold to a small constant.
const GLOBAL_SCAN_BATCH: usize = 32;
/// Pace bounded coordinator turns independently of ACK/release signals. This
/// limits both callback fanout and finite no-fit queue scans to one turn per
/// millisecond.
const GLOBAL_WAKE_RETRY: Duration = Duration::from_millis(1);
/// A selected Apple read which never completes cannot pin provisional global
/// capacity forever. This is the liveness backstop for a lost/stuck framework
/// callback which never ACKs.
/// Apple ACKs after staging a completed read but before the flow-queue hop
/// which delivers that staged payload to Rust. Keep the exact admission credit
/// alive across that bounded handoff; a broken client still cannot pin it
/// forever.
const GLOBAL_ACKED_PROBE_DELIVERY_GRACE: Duration = Duration::from_millis(250);

struct UdpIngressProbeLease {
    bytes: usize,
    expires_at: tokio::time::Instant,
    read_completed: bool,
    flow: Weak<UdpIngressFlowControl>,
}

/// Sequence-ordered AVL index with the smallest requested size cached below
/// each node. This finds the oldest fitting waiter in O(log N), independently
/// of the number of nonfitting predecessors or distinct datagram sizes.
/// Insertions, removals and rotations also take O(log N); no payload or flow
/// reference is owned here. The FIFO waiter map remains authoritative.
#[derive(Default)]
struct UdpIngressFittingIndex {
    root: Option<Box<UdpIngressFittingNode>>,
}

struct UdpIngressFittingNode {
    sequence: u64,
    needed_bytes: usize,
    minimum_bytes: usize,
    height: u8,
    left: Option<Box<Self>>,
    right: Option<Box<Self>>,
}

impl UdpIngressFittingNode {
    fn height(node: Option<&Self>) -> u8 {
        node.map_or(0, |node| node.height)
    }

    fn minimum(node: Option<&Self>) -> usize {
        node.map_or(usize::MAX, |node| node.minimum_bytes)
    }

    fn refresh(&mut self) {
        self.height =
            1 + Self::height(self.left.as_deref()).max(Self::height(self.right.as_deref()));
        self.minimum_bytes = self
            .needed_bytes
            .min(Self::minimum(self.left.as_deref()))
            .min(Self::minimum(self.right.as_deref()));
    }

    fn rotate_left(mut node: Box<Self>) -> Box<Self> {
        let Some(mut pivot) = node.right.take() else {
            return node;
        };
        node.right = pivot.left.take();
        node.refresh();
        pivot.left = Some(node);
        pivot.refresh();
        pivot
    }

    fn rotate_right(mut node: Box<Self>) -> Box<Self> {
        let Some(mut pivot) = node.left.take() else {
            return node;
        };
        node.left = pivot.right.take();
        node.refresh();
        pivot.right = Some(node);
        pivot.refresh();
        pivot
    }

    fn balance(mut node: Box<Self>) -> Box<Self> {
        node.refresh();
        if Self::height(node.left.as_deref()) > Self::height(node.right.as_deref()) + 1 {
            if let Some(left) = node.left.as_ref()
                && Self::height(left.right.as_deref()) > Self::height(left.left.as_deref())
            {
                node.left = node.left.take().map(Self::rotate_left);
            }
            Self::rotate_right(node)
        } else if Self::height(node.right.as_deref()) > Self::height(node.left.as_deref()) + 1 {
            if let Some(right) = node.right.as_ref()
                && Self::height(right.left.as_deref()) > Self::height(right.right.as_deref())
            {
                node.right = node.right.take().map(Self::rotate_right);
            }
            Self::rotate_left(node)
        } else {
            node
        }
    }

    fn insert(node: Option<Box<Self>>, sequence: u64, needed_bytes: usize) -> Box<Self> {
        let Some(mut node) = node else {
            return Box::new(Self {
                sequence,
                needed_bytes,
                minimum_bytes: needed_bytes,
                height: 1,
                left: None,
                right: None,
            });
        };
        match sequence.cmp(&node.sequence) {
            std::cmp::Ordering::Less => {
                node.left = Some(Self::insert(node.left.take(), sequence, needed_bytes));
            }
            std::cmp::Ordering::Greater => {
                node.right = Some(Self::insert(node.right.take(), sequence, needed_bytes));
            }
            std::cmp::Ordering::Equal => node.needed_bytes = needed_bytes,
        }
        Self::balance(node)
    }

    fn take_first(mut node: Box<Self>) -> (Option<Box<Self>>, Box<Self>) {
        let Some(left) = node.left.take() else {
            return (node.right.take(), node);
        };
        let (left, first) = Self::take_first(left);
        node.left = left;
        (Some(Self::balance(node)), first)
    }

    fn remove(node: Option<Box<Self>>, sequence: u64) -> Option<Box<Self>> {
        let mut node = node?;
        match sequence.cmp(&node.sequence) {
            std::cmp::Ordering::Less => node.left = Self::remove(node.left.take(), sequence),
            std::cmp::Ordering::Greater => node.right = Self::remove(node.right.take(), sequence),
            std::cmp::Ordering::Equal => {
                let Some(left) = node.left.take() else {
                    return node.right.take();
                };
                let Some(right) = node.right.take() else {
                    return Some(left);
                };
                let (right, mut successor) = Self::take_first(right);
                successor.left = Some(left);
                successor.right = right;
                node = successor;
            }
        }
        Some(Self::balance(node))
    }
}

impl UdpIngressFittingIndex {
    fn insert(&mut self, sequence: u64, needed_bytes: usize) {
        self.root = Some(UdpIngressFittingNode::insert(
            self.root.take(),
            sequence,
            needed_bytes,
        ));
    }

    fn remove(&mut self, sequence: u64) {
        self.root = UdpIngressFittingNode::remove(self.root.take(), sequence);
    }

    fn oldest_fitting(&self, available: usize) -> Option<(u64, usize)> {
        let mut node = self.root.as_deref()?;
        if node.minimum_bytes > available {
            return None;
        }
        loop {
            if let Some(left) = node.left.as_deref()
                && left.minimum_bytes <= available
            {
                node = left;
            } else if node.needed_bytes <= available {
                return Some((node.sequence, node.needed_bytes));
            } else {
                node = node.right.as_deref()?;
            }
        }
    }

    #[cfg(test)]
    fn is_empty(&self) -> bool {
        self.root.is_none()
    }
}

#[derive(Default)]
struct UdpIngressCoordinatorState {
    waiters: BTreeMap<(u64, usize), Weak<UdpIngressFlowControl>>,
    /// Derived index of unleased waiters. During discovery it finds the oldest
    /// fitting retry without rescanning the cohort or prioritizing tiny packets.
    fitting_waiters: UdpIngressFittingIndex,
    /// Only flows paused on their own bytes enter this cold-path queue.
    /// Sequence-first keys preserve FIFO order; the pointer keeps identities
    /// distinct even if the sequence wraps during an engine lifetime.
    released_flows: BTreeMap<(u64, usize), Weak<UdpIngressFlowControl>>,
    flow_releases_closed: bool,
    next_release_sequence: u64,
    release_wake_not_before: Option<tokio::time::Instant>,
    leases: BTreeMap<u64, UdpIngressProbeLease>,
    provisional_bytes: usize,
    /// A constant-size cache of the oldest nonfitting waiters encountered in
    /// the exact-fit pass. It starts discovery without revisiting tree nodes
    /// already inspected in that turn; the cursor then covers the remainder.
    discovery_candidates: Vec<((u64, usize), Weak<UdpIngressFlowControl>)>,
    /// After the initial finite exact-fit pass, continue discovery through
    /// this frozen FIFO frontier. A cursor uses the existing tree rather than
    /// retaining an unbounded candidate list or rescanning the population for
    /// each completed small-packet probe.
    discovery_frontier: Option<u64>,
    discovery_cursor: Option<(u64, usize)>,
    /// Alternate useful fitting traffic with discovery when either can spend
    /// the last free byte. Neither lane may monopolize successive grants.
    discovery_prefers_fitting: bool,
    /// Global probe issue pacing. ACK/close signals may free lease slots
    /// immediately, but cannot cause another coordinator issue turn before
    /// this instant.
    wake_not_before: Option<tokio::time::Instant>,
    /// Remaining waiters in the current bounded rotation pass. Real capacity
    /// opportunities restart a quiescent pass, but cannot discard an ongoing
    /// pass or its pending discovery. Continuous fitting releases must still
    /// let stale large-size hints discover a later small QUIC/control packet.
    scan_remaining: usize,
    /// Pending passes can include arrivals until their first inspection.
    /// After that point their finite inspection budget must not be extended.
    scan_started: bool,
    /// Arrivals and releases during either phase receive one later pass;
    /// they cannot reset or extend unfinished discovery.
    scan_needs_followup: bool,
    observed_opportunity_epoch: u64,
}

struct UdpIngressCoordinatorSignal {
    pending: AtomicBool,
    waker: AtomicWaker,
}

impl UdpIngressCoordinatorSignal {
    fn new() -> Self {
        Self {
            pending: AtomicBool::new(false),
            waker: AtomicWaker::new(),
        }
    }

    /// Coalesce any number of release/registration edges into one task wake.
    /// This is the only coordinator operation on an unpaused payload release.
    fn kick(&self) {
        if !self.pending.swap(true, Ordering::Release) {
            self.waker.wake();
        }
    }

    async fn wait(&self) {
        poll_fn(|cx| {
            if self.pending.swap(false, Ordering::AcqRel) {
                return Poll::Ready(());
            }

            self.waker.register(cx.waker());
            if self.pending.swap(false, Ordering::AcqRel) {
                Poll::Ready(())
            } else {
                Poll::Pending
            }
        })
        .await
    }

    /// Kicks received during the retry cooldown are represented by the
    /// capacity re-evaluation that follows it. Clear them before that probe;
    /// a racing later kick remains pending for the next outer turn.
    fn coalesce_before_probe(&self) {
        // Acquire any release that published retained-byte capacity before
        // its kick. A plain store could erase that kick without synchronizing
        // the capacity probe that is meant to replace it.
        _ = self.pending.swap(false, Ordering::AcqRel);
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum UdpIngressDropReason {
    Count,
    FlowBytes,
    GlobalBytes,
    GlobalItems,
}

const UDP_INGRESS_DROP_REASONS: usize = UdpIngressDropReason::GlobalItems as usize + 1;

/// Client datagrams one UDP flow dropped under ingress pressure, per cause.
#[derive(Clone, Copy, Debug, Default)]
pub(in crate::tproxy::engine) struct UdpIngressDropCounts {
    pub(in crate::tproxy::engine) channel_full: u64,
    pub(in crate::tproxy::engine) flow_bytes: u64,
    pub(in crate::tproxy::engine) global_bytes: u64,
    pub(in crate::tproxy::engine) global_items: u64,
}

impl UdpIngressDropCounts {
    pub(in crate::tproxy::engine) fn total(&self) -> u64 {
        self.channel_full
            .saturating_add(self.flow_bytes)
            .saturating_add(self.global_bytes)
            .saturating_add(self.global_items)
    }
}

#[derive(Clone, Copy)]
pub(in crate::tproxy::engine) enum UdpIngressBytePressure {
    Flow,
    Global,
    GlobalItems,
}

#[cfg(test)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(in crate::tproxy::engine) struct UdpIngressSnapshot {
    pub(in crate::tproxy::engine) retained_bytes: usize,
    pub(in crate::tproxy::engine) charged_bytes: usize,
    pub(in crate::tproxy::engine) peak_retained_bytes: usize,
    pub(in crate::tproxy::engine) accepted_datagrams: u64,
    pub(in crate::tproxy::engine) accepted_bytes: u64,
    pub(in crate::tproxy::engine) dropped_count_full: u64,
    pub(in crate::tproxy::engine) dropped_flow_bytes_full: u64,
    pub(in crate::tproxy::engine) dropped_global_bytes_full: u64,
    pub(in crate::tproxy::engine) resumed_count_full: u64,
    pub(in crate::tproxy::engine) resumed_flow_bytes_full: u64,
    pub(in crate::tproxy::engine) resumed_global_bytes_full: u64,
    pub(in crate::tproxy::engine) paused_transitions: u64,
    pub(in crate::tproxy::engine) resumed_transitions: u64,
    pub(in crate::tproxy::engine) global_waiters: usize,
    pub(in crate::tproxy::engine) provisional_probe_bytes: usize,
    pub(in crate::tproxy::engine) provisional_probe_count: usize,
    pub(in crate::tproxy::engine) coordinator_waiter_inspections: u64,
}

/// One immutable, engine-generation-scoped UDP ingress budget.
///
/// Successful datagrams charge this budget before allocating their retained
/// payload. The charge lives in that payload's `Bytes` owner, so slices and
/// clones remain charged until the last reference to the allocation is gone.
pub(in crate::tproxy::engine) struct UdpIngressBudget {
    max_retained_bytes: usize,
    probe_lease: Duration,
    /// Authoritative global admission counter. It charges both retained
    /// payloads and active probe leases, so lock-free unleased admissions
    /// cannot consume capacity promised to a selected flow.
    charged_bytes: AtomicUsize,
    retained_bytes: AtomicUsize,
    #[cfg(test)]
    peak_retained_bytes: AtomicUsize,
    /// Sequence-first ordering provides FIFO opportunity. A bounded turn
    /// rotates nonfitting heads to the tail, so mixed sizes make progress
    /// without an O(waiter-count) scan or permanent head-of-line starvation.
    coordinator: parking_lot::Mutex<UdpIngressCoordinatorState>,
    next_waiter_sequence: AtomicU64,
    next_probe_id: AtomicU64,
    opportunity_epoch: AtomicU64,
    waiter_count: AtomicUsize,
    coordinator_signal: Arc<UdpIngressCoordinatorSignal>,
    #[cfg(test)]
    accepted_datagrams: AtomicU64,
    #[cfg(test)]
    accepted_bytes: AtomicU64,
    dropped_count_full: AtomicU64,
    dropped_flow_bytes_full: AtomicU64,
    dropped_global_bytes_full: AtomicU64,
    dropped_global_items_full: AtomicU64,
    /// Admitted datagrams whose payload owner is still alive.
    queued_datagrams: AtomicUsize,
    /// Datagrams delivered after their flow closed ingress.
    dropped_closed: AtomicU64,
    resumed_count_full: AtomicU64,
    resumed_flow_bytes_full: AtomicU64,
    resumed_global_bytes_full: AtomicU64,
    #[cfg(test)]
    paused_transitions: AtomicU64,
    #[cfg(test)]
    resumed_transitions: AtomicU64,
    #[cfg(test)]
    coordinator_waiter_inspections: AtomicU64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ProbeLeaseConsumption {
    NoLease,
    AwaitingAck,
    Consumed,
    Insufficient,
}

impl UdpIngressBudget {
    #[cfg(test)]
    pub(in crate::tproxy::engine) fn new(max_retained_bytes: usize) -> Self {
        Self::new_with_probe_lease(max_retained_bytes, DEFAULT_UDP_INGRESS_PROBE_LEASE)
    }

    pub(in crate::tproxy::engine) fn new_with_probe_lease(
        max_retained_bytes: usize,
        probe_lease: Duration,
    ) -> Self {
        debug_assert!(!probe_lease.is_zero());
        debug_assert!(probe_lease <= MAX_UDP_INGRESS_PROBE_LEASE);
        Self {
            max_retained_bytes,
            probe_lease,
            charged_bytes: AtomicUsize::new(0),
            retained_bytes: AtomicUsize::new(0),
            #[cfg(test)]
            peak_retained_bytes: AtomicUsize::new(0),
            coordinator: parking_lot::Mutex::new(UdpIngressCoordinatorState::default()),
            next_waiter_sequence: AtomicU64::new(0),
            next_probe_id: AtomicU64::new(1),
            opportunity_epoch: AtomicU64::new(1),
            waiter_count: AtomicUsize::new(0),
            coordinator_signal: Arc::new(UdpIngressCoordinatorSignal::new()),
            #[cfg(test)]
            accepted_datagrams: AtomicU64::new(0),
            #[cfg(test)]
            accepted_bytes: AtomicU64::new(0),
            dropped_count_full: AtomicU64::new(0),
            dropped_flow_bytes_full: AtomicU64::new(0),
            dropped_global_bytes_full: AtomicU64::new(0),
            dropped_global_items_full: AtomicU64::new(0),
            queued_datagrams: AtomicUsize::new(0),
            dropped_closed: AtomicU64::new(0),
            resumed_count_full: AtomicU64::new(0),
            resumed_flow_bytes_full: AtomicU64::new(0),
            resumed_global_bytes_full: AtomicU64::new(0),
            #[cfg(test)]
            paused_transitions: AtomicU64::new(0),
            #[cfg(test)]
            resumed_transitions: AtomicU64::new(0),
            #[cfg(test)]
            coordinator_waiter_inspections: AtomicU64::new(0),
        }
    }

    pub(in crate::tproxy::engine) fn max_retained_bytes(&self) -> usize {
        self.max_retained_bytes
    }

    pub(in crate::tproxy::engine) fn probe_lease(&self) -> Duration {
        self.probe_lease
    }

    fn try_charge(&self, len: usize) -> bool {
        if len == 0 {
            return true;
        }
        try_add_bounded(
            &self.charged_bytes,
            len,
            self.max_retained_bytes,
            Ordering::AcqRel,
            Ordering::Acquire,
        )
    }

    #[inline]
    fn try_charge_without_barging(&self, len: usize) -> bool {
        self.try_charge_without_barging_after(len, || {})
    }

    /// Charge unleased capacity only if the reservation can linearize before
    /// global waiter publication. The second check closes the race where a
    /// waiter publishes after the first check but before the charge. Its
    /// rollback is itself a capacity opportunity and must kick the waiter.
    #[inline]
    fn try_charge_without_barging_after(&self, len: usize, after_charge: impl FnOnce()) -> bool {
        if len == 0 {
            return true;
        }
        if self.waiter_count.load(Ordering::SeqCst) != 0 || !self.try_charge(len) {
            return false;
        }
        after_charge();
        if self.waiter_count.load(Ordering::SeqCst) == 0 {
            return true;
        }

        self.release_charge(len);
        self.opportunity_epoch.fetch_add(1, Ordering::Release);
        self.coordinator_signal.kick();
        false
    }

    fn release_charge(&self, len: usize) {
        if len == 0 {
            return;
        }
        let previous = self.charged_bytes.fetch_sub(len, Ordering::AcqRel);
        debug_assert!(previous >= len, "UDP global charged byte underflow");
    }

    fn record_retained_reservation(&self, len: usize) {
        if len == 0 {
            return;
        }
        let _previous = self.retained_bytes.fetch_add(len, Ordering::AcqRel);
        #[cfg(test)]
        self.peak_retained_bytes
            .fetch_max(_previous + len, Ordering::Relaxed);
    }

    fn try_reserve(&self, len: usize) -> bool {
        if !self.try_charge_without_barging(len) {
            return false;
        }
        self.record_retained_reservation(len);
        true
    }

    fn release(&self, len: usize) {
        if len == 0 {
            return;
        }
        let previous = self.retained_bytes.fetch_sub(len, Ordering::AcqRel);
        debug_assert!(previous >= len, "UDP global byte reservation underflow");
        self.release_charge(len);
        if self.waiter_count.load(Ordering::Acquire) != 0 {
            self.opportunity_epoch.fetch_add(1, Ordering::Release);
            self.coordinator_signal.kick();
        }
    }

    pub(in crate::tproxy::engine) fn start_coordinator(
        self: &Arc<Self>,
        rt: &TransparentProxyAsyncRuntime,
        shutdown: WeakScope,
    ) {
        let budget = Arc::downgrade(self);
        let signal = self.coordinator_signal.clone();
        _ = rt.spawn(run_udp_ingress_coordinator(budget, signal, async move {
            shutdown.cancelled().await;
        }));
    }

    fn restart_scan_locked(coordinator: &mut UdpIngressCoordinatorState) {
        coordinator.scan_remaining = coordinator.waiters.len();
        coordinator.scan_started = false;
        coordinator.scan_needs_followup = false;
        coordinator.discovery_candidates.clear();
        coordinator.discovery_frontier = None;
        coordinator.discovery_cursor = None;
        coordinator.discovery_prefers_fitting = false;
    }

    fn schedule_flow_release(&self, flow: &Arc<UdpIngressFlowControl>) {
        let mut coordinator = self.coordinator.lock();
        if coordinator.flow_releases_closed
            || flow.state.load(Ordering::Acquire) != INGRESS_PAUSED_FLOW_BYTES
            || flow.release_waiter_sequence.load(Ordering::Relaxed) != NO_RELEASE_WAITER
        {
            return;
        }
        let sequence = coordinator.next_release_sequence;
        coordinator.next_release_sequence = if sequence == NO_RELEASE_WAITER - 1 {
            0
        } else {
            sequence + 1
        };
        flow.release_waiter_sequence
            .store(sequence, Ordering::Release);
        let replaced = coordinator
            .released_flows
            .insert((sequence, Arc::as_ptr(flow) as usize), Arc::downgrade(flow));
        debug_assert!(replaced.is_none(), "UDP release waiter key collision");
        drop(coordinator);
        self.coordinator_signal.kick();
    }

    fn remove_flow_release(&self, flow: &UdpIngressFlowControl) {
        // Always acquire the cold-path lock: a release may already have
        // observed PAUSED but not yet published its key when close runs.
        let mut coordinator = self.coordinator.lock();
        let sequence = flow
            .release_waiter_sequence
            .swap(NO_RELEASE_WAITER, Ordering::AcqRel);
        if sequence != NO_RELEASE_WAITER {
            _ = coordinator
                .released_flows
                .remove(&(sequence, std::ptr::from_ref(flow) as usize));
        }
    }

    fn wake_released_flow_batch(&self, now: tokio::time::Instant) -> usize {
        let selected = {
            let mut coordinator = self.coordinator.lock();
            if coordinator.released_flows.is_empty()
                || coordinator
                    .release_wake_not_before
                    .is_some_and(|not_before| now < not_before)
            {
                return 0;
            }
            let mut selected = Vec::with_capacity(FLOW_RELEASE_WAKE_BATCH);
            let mut inspected = 0;
            while inspected < FLOW_RELEASE_WAKE_BATCH {
                let Some((_, candidate)) = coordinator.released_flows.pop_first() else {
                    break;
                };
                inspected += 1;
                if let Some(flow) = candidate.upgrade() {
                    flow.release_waiter_sequence
                        .store(NO_RELEASE_WAITER, Ordering::Release);
                    selected.push(flow);
                }
            }
            if inspected != 0 {
                coordinator.release_wake_not_before = Some(now + GLOBAL_WAKE_RETRY);
            }
            selected
        };
        // A payload may be dropped while either callback gate is held. Never
        // call user demand on its destructor's stack or under the queue lock.
        for flow in &selected {
            flow.resume_flow_bytes_if_capacity();
        }
        selected.len()
    }

    pub(in crate::tproxy::engine) fn close_flow_releases(&self) {
        let released_flows = {
            let mut coordinator = self.coordinator.lock();
            coordinator.flow_releases_closed = true;
            std::mem::take(&mut coordinator.released_flows)
        };
        for candidate in released_flows.into_values() {
            if let Some(flow) = candidate.upgrade() {
                flow.release_waiter_sequence
                    .store(NO_RELEASE_WAITER, Ordering::Release);
            }
        }
    }

    fn restart_quiescent_scan_locked(coordinator: &mut UdpIngressCoordinatorState) {
        if !coordinator.scan_started
            || (coordinator.scan_remaining == 0
                && coordinator.discovery_candidates.is_empty()
                && coordinator.discovery_frontier.is_none())
        {
            Self::restart_scan_locked(coordinator);
        } else {
            coordinator.scan_needs_followup = true;
        }
    }

    fn register_waiter(&self, flow: &Arc<UdpIngressFlowControl>) {
        let mut coordinator = self.coordinator.lock();
        if flow.state.load(Ordering::Acquire) != INGRESS_PAUSED_GLOBAL_BYTES
            || flow.global_waiter_sequence.load(Ordering::Relaxed) != NO_GLOBAL_WAITER
        {
            return;
        }
        let Ok(sequence) =
            self.next_waiter_sequence
                .try_update(Ordering::Relaxed, Ordering::Relaxed, |current| {
                    current.checked_add(1)
                })
        else {
            // Exhaustion requires 2^64 registrations in one engine lifetime.
            // Fail live instead of leaving the flow permanently paused.
            drop(coordinator);
            _ = flow.resume(INGRESS_PAUSED_GLOBAL_BYTES, 0);
            return;
        };
        let needed_bytes = flow.blocked_bytes.load(Ordering::Acquire);
        flow.global_waiter_sequence
            .store(sequence, Ordering::Release);
        let replaced = coordinator
            .waiters
            .insert((sequence, needed_bytes), Arc::downgrade(flow));
        debug_assert!(replaced.is_none(), "UDP global waiter key collision");
        Self::index_unleased_waiter_locked(&mut coordinator, flow);
        // This SeqCst increment is the waiter-publication linearization point
        // paired with the two SeqCst admission checks above.
        self.waiter_count.fetch_add(1, Ordering::SeqCst);
        // Do not restart an in-progress bounded pass for every newcomer. If no
        // pass has started, include all current waiters; otherwise this tail
        // insertion will be covered by the next real capacity opportunity.
        // This keeps sustained arrivals from starving partial discovery.
        Self::restart_quiescent_scan_locked(&mut coordinator);
        drop(coordinator);

        // Close the classic missed-wakeup store-buffering race without a
        // lock or sequentially-consistent fence on normal release.
        // Registration publishes `waiter_count` before this retained-counter
        // marker. If release precedes the marker, the marker observes capacity
        // and kicks. If the marker precedes release, release observes the
        // publication and kicks.
        let charged = self.charged_bytes.fetch_add(0, Ordering::AcqRel);
        // Exact-fit retries and the one-shot partial discovery path both need
        // a coordinator turn. An active lease charges the available headroom,
        // so a repeated nonfitting delivery cannot use registration to spin.
        if charged < self.max_retained_bytes {
            self.coordinator_signal.kick();
        }
    }

    fn remove_waiter(&self, flow: &UdpIngressFlowControl) {
        let mut coordinator = self.coordinator.lock();
        let sequence = flow
            .global_waiter_sequence
            .swap(NO_GLOBAL_WAITER, Ordering::AcqRel);
        if sequence == NO_GLOBAL_WAITER {
            return;
        }
        let needed_bytes = flow.blocked_bytes.load(Ordering::Acquire);
        let removed = coordinator.waiters.remove(&(sequence, needed_bytes));
        coordinator.fitting_waiters.remove(sequence);
        debug_assert_eq!(
            removed.as_ref().map(Weak::as_ptr),
            Some(std::ptr::from_ref(flow)),
            "UDP global waiter registry mismatch"
        );
        if removed.is_some() {
            self.waiter_count.fetch_sub(1, Ordering::SeqCst);
        }
    }

    fn rotate_waiter_locked(
        &self,
        coordinator: &mut UdpIngressCoordinatorState,
        key: (u64, usize),
        flow: &Arc<UdpIngressFlowControl>,
    ) -> Option<(u64, usize)> {
        let waiter = coordinator.waiters.remove(&key)?;
        coordinator.fitting_waiters.remove(key.0);
        let Ok(new_sequence) =
            self.next_waiter_sequence
                .try_update(Ordering::Relaxed, Ordering::Relaxed, |current| {
                    current.checked_add(1)
                })
        else {
            // Sequence exhaustion is unreachable in practice. Retain the
            // waiter and quiesce instead of dropping its only registration.
            coordinator.waiters.insert(key, waiter);
            Self::index_unleased_waiter_locked(coordinator, flow);
            coordinator.scan_remaining = 0;
            return None;
        };
        let new_key = (new_sequence, key.1);
        flow.global_waiter_sequence
            .store(new_sequence, Ordering::Release);
        let replaced = coordinator.waiters.insert(new_key, waiter);
        debug_assert!(replaced.is_none(), "UDP rotated waiter key collision");
        Self::index_unleased_waiter_locked(coordinator, flow);
        Some(new_key)
    }

    fn index_unleased_waiter_locked(
        coordinator: &mut UdpIngressCoordinatorState,
        flow: &UdpIngressFlowControl,
    ) {
        let sequence = flow.global_waiter_sequence.load(Ordering::Acquire);
        let needed_bytes = flow.blocked_bytes.load(Ordering::Acquire);
        if flow.global_probe_id.load(Ordering::Acquire) == 0
            && coordinator.waiters.contains_key(&(sequence, needed_bytes))
        {
            coordinator.fitting_waiters.insert(sequence, needed_bytes);
        }
    }

    fn issue_probe_lease_locked(
        &self,
        coordinator: &mut UdpIngressCoordinatorState,
        key: (u64, usize),
        flow: &Arc<UdpIngressFlowControl>,
        lease_bytes: usize,
        now: tokio::time::Instant,
    ) -> Option<u64> {
        debug_assert_ne!(lease_bytes, 0);
        let Ok(probe_id) =
            self.next_probe_id
                .try_update(Ordering::Relaxed, Ordering::Relaxed, |current| {
                    current.checked_add(1)
                })
        else {
            // Never reuse an ID or issue an unaccounted callback. Exhaustion
            // requires 2^64 probes in one engine generation.
            coordinator.scan_remaining = 0;
            return None;
        };
        if !self.try_charge(lease_bytes) {
            return None;
        }
        let Some(_) = coordinator.waiters.remove(&key) else {
            self.release_charge(lease_bytes);
            return None;
        };
        coordinator.fitting_waiters.remove(key.0);
        self.waiter_count.fetch_sub(1, Ordering::SeqCst);
        coordinator.provisional_bytes += lease_bytes;
        let previous = flow.global_probe_id.swap(probe_id, Ordering::AcqRel);
        debug_assert_eq!(previous, 0, "UDP flow received overlapping probe leases");
        let replaced = coordinator.leases.insert(
            probe_id,
            UdpIngressProbeLease {
                bytes: lease_bytes,
                expires_at: now + self.probe_lease,
                read_completed: false,
                flow: Arc::downgrade(flow),
            },
        );
        debug_assert!(replaced.is_none(), "UDP probe ID collision");
        flow.global_waiter_sequence
            .store(NO_GLOBAL_WAITER, Ordering::Release);
        Some(probe_id)
    }

    /// Give at most [`GLOBAL_WAKE_BATCH`] flows one charged retry lease.
    /// After every flow in a finite FIFO pass has an exact-fit opportunity,
    /// discover later smaller datagrams through that cohort in bounded turns.
    /// Real releases cannot restart either phase before its remaining flows
    /// receive their opportunity.
    fn wake_fitting_batch(&self, now: tokio::time::Instant) -> usize {
        let selected = {
            let mut coordinator = self.coordinator.lock();
            self.expire_probe_leases_locked(&mut coordinator, now);
            let opportunity_epoch = self.opportunity_epoch.load(Ordering::Acquire);
            if coordinator.observed_opportunity_epoch != opportunity_epoch {
                coordinator.observed_opportunity_epoch = opportunity_epoch;
                Self::restart_quiescent_scan_locked(&mut coordinator);
            }
            if coordinator
                .wake_not_before
                .is_some_and(|not_before| now < not_before)
            {
                return 0;
            }
            coordinator.wake_not_before = None;
            let available_probe_slots = GLOBAL_WAKE_BATCH.saturating_sub(coordinator.leases.len());
            let mut selected = Vec::with_capacity(available_probe_slots);
            let mut inspected = 0;

            // Inspect at most `GLOBAL_SCAN_BATCH` FIFO heads while issuing at
            // most `GLOBAL_WAKE_BATCH` callbacks. A nonfitting or
            // already-leased flow rotates to the tail, providing eventual
            // opportunity for mixed sizes without an O(waiter-count) fitting
            // scan.
            while selected.len() < available_probe_slots
                && inspected < GLOBAL_SCAN_BATCH
                && coordinator.scan_remaining > 0
            {
                let Some((key, candidate)) = coordinator
                    .waiters
                    .first_key_value()
                    .map(|(&key, candidate)| (key, candidate.clone()))
                else {
                    break;
                };
                inspected += 1;
                coordinator.scan_started = true;
                coordinator.scan_remaining -= 1;
                #[cfg(test)]
                self.coordinator_waiter_inspections
                    .fetch_add(1, Ordering::Relaxed);
                let Some(flow) = candidate.upgrade() else {
                    _ = coordinator.waiters.remove(&key);
                    coordinator.fitting_waiters.remove(key.0);
                    self.waiter_count.fetch_sub(1, Ordering::SeqCst);
                    continue;
                };
                let needed_bytes = key.1;
                let available = self
                    .max_retained_bytes
                    .saturating_sub(self.charged_bytes.load(Ordering::Acquire));
                let already_leased = flow.global_probe_id.load(Ordering::Acquire) != 0;
                if needed_bytes > available || already_leased {
                    let Some(new_key) = self.rotate_waiter_locked(&mut coordinator, key, &flow)
                    else {
                        break;
                    };
                    if !already_leased && coordinator.discovery_candidates.len() < GLOBAL_WAKE_BATCH
                    {
                        coordinator
                            .discovery_candidates
                            .push((new_key, Arc::downgrade(&flow)));
                    }
                    continue;
                }
                if let Some(probe_id) =
                    self.issue_probe_lease_locked(&mut coordinator, key, &flow, needed_bytes, now)
                {
                    selected.push((flow, probe_id));
                } else {
                    // A lock-free admission raced our headroom snapshot. Keep
                    // this waiter live and let the next real opportunity start
                    // a fresh pass.
                    let _ = self.rotate_waiter_locked(&mut coordinator, key, &flow);
                }
            }

            if coordinator.scan_remaining == 0
                && coordinator.discovery_frontier.is_none()
                && !coordinator.discovery_candidates.is_empty()
            {
                coordinator.discovery_frontier =
                    coordinator.waiters.last_key_value().map(|(key, _)| key.0);
            }

            // A fitting flow can re-park beyond the frozen discovery frontier
            // after every successful delivery. Give it one bounded opportunity
            // between discovery grants, without restarting either FIFO pass.
            // The augmented index avoids O(cohort size) work per retry; active
            // insufficient leases are absent until their capacity is refunded.
            while coordinator.scan_remaining == 0
                && coordinator.discovery_frontier.is_some()
                && coordinator.discovery_prefers_fitting
                && selected.len() < available_probe_slots
                && inspected < GLOBAL_SCAN_BATCH
            {
                let available = self
                    .max_retained_bytes
                    .saturating_sub(self.charged_bytes.load(Ordering::Acquire));
                let Some((sequence, needed_bytes)) =
                    coordinator.fitting_waiters.oldest_fitting(available)
                else {
                    break;
                };
                let key = (sequence, needed_bytes);
                inspected += 1;
                #[cfg(test)]
                self.coordinator_waiter_inspections
                    .fetch_add(1, Ordering::Relaxed);
                let flow = coordinator.waiters.get(&key).and_then(Weak::upgrade);
                let Some(flow) = flow else {
                    coordinator.fitting_waiters.remove(sequence);
                    if coordinator.waiters.remove(&key).is_some() {
                        self.waiter_count.fetch_sub(1, Ordering::SeqCst);
                    }
                    continue;
                };
                if let Some(probe_id) =
                    self.issue_probe_lease_locked(&mut coordinator, key, &flow, needed_bytes, now)
                {
                    selected.push((flow, probe_id));
                    coordinator.discovery_prefers_fitting = false;
                }
                break;
            }

            while coordinator.scan_remaining == 0
                && selected.len() < available_probe_slots
                && let Some(frontier) = coordinator.discovery_frontier
            {
                let available = self
                    .max_retained_bytes
                    .saturating_sub(self.charged_bytes.load(Ordering::Acquire));
                if available == 0 {
                    // Exact fitting traffic can temporarily consume every
                    // byte. Neither its release nor its re-registration may
                    // erase this completed pass's owed FIFO discovery.
                    break;
                }
                let sampled = !coordinator.discovery_candidates.is_empty();
                let candidate = if sampled {
                    coordinator.discovery_candidates.first().cloned()
                } else {
                    if inspected == GLOBAL_SCAN_BATCH {
                        break;
                    }
                    match coordinator.discovery_cursor {
                        Some(cursor) if cursor.0 > frontier => None,
                        cursor => coordinator
                            .waiters
                            .range((
                                cursor.map_or(Bound::Unbounded, Bound::Excluded),
                                Bound::Included((frontier, usize::MAX)),
                            ))
                            .next()
                            .map(|(&key, candidate)| (key, candidate.clone())),
                    }
                };
                let Some((key, candidate)) = candidate else {
                    coordinator.discovery_frontier = None;
                    coordinator.discovery_cursor = None;
                    break;
                };
                if !sampled {
                    inspected += 1;
                    #[cfg(test)]
                    self.coordinator_waiter_inspections
                        .fetch_add(1, Ordering::Relaxed);
                }
                let flow = candidate.upgrade();
                let eligible = flow.as_ref().filter(|flow| {
                    coordinator.waiters.contains_key(&key)
                        && flow.global_probe_id.load(Ordering::Acquire) == 0
                });
                let issued = if let Some(flow) = eligible {
                    let Some(probe_id) = self.issue_probe_lease_locked(
                        &mut coordinator,
                        key,
                        flow,
                        key.1.min(available),
                        now,
                    ) else {
                        // An admission which began before waiter publication
                        // raced the headroom snapshot. Preserve this cursor.
                        break;
                    };
                    Some((flow.clone(), probe_id))
                } else {
                    if flow.is_none() && coordinator.waiters.remove(&key).is_some() {
                        coordinator.fitting_waiters.remove(key.0);
                        self.waiter_count.fetch_sub(1, Ordering::SeqCst);
                    }
                    None
                };
                if sampled {
                    coordinator.discovery_candidates.remove(0);
                }
                coordinator.discovery_cursor = Some(
                    coordinator
                        .discovery_cursor
                        .map_or(key, |cursor| cursor.max(key)),
                );
                if let Some(issued) = issued {
                    selected.push(issued);
                    coordinator.discovery_prefers_fitting = true;
                    // At most one discovery per paced turn. Keep the cursor
                    // and the remaining constant-size sample for later real
                    // capacity opportunities, without another population scan.
                    break;
                }
            }
            if coordinator.waiters.is_empty()
                || (coordinator.scan_remaining == 0
                    && coordinator.discovery_frontier.is_none()
                    && coordinator.discovery_candidates.is_empty()
                    && coordinator.scan_needs_followup)
            {
                Self::restart_scan_locked(&mut coordinator);
            }
            if inspected != 0 || !selected.is_empty() {
                coordinator.wake_not_before = Some(now + GLOBAL_WAKE_RETRY);
            }
            selected
        };

        let selected_count = selected.len();
        for (flow, probe_id) in selected {
            if !flow.resume(INGRESS_PAUSED_GLOBAL_BYTES, probe_id) && probe_id != 0 {
                self.release_probe_lease(&flow, probe_id);
            }
        }
        selected_count
    }

    fn expire_probe_leases_locked(
        &self,
        coordinator: &mut UdpIngressCoordinatorState,
        now: tokio::time::Instant,
    ) {
        let expired: Vec<_> = coordinator
            .leases
            .iter()
            .filter_map(|(&id, lease)| (lease.expires_at <= now).then_some(id))
            .collect();
        let released_any = !expired.is_empty();
        for id in expired {
            let Some(lease) = coordinator.leases.remove(&id) else {
                continue;
            };
            debug_assert!(
                coordinator.provisional_bytes >= lease.bytes,
                "UDP provisional byte reservation underflow"
            );
            coordinator.provisional_bytes =
                coordinator.provisional_bytes.saturating_sub(lease.bytes);
            self.release_charge(lease.bytes);
            if let Some(flow) = lease.flow.upgrade() {
                _ = flow.global_probe_id.compare_exchange(
                    id,
                    0,
                    Ordering::AcqRel,
                    Ordering::Acquire,
                );
                Self::index_unleased_waiter_locked(coordinator, &flow);
            }
        }
        if released_any && self.waiter_count.load(Ordering::Acquire) != 0 {
            self.opportunity_epoch.fetch_add(1, Ordering::Release);
        }
    }

    fn acknowledge_probe_lease(
        &self,
        flow: &UdpIngressFlowControl,
        probe_id: u64,
        now: tokio::time::Instant,
    ) -> bool {
        if probe_id == 0 {
            return false;
        }
        let released_bytes = {
            let mut coordinator = self.coordinator.lock();
            let Some(lease) = coordinator.leases.get(&probe_id) else {
                return false;
            };
            if !lease
                .flow
                .upgrade()
                .is_some_and(|owner| std::ptr::eq(Arc::as_ptr(&owner), flow))
            {
                return false;
            }
            if lease.expires_at <= now {
                let Some(lease) = coordinator.leases.remove(&probe_id) else {
                    debug_assert!(false, "validated UDP probe lease disappeared under lock");
                    return false;
                };
                debug_assert!(
                    coordinator.provisional_bytes >= lease.bytes,
                    "UDP provisional byte reservation underflow"
                );
                coordinator.provisional_bytes =
                    coordinator.provisional_bytes.saturating_sub(lease.bytes);
                _ = flow.global_probe_id.compare_exchange(
                    probe_id,
                    0,
                    Ordering::AcqRel,
                    Ordering::Acquire,
                );
                Self::index_unleased_waiter_locked(&mut coordinator, flow);
                lease.bytes
            } else {
                let Some(lease) = coordinator.leases.get_mut(&probe_id) else {
                    debug_assert!(false, "validated UDP probe lease disappeared under lock");
                    return false;
                };
                if lease.read_completed {
                    return false;
                }
                lease.read_completed = true;
                lease.expires_at = now + self.probe_lease.max(GLOBAL_ACKED_PROBE_DELIVERY_GRACE);
                return true;
            }
        };

        self.release_charge(released_bytes);
        if self.waiter_count.load(Ordering::Acquire) != 0 {
            self.opportunity_epoch.fetch_add(1, Ordering::Release);
            self.coordinator_signal.kick();
        }
        false
    }

    fn try_consume_probe_lease(
        &self,
        flow: &UdpIngressFlowControl,
        probe_id: u64,
        len: usize,
    ) -> ProbeLeaseConsumption {
        if probe_id == 0 {
            return ProbeLeaseConsumption::NoLease;
        }

        let now = tokio::time::Instant::now();
        let (consumption, released_bytes) = {
            let mut coordinator = self.coordinator.lock();
            let Some(lease) = coordinator.leases.get(&probe_id) else {
                return ProbeLeaseConsumption::NoLease;
            };
            if !lease
                .flow
                .upgrade()
                .is_some_and(|owner| std::ptr::eq(Arc::as_ptr(&owner), flow))
            {
                return ProbeLeaseConsumption::NoLease;
            }

            let lease_bytes = lease.bytes;
            if lease.expires_at <= now {
                let Some(lease) = coordinator.leases.remove(&probe_id) else {
                    debug_assert!(false, "validated UDP probe lease disappeared under lock");
                    return ProbeLeaseConsumption::NoLease;
                };
                debug_assert!(
                    coordinator.provisional_bytes >= lease.bytes,
                    "UDP provisional byte reservation underflow"
                );
                coordinator.provisional_bytes =
                    coordinator.provisional_bytes.saturating_sub(lease.bytes);
                _ = flow.global_probe_id.compare_exchange(
                    probe_id,
                    0,
                    Ordering::AcqRel,
                    Ordering::Acquire,
                );
                Self::index_unleased_waiter_locked(&mut coordinator, flow);
                // Release and wake only after dropping the coordinator lock.
                // The caller then takes the ordinary no-barge admission path.
                (ProbeLeaseConsumption::NoLease, lease.bytes)
            } else if !lease.read_completed {
                return ProbeLeaseConsumption::AwaitingAck;
            } else if len > lease_bytes && !self.try_charge_without_barging(len - lease_bytes) {
                // The discovered packet is larger than the charged partial
                // credit. Keep that credit active briefly while the caller
                // re-parks: otherwise releasing and immediately registering
                // would turn the same unchanged headroom into a 1ms hot read
                // loop. Use the delivery grace as the minimum retry interval:
                // with four global slots this strictly bounds permanently
                // nonfitting discovery even at the default 10ms lease.
                let retry_at = now + self.probe_lease.max(GLOBAL_ACKED_PROBE_DELIVERY_GRACE);
                let Some(lease) = coordinator.leases.get_mut(&probe_id) else {
                    debug_assert!(false, "validated UDP probe lease disappeared under lock");
                    return ProbeLeaseConsumption::NoLease;
                };
                lease.expires_at = lease.expires_at.min(retry_at);
                (ProbeLeaseConsumption::Insufficient, 0)
            } else {
                let Some(lease) = coordinator.leases.remove(&probe_id) else {
                    debug_assert!(false, "validated UDP probe lease disappeared under lock");
                    if len > lease_bytes {
                        self.release_charge(len - lease_bytes);
                    }
                    return ProbeLeaseConsumption::NoLease;
                };
                debug_assert_eq!(lease.bytes, lease_bytes);
                debug_assert!(
                    coordinator.provisional_bytes >= lease_bytes,
                    "UDP provisional byte reservation underflow"
                );
                coordinator.provisional_bytes =
                    coordinator.provisional_bytes.saturating_sub(lease_bytes);
                self.record_retained_reservation(len);
                _ = flow.global_probe_id.compare_exchange(
                    probe_id,
                    0,
                    Ordering::AcqRel,
                    Ordering::Acquire,
                );
                (
                    ProbeLeaseConsumption::Consumed,
                    lease_bytes.saturating_sub(len),
                )
            }
        };

        if released_bytes != 0 {
            self.release_charge(released_bytes);
            if self.waiter_count.load(Ordering::Acquire) != 0 {
                self.opportunity_epoch.fetch_add(1, Ordering::Release);
                self.coordinator_signal.kick();
            }
        }
        consumption
    }

    fn release_probe_lease(&self, flow: &UdpIngressFlowControl, probe_id: u64) -> bool {
        if probe_id == 0 {
            return false;
        }
        let released = {
            let mut coordinator = self.coordinator.lock();
            match coordinator.leases.entry(probe_id) {
                Entry::Vacant(_) => false,
                Entry::Occupied(entry) => {
                    let matches = entry
                        .get()
                        .flow
                        .upgrade()
                        .is_some_and(|owner| std::ptr::eq(Arc::as_ptr(&owner), flow));
                    if !matches {
                        false
                    } else {
                        let lease = entry.remove();
                        debug_assert!(
                            coordinator.provisional_bytes >= lease.bytes,
                            "UDP provisional byte reservation underflow"
                        );
                        coordinator.provisional_bytes =
                            coordinator.provisional_bytes.saturating_sub(lease.bytes);
                        self.release_charge(lease.bytes);
                        _ = flow.global_probe_id.compare_exchange(
                            probe_id,
                            0,
                            Ordering::AcqRel,
                            Ordering::Acquire,
                        );
                        Self::index_unleased_waiter_locked(&mut coordinator, flow);
                        true
                    }
                }
            }
        };
        if released && self.waiter_count.load(Ordering::Acquire) != 0 {
            self.opportunity_epoch.fetch_add(1, Ordering::Release);
            self.coordinator_signal.kick();
        }
        released
    }

    fn next_coordinator_deadline(&self, now: tokio::time::Instant) -> Option<tokio::time::Instant> {
        let mut coordinator = self.coordinator.lock();
        let opportunity_epoch = self.opportunity_epoch.load(Ordering::Acquire);
        if coordinator.observed_opportunity_epoch != opportunity_epoch {
            coordinator.observed_opportunity_epoch = opportunity_epoch;
            Self::restart_quiescent_scan_locked(&mut coordinator);
        }
        let lease_deadline = coordinator
            .leases
            .values()
            .map(|lease| lease.expires_at)
            .min();
        let release_deadline = (!coordinator.released_flows.is_empty()).then(|| {
            coordinator
                .release_wake_not_before
                .filter(|not_before| *not_before > now)
                .unwrap_or(now + GLOBAL_WAKE_RETRY)
        });
        let has_unleased_capacity =
            self.charged_bytes.load(Ordering::Acquire) < self.max_retained_bytes;
        let waiter_deadline = (coordinator.leases.len() < GLOBAL_WAKE_BATCH
            && has_unleased_capacity
            && (coordinator.scan_remaining != 0
                || !coordinator.discovery_candidates.is_empty()
                || coordinator.discovery_frontier.is_some())
            && !coordinator.waiters.is_empty())
        .then(|| {
            coordinator
                .wake_not_before
                .filter(|not_before| *not_before > now)
                .unwrap_or(now + GLOBAL_WAKE_RETRY)
        });
        [release_deadline, waiter_deadline, lease_deadline]
            .into_iter()
            .flatten()
            .min()
    }

    #[cfg(test)]
    fn record_accepted(&self, len: usize) {
        self.accepted_datagrams.fetch_add(1, Ordering::Relaxed);
        self.accepted_bytes.fetch_add(len as u64, Ordering::Relaxed);
    }

    fn record_drop(&self, flow_id: u64, reason: UdpIngressDropReason) {
        let (counter, pressure) = match reason {
            UdpIngressDropReason::Count => (&self.dropped_count_full, "channel_count"),
            UdpIngressDropReason::FlowBytes => (&self.dropped_flow_bytes_full, "flow_bytes"),
            UdpIngressDropReason::GlobalBytes => (&self.dropped_global_bytes_full, "global_bytes"),
            UdpIngressDropReason::GlobalItems => (&self.dropped_global_items_full, "global_items"),
        };
        let total = saturating_increment(counter);
        if telemetry_sample(total) {
            let retained = self.retained_bytes.load(Ordering::Relaxed);
            tracing::warn!(
                flow_id,
                pressure,
                cumulative_drops = total,
                global_retained_bytes = retained,
                global_max_retained_bytes = self.max_retained_bytes,
                "UDP ingress pressure dropped datagram flow_id={} pressure=\"{}\" cumulative_drops={} global_retained_bytes={} global_max_retained_bytes={}",
                flow_id,
                pressure,
                total,
                retained,
                self.max_retained_bytes,
            );
        }
    }

    fn record_closed_drop(&self) {
        saturating_increment(&self.dropped_closed);
    }

    fn try_reserve_datagram(&self) -> bool {
        try_add_bounded(
            &self.queued_datagrams,
            1,
            MAX_UDP_INGRESS_QUEUED_DATAGRAMS,
            Ordering::AcqRel,
            Ordering::Acquire,
        )
    }

    fn release_datagram(&self) {
        let previous = self.queued_datagrams.fetch_sub(1, Ordering::AcqRel);
        debug_assert!(previous >= 1, "UDP queued datagram underflow");
    }

    #[cfg(test)]
    pub(in crate::tproxy::engine) fn queued_datagrams(&self) -> usize {
        self.queued_datagrams.load(Ordering::Acquire)
    }

    /// Engine-wide pressure drops, and the datagrams that arrived after
    /// their flow closed ingress.
    pub(in crate::tproxy::engine) fn drop_counts(&self) -> (UdpIngressDropCounts, u64) {
        (
            UdpIngressDropCounts {
                channel_full: self.dropped_count_full.load(Ordering::Relaxed),
                flow_bytes: self.dropped_flow_bytes_full.load(Ordering::Relaxed),
                global_bytes: self.dropped_global_bytes_full.load(Ordering::Relaxed),
                global_items: self.dropped_global_items_full.load(Ordering::Relaxed),
            },
            self.dropped_closed.load(Ordering::Relaxed),
        )
    }

    fn record_recovery(&self, flow_id: u64, previous_state: u8) {
        let (counter, pressure) = match previous_state {
            INGRESS_PAUSED_COUNT => (&self.resumed_count_full, "channel_count"),
            INGRESS_PAUSED_FLOW_BYTES => (&self.resumed_flow_bytes_full, "flow_bytes"),
            INGRESS_PAUSED_GLOBAL_BYTES => (&self.resumed_global_bytes_full, "global_bytes"),
            _ => return,
        };
        let total = saturating_increment(counter);
        if telemetry_sample(total) {
            let retained = self.retained_bytes.load(Ordering::Relaxed);
            tracing::info!(
                flow_id,
                pressure,
                cumulative_resumptions = total,
                global_retained_bytes = retained,
                global_max_retained_bytes = self.max_retained_bytes,
                "UDP ingress pressure resumed flow flow_id={} pressure=\"{}\" cumulative_resumptions={} global_retained_bytes={} global_max_retained_bytes={}",
                flow_id,
                pressure,
                total,
                retained,
                self.max_retained_bytes,
            );
        }
    }

    #[cfg(test)]
    pub(in crate::tproxy::engine) fn snapshot(&self) -> UdpIngressSnapshot {
        let coordinator = self.coordinator.lock();
        UdpIngressSnapshot {
            retained_bytes: self.retained_bytes.load(Ordering::Acquire),
            charged_bytes: self.charged_bytes.load(Ordering::Acquire),
            peak_retained_bytes: self.peak_retained_bytes.load(Ordering::Relaxed),
            accepted_datagrams: self.accepted_datagrams.load(Ordering::Relaxed),
            accepted_bytes: self.accepted_bytes.load(Ordering::Relaxed),
            dropped_count_full: self.dropped_count_full.load(Ordering::Relaxed),
            dropped_flow_bytes_full: self.dropped_flow_bytes_full.load(Ordering::Relaxed),
            dropped_global_bytes_full: self.dropped_global_bytes_full.load(Ordering::Relaxed),
            resumed_count_full: self.resumed_count_full.load(Ordering::Relaxed),
            resumed_flow_bytes_full: self.resumed_flow_bytes_full.load(Ordering::Relaxed),
            resumed_global_bytes_full: self.resumed_global_bytes_full.load(Ordering::Relaxed),
            paused_transitions: self.paused_transitions.load(Ordering::Relaxed),
            resumed_transitions: self.resumed_transitions.load(Ordering::Relaxed),
            global_waiters: self.waiter_count.load(Ordering::Acquire),
            provisional_probe_bytes: coordinator.provisional_bytes,
            provisional_probe_count: coordinator.leases.len(),
            coordinator_waiter_inspections: self
                .coordinator_waiter_inspections
                .load(Ordering::Relaxed),
        }
    }
}

fn telemetry_sample(total: u64) -> bool {
    total.is_power_of_two()
}

fn saturating_increment(counter: &AtomicU64) -> u64 {
    match counter.try_update(Ordering::Relaxed, Ordering::Relaxed, |current| {
        Some(current.saturating_add(1))
    }) {
        Ok(previous) => previous.saturating_add(1),
        // The closure always returns `Some`; retain a total function if that
        // implementation detail is ever refactored.
        Err(current) => current,
    }
}

async fn run_udp_ingress_coordinator<F>(
    budget: Weak<UdpIngressBudget>,
    signal: Arc<UdpIngressCoordinatorSignal>,
    shutdown: F,
) where
    F: Future<Output = ()>,
{
    let mut shutdown = std::pin::pin!(shutdown);
    let mut deadline = None;
    'coordinator: loop {
        if let Some(at) = deadline {
            tokio::select! {
                biased;
                () = &mut shutdown => break 'coordinator,
                () = signal.wait() => {}
                () = tokio::time::sleep_until(at) => {
                    signal.coalesce_before_probe();
                }
            }
        } else {
            tokio::select! {
                biased;
                () = &mut shutdown => break 'coordinator,
                () = signal.wait() => {}
            }
        }

        let Some(budget) = budget.upgrade() else {
            break 'coordinator;
        };
        let now = tokio::time::Instant::now();
        _ = budget.wake_released_flow_batch(now);
        _ = budget.wake_fitting_batch(now);
        deadline = budget.next_coordinator_deadline(now);
    }

    // `AtomicWaker::wake` normally consumes its stored waker. Shutdown can
    // win the select without a coordinator kick, so clear that final task
    // reference explicitly before retained payloads outlive the engine.
    if let Some(budget) = budget.upgrade() {
        budget.close_flow_releases();
    }
    _ = signal.waker.take();
}

pub(in crate::tproxy::engine) struct UdpIngressFlowControl {
    /// Stable process-local identity shared with decision and Dial9 records.
    flow_id: u64,
    max_retained_bytes: usize,
    retained_bytes: AtomicUsize,
    /// Changes only when this flow releases retained payload capacity. A
    /// nonfitting datagram may spend each epoch on at most one partial-size
    /// discovery read, preventing a hot retry loop.
    flow_capacity_epoch: AtomicU64,
    last_partial_probe_epoch: AtomicU64,
    state: AtomicU8,
    blocked_bytes: AtomicUsize,
    global_waiter_sequence: AtomicU64,
    release_waiter_sequence: AtomicU64,
    global_probe_id: AtomicU64,
    /// Joins admitted copy/count/publish transactions before terminal receiver
    /// destruction. Foreign demand callbacks must run after this gate drops.
    submission_gate: parking_lot::Mutex<()>,
    #[cfg(test)]
    pub(in crate::tproxy::engine) submission_close_started: AtomicBool,
    demand_gate: parking_lot::Mutex<()>,
    demand: UdpDemandSink,
    global: Arc<UdpIngressBudget>,
    /// Per-cause pressure drops of this flow, reported when it closes.
    dropped: [AtomicU64; UDP_INGRESS_DROP_REASONS],
}

impl UdpIngressFlowControl {
    #[cfg(test)]
    pub(in crate::tproxy::engine) fn new(
        max_retained_bytes: usize,
        global: Arc<UdpIngressBudget>,
        demand: UdpDemandSink,
    ) -> Arc<Self> {
        Self::new_with_flow_id(max_retained_bytes, global, demand, 0)
    }

    pub(in crate::tproxy::engine) fn new_with_flow_id(
        max_retained_bytes: usize,
        global: Arc<UdpIngressBudget>,
        demand: UdpDemandSink,
        flow_id: u64,
    ) -> Arc<Self> {
        Arc::new(Self {
            flow_id,
            max_retained_bytes,
            retained_bytes: AtomicUsize::new(0),
            flow_capacity_epoch: AtomicU64::new(1),
            last_partial_probe_epoch: AtomicU64::new(0),
            state: AtomicU8::new(INGRESS_OPEN),
            blocked_bytes: AtomicUsize::new(0),
            global_waiter_sequence: AtomicU64::new(NO_GLOBAL_WAITER),
            release_waiter_sequence: AtomicU64::new(NO_RELEASE_WAITER),
            global_probe_id: AtomicU64::new(0),
            submission_gate: parking_lot::Mutex::new(()),
            #[cfg(test)]
            submission_close_started: AtomicBool::new(false),
            demand_gate: parking_lot::Mutex::new(()),
            demand,
            global,
            dropped: [const { AtomicU64::new(0) }; UDP_INGRESS_DROP_REASONS],
        })
    }

    fn record_drop(&self, reason: UdpIngressDropReason) {
        self.dropped[reason as usize].fetch_add(1, Ordering::Relaxed);
        self.global.record_drop(self.flow_id, reason);
    }

    /// Count a datagram that arrived after this flow closed ingress.
    pub(in crate::tproxy::engine) fn record_closed_drop(&self) {
        self.global.record_closed_drop();
    }

    pub(in crate::tproxy::engine) fn drop_counts(&self) -> UdpIngressDropCounts {
        let count =
            |reason: UdpIngressDropReason| self.dropped[reason as usize].load(Ordering::Relaxed);
        UdpIngressDropCounts {
            channel_full: count(UdpIngressDropReason::Count),
            flow_bytes: count(UdpIngressDropReason::FlowBytes),
            global_bytes: count(UdpIngressDropReason::GlobalBytes),
            global_items: count(UdpIngressDropReason::GlobalItems),
        }
    }

    pub(in crate::tproxy::engine) fn request_read(&self) {
        self.dispatch_demand_if_open(0);
    }

    pub(in crate::tproxy::engine) fn acknowledge_probe(&self, probe_id: u64) {
        _ = self
            .global
            .acknowledge_probe_lease(self, probe_id, tokio::time::Instant::now());
    }

    pub(in crate::tproxy::engine) fn on_channel_capacity_released(&self) {
        self.resume(INGRESS_PAUSED_COUNT, 0);
    }

    pub(in crate::tproxy::engine) fn close(self: &Arc<Self>) {
        #[cfg(test)]
        self.submission_close_started.store(true, Ordering::Release);
        let old_state = {
            // An OPEN check or reserved channel permit alone cannot join a
            // concurrent receiver drop: outstanding permits can still publish
            // after Tokio drains the receiver. Close admission and wait for
            // every admitted copy/count/publish transaction first.
            let _submission = self.submission_gate.lock();
            self.state.swap(INGRESS_CLOSED, Ordering::AcqRel)
        };
        // Join demand only after releasing submission. A foreign ingress call
        // can hold its session-entry lock while waiting for submission; an
        // in-flight demand callback may need that same foreign lock to ACK.
        // Holding both Rust gates here would invert those locks. CLOSED now
        // rejects every new submission/demand, and this separate join waits
        // for a demand that observed OPEN before the terminal transition.
        drop(self.demand_gate.lock());
        if old_state == INGRESS_PAUSED_GLOBAL_BYTES {
            self.global.remove_waiter(self);
        }
        self.global.remove_flow_release(self);
        let probe_id = self.global_probe_id.load(Ordering::Acquire);
        if probe_id != 0 {
            _ = self.global.release_probe_lease(self, probe_id);
        }
    }

    pub(in crate::tproxy::engine) fn begin_submission(
        &self,
    ) -> Option<parking_lot::MutexGuard<'_, ()>> {
        let submission = self.submission_gate.lock();
        (self.state.load(Ordering::Acquire) != INGRESS_CLOSED).then_some(submission)
    }

    pub(in crate::tproxy::engine) fn drop_while_paused(&self) -> bool {
        let state = self.state.load(Ordering::Acquire);
        if state == INGRESS_CLOSED {
            self.record_closed_drop();
            return true;
        }
        if let Some(reason) = match state {
            INGRESS_PAUSED_COUNT => Some(UdpIngressDropReason::Count),
            INGRESS_PAUSED_FLOW_BYTES => Some(UdpIngressDropReason::FlowBytes),
            INGRESS_PAUSED_GLOBAL_BYTES => Some(UdpIngressDropReason::GlobalBytes),
            _ => None,
        } {
            self.record_drop(reason);
        }
        matches!(
            state,
            INGRESS_PAUSED_COUNT | INGRESS_PAUSED_FLOW_BYTES | INGRESS_PAUSED_GLOBAL_BYTES
        )
    }

    pub(in crate::tproxy::engine) fn reject_count_full(
        self: &Arc<Self>,
        channel_capacity_probe: impl FnOnce() -> bool,
    ) {
        self.record_drop(UdpIngressDropReason::Count);
        if self.pause(INGRESS_PAUSED_COUNT, 0) && channel_capacity_probe() {
            // The receiver won the race between `try_reserve(Full)` and pause
            // publication. The production probe performs a real semaphore
            // reservation and immediately drops it, rather than trusting a
            // potentially stale capacity snapshot. Re-open immediately instead
            // of stranding an empty flow after its only release edge.
            self.resume(INGRESS_PAUSED_COUNT, 0);
        }
    }

    /// Reserve and copy without invoking demand callbacks. The caller holds
    /// its submission guard through counter publication and channel send, and
    /// applies any returned pressure only after releasing that guard.
    pub(in crate::tproxy::engine) fn try_copy_payload_without_demand(
        self: &Arc<Self>,
        bytes: &[u8],
    ) -> Result<Bytes, UdpIngressBytePressure> {
        let len = bytes.len();
        // Every datagram, including zero-length ones, holds one engine-wide
        // item until its payload owner drops.
        if !self.global.try_reserve_datagram() {
            return Err(UdpIngressBytePressure::GlobalItems);
        }
        if len == 0 && self.global_probe_id.load(Ordering::Acquire) == 0 {
            return Ok(self.retained_payload(Box::default()));
        }
        if !try_add_bounded(
            &self.retained_bytes,
            len,
            self.max_retained_bytes,
            Ordering::AcqRel,
            Ordering::Acquire,
        ) {
            self.global.release_datagram();
            return Err(UdpIngressBytePressure::Flow);
        };

        let probe_id = self.global_probe_id.load(Ordering::Acquire);
        let global_reserved = match self.global.try_consume_probe_lease(self, probe_id, len) {
            ProbeLeaseConsumption::Consumed => true,
            ProbeLeaseConsumption::NoLease => self.global.try_reserve(len),
            // A zero-length UDP datagram consumes no byte capacity. Before the
            // exact ACK it may pass without consuming or releasing the lease;
            // after ACK the `Consumed` arm above refunds the full credit.
            ProbeLeaseConsumption::AwaitingAck if len == 0 => true,
            ProbeLeaseConsumption::AwaitingAck | ProbeLeaseConsumption::Insufficient => false,
        };
        if !global_reserved {
            let flow_previous = self.retained_bytes.fetch_sub(len, Ordering::AcqRel);
            debug_assert!(flow_previous >= len, "UDP flow byte reservation underflow");
            self.global.release_datagram();
            return Err(UdpIngressBytePressure::Global);
        }

        Ok(self.retained_payload(Box::<[u8]>::from(bytes)))
    }

    fn retained_payload(self: &Arc<Self>, bytes: Box<[u8]>) -> Bytes {
        Bytes::from_owner(RetainedUdpPayload {
            bytes,
            flow: self.clone(),
        })
    }

    pub(in crate::tproxy::engine) fn reject_byte_pressure(
        self: &Arc<Self>,
        reason: UdpIngressBytePressure,
        len: usize,
    ) {
        match reason {
            UdpIngressBytePressure::Flow => {
                self.record_drop(UdpIngressDropReason::FlowBytes);
                if self.pause(INGRESS_PAUSED_FLOW_BYTES, len) {
                    self.resume_flow_bytes_if_capacity();
                }
            }
            UdpIngressBytePressure::Global => {
                self.record_drop(UdpIngressDropReason::GlobalBytes);
                if self.pause(INGRESS_PAUSED_GLOBAL_BYTES, len) {
                    self.global.register_waiter(self);
                }
            }
            UdpIngressBytePressure::GlobalItems => {
                // Not paused: keep one read outstanding so arrivals drop at
                // their own rate until other flows release items.
                self.record_drop(UdpIngressDropReason::GlobalItems);
                self.request_read();
            }
        }
    }

    #[cfg(test)]
    pub(in crate::tproxy::engine) fn try_copy_payload(
        self: &Arc<Self>,
        bytes: &[u8],
    ) -> Option<Bytes> {
        let result = {
            let _submission = self.begin_submission()?;
            self.try_copy_payload_without_demand(bytes)
        };
        match result {
            Ok(payload) => Some(payload),
            Err(reason) => {
                self.reject_byte_pressure(reason, bytes.len());
                None
            }
        }
    }

    #[cfg(test)]
    pub(in crate::tproxy::engine) fn record_accepted(&self, len: usize) {
        self.global.record_accepted(len);
    }

    #[cfg(test)]
    pub(in crate::tproxy::engine) fn retained_bytes(&self) -> usize {
        self.retained_bytes.load(Ordering::Acquire)
    }

    fn pause(&self, state: u8, blocked_bytes: usize) -> bool {
        self.blocked_bytes.store(blocked_bytes, Ordering::Release);
        let paused = self
            .state
            .compare_exchange(INGRESS_OPEN, state, Ordering::AcqRel, Ordering::Acquire)
            .is_ok();
        #[cfg(test)]
        if paused {
            self.global
                .paused_transitions
                .fetch_add(1, Ordering::Relaxed);
        }
        paused
    }

    fn resume(&self, expected_state: u8, probe_id: u64) -> bool {
        if self
            .state
            .compare_exchange(
                expected_state,
                INGRESS_OPEN,
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .is_err()
        {
            return false;
        }
        // Do not clear `blocked_bytes` here. After the PAUSED→OPEN CAS, a new
        // datagram can concurrently publish a fresh blocked size and PAUSED
        // state; a trailing zero store would then corrupt its waiter key. The
        // value is ignored while open/closed and every pause overwrites it
        // before publishing the new state.
        #[cfg(test)]
        self.global
            .resumed_transitions
            .fetch_add(1, Ordering::Relaxed);
        self.global.record_recovery(self.flow_id, expected_state);
        self.dispatch_demand_if_open(probe_id);
        true
    }

    fn dispatch_demand_if_open(&self, probe_id: u64) {
        let _gate = self.demand_gate.lock();
        if self.state.load(Ordering::Acquire) == INGRESS_OPEN {
            (self.demand)(probe_id);
        }
    }

    fn release_retained_bytes(self: &Arc<Self>, len: usize) {
        let previous = self.retained_bytes.fetch_sub(len, Ordering::AcqRel);
        debug_assert!(previous >= len, "UDP flow byte reservation underflow");
        self.global.release(len);
        _ = self
            .flow_capacity_epoch
            .try_update(Ordering::Release, Ordering::Relaxed, |current| {
                current.checked_add(1)
            });
        if self.state.load(Ordering::Acquire) == INGRESS_PAUSED_FLOW_BYTES {
            self.global.schedule_flow_release(self);
        }
    }

    fn resume_flow_bytes_if_capacity(&self) {
        if self.state.load(Ordering::Acquire) != INGRESS_PAUSED_FLOW_BYTES {
            return;
        }
        let needed = self.blocked_bytes.load(Ordering::Acquire);
        // Cold-path handshake matching the global waiter publication. If this
        // marker precedes a payload release RMW, that release observes the
        // PAUSED publication and schedules us. If the release precedes this
        // marker, the returned counter observes its newly available capacity.
        let retained = self.retained_bytes.fetch_add(0, Ordering::AcqRel);
        let fits = retained
            .checked_add(needed)
            .is_some_and(|next| next <= self.max_retained_bytes);
        if fits {
            self.resume(INGRESS_PAUSED_FLOW_BYTES, 0);
            return;
        }

        // The rejected datagram has already been discarded, so its size is
        // only a hint: a later QUIC ACK/control packet may fit in the partial
        // headroom. Spend at most one discovery read per real capacity-release
        // epoch. A second nonfitting packet in the same epoch remains paused,
        // eliminating an immediate demand/drop loop.
        if retained < self.max_retained_bytes {
            let epoch = self.flow_capacity_epoch.load(Ordering::Acquire);
            let discovered = self
                .last_partial_probe_epoch
                .try_update(Ordering::AcqRel, Ordering::Acquire, |last| {
                    (last != epoch).then_some(epoch)
                })
                .is_ok();
            if discovered {
                self.resume(INGRESS_PAUSED_FLOW_BYTES, 0);
            }
        }
    }
}

/// Private owner behind `Bytes`. `Bytes` clones share this owner, so both the
/// per-flow and engine reservations remain live until the final clone drops.
struct RetainedUdpPayload {
    bytes: Box<[u8]>,
    flow: Arc<UdpIngressFlowControl>,
}

impl AsRef<[u8]> for RetainedUdpPayload {
    fn as_ref(&self) -> &[u8] {
        &self.bytes
    }
}

impl Drop for RetainedUdpPayload {
    fn drop(&mut self) {
        let bytes = std::mem::take(&mut self.bytes);
        let len = bytes.len();
        // Refunded capacity may be admitted immediately on another thread.
        // Destroy the allocation before publishing either budget's refund.
        drop(bytes);
        self.flow.release_retained_bytes(len);
        self.flow.global.release_datagram();
    }
}

#[cfg(test)]
mod tests;
