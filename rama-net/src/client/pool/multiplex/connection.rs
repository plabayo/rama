//! A stored connection, its handouts, and how freed capacity reaches waiters.

use super::*;

/// A connection stored in a [`MultiplexPool`].
///
/// The connection never leaves the pool, it is shared through [`MultiplexedConnection`]
/// handles and only ever used via `&self`.
pub(super) struct StoredConnection<C, ID> {
    pub(super) conn: C,
    pub(super) id: ID,
    /// The lane the connection is filed under, `None` while it is not stored.
    /// Only accessed with the storage lock held.
    pub(super) lane: Mutex<Option<LaneKey>>,
    /// Whether the connection is filed in a lane: a hint, so releases of a
    /// connection that is not stored skip the storage lock. Written with it.
    pub(super) filed: AtomicBool,
    /// Bumped by every [`MultiplexedConnection::rekey`], under the `pool_slot`
    /// lock that admission holds: a candidate selected under an earlier lane
    /// can no longer be admitted.
    pub(super) lane_gen: AtomicU64,
    /// Creation order within the pool. Orders a lane, and so
    /// [`MuxSelection::FirstAvailable`].
    pub(super) seq: u64,
    /// The pool's `max_concurrent_streams`, needed to judge spare capacity when
    /// a handout is released.
    pub(super) stream_cap: usize,
    pub(super) max_concurrency: Option<Arc<MaxConcurrency>>,
    /// Read from its listener, which may not call into the connection itself.
    pub(super) health: Arc<ConnectionHealthWatcher>,
    /// Whether waiting checkouts were told it can serve no more.
    pub(super) unusable_told: AtomicBool,
    pub(super) admission: Option<ConnectionAdmission>,
    /// Changes its sources reported: counted by its listener.
    pub(super) changes: AtomicU64,
    /// One past the count of changes when its admission last reported work
    /// outliving its handouts: until the next change it is not asked again.
    pub(super) busy_at: AtomicU64,
    /// With idle limits, bumped with each stream admitted, under the slot lock:
    /// a count from an answer older than the last stream is no count.
    pub(super) admits: AtomicU64,
    pub(super) active: AtomicUsize,
    /// The waiters of the lane the connection is filed under. A leaf lock:
    /// releases and pushed changes reach it without the storage lock.
    pub(super) lane_waiters: Mutex<Option<Arc<WaitQueue>>>,
    /// Checkouts waiting anywhere in the pool: while none waits, releases and
    /// pushed changes skip the waiters.
    pub(super) waiting: Arc<AtomicUsize>,
    /// Every waiter of the pool: new connections and rekeys.
    pub(super) notify: Arc<Notify>,
    /// Counts the changes of the pool's connections other than a freed
    /// stream: each may be room the lanes' `open` index does not show, or a
    /// connection for a sweep to take out.
    pub(super) capacity_changes: Arc<AtomicU64>,
    /// Checkouts waiting for a total slot: an idle connection nobody else
    /// waits for is a chance to evict it for one.
    pub(super) slot_waiters: Arc<WaitQueue>,
    /// Checkouts at its id's limit, if the pool has one: the same chance, to
    /// replace it with a connection they can use.
    pub(super) id_evictors: Option<Arc<WaitQueue>>,
    pub(super) last_idle: AtomicInstant,
    /// Its node in the pool's idle list while stored, see [`Reaper`].
    pub(super) idle_node: AtomicUsize,
    /// Whether the reaper has it queued as broken: at most once.
    pub(super) doomed: AtomicBool,
    pub(super) reaper: Arc<Reaper<C, ID>>,
    pub(super) pool_slot: Mutex<ConnectionSlot>,
    /// Whether the lane's `open` set lists this connection. Only written with
    /// the storage lock held; released handouts read it without the lock to
    /// skip re-listing a connection that is still listed.
    pub(super) listed: AtomicBool,
    /// Where released handouts re-list this connection. Weak, since storage owns
    /// the connection.
    pub(super) storage: Weak<Mutex<Storage<C, ID>>>,
    pub(super) relist_fn: fn(&Arc<Self>),
    /// The pool's idle limits, if it has any.
    pub(super) idle_limits: Option<Arc<IdleLimits<ID>>>,
    /// Its standing in the idle limits' count: [`COUNTED`] as it goes idle,
    /// [`UNCOUNTED`] again as a stream is admitted or a held answer finds
    /// outliving work, [`GONE`] while it is not stored, and once retired.
    pub(super) idle_count: AtomicU8,
    /// The idle count of its id, if the pool limits connections per id.
    pub(super) id_idle: Option<Arc<AtomicIsize>>,
    pub(super) ask_trim_fn: AskTrim<C, ID>,
    /// The scope it runs in, if any: once cancelled it admits no stream and
    /// leaves storage, closing with its last handout.
    pub(super) scope: Option<ConnScope>,
}

/// [`StoredConnection::idle_count`]: stored, not counted idle.
pub(super) const UNCOUNTED: u8 = 0;
/// [`StoredConnection::idle_count`]: stored and counted idle.
pub(super) const COUNTED: u8 = 1;
/// [`StoredConnection::idle_count`]: not stored or retired, never counted.
pub(super) const GONE: u8 = 2;

/// Asks for a trim of the idle connections over the limits, see [`ask_trim`].
pub(super) type AskTrim<C, ID> =
    fn(&Weak<Mutex<Storage<C, ID>>>, &Arc<IdleLimits<ID>>, Option<&ID>, bool);

/// A stream reserved on a connection by [`StoredConnection::try_admit`], with
/// the transport credit reserved for it, if the connection has a provider.
pub(super) struct Admitted(pub(super) Option<ConnectionAdmissionLease>);

/// Admission and eviction share this lock so a previously captured snapshot
/// cannot acquire a stream after the connection's capacity has been transferred.
pub(super) struct ConnectionSlot {
    pub(super) slots: MultiplexSlot,
    pub(super) retired: bool,
}

impl<C, ID> StoredConnection<C, ID> {
    /// A connection is idle when none of its handouts are in flight and no work
    /// they outlived still occupies it.
    ///
    /// Asks its admission, which may take the source's own locks: never call it
    /// with the storage lock held, see [`Self::maybe_idle`].
    pub(super) fn is_idle(&self) -> bool {
        if !self.maybe_idle() {
            return false;
        }
        // Read before asking: a change after the answer makes it ask again.
        let changes = self.changes.load(Ordering::Acquire);
        if self.in_use_unleased() {
            // Not asked again until its source changes, which restarts the
            // idle clock.
            self.busy_at
                .store(changes.wrapping_add(1), Ordering::Relaxed);
            return false;
        }
        true
    }

    /// As [`Self::is_idle`], with its slot lock held: one found busy leaves the
    /// idle counts. Counts take that lock too, so this never takes away one
    /// made after its answer, as an answer read without it could.
    pub(super) fn is_idle_held(&self) -> bool {
        let changes = self.changes.load(Ordering::Acquire);
        let idle = self.is_idle();
        if !idle && self.uncount_idle() {
            // Pairs with the listener's fence: a change since the answer that
            // found it still counted asked no trim, so this asks.
            fence(Ordering::SeqCst);
            if self.changes.load(Ordering::Relaxed) != changes {
                self.ask_trim(false);
            }
        }
        idle
    }

    /// Whether the connection can be idle, from atomics only: none of its
    /// handouts are in flight, and its admission did not report work outliving
    /// them since its last change, which it reports once such work ends.
    pub(super) fn maybe_idle(&self) -> bool {
        // Pairs with a handout's release: what its stream did, such as work
        // outliving it, happens before what is asked after this.
        self.active.load(Ordering::Acquire) == 0
            && self.busy_at.load(Ordering::Relaxed)
                != self.changes.load(Ordering::Acquire).wrapping_add(1)
    }

    /// Count the connection idle for the pool's idle limits, once while it is
    /// stored: whether this counted it.
    pub(super) fn count_idle(&self) -> bool {
        let Some(limits) = &self.idle_limits else {
            return false;
        };
        let counted = self
            .idle_count
            .compare_exchange(UNCOUNTED, COUNTED, Ordering::AcqRel, Ordering::Relaxed)
            .is_ok();
        if counted {
            self.add_idle(limits, 1);
        }
        counted
    }

    fn add_idle(&self, limits: &IdleLimits<ID>, n: isize) {
        limits.idle.fetch_add(n, Ordering::Relaxed);
        if let Some(id_idle) = &self.id_idle {
            id_idle.fetch_add(n, Ordering::Relaxed);
        }
    }

    /// Take the connection out of the idle counts if it is one beyond the
    /// limit of `excess` now: a trim's decision, made at its commit, so a
    /// removal by anyone else since it chose is seen. Under its slot lock.
    pub(super) fn take_excess(&self, excess: Excess) -> bool {
        let Some(limits) = &self.idle_limits else {
            return false;
        };
        let (counter, max, other) = match excess {
            Excess::PerId => (self.id_idle.as_deref(), limits.per_id, Some(&limits.idle)),
            Excess::Total => (Some(&limits.idle), limits.total, self.id_idle.as_deref()),
        };
        let (Some(counter), Some(max)) = (counter, max) else {
            return false;
        };
        if counter
            .try_update(Ordering::AcqRel, Ordering::Acquire, |idle| {
                usize::try_from(idle)
                    .is_ok_and(|idle| idle > max.get())
                    .then(|| idle - 1)
            })
            .is_err()
        {
            return false;
        }
        if self
            .idle_count
            .compare_exchange(COUNTED, GONE, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            // No longer counted: whoever uncounted it took it out of the counts.
            counter.fetch_add(1, Ordering::Relaxed);
            return false;
        }
        if let Some(other) = other {
            other.fetch_sub(1, Ordering::Relaxed);
        }
        true
    }

    /// Count the connection idle if it is: whether it is counted now. Asks
    /// about outliving work: call outside pool locks and listeners.
    pub(super) fn count_if_idle(&self) -> bool {
        let admits = self.admits.load(Ordering::Acquire);
        if !self.is_idle() {
            return false;
        }
        // Under the slot lock, as an admission's stream and uncount are: no
        // count of a connection with a stream is ever seen, nor one from an
        // answer before a stream that came and went (work it left may outlive
        // it; its own release counts it).
        let slot = self.pool_slot.lock();
        !slot.retired
            && self.admits.load(Ordering::Relaxed) == admits
            && self.maybe_idle()
            && self.count_idle()
    }

    /// Whether the connection is counted idle.
    pub(super) fn is_counted_idle(&self) -> bool {
        self.idle_count.load(Ordering::Acquire) == COUNTED
    }

    /// No longer count the connection idle: whether this uncounted it.
    pub(super) fn uncount_idle(&self) -> bool {
        let Some(limits) = &self.idle_limits else {
            return false;
        };
        if self.idle_count.load(Ordering::Acquire) != COUNTED {
            return false;
        }
        // The counts first: but for the trimmer's own commit, they never count
        // more than is counted idle, so a commit never takes a unit already on
        // its way out.
        self.add_idle(limits, -1);
        let uncounted = self
            .idle_count
            .compare_exchange(COUNTED, UNCOUNTED, Ordering::AcqRel, Ordering::Acquire)
            .is_ok();
        if !uncounted {
            // Whoever moved it took its unit too.
            self.give_back(limits);
        }
        uncounted
    }

    /// Give back a unit taken out of the counts for a state someone else moved:
    /// a trim that read them meanwhile may have kept one too many, it looks again.
    pub(super) fn give_back(&self, limits: &IdleLimits<ID>) {
        self.add_idle(limits, 1);
        if limits.over_for(self.id_idle.as_deref()) {
            self.ask_trim(false);
        }
    }

    /// The connection is stored: counted once it goes idle. With the storage
    /// lock held, as [`Self::unfile_idle`].
    pub(super) fn file_idle(&self) {
        self.idle_count.store(UNCOUNTED, Ordering::Release);
    }

    /// The connection left storage: never counted until it is stored again.
    pub(super) fn unfile_idle(&self) {
        let mut state = self.idle_count.load(Ordering::Acquire);
        while state != GONE {
            // The counts first, as for `uncount_idle`.
            let counted = self.idle_limits.as_ref().filter(|_| state == COUNTED);
            if let Some(limits) = counted {
                self.add_idle(limits, -1);
            }
            match self.idle_count.compare_exchange_weak(
                state,
                GONE,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return,
                Err(seen) => {
                    if let Some(limits) = counted {
                        self.give_back(limits);
                    }
                    state = seen;
                }
            }
        }
    }

    /// Ask for a trim of its id's idle connections: here if `inline`, else on
    /// a task, as for a listener, which may hold its source's locks while
    /// trimming asks admissions.
    fn ask_trim(&self, inline: bool) {
        if let Some(limits) = &self.idle_limits {
            (self.ask_trim_fn)(&self.storage, limits, Some(&self.id), inline);
        }
    }

    /// Only a look takes an unusable connection out and frees its slots: let
    /// every waiting checkout look, whatever it waits for, once.
    fn tell_unusable(&self) {
        if self.waiting.load(Ordering::Relaxed) != 0
            && !self.unusable_told.swap(true, Ordering::Relaxed)
        {
            self.notify.notify_waiters();
        }
    }

    /// Work outlived its handouts, such as an upgraded tunnel.
    fn in_use_unleased(&self) -> bool {
        self.admission
            .as_ref()
            .is_some_and(ConnectionAdmission::in_use)
    }

    /// Retire the connection if `idle` holds under its slot lock, so it admits
    /// no stream any more: returns that lock, with the slots to take over.
    pub(super) fn retire_if(
        &self,
        idle: impl FnOnce(&Self) -> bool,
    ) -> Option<parking_lot::MutexGuard<'_, ConnectionSlot>> {
        let mut slot = self.pool_slot.lock();
        if slot.retired || !idle(self) {
            return None;
        }
        self.retire_in(&mut slot);
        Some(slot)
    }

    /// Retire the connection: it admits no stream any more.
    pub(super) fn retire(&self) {
        self.retire_in(&mut self.pool_slot.lock());
    }

    fn retire_in(&self, slot: &mut ConnectionSlot) {
        slot.retired = true;
        // On its way out: never counted idle again.
        self.unfile_idle();
    }

    /// Effective per-connection concurrency: the connection's [`MaxConcurrency`]
    /// extension ([`usize::MAX`] if unset), capped by the pool's
    /// `max_concurrent_streams`. Read live on every admission, so it tracks
    /// changes (e.g. h2 SETTINGS updates).
    ///
    /// A value of 0 is valid, e.g. a peer advertising `SETTINGS_MAX_CONCURRENT_STREAMS=0`
    pub(super) fn effective_capacity(&self, cap: usize) -> usize {
        self.max_concurrency
            .as_ref()
            .map_or(usize::MAX, |m| m.get())
            .min(cap)
    }

    /// Whether a stream slot is free right now, judged live like every admission.
    pub(super) fn has_capacity(&self, cap: usize) -> bool {
        self.active.load(Ordering::Relaxed) < self.effective_capacity(cap)
    }

    /// The streams it can take on top of its handouts.
    pub(super) fn free_streams(&self, cap: usize) -> usize {
        self.effective_capacity(cap)
            .saturating_sub(self.active.load(Ordering::Relaxed))
    }

    /// Re-list a connection that has spare stream capacity in its lane's
    /// `open` set after a handout was released.
    ///
    /// A connection stays listed while it has room, so a busy multiplexed
    /// connection costs no lock here. It is only unlisted when a checkout took
    /// its last slot, and only exclusive connections pay the lock on every
    /// release. Of a release and an unlisting racing it, one sees the other:
    /// see the fences in [`MultiplexedConnection::drop`] and [`Lane::pick`].
    pub(super) fn relist(self: &Arc<Self>) {
        if !self.listed.load(Ordering::Relaxed) && self.filed.load(Ordering::Relaxed) {
            (self.relist_fn)(self);
        }
    }

    /// Admit a new in-flight stream (while `active < limit`) and bind it to a
    /// [`MultiplexedConnection`] in one step, so `active` is never incremented
    /// without a handout to release it on drop. Returns `None` at capacity.
    ///
    /// Takes `&Arc<Self>` (not `&self`) since the handout needs to share the
    /// `Arc`; `&Arc<Self>` as a method receiver is still unstable.
    pub(super) fn try_create_multiplexed(
        self: &Arc<Self>,
        lane_gen: u64,
        cap: usize,
        input: &Extensions,
    ) -> Option<MultiplexedConnection<C, ID>>
    where
        C: ExtensionsRef,
    {
        self.try_admit(lane_gen, cap, input)
            .map(|Admitted(admission)| MultiplexedConnection {
                inner: self.clone(),
                admission,
            })
    }

    /// Reserve one stream, and its transport credit if the connection publishes
    /// a provider, or return `None` without side effects when the connection
    /// cannot take a stream now, or was rekeyed since it was selected under
    /// `lane_gen`.
    ///
    /// The caller must turn a successful result into a handout, since the
    /// stream counter is only released by dropping one.
    pub(super) fn try_admit(
        &self,
        lane_gen: u64,
        cap: usize,
        input: &Extensions,
    ) -> Option<Admitted>
    where
        C: ExtensionsRef,
    {
        // Resource providers run outside all pool locks. If admission loses a
        // race below, dropping this reservation immediately returns its credit.
        let admission = match &self.admission {
            Some(provider) => match provider.try_acquire(input) {
                Ok(Some(lease)) => Some(lease),
                Ok(None) => return None,
                Err(error) => {
                    // Retire through its health signal: its listener tells the
                    // waiters, and later sweeps need no lock on healthy lookups.
                    self.health.mark_broken();
                    self.retire();
                    trace!(%error, "multiplex pool: resource provider retired connection");
                    return None;
                }
            },
            None => None,
        };
        // Read outside the slot lock: reading a scope may run user code. A cancel the watcher
        // reports meanwhile is caught by the flag checked under the lock.
        if self.observe_drain() {
            return None;
        }
        let slot = self.pool_slot.lock();
        // A close can be reported while the connector's compatibility policy
        // runs outside the storage lock. Do not hand out a known-broken
        // connection merely because its earlier snapshot was healthy.
        let broken = self
            .conn
            .extensions()
            .get_ref::<ConnectionHealthWatcher>()
            .is_some_and(|health| health.health() == ConnectionHealth::Broken);
        let rekeyed = self.lane_gen.load(Ordering::Acquire) != lane_gen;
        // Nor one whose scope was cancelled before its watcher took it out.
        if slot.retired || rekeyed || broken || self.is_drained() || !self.has_capacity(cap) {
            return None;
        }
        // Admission is serialized with retirement. Concurrent lease drops only
        // decrease the count, so no compare/exchange loop is needed here.
        self.active.fetch_add(1, Ordering::Relaxed);
        if self.idle_limits.is_some() {
            self.admits.fetch_add(1, Ordering::Release);
        }
        // With the stream, under the slot lock: see `count_if_idle`.
        self.uncount_idle();
        drop(slot);
        Some(Admitted(admission))
    }
}

impl<C, ID> StoredConnection<C, ID> {
    /// Capacity of the connection was freed: hand its lane's waiters to
    /// `wake` or, if nobody waits there, offer an idle connection to the
    /// pool's waiters for eviction. Skipped while no checkout waits.
    ///
    /// Call after a `SeqCst` fence that follows the change. It pairs with the
    /// fence of [`WaitQueue::push`]: of a waiter queuing and this change, one
    /// sees the other; a waiter leaving meets it under the queue's lock.
    ///
    /// `in_listener`: called from a source's notification, which may hold the
    /// source's locks, so nothing may call into a source. Work outliving the
    /// handouts is then not asked about: the woken checkout checks it.
    pub(super) fn freed(&self, wake: fn(&WaitQueue) -> bool, in_listener: bool) {
        if self.waiting.load(Ordering::Relaxed) == 0 {
            return;
        }
        let waiters = self.lane_waiters.lock().clone();
        let spoken_for = waiters.as_ref().is_some_and(|waiters| wake(waiters))
            && self.has_capacity(self.stream_cap);
        let idle = if in_listener {
            self.active.load(Ordering::Relaxed) == 0
        } else {
            self.is_idle()
        };
        if !idle {
            return;
        }
        // Eviction leaves an idle connection to its lane's waiters, unless a
        // checkout waiting for a slot arrived before them.
        let lane_front = waiters.as_ref().and_then(|waiters| waiters.front_order());
        let chance_for = |evictors: &WaitQueue| {
            !spoken_for
                || evictors
                    .front_order()
                    .is_some_and(|evictor| lane_front.is_none_or(|lane| evictor < lane))
        };
        if chance_for(&self.slot_waiters) {
            self.slot_waiters.wake_one();
        }
        if let Some(id_evictors) = &self.id_evictors
            && chance_for(id_evictors)
        {
            id_evictors.wake_one();
        }
    }

    /// Whether the health watcher it was created with marks it broken.
    pub(super) fn is_broken(&self) -> bool {
        self.health.health() == ConnectionHealth::Broken
    }

    /// Whether the scope it runs in is cancelled: it admits no stream any more. Reads the
    /// scope, so call it outside every pool lock.
    pub(super) fn observe_drain(&self) -> bool {
        self.scope.as_ref().is_some_and(ConnScope::observe)
    }

    /// Whether the scope it runs in was seen cancelled: safe under a pool lock.
    pub(super) fn is_drained(&self) -> bool {
        self.scope.as_ref().is_some_and(ConnScope::is_drained)
    }
}

impl<C, ID: ConnID> StoredConnection<C, ID> {
    /// Its scope was cancelled: retire it and take it out of storage, so it
    /// closes now if idle, else with its last handout.
    pub(super) fn drain(&self) {
        let Some(storage) = self.storage.upgrade() else {
            return;
        };
        let stored = {
            let mut storage = storage.lock();
            let stored = unstore(&mut storage, self);
            // Under the storage lock, as a rekey's filing: it is never filed again.
            self.retire();
            stored
        };
        trace!(id = ?self.id, "multiplex pool: draining a connection of a cancelled scope");
        // Its waiters look again and dial instead.
        self.tell_unusable();
        drop(stored);
    }
}

/// A source of the connection changed: its MaxConcurrency, transport credit,
/// health, or work outliving its handouts.
impl<C: Send + Sync + 'static, ID: Send + Sync + 'static> ChangeListener
    for StoredConnection<C, ID>
{
    fn changed(&self, change: Change) {
        if self.active.load(Ordering::Relaxed) == 0 {
            // Such as the end of work outliving the handouts: the idle clock
            // starts before the change is published, so whoever sees the
            // connection idle by it sees the clock restarted.
            self.last_idle.set_now();
        }
        // Pairs with the read before asking about outliving work: once it ends,
        // the connection is asked again.
        self.changes.fetch_add(1, Ordering::Release);
        if matches!(change, Change::Other) {
            // Pairs with the read before a scan for room or a sweep.
            self.capacity_changes.fetch_add(1, Ordering::Release);
        }
        // Before the reads below, not only after the change: they need not
        // rely on the source's own fence, and it pairs with a held busy
        // answer's, so one of the two asks a trim.
        fence(Ordering::SeqCst);
        // Counted by a trim, which may ask about outliving work.
        if self.active.load(Ordering::Relaxed) == 0
            && self.idle_count.load(Ordering::Relaxed) == UNCOUNTED
        {
            self.ask_trim(false);
        }
        let wake = match change {
            Change::Freed => WaitQueue::wake_one,
            // How much capacity changed is unknown: every waiter of the lane looks.
            Change::Other => WaitQueue::wake_all,
        };
        self.freed(wake, true);
        if self.is_broken() {
            self.reaper.doom(self);
            self.tell_unusable();
        }
    }
}

/// [`StoredConnection::relist_fn`]: lock the storage the connection belongs to
/// and list the connection again, if it is still stored and has room.
///
/// Free function since the handout's `Drop` impl cannot carry the `ConnID`
/// bounds that hashing needs; connections capture this at creation.
pub(super) fn relist_stored<C, ID: ConnID>(conn: &Arc<StoredConnection<C, ID>>) {
    let Some(storage) = conn.storage.upgrade() else {
        return;
    };
    if let Some(bucket) = storage.lock().by_id.get_mut(&conn.id) {
        bucket.list(conn);
    }
}

/// [`AskTrim`]: ask for the idle connections over the limits of `id` to be
/// closed, or, without one, for what is asked already. Nobody else trimming,
/// the asker trims here if `inline`; what is asked meanwhile, or by a
/// listener, a task trims.
pub(super) fn ask_trim<C: Send + Sync + 'static, ID: ConnID>(
    storage: &Weak<Mutex<Storage<C, ID>>>,
    limits: &Arc<IdleLimits<ID>>,
    id: Option<&ID>,
    inline: bool,
) {
    if let Some(id) = id {
        limits.ask(id);
    }
    if inline && trim_asked(storage, limits) {
        return;
    }
    // The current runtime, else that of the newest connection: a source may
    // change on a thread of neither. Without either, the next asker trims what
    // is left.
    let Some(runtime) = tokio::runtime::Handle::try_current()
        .ok()
        .or_else(|| limits.runtime.lock().clone())
    else {
        return;
    };
    if !limits.schedule(runtime.id()) {
        return;
    }
    let (storage, scheduled) = (storage.clone(), Scheduled(limits.clone(), runtime.id()));
    runtime.spawn(async move {
        let limits = scheduled.0.clone();
        // Running: an ask from now on may schedule another.
        drop(scheduled);
        while !trim_asked(&storage, &limits) {
            tokio::task::yield_now().await;
        }
    });
}

/// Trim what is asked, unless someone else trims: whether nothing is left
/// asked for this caller to see to. The trimmer is held only while it trims.
fn trim_asked<C, ID: ConnID>(
    storage: &Weak<Mutex<Storage<C, ID>>>,
    limits: &IdleLimits<ID>,
) -> bool {
    let Some(hold) = limits.hold() else {
        // Whoever trims looks at the asks again as it lets go.
        return true;
    };
    let Some(storage) = storage.upgrade() else {
        return true;
    };
    let asked = limits.take();
    let skipped = trim(&storage, limits, &asked);
    if !skipped.is_empty() {
        // Keep the asks for the lanes whose waiters may take the idle
        // connections. Their last waiter trims what remains.
        limits.ask_again(asked);
    }
    drop(hold);
    // Pairs with the fence of a skipped lane's last waiter leaving: it sees
    // the asks kept for it, or this sees the lane empty and tries again.
    fence(Ordering::SeqCst);
    if !skipped.is_empty() && skipped.iter().all(|queue| !queue.is_empty()) {
        return true;
    }
    limits.nothing_asked()
}

/// A task scheduled to trim: if it is dropped before it runs, such as when
/// its runtime shuts down, a later ask schedules another.
struct Scheduled<ID>(Arc<IdleLimits<ID>>, tokio::runtime::Id);

impl<ID> Drop for Scheduled<ID> {
    fn drop(&mut self) {
        self.0.unschedule(self.1);
    }
}

/// Close the least recently used idle connections beyond the limits, of the
/// ids `asked` first, then in total. Picks from atomics under the storage lock,
/// asks the pick's admission without it. Returns the lane queues whose waiters
/// kept an otherwise extra connection.
fn trim<C, ID: ConnID>(
    storage: &Mutex<Storage<C, ID>>,
    limits: &IdleLimits<ID>,
    asked: &Asked<ID>,
) -> SmallVec<[Arc<WaitQueue>; 2]> {
    // Count what went idle without a release that counted it, such as work
    // outliving its handouts ending: asked about here, outside the lock.
    let uncounted: SmallVec<[Arc<StoredConnection<C, ID>>; 4]> = {
        let storage = storage.lock();
        asked_ids(&storage, asked)
            .flat_map(IdBucket::lanes)
            .flat_map(|lane| &lane.conns)
            .filter(|conn| conn.maybe_idle() && !conn.is_counted_idle())
            .cloned()
            .collect()
    };
    for conn in &uncounted {
        conn.count_if_idle();
    }
    drop(uncounted);
    let mut busy: SmallVec<[u64; 2]> = SmallVec::new();
    let mut skipped: SmallVec<[Arc<WaitQueue>; 2]> = SmallVec::new();

    loop {
        let Some((extra, excess)) = pick_extra(&storage.lock(), limits, asked, &busy) else {
            return skipped;
        };

        let lane_waiters = extra.lane_waiters.lock().clone();
        if let Some(queue) = lane_waiters.filter(|queue| !queue.is_empty()) {
            busy.push(extra.seq);
            if !skipped.iter().any(|known| Arc::ptr_eq(known, &queue)) {
                skipped.push(queue);
            }
            continue;
        }

        // Still over at the commit, whatever others closed since the pick. Asks
        // the admission under the slot lock, as `in_use` allows.
        if extra
            .retire_if(|conn| conn.is_idle_held() && conn.take_excess(excess))
            .is_none()
        {
            busy.push(extra.seq);
            continue;
        }
        trace!(id = ?extra.id, "multiplex pool: closing an idle connection over the idle limits");
        let stored = unstore(&mut storage.lock(), &extra);
        drop((stored, extra));
    }
}

/// The idle connection a trim closes next, and the limit it is over: the
/// least recently idle of the first asked id over its limit with one not
/// `busy`, else of every id if over the total.
pub(super) fn pick_extra<C, ID: ConnID>(
    storage: &Storage<C, ID>,
    limits: &IdleLimits<ID>,
    asked: &Asked<ID>,
    busy: &[u64],
) -> Option<(Arc<StoredConnection<C, ID>>, Excess)> {
    let over_id = |bucket: &&IdBucket<C, ID>| {
        let counter = bucket
            .lanes()
            .flat_map(|lane| &lane.conns)
            .find_map(|conn| conn.id_idle.as_deref());
        counter
            .zip(limits.per_id)
            .is_some_and(|(counter, max)| over(counter, max))
    };
    // An id whose counted connections were all found busy leaves the others'
    // asks to be served.
    let per_id = asked_ids(storage, asked)
        .filter(over_id)
        .find_map(|bucket| least_recently_idle(bucket.lanes(), busy))
        .map(|conn| (conn, Excess::PerId));
    per_id.or_else(|| {
        if !limits.total.is_some_and(|max| limits.idle_over(max)) {
            return None;
        }
        let scan = || least_recently_idle(storage.by_id.values().flat_map(IdBucket::lanes), busy);
        if storage.reaper.len() <= SCAN_UP_TO {
            return scan().map(|conn| (conn, Excess::Total));
        }
        // Of every id: from the front of the idle list, the scan of the pool
        // only if those it holds there have none.
        let sample = storage.reaper.sample_front(SAMPLE);
        let counted = |conn: &&Arc<StoredConnection<C, ID>>| {
            conn.is_counted_idle() && !busy.contains(&conn.seq)
        };
        let picked = sample
            .conns
            .iter()
            .filter(counted)
            .min_by_key(|conn| conn.last_idle.as_nanos())
            .cloned();
        let picked = match picked {
            Some(conn) => Some(conn),
            None if sample.covered => None,
            None => scan(),
        };
        picked.map(|conn| (conn, Excess::Total))
    })
}

/// The buckets of the ids `asked` for.
fn asked_ids<'a, C, ID: ConnID>(
    storage: &'a Storage<C, ID>,
    asked: &'a Asked<ID>,
) -> impl Iterator<Item = &'a IdBucket<C, ID>> {
    asked.ids.iter().filter_map(|id| storage.by_id.get(id))
}

/// The connection of `lanes` counted idle the longest, but not `busy`.
fn least_recently_idle<'a, C: 'a, ID: 'a>(
    lanes: impl Iterator<Item = &'a Lane<C, ID>>,
    busy: &[u64],
) -> Option<Arc<StoredConnection<C, ID>>> {
    lanes
        .flat_map(|lane| &lane.conns)
        .filter(|conn| conn.is_counted_idle() && !busy.contains(&conn.seq))
        .min_by_key(|conn| conn.last_idle.as_nanos())
        .cloned()
}

/// A cheap handle to a shared connection in a [`MultiplexPool`].
///
/// It implements [`Service`] by forwarding to the inner connection and counts as
/// one of the connection's in-flight streams for its lifetime, the stream is
/// released on drop.
pub struct MultiplexedConnection<C, ID> {
    pub(super) inner: Arc<StoredConnection<C, ID>>,
    pub(super) admission: Option<ConnectionAdmissionLease>,
}

impl<C, ID> Drop for MultiplexedConnection<C, ID> {
    fn drop(&mut self) {
        // Return unused transport credit before waking pool-capacity waiters.
        self.admission.take();
        // The last release starts the idle clock before it is published, so
        // whoever sees the connection idle sees the clock restarted.
        let mut active = self.inner.active.load(Ordering::Relaxed);
        let last = loop {
            if active == 1 {
                self.inner.last_idle.set_now();
            }
            match self.inner.active.compare_exchange_weak(
                active,
                active - 1,
                Ordering::Release,
                Ordering::Relaxed,
            ) {
                Ok(_) => break active == 1,
                Err(observed) => active = observed,
            }
        };
        // Pairs with the fences of a checkout unlisting a full connection and
        // of a waiter queuing: of either and this release, one sees the other.
        fence(Ordering::SeqCst);
        // Make the spare stream slot visible to checkouts before waking any
        // waiter that will look for it.
        self.inner.relist();
        // One released handout is one unit of capacity: for the first waiter
        // of its lane without a wake, else an eviction chance if now idle.
        // Work outliving the handout is announced by the admission's change.
        self.inner.freed(WaitQueue::wake_one, false);
        if last
            && let Some(limits) = &self.inner.idle_limits
            && self.inner.count_if_idle()
            && limits.over_for(self.inner.id_idle.as_deref())
        {
            self.inner.ask_trim(true);
        }
    }
}

impl<C: ExtensionsRef, ID: ConnID> MultiplexedConnection<C, ID> {
    /// File the shared connection under new reuse requirements, such as an
    /// identity it authenticated after it was established.
    ///
    /// Also publishes `reuse` on the connection. Pools otherwise keep the
    /// requirements the connection was added with. A connection the pool has
    /// already dropped stays dropped. Checkouts that have not been admitted
    /// yet no longer get a stream under the old requirements; streams already
    /// admitted keep theirs, so rekey while this handout is the only one.
    pub fn rekey(&self, reuse: ConnectionReuse) {
        let conn = &self.inner;
        // Each rekey appends to the connection's extensions: none for no change.
        if conn
            .conn
            .extensions()
            .get_ref::<ConnectionReuse>()
            .is_some_and(|filed| filed.is_same(&reuse))
        {
            return;
        }
        let lane = LaneKey::of_connection(Some(&reuse)).filter(|_| conn.id.is_reusable());
        conn.conn.extensions().insert(reuse);
        let Some(storage) = conn.storage.upgrade() else {
            return;
        };
        let mut storage = storage.lock();
        // Candidates selected under the old lane can no longer be admitted;
        // held until it is filed again, so it is not retired meanwhile.
        let slot = conn.pool_slot.lock();
        conn.lane_gen.fetch_add(1, Ordering::Release);
        if let Some(bucket) = storage.by_id.get_mut(&conn.id) {
            bucket.remove(conn);
            if bucket.is_empty() {
                storage.by_id.remove(&conn.id);
            }
        }
        let Some(lane) = lane.filter(|_| !slot.retired) else {
            return;
        };
        storage
            .by_id
            .entry(conn.id.clone())
            .or_insert_with(IdBucket::new)
            .insert(conn, lane);
        drop((slot, storage));
        // Requests of the new lane may be waiting for it.
        conn.notify.notify_waiters();
    }
}

impl<C: ExtensionsRef, ID> ExtensionsRef for MultiplexedConnection<C, ID> {
    fn extensions(&self) -> &Extensions {
        self.inner.conn.extensions()
    }
}

impl<Input, C, ID> Service<Input> for MultiplexedConnection<C, ID>
where
    C: Service<Input> + ExtensionsRef,
    ID: Send + Sync + 'static,
    Input: ExtensionsMut + Send + 'static,
{
    type Output = C::Output;
    type Error = C::Error;

    // Not an `async fn`, so the returned future does not also keep the input.
    fn serve(
        &self,
        mut input: Input,
    ) -> impl Future<Output = Result<Self::Output, Self::Error>> + Send + '_ {
        if let Some(admission) = &self.admission {
            admission.bind(input.extensions_mut());
        }

        self.inner.conn.serve(input)
    }
}

impl<C, ID> Debug for MultiplexedConnection<C, ID>
where
    ID: Debug,
{
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MultiplexedConnection")
            .field("id", &self.inner.id)
            .field("active_streams", &self.inner.active.load(Ordering::Relaxed))
            .finish()
    }
}
