use std::{
    collections::VecDeque,
    io, mem,
    num::NonZeroU32,
    sync::atomic::{AtomicU32, Ordering},
    thread,
    time::Duration,
};

use crate::socket::{SocketOptions, core::Socket, opts::Domain};
use parking_lot::{Condvar, Mutex};
use tokio::sync::oneshot;

const QUEUE_LIMIT: usize = 8;

struct Job {
    options: SocketOptions,
    domain: Domain,
    reply: oneshot::Sender<io::Result<Socket>>,
}

pub(super) struct Workers<const N: usize> {
    slots: [Slot; N],
    start: Mutex<()>,
    pub(in crate::socket) timeout: Duration,
    enter: fn(NonZeroU32) -> io::Result<()>,
    launch: fn(Start) -> io::Result<()>,
}

impl<const N: usize> Workers<N> {
    pub(super) const fn new(
        timeout: Duration,
        enter: fn(NonZeroU32) -> io::Result<()>,
        launch: fn(Start) -> io::Result<()>,
    ) -> Self {
        Self {
            slots: [const { Slot::new() }; N],
            start: Mutex::new(()),
            timeout,
            enter,
            launch,
        }
    }

    pub(super) fn submit(
        &'static self,
        id: NonZeroU32,
        options: &SocketOptions,
        domain: Domain,
    ) -> io::Result<oneshot::Receiver<io::Result<Socket>>> {
        if let Some(slot) = self.find(id)
            && let Some(result) = slot.submit(id, options, domain)?
        {
            return Ok(result);
        }

        let start = self.start.lock();
        if let Some(slot) = self.find(id)
            && let Some(result) = slot.submit(id, options, domain)?
        {
            return Ok(result);
        }

        let slot = self
            .slots
            .iter()
            .find(|slot| slot.id.load(Ordering::Relaxed) == 0)
            .ok_or_else(busy)?;
        let mut jobs = slot.jobs.lock();
        jobs.reserve_exact(QUEUE_LIMIT);
        let result = enqueue(&mut jobs, options, domain);
        slot.id.store(id.get(), Ordering::Relaxed);
        drop(jobs);
        drop(start);

        // A published queue has one startup owner. Other opens can enqueue
        // during startup, after both the table and queue locks are released.
        let launch = Start {
            slot,
            id,
            enter: self.enter,
            timeout: self.timeout,
        };
        if let Err(error) = (self.launch)(launch) {
            slot.fail(&error);
        }
        Ok(result)
    }

    #[inline(always)]
    pub(in crate::socket) fn find(&self, id: NonZeroU32) -> Option<&Slot> {
        self.slots
            .iter()
            .find(|slot| slot.id.load(Ordering::Relaxed) == id.get())
    }
}

#[inline(always)]
fn busy() -> io::Error {
    io::Error::from(io::ErrorKind::WouldBlock)
}

fn enqueue(
    jobs: &mut VecDeque<Job>,
    options: &SocketOptions,
    domain: Domain,
) -> oneshot::Receiver<io::Result<Socket>> {
    let (reply, result) = oneshot::channel();
    jobs.push_back(Job {
        options: options.clone(),
        domain,
        reply,
    });
    result
}

pub(in crate::socket) struct Slot {
    id: AtomicU32,
    jobs: Mutex<VecDeque<Job>>,
    ready: Condvar,
}

impl Slot {
    const fn new() -> Self {
        Self {
            id: AtomicU32::new(0),
            jobs: Mutex::new(VecDeque::new()),
            ready: Condvar::new(),
        }
    }

    fn submit(
        &self,
        id: NonZeroU32,
        options: &SocketOptions,
        domain: Domain,
    ) -> io::Result<Option<oneshot::Receiver<io::Result<Socket>>>> {
        let mut jobs = self.jobs.lock();
        // Recheck the ID under the queue lock in case this slot has retired or been reused.
        if self.id.load(Ordering::Relaxed) != id.get() {
            return Ok(None);
        }
        if jobs.len() == QUEUE_LIMIT {
            return Err(busy());
        }
        let was_empty = jobs.is_empty();
        let result = enqueue(&mut jobs, options, domain);
        drop(jobs);
        if was_empty {
            self.ready.notify_one();
        }
        Ok(Some(result))
    }

    #[inline(always)]
    fn detach(&self, jobs: &mut VecDeque<Job>) -> VecDeque<Job> {
        self.id.store(0, Ordering::Relaxed);
        mem::take(jobs)
    }

    #[inline(always)]
    fn remove(&self) -> VecDeque<Job> {
        self.detach(&mut self.jobs.lock())
    }

    fn fail(&self, error: &io::Error) {
        for job in self.remove() {
            let error = error.raw_os_error().map_or_else(
                || io::Error::new(error.kind(), error.to_string()),
                io::Error::from_raw_os_error,
            );
            drop(job.reply.send(Err(error)));
        }
    }
}

pub(super) struct Start {
    slot: &'static Slot,
    id: NonZeroU32,
    enter: fn(NonZeroU32) -> io::Result<()>,
    timeout: Duration,
}

impl Start {
    pub(super) fn spawn(self) -> io::Result<()> {
        let Self {
            slot,
            id,
            enter,
            timeout,
        } = self;
        thread::Builder::new()
            .spawn(move || Worker { slot: Some(slot) }.run(id, enter, timeout))
            .map(drop)
    }

    #[cfg(windows)]
    pub(super) fn spawn_or_fail(self) {
        let slot = self.slot;
        if let Err(error) = self.spawn() {
            slot.fail(&error);
        }
    }
}

struct Worker<'a> {
    slot: Option<&'a Slot>,
}

impl Worker<'_> {
    fn run(mut self, id: NonZeroU32, enter: fn(NonZeroU32) -> io::Result<()>, timeout: Duration) {
        let Some(slot) = self.slot else { return };
        if let Err(error) = enter(id) {
            self.slot = None;
            slot.fail(&error);
            return;
        }

        loop {
            let mut jobs = slot.jobs.lock();
            slot.ready
                .wait_while_for(&mut jobs, |jobs| jobs.is_empty(), timeout);
            let Some(job) = jobs.pop_front() else {
                let retired = slot.detach(&mut jobs);
                self.slot = None;
                drop(jobs);
                drop(retired);
                return;
            };
            drop(jobs);
            if !job.reply.is_closed() {
                drop(job.reply.send(job.options.build_socket_here(job.domain)));
            }
        }
    }
}

impl Drop for Worker<'_> {
    fn drop(&mut self) {
        if let Some(slot) = self.slot {
            // Also detach a queue if a worker unwinds while waking a caller.
            drop(slot.remove());
        }
    }
}

#[cfg(test)]
mod tests;
