//! Recording sink shared by the keylog unit tests.

use std::sync::atomic::{AtomicIsize, AtomicUsize, Ordering};

use parking_lot::Mutex;

use super::sink::KeyLogSink;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Event {
    Acquire,
    Release,
    Line(Box<str>),
}

#[derive(Debug, Default)]
pub(crate) struct CountingKeyLogSink {
    events: Mutex<Vec<Event>>,
    users: AtomicIsize,
    acquires: AtomicUsize,
    releases: AtomicUsize,
}

impl CountingKeyLogSink {
    pub(crate) fn events(&self) -> Vec<Event> {
        self.events.lock().clone()
    }

    pub(crate) fn lines(&self) -> Vec<Box<str>> {
        self.events
            .lock()
            .iter()
            .filter_map(|event| match event {
                Event::Line(line) => Some(line.clone()),
                Event::Acquire | Event::Release => None,
            })
            .collect()
    }

    pub(crate) fn users(&self) -> isize {
        self.users.load(Ordering::SeqCst)
    }

    pub(crate) fn acquires(&self) -> usize {
        self.acquires.load(Ordering::SeqCst)
    }

    pub(crate) fn releases(&self) -> usize {
        self.releases.load(Ordering::SeqCst)
    }
}

impl KeyLogSink for CountingKeyLogSink {
    fn write_line(&self, line: &str) {
        self.events.lock().push(Event::Line(line.into()));
    }

    fn acquire(&self) {
        self.users.fetch_add(1, Ordering::SeqCst);
        self.acquires.fetch_add(1, Ordering::SeqCst);
        self.events.lock().push(Event::Acquire);
    }

    fn release(&self) {
        self.users.fetch_sub(1, Ordering::SeqCst);
        self.releases.fetch_add(1, Ordering::SeqCst);
        self.events.lock().push(Event::Release);
    }
}
