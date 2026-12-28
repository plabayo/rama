//! Session-local supervisor protocol for Rama workers, including `rama serve`.
//! Signal `Local\rama-handoff-<PID>` to replace a worker or
//! `Local\rama-stop-<PID>` to request shutdown.
//! Auto-reset events coalesce repeated requests. A pre-existing event is
//! never adopted. Only the object owner and LocalSystem receive access.

use crate::rt::windows::WorkerSecurity;
use std::{
    io,
    os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle},
    sync::Arc,
    thread,
};
use windows_sys::Win32::{
    Foundation::{ERROR_ALREADY_EXISTS, GetLastError, WAIT_FAILED, WAIT_OBJECT_0},
    System::Threading::{
        CreateEventW, EVENT_MODIFY_STATE, INFINITE, OpenEventW, SetEvent, WaitForMultipleObjects,
    },
};

/// A supervisor request addressed to a single worker.
#[derive(Clone, Copy, Debug)]
pub enum Request {
    /// Start a replacement.
    Handoff,
    /// Shut down, or cut short a drain.
    Stop,
}

impl Request {
    fn name(self, pid: u32) -> Vec<u16> {
        let action = match self {
            Self::Handoff => "handoff",
            Self::Stop => "stop",
        };
        format!(r"Local\rama-{action}-{pid}")
            .encode_utf16()
            .chain([0])
            .collect()
    }

    /// Register once before preparation, retaining the subscription through service.
    pub fn subscribe(self) -> io::Result<Subscription> {
        let name = self.name(std::process::id());
        let security = WorkerSecurity::new()?;
        // SAFETY: the terminated UTF-16 name, attributes and self-relative
        // descriptor live through this synchronous call and are copied by it.
        let raw = unsafe { CreateEventW(security.attributes(), 0, 0, name.as_ptr()) };
        if raw.is_null() {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: no intervening API calls since CreateEventW. This reads
        // only the current thread's error slot.
        let exists = unsafe { GetLastError() } == ERROR_ALREADY_EXISTS;
        // SAFETY: each successful call returns a distinct CloseHandle
        // obligation, even for an existing event. This is the only owner.
        let handle = unsafe { OwnedHandle::from_raw_handle(raw) };
        if exists {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                match self {
                    Self::Handoff => "worker handoff event already exists",
                    Self::Stop => "worker stop event already exists",
                },
            ));
        }
        Subscription::new(handle)
    }

    /// Signal a worker in the current Windows session.
    pub fn send(self, pid: u32) -> io::Result<()> {
        let name = self.name(pid);
        // SAFETY: name is a live terminated UTF-16 string. No pointer
        // survives the call, and only event modification is requested.
        let raw = unsafe { OpenEventW(EVENT_MODIFY_STATE, 0, name.as_ptr()) };
        if raw.is_null() {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: OpenEventW succeeded. The new handle is owned here alone
        // and must be released with CloseHandle.
        let event = unsafe { OwnedHandle::from_raw_handle(raw) };
        // SAFETY: the live event has EVENT_MODIFY_STATE and remains owned
        // for the entire synchronous call.
        if unsafe { SetEvent(event.as_raw_handle()) } == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }
}

/// One cancellable receiver. Requests of the same kind coalesce while pending.
/// A dedicated OS wait avoids periodic wakeups and does not occupy Tokio's pool.
pub struct Subscription {
    events: tokio::sync::mpsc::Receiver<()>,
    stop: Arc<OwnedHandle>,
    waiter: Option<thread::JoinHandle<()>>,
}

impl Subscription {
    fn new(event: OwnedHandle) -> io::Result<Self> {
        // SAFETY: null name and attributes request a private, non-inheritable
        // auto-reset event. Neither argument supplies any borrowed storage.
        let raw = unsafe { CreateEventW(std::ptr::null(), 0, 0, std::ptr::null()) };
        if raw.is_null() {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: the successful call returned one new CloseHandle obligation.
        let stop = Arc::new(unsafe { OwnedHandle::from_raw_handle(raw) });
        let cancel = stop.clone();
        let (tx, events) = tokio::sync::mpsc::channel(1);
        let waiter = thread::Builder::new().name("rama-worker-event".into()).spawn(move || {
            // Cancellation has priority even under a stream of requests.
            let handles = [cancel.as_raw_handle(), event.as_raw_handle()];
            loop {
                // SAFETY: both distinct synchronizable handles stay owned
                // throughout the blocking wait. The array has exactly two
                // entries, is never mutated and is not retained by Windows.
                let result = unsafe { WaitForMultipleObjects(2, handles.as_ptr(), 0, INFINITE) };
                if result != WAIT_OBJECT_0 + 1 {
                    if result == WAIT_FAILED {
                        tracing::error!(error = %io::Error::last_os_error(), "worker event wait failed");
                    }
                    break;
                }
                // A full channel already represents a pending request.
                if tx.try_send(()) == Err(tokio::sync::mpsc::error::TrySendError::Closed(())) {
                    break;
                }
            }
        })?;
        Ok(Self {
            events,
            stop,
            waiter: Some(waiter),
        })
    }

    /// Wait for a request, or return None if the system wait failed.
    pub async fn recv(&mut self) -> Option<()> {
        self.events.recv().await
    }
}

impl Drop for Subscription {
    fn drop(&mut self) {
        // SAFETY: this private event is owned through the call and was created
        // with EVENT_ALL_ACCESS. The thread retains its own Arc during the wait.
        if unsafe { SetEvent(self.stop.as_raw_handle()) } != 0
            && let Some(waiter) = self.waiter.take()
        {
            // Release the named event before another subscription can start.
            let _joined = waiter.join();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn subscription_rejects_collisions_and_releases_the_name() -> io::Result<()> {
        for request in [Request::Handoff, Request::Stop] {
            let mut subscription = request.subscribe()?;
            assert!(
                matches!(request.subscribe(), Err(e) if e.kind() == io::ErrorKind::AlreadyExists)
            );
            request.send(std::process::id())?;
            assert_eq!(
                tokio::time::timeout(std::time::Duration::from_secs(3), subscription.recv())
                    .await?,
                Some(())
            );
            drop(subscription);
            drop(request.subscribe()?);
        }
        Ok(())
    }
}
