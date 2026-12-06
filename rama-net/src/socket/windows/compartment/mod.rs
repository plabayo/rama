use std::{ffi::c_void, io, num::NonZeroU32, ptr, time::Duration};

use tokio::sync::oneshot;
use windows_sys::Win32::{
    NetworkManagement::IpHelper::{GetCurrentThreadCompartmentId, SetCurrentThreadCompartmentId},
    System::Threading::{PTP_CALLBACK_INSTANCE, TrySubmitThreadpoolCallback},
};

use crate::socket::{
    SocketOptions,
    compartment::{Start, Workers, contain_panic},
    core::Socket,
    opts::Domain,
};

mod impersonation;
pub(in crate::socket) use impersonation::Impersonation;

static WORKERS: Workers<16> = Workers::new(Duration::from_secs(30), enter, launch);

#[inline(always)]
pub(in crate::socket) fn current() -> u32 {
    // SAFETY: this reads the calling thread's compartment ID.
    unsafe { GetCurrentThreadCompartmentId() }
}

#[inline(always)]
pub(in crate::socket) fn foreign(
    id: Option<NonZeroU32>,
    domain: Domain,
) -> io::Result<Option<NonZeroU32>> {
    let Some(id) = id else {
        return Ok(None);
    };
    if domain == Domain::Unix {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "a Windows network compartment requires an IP socket",
        ));
    }
    Ok((current() != id.get()).then_some(id))
}

fn enter(id: NonZeroU32) -> io::Result<()> {
    // SAFETY: the worker changes only its own thread's compartment.
    let status = unsafe { SetCurrentThreadCompartmentId(id.get()) };
    if status == 0 {
        Ok(())
    } else {
        Err(io::Error::from_raw_os_error(status as i32))
    }
}

#[inline(always)]
pub(in crate::socket) fn submit(
    id: NonZeroU32,
    options: &SocketOptions,
    domain: Domain,
) -> io::Result<oneshot::Receiver<io::Result<Socket>>> {
    WORKERS.submit(id, options, domain)
}

fn launch(start: Start) -> io::Result<()> {
    /// # Safety
    /// The callback owns `context`, a pointer from `Box::into_raw` for one `Start`.
    /// The pool must call this callback exactly once for that pointer.
    unsafe extern "system" fn spawn(_: PTP_CALLBACK_INSTANCE, context: *mut c_void) {
        contain_panic(|| {
            // SAFETY: on success the pool transfers this Box to exactly one callback.
            let start = unsafe { Box::from_raw(context.cast::<Start>()) };
            start.spawn_or_fail();
        });
    }

    // Only the dedicated thread enters the compartment. The system callback
    // returns immediately after starting it.
    let context = Box::into_raw(Box::new(start));
    // SAFETY: the callback owns the context on success. A null environment uses
    // the Windows process thread pool.
    if unsafe { TrySubmitThreadpoolCallback(Some(spawn), context.cast(), ptr::null()) } == 0 {
        let error = io::Error::last_os_error();
        // SAFETY: a failed submission never invokes the callback.
        drop(unsafe { Box::from_raw(context) });
        return Err(error);
    }
    Ok(())
}

#[cfg(test)]
mod tests;
