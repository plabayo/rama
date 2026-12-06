use std::{io, num::NonZeroU32};

use windows_sys::Win32::NetworkManagement::IpHelper::{
    GetCurrentThreadCompartmentId, SetCurrentThreadCompartmentId,
};

use crate::socket::{compartment::with_compartment, opts::Domain};

#[inline(always)]
pub(in crate::socket) fn build<T>(
    id: Option<NonZeroU32>,
    domain: Domain,
    build_here: impl FnOnce() -> T,
) -> io::Result<T> {
    with_compartment(
        || {
            if id.is_some() && domain == Domain::Unix {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "a Windows network compartment requires an IP socket",
                ));
            }
            Ok(id)
        },
        current,
        set,
        build_here,
    )
}

#[inline(always)]
fn current() -> u32 {
    // SAFETY: this reads the calling thread's compartment ID.
    unsafe { GetCurrentThreadCompartmentId() }
}

#[inline(always)]
fn set(id: u32) -> io::Result<()> {
    // SAFETY: this changes only the calling thread's compartment.
    let status = unsafe { SetCurrentThreadCompartmentId(id) };
    if status == 0 {
        Ok(())
    } else {
        Err(io::Error::from_raw_os_error(status as i32))
    }
}

#[cfg(test)]
mod tests;
