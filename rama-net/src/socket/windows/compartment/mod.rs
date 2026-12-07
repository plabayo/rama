use std::{io, num::NonZeroU32, sync::Once};

use windows_sys::Win32::NetworkManagement::IpHelper::{
    GetCurrentThreadCompartmentId, SetCurrentThreadCompartmentId,
};

use crate::socket::{
    compartment::with_compartment,
    core::{Domain as SocketDomain, Socket, Type},
    opts::Domain,
};

pub(in crate::socket) fn create<V>(
    id: Option<NonZeroU32>,
    domain: Domain,
    validate: impl FnOnce() -> io::Result<V>,
    open: impl FnOnce() -> io::Result<Socket>,
) -> io::Result<(Socket, V)> {
    with_compartment(
        || {
            if id.is_some() && domain == Domain::Unix {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "a Windows network compartment requires an IP socket",
                ));
            }
            Ok((id, validate()?))
        },
        current,
        enter,
        set,
        open,
    )
}

#[inline(always)]
fn enter(id: u32) -> io::Result<()> {
    static INIT_SOCKET2: Once = Once::new();
    INIT_SOCKET2.call_once(|| {
        // socket2 initializes Winsock via a dummy std UDP bind on its first open.
        drop(Socket::new(SocketDomain::IPV4, Type::DGRAM, None));
    });
    set(id)
}

#[inline(always)]
fn current() -> u32 {
    // SAFETY: netioapi.h declares a no-argument UINT32 getter that takes no Rust memory.
    unsafe { GetCurrentThreadCompartmentId() }
}

#[inline(always)]
fn set(id: u32) -> io::Result<()> {
    // SAFETY: netioapi.h takes one initialized UINT32 by value and returns a Win32 status.
    // No Rust memory is passed.
    let status = unsafe { SetCurrentThreadCompartmentId(id) };
    if status == 0 {
        Ok(())
    } else {
        Err(io::Error::from_raw_os_error(status as i32))
    }
}

#[cfg(test)]
mod tests;
