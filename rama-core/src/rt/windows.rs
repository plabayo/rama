//! Windows worker process utilities.
use std::io;
use windows_sys::Win32::{
    Foundation::LocalFree,
    Security::{
        Authorization::{ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1},
        SECURITY_ATTRIBUTES,
    },
};

/// Non-inheritable security attributes shared by worker pipes and events.
/// Windows chooses the object owner from the creating token. The protected
/// DACL grants access only to that owner (OW) and LocalSystem (SY).
/// The attributes and descriptor remain valid until this value is dropped.
pub struct WorkerSecurity(SECURITY_ATTRIBUTES);

impl WorkerSecurity {
    /// Build a descriptor without inheriting broad default pipe permissions.
    pub fn new() -> io::Result<Self> {
        let mut security = SECURITY_ATTRIBUTES {
            nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
            ..Default::default()
        };
        // SAFETY: the literal is static, terminated UTF-16. The exclusive
        // pointer output receives a self-relative LocalFree allocation on
        // success. No size is requested and no reference to the slot escapes.
        if unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                windows_sys::w!("D:P(A;;GA;;;OW)(A;;GA;;;SY)"),
                SDDL_REVISION_1,
                &raw mut security.lpSecurityDescriptor,
                std::ptr::null_mut(),
            )
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(Self(security))
    }

    /// Borrow for a synchronous object creation call.
    pub fn attributes(&self) -> &SECURITY_ATTRIBUTES {
        &self.0
    }
}

impl Drop for WorkerSecurity {
    fn drop(&mut self) {
        // SAFETY: new owns exactly one successful conversion allocation.
        // Object creation copied the descriptor and never retained its address.
        unsafe { LocalFree(self.0.lpSecurityDescriptor) };
    }
}
