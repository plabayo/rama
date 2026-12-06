use std::{
    io,
    os::windows::io::{AsRawHandle as _, FromRawHandle as _, OwnedHandle},
    ptr,
};

use windows_sys::Win32::{
    Foundation::ERROR_NO_TOKEN,
    Security::{ImpersonateLoggedOnUser, RevertToSelf, TOKEN_IMPERSONATE, TOKEN_QUERY},
    System::Threading::{GetCurrentThread, OpenThreadToken},
};

pub(in crate::socket) struct Impersonation(OwnedHandle);

impl Impersonation {
    pub(in crate::socket) fn capture() -> io::Result<Option<Self>> {
        let mut token = ptr::null_mut();
        // SAFETY: this obtains the calling thread's pseudo-handle.
        let thread = unsafe { GetCurrentThread() };
        // SAFETY: the pseudo-handle refers to this thread and token is a writable out parameter.
        // OpenAsSelf checks access to the token using the process identity.
        if unsafe { OpenThreadToken(thread, TOKEN_IMPERSONATE | TOKEN_QUERY, 1, &raw mut token) }
            != 0
        {
            // SAFETY: a successful call returned a new, owned token handle.
            return Ok(Some(Self(unsafe { OwnedHandle::from_raw_handle(token) })));
        }
        let error = io::Error::last_os_error();
        if error.raw_os_error() == Some(ERROR_NO_TOKEN as i32) {
            Ok(None)
        } else {
            Err(error)
        }
    }

    #[inline(always)]
    pub(in crate::socket) fn apply(&self) -> io::Result<RestoreProcessIdentity> {
        // SAFETY: the live token has TOKEN_QUERY | TOKEN_IMPERSONATE access. The API
        // applies it on this thread and fails for tokens below SecurityImpersonation.
        if unsafe { ImpersonateLoggedOnUser(self.0.as_raw_handle()) } == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(RestoreProcessIdentity {
            _local: std::marker::PhantomData,
        })
    }
}

/// A dedicated worker starts at process identity. It reverts before notifying the submitter.
pub(in crate::socket) struct RestoreProcessIdentity {
    _local: std::marker::PhantomData<*mut ()>,
}

impl Drop for RestoreProcessIdentity {
    #[inline(always)]
    fn drop(&mut self) {
        // SAFETY: this clears the impersonation token of the worker that installed it.
        if unsafe { RevertToSelf() } == 0 {
            // Windows advises shutting down if reversion fails. Continuing could
            // run another client's job or its waker under the wrong identity.
            std::process::abort();
        }
    }
}
