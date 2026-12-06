use std::{cell::Cell, io, num::NonZeroU32};

use rama_core::error::ErrorExt as _;

thread_local! {
    static OWED_HOME: Cell<Option<u32>> = const { Cell::new(None) };
}

/// Retry any failed restore before selecting the compartment for this build.
pub(super) fn with_compartment<T>(
    target: impl FnOnce() -> io::Result<Option<NonZeroU32>>,
    current: fn() -> u32,
    set: fn(u32) -> io::Result<()>,
    build: impl FnOnce() -> T,
) -> io::Result<T> {
    if let Some(home) = OWED_HOME.get() {
        set(home).map_err(restore_error)?;
        OWED_HOME.set(None);
    }

    let Some(target) = target()? else {
        return Ok(build());
    };
    let home = current();
    if target.get() == home {
        return Ok(build());
    }

    set(target.get())?;
    let mut restore = Restore {
        home: Some(home),
        set,
    };
    let result = build();
    restore.run().map_err(restore_error)?;
    Ok(result)
}

struct Restore {
    home: Option<u32>,
    set: fn(u32) -> io::Result<()>,
}

impl Restore {
    #[inline(always)]
    fn run(&mut self) -> io::Result<()> {
        if let Some(home) = self.home.take()
            && let Err(error) = (self.set)(home)
        {
            OWED_HOME.set(Some(home));
            return Err(error);
        }
        Ok(())
    }
}

impl Drop for Restore {
    #[inline(always)]
    fn drop(&mut self) {
        // On unwind, leave any failed restore for the next socket build.
        drop(self.run());
    }
}

fn restore_error(error: io::Error) -> io::Error {
    io::Error::new(
        error.kind(),
        error.context("restore the calling thread's Windows network compartment"),
    )
}

#[cfg(test)]
mod tests;
