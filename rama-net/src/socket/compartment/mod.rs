use std::{cell::Cell, io, num::NonZeroU32};

use rama_core::error::ErrorExt as _;

thread_local! {
    static STATE: Cell<State> = const { Cell::new(State::Idle) };
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum State {
    Idle,
    Active,
    Owed(u32),
}

/// Retry any failed restore before selecting the compartment for this build.
pub(super) fn with_compartment<T, V>(
    prepare: impl FnOnce() -> io::Result<(Option<NonZeroU32>, V)>,
    current: fn() -> u32,
    enter: fn(u32) -> io::Result<()>,
    set: fn(u32) -> io::Result<()>,
    open: impl FnOnce() -> io::Result<T>,
) -> io::Result<(T, V)> {
    STATE.with(|state| {
        match state.get() {
            State::Idle => {}
            State::Active => return Err(io::ErrorKind::ResourceBusy.into()),
            State::Owed(home) => Restore::new(state, Some(home), set)
                .run()
                .map_err(restore_error)?,
        }

        let (target, validated) = prepare()?;
        if let Some(target) = target {
            let home = current();
            if target.get() != home {
                let mut restore = Restore::new(state, None, set);
                enter(target.get())?;
                restore.home = Some(home);
                let result = open();
                restore.run().map_err(restore_error)?;
                return Ok((result?, validated));
            }
        }
        Ok((open()?, validated))
    })
}

struct Restore<'a> {
    state: Option<&'a Cell<State>>,
    home: Option<u32>,
    set: fn(u32) -> io::Result<()>,
}

impl<'a> Restore<'a> {
    #[inline(always)]
    fn new(state: &'a Cell<State>, home: Option<u32>, set: fn(u32) -> io::Result<()>) -> Self {
        state.set(State::Active);
        Self {
            state: Some(state),
            home,
            set,
        }
    }

    #[inline(always)]
    fn run(&mut self) -> io::Result<()> {
        let Some(state) = self.state.take() else {
            return Ok(());
        };
        if let Some(home) = self.home
            && let Err(error) = (self.set)(home)
        {
            state.set(State::Owed(home));
            return Err(error);
        }
        state.set(State::Idle);
        Ok(())
    }
}

impl Drop for Restore<'_> {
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
