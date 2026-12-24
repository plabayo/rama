//! Borrow the native request for one synchronous Roto call. No script
//! value contains a reference or pointer to the request.

use crate::Request;
use std::{cell::Cell, ptr::NonNull};

thread_local! {
    // Safety invariant: None or the shared request borrowed by the
    // innermost active scope on this thread.
    static CURRENT: Cell<Option<NonNull<Request>>> = const { Cell::new(None) };
}

/// Only this function and its private guard write CURRENT. The guard stays
/// on the stack while a nested endpoint temporarily installs its own request.
pub(super) fn scope<R>(request: &Request, run: impl FnOnce() -> R) -> R {
    struct Restore<'a> {
        slot: &'a Cell<Option<NonNull<Request>>>,
        previous: Option<NonNull<Request>>,
    }

    impl Drop for Restore<'_> {
        fn drop(&mut self) {
            self.slot.set(self.previous);
        }
    }

    CURRENT.with(|slot| {
        let _restore = Restore {
            slot,
            previous: slot.replace(Some(NonNull::from(request))),
        };

        run()
    })
}

/// Read metadata without moving the header map or cloning the request.
pub(super) fn with<R: Default>(read: impl FnOnce(&Request) -> R) -> R {
    // A script cannot construct a request. Still, avoid unwinding through
    // generated code if a future binding calls this outside a hook.
    let Some(ptr) = CURRENT.get() else {
        return R::default();
    };

    // SAFETY: scope installed this pointer from a live shared reference on
    // this thread. Its private guard restores the previous pointer before
    // the borrow ends, on both return and unwind. Nested scopes only shadow
    // the binding. The callback receives a shared reborrow, and its result
    // type is independent of that borrow's lifetime.
    read(unsafe { ptr.as_ref() })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{panic::catch_unwind, ptr};

    #[test]
    fn nested_calls_restore_the_outer_request() {
        let outer = Request::default();
        let inner = Request::default();

        scope(&outer, || {
            scope(&inner, || {
                with(|current| assert!(ptr::eq(current, &raw const inner)))
            });
            with(|current| assert!(ptr::eq(current, &raw const outer)));

            let result = catch_unwind(|| {
                scope(&Request::default(), || {
                    std::panic::resume_unwind(Box::new(()))
                });
            });
            assert!(result.is_err());
            with(|current| assert!(ptr::eq(current, &raw const outer)));
        });

        assert!(CURRENT.get().is_none());
        assert_eq!(with(|_| Some(1)), None);
    }
}
