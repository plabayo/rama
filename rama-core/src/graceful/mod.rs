//! Cancellation trees with a graceful and a hard phase.
//!
//! A [`Scope`] is one node of such a tree. It is first cancelled (the graceful phase: stop
//! taking new work, finish what runs) and then aborted (the hard phase: stop now). Both phases
//! flow from a parent to its children, never upwards, and the earliest cause wins.
//!
//! A root comes from [`Scope::new`]. A process-wide root is usually
//! `Scope::new().with_default_signal()`, optionally with [`Scope::with_grace`] to bound the
//! drain. Every unit of work (a connection, a request, a relay) gets its own [`Scope::child`],
//! tightened with timeouts, deadlines or signals as it needs. Work that belongs to several
//! scopes at once gets [`Scope::child_of`] them all.
//!
//! Holding a [`Scope`] keeps its drain open, while a [`WeakScope`] only observes. Only running
//! work holds: a component is handed a [`WeakScope`] to run in and takes a hold for each piece
//! of work it starts ([`WeakScope::try_hold`], then [`Scope::spawn_task`]), so a component kept
//! around never delays a shutdown. A cancelled scope without holders is closed and refuses new
//! holds; spawning on a held [`Scope`] is never refused.
//! [`Scope::join`] gives up its own hold and returns once every holder of the scope and its
//! subtree is gone, or with [`JoinAborted`] when the hard phase came first;
//! [`Scope::join_once_cancelled`] first waits for the cancel, as the shutdown of a root does.
//!
//! An input carries the scope it runs in, weakly, in its extensions: [`attach_scope`] adds one,
//! [`enter_scope`] starts a new scope below it for the work on that input ([`enter_scope_with`]
//! also below a scope of the caller's own), and [`scope_context`] observes it. Scopes travel in no other way, so retained extensions never
//! keep a drain open.

mod cause;
mod context;
mod join;
mod node;
mod scope;
mod signal;
mod spawn;
mod sync;
#[cfg(windows)]
pub mod windows;

pub use cause::Cause;
pub use context::{ScopeClosed, attach_scope, enter_scope, enter_scope_with, scope_context};
pub use join::{JoinAborted, Joined};
pub use scope::{Aborted, Cancelled, Drained, RunCutoff, Scope, WeakScope};
pub use signal::default_signal;

#[cfg(test)]
mod tests;

#[cfg(test)]
mod loom_tests;
