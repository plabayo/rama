//! Blocking control channel for trusted worker replacement.
//!
//! Portable implementations use [std::io::Read], [std::io::Write] and
//! finite, positive read and write timeouts. Unix retains the native
//! stream and process types. On Windows use an absolute native executable,
//! literal arguments and environment overrides. Never wrap the worker in a
//! shell or launcher. The connecting PID must be the one we started.

use std::io;

cfg_select! {
    unix => {
        use std::os::fd::AsFd;

        pub use super::unix::{
            MAX_FDS as MAX_SOCKETS, recv_fds as recv_sockets, send_fds as send_sockets,
        };
        pub use std::{
            os::{fd::OwnedFd as Owned, unix::net::UnixStream as Control},
            process::{Child, Command},
        };

        /// Duplicate a descriptor for a retained inventory or an outstanding offer.
        pub fn duplicate(socket: &impl AsFd) -> io::Result<Owned> {
            socket.as_fd().try_clone_to_owned()
        }
    }
    windows => {
        use super::windows::handoff::private_copy;
        use std::os::windows::io::AsSocket;

        pub use super::windows::handoff::{
            Child, Command, Control, MAX_SOCKETS, recv_sockets, send_sockets,
        };
        pub use std::os::windows::io::OwnedSocket as Owned;

        /// Duplicate a socket for a retained inventory or an outstanding offer.
        /// Serialize with unrelated process launches that inherit handles.
        /// Providers can ignore WSA_FLAG_NO_HANDLE_INHERIT.
        pub fn duplicate(socket: &impl AsSocket) -> io::Result<Owned> {
            private_copy(socket.as_socket().try_clone_to_owned()?)
        }
    }
}

/// State that must follow a socket inventory across a process replacement.
///
/// The sender and receiver share a private, blocking control stream. Agree on
/// a bounded, self-delimiting format. Do not retain the stream. Preparing the
/// receiver must never compete for reads on the shared sockets.
///
/// A failed offer leaves the sender serving. Once the receiver reports ready,
/// the sender calls [Self::quiesce] and then exactly one of [Self::commit] or
/// [Self::rollback]. These three operations must be infallible and bounded.
pub trait Handoff {
    /// Write the additional state while this process continues serving.
    fn send(&self, control: &Control) -> io::Result<()>;

    /// Read and validate the sender's state before reporting readiness.
    fn receive(control: &Control) -> io::Result<Self>
    where
        Self: Sized;

    /// Reject an incomplete configuration before reporting readiness.
    fn check_ready(&self) -> io::Result<()>;

    /// Enable prepared readers only after the sender has committed.
    fn activate(&mut self);

    /// Synchronously stop competing reads before writing COMMIT.
    fn quiesce(&mut self);

    /// Resume the original readers if COMMIT could not be written.
    fn rollback(&mut self);

    /// Release transferred resources after COMMIT, before the old scope drains.
    fn commit(&mut self);
}
