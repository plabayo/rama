//! Run process creation in its own test binary. On Darwin spawning while
//! another thread receives descriptors can extend their lifetime in the child.

#![cfg(all(
    feature = "std",
    any(
        target_os = "linux",
        target_os = "android",
        target_vendor = "apple",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly"
    )
))]

use rama_net::socket::unix::send_fds;
use std::os::{fd::AsFd as _, unix::net::UnixStream};

#[test]
fn closed_peer_does_not_raise_sigpipe() {
    const CHILD: &str = "RAMA_TEST_SEND_FDS_SIGPIPE";
    if std::env::var_os(CHILD).is_some() {
        // SAFETY: Only this isolated child changes its process-wide
        // disposition. SIG_DFL is the platform's default action and
        // installs no Rust callback. There are no concurrent tests.
        let previous = unsafe { libc::signal(libc::SIGPIPE, libc::SIG_DFL) };
        assert_ne!(previous, libc::SIG_ERR);
        let (a, b) = UnixStream::pair().unwrap();
        drop(b);
        send_fds(&a, 1, &[a.as_fd()]).unwrap_err();
        return;
    }

    let status = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "closed_peer_does_not_raise_sigpipe"])
        .env(CHILD, "1")
        .status()
        .unwrap();
    assert!(status.success(), "sendmsg child exited with {status}");
}
