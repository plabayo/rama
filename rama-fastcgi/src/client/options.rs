//! Tunable knobs for the FastCGI client.

use std::time::Duration;

use rama_utils::octets::{kib, mib};

/// Configuration for [`FastCgiClient`][crate::client::FastCgiClient] and
/// [`send_on`][crate::client::send_on].
#[derive(Debug, Clone)]
pub struct ClientOptions {
    /// Maximum total bytes accepted across all `FCGI_STDOUT` records from the
    /// backend. Excess data terminates the request with an error.
    ///
    /// Default: 16 MiB.
    pub max_stdout_bytes: usize,

    /// Maximum total bytes accepted across all `FCGI_STDERR` records from the
    /// backend. Excess bytes are truncated (logged at debug level).
    ///
    /// Default: 256 KiB.
    pub max_stderr_bytes: usize,

    /// Optional idle timeout while reading from the backend.
    ///
    /// Default: `Some(30s)`. Set to `None` to disable.
    pub read_timeout: Option<Duration>,

    /// Optional idle timeout while writing to the backend or reading the request body.
    ///
    /// Default: `Some(30s)`. Set to `None` to disable.
    pub write_timeout: Option<Duration>,
}

impl Default for ClientOptions {
    fn default() -> Self {
        Self {
            max_stdout_bytes: mib(16),
            max_stderr_bytes: kib(256),
            read_timeout: Some(Duration::from_secs(30)),
            write_timeout: Some(Duration::from_secs(30)),
        }
    }
}

impl ClientOptions {
    /// Create a new [`ClientOptions`] with default values.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    rama_utils::macros::generate_set_and_with! {
        /// Set the maximum stdout bytes accepted.
        pub fn max_stdout_bytes(mut self, n: usize) -> Self {
            self.max_stdout_bytes = n;
            self
        }
    }

    rama_utils::macros::generate_set_and_with! {
        /// Set the maximum stderr bytes accepted.
        pub fn max_stderr_bytes(mut self, n: usize) -> Self {
            self.max_stderr_bytes = n;
            self
        }
    }

    rama_utils::macros::generate_set_and_with! {
        /// Optional idle read timeout enforced at the IO layer.
        pub fn read_timeout(mut self, d: Option<Duration>) -> Self {
            self.read_timeout = d;
            self
        }
    }

    rama_utils::macros::generate_set_and_with! {
        /// Optional idle timeout while writing to the backend or reading the request body.
        pub fn write_timeout(mut self, d: Option<Duration>) -> Self {
            self.write_timeout = d;
            self
        }
    }
}
