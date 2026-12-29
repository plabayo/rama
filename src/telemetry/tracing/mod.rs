//! Tracing re-exports and subscriber utilities.

#[doc(inline)]
pub use ::rama_core::telemetry::tracing::*;

pub use ::tracing_subscriber as subscriber;

#[cfg(any(target_vendor = "apple", docsrs))]
#[cfg_attr(docsrs, doc(cfg(target_vendor = "apple")))]
pub mod apple;

// Other Unix targets exercise the datagram formatter in unit tests only.
#[cfg(any(windows, target_os = "linux", all(test, unix)))]
pub mod native;
