//! Network and URI script bindings.

mod balance;
mod networks;
mod traffic;
mod uri;

pub use balance::register_balance;
pub use networks::{Domains, Networks};
pub use traffic::{register_listener_limits, register_traffic};
pub use uri::register_uri;

use rama_core::{error::BoxError, graceful::WeakScope};
use rama_roto::Library;
use std::path::PathBuf;

const NET_DOC: &str = "Network policies and backend selection across transports.";

/// Register file paths relative to the program directory.
pub fn register(lib: &mut Library, base: PathBuf, scope: WeakScope) -> Result<(), BoxError> {
    register_balance(lib)?;
    register_traffic(lib)?;
    register_uri(lib)?;
    networks::register(lib, base, Some(scope))
}

/// Validate the same startup declarations without subscribing to file changes.
pub fn register_snapshot(lib: &mut Library, base: PathBuf) -> Result<(), BoxError> {
    register_balance(lib)?;
    register_traffic(lib)?;
    register_uri(lib)?;
    networks::register(lib, base, None)
}
