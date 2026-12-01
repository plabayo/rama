//! Binds a keylog sink's lease to the native session that uses it.

use std::sync::LazyLock;

use rama_boring::{
    error::ErrorStack,
    ex_data::Index,
    ssl::{Ssl, SslRef},
};
use rama_core::error::{BoxError, ErrorExt as _};
use rama_tls::keylog::KeyLogLease;

// The slot lives for the process lifetime; each lease belongs to one session.
static KEYLOG_LEASE: LazyLock<Result<Index<Ssl, KeyLogLease>, ErrorStack>> =
    LazyLock::new(Ssl::new_ex_index);

/// Keep `lease` for as long as `ssl` lives, which spans every handshake it runs.
pub(crate) fn bind(ssl: &mut SslRef, lease: KeyLogLease) -> Result<(), BoxError> {
    let index = KEYLOG_LEASE
        .as_ref()
        .copied()
        .map_err(|error| error.clone().context("register keylog lease ex-data slot"))?;
    ssl.set_ex_data(index, lease);
    Ok(())
}
