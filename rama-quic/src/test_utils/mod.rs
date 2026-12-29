//! TLS selection for downstream protocol tests.

mod mock_connector;
pub use mock_connector::MockQuicConnectorService;

use crate::tls::{QuicClientConfigProvider, QuicServerConfigProvider, TlsConfigError};
use std::sync::Arc;

/// Exercise the production defaults in downstream protocol tests, including
/// when dev-dependencies enable another backend.
pub fn tls_providers() -> Result<
    (
        Arc<dyn QuicClientConfigProvider>,
        Arc<dyn QuicServerConfigProvider>,
    ),
    TlsConfigError,
> {
    Ok((
        crate::tls::default_tls_provider()?,
        crate::tls::default_server_tls_provider()?,
    ))
}
