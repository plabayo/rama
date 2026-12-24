//! Ready-to-use services and lifecycle helpers for Rama servers.
//!
//! Enable `serve` for the TCP and HTTP builders. Add a TLS provider to
//! terminate TLS, `quic` for QUIC ingress or `roto` for script bindings.

pub mod service;

mod connection;
#[doc(inline)]
pub use connection::{
    ConnectionLayers, ConnectionLimits, DEFAULT_CONNECTION_GRACE, connection_layers,
    connection_scope,
};

mod forward;
#[doc(inline)]
pub use forward::ForwardKind;
