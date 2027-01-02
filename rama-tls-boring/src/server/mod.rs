//! Boring(ssl) server support for Rama.
//!
//! This module provides a [`TlsAcceptorLayer`] to accept TLS connections and a [`TlsAcceptorService`] to handle them.
//!
//! # Examples
//!
//! See the [Examples Directory](https://github.com/plabayo/rama/tree/main/examples):
//!
//! - [/examples/src/tls_boring_termination.rs](https://github.com/plabayo/rama/blob/main/examples/src/tls_boring_termination.rs):
//!   Spawns a mini handmade http server, as well as a TLS termination proxy, forwarding the
//!   plain text stream to the first.

pub mod pem;

mod acceptor_data;
pub(crate) use acceptor_data::select_alpn_by_server_preference;
#[doc(inline)]
pub use acceptor_data::{
    IssuedCertificate, TlsAcceptorData, capture_client_hello, captured_client_hello,
};

mod config;
pub(crate) mod ech;
#[doc(inline)]
pub use config::{
    BoringClientAuthSignatureSchemes, BoringServerCertCompression, BoringServerCertIssuer,
    BoringServerCipherSuites, BoringServerConfigExt, BoringServerEchKeys,
    BoringServerSignatureSchemes, BoringServerSupportedGroups, BoringTlsAcceptorConfig,
    BoringTlsAuth,
};
#[doc(inline)]
pub use ech::{EchServerKey, EchServerKeys, EchServerKeysProvider, ReloadableEchServerKeys};

mod cert_issuer;
#[doc(inline)]
pub use cert_issuer::{CacheKind, DynamicIssuer, ServerCertIssuerData, ServerCertIssuerKind};

pub mod utils;

mod service;
#[doc(inline)]
pub use service::TlsAcceptorService;

mod layer;
#[doc(inline)]
pub use layer::TlsAcceptorLayer;

#[cfg(test)]
mod tests;
