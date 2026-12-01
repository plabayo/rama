//! TLS implementations for Rama using boring ssl.
//!
//! # Rama
//!
//! Crate used by the end-user `rama` crate and `rama` crate authors alike.
//!
//! Learn more about `rama`:
//!
//! - Github: <https://github.com/plabayo/rama>
//! - Book: <https://ramaproxy.org/book/>

#![doc(
    html_favicon_url = "https://raw.githubusercontent.com/plabayo/rama/main/docs/img/rama_logo.svg"
)]
#![doc(
    html_logo_url = "https://raw.githubusercontent.com/plabayo/rama/main/docs/img/rama_logo.svg"
)]
#![cfg_attr(docsrs, feature(doc_cfg))]
#![cfg_attr(test, allow(clippy::float_cmp))]

#[non_exhaustive]
/// CrateMarker type which is used to identify this crate when working around the orphan rule
///
/// More info: <https://ramaproxy.org/book/intro/patterns.html#working-around-the-orphan-rule-in-specific-cases>
pub struct RamaTlsBoringCrateMarker;

#[cfg(feature = "dial9")]
#[cfg_attr(docsrs, doc(cfg(feature = "dial9")))]
pub mod dial9;

pub mod client;
pub mod proxy;
pub mod server;

pub mod type_conversion;

mod tls_stream;
pub use tls_stream::TlsStream;

mod certificate_compression;
mod keylog_lease;

mod handshake_error;

pub mod types {
    //! common tls types
    #[doc(inline)]
    pub use ::rama_tls::{
        CipherSuite, CompressionAlgorithm, ECPointFormat, ExtensionId, ProtocolVersion,
        SecureTransport, SignatureScheme, SupportedGroup, client,
    };
}

pub mod core {
    //! Re-export of the [`rama-boring`] crate.
    //!
    //! [`rama-boring`]: https://docs.rs/rama-boring

    #[doc(inline)]
    pub use rama_boring::*;

    pub mod tokio {
        //! Full Re-export of the [`rama-boring-tokio`] crate.
        //!
        //! [`rama-boring-tokio`]: https://docs.rs/rama-boring-tokio
        #[doc(inline)]
        pub use rama_boring_tokio::*;
    }
}

#[cfg(test)]
mod tests;
