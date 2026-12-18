//! TLS implementations for Rama using rustls.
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
pub struct RamaTlsRustlsCrateMarker;

use rama_core::error::{BoxError, BoxErrorExt as _};
use rustls::crypto::CryptoProvider;
use std::sync::Arc;

#[cfg(feature = "dial9")]
#[cfg_attr(docsrs, doc(cfg(feature = "dial9")))]
pub mod dial9;

/// Generates the rustls `TlsStream<IO>` newtype wrapper and its trait
/// delegations (`AsyncRead`/`AsyncWrite`/`ExtensionsRef`/`From`).
///
/// Client and server only differ in which rustls stream they wrap, supplied as
/// `$rustls` (an identifier that must already be in scope at the call site).
macro_rules! rama_rustls_tls_stream {
    ($rustls:ident) => {
        #[derive(Debug)]
        pub struct TlsStream<IO> {
            pub(super) stream: $rustls<IO>,
            // The connection is a user of its configuration's keylog sink while it lives.
            _keylog: Option<::rama_tls::keylog::KeyLogLease>,
        }

        impl<IO: ::rama_core::extensions::ExtensionsRef> TlsStream<IO> {
            pub fn new(stream: $rustls<IO>) -> Self {
                Self {
                    stream,
                    _keylog: None,
                }
            }

            pub(crate) fn with_keylog_lease(
                mut self,
                keylog: Option<::rama_tls::keylog::KeyLogLease>,
            ) -> Self {
                self._keylog = keylog;
                self
            }
        }

        impl<IO: ::rama_core::extensions::ExtensionsRef> From<$rustls<IO>> for TlsStream<IO> {
            fn from(value: $rustls<IO>) -> Self {
                Self::new(value)
            }
        }

        impl<IO> From<TlsStream<IO>> for $rustls<IO> {
            fn from(value: TlsStream<IO>) -> Self {
                value.stream
            }
        }

        impl<IO: ::rama_core::extensions::ExtensionsRef> ::rama_core::extensions::ExtensionsRef
            for TlsStream<IO>
        {
            fn extensions(&self) -> &::rama_core::extensions::Extensions {
                self.stream.get_ref().0.extensions()
            }
        }

        #[warn(clippy::missing_trait_methods)]
        impl<IO: ::tokio::io::AsyncRead + ::tokio::io::AsyncWrite + Unpin> ::tokio::io::AsyncRead
            for TlsStream<IO>
        {
            fn poll_read(
                self: ::std::pin::Pin<&mut Self>,
                cx: &mut ::std::task::Context<'_>,
                buf: &mut ::tokio::io::ReadBuf<'_>,
            ) -> ::std::task::Poll<::std::io::Result<()>> {
                ::std::pin::Pin::new(&mut self.get_mut().stream).poll_read(cx, buf)
            }
        }

        #[warn(clippy::missing_trait_methods)]
        impl<IO: ::tokio::io::AsyncRead + ::tokio::io::AsyncWrite + Unpin> ::tokio::io::AsyncWrite
            for TlsStream<IO>
        {
            fn poll_write(
                self: ::std::pin::Pin<&mut Self>,
                cx: &mut ::std::task::Context<'_>,
                buf: &[u8],
            ) -> ::std::task::Poll<::std::io::Result<usize>> {
                ::std::pin::Pin::new(&mut self.get_mut().stream).poll_write(cx, buf)
            }

            fn poll_write_vectored(
                self: ::std::pin::Pin<&mut Self>,
                cx: &mut ::std::task::Context<'_>,
                bufs: &[::std::io::IoSlice<'_>],
            ) -> ::std::task::Poll<::std::io::Result<usize>> {
                ::std::pin::Pin::new(&mut self.get_mut().stream).poll_write_vectored(cx, bufs)
            }

            fn poll_flush(
                self: ::std::pin::Pin<&mut Self>,
                cx: &mut ::std::task::Context<'_>,
            ) -> ::std::task::Poll<::std::io::Result<()>> {
                ::std::pin::Pin::new(&mut self.get_mut().stream).poll_flush(cx)
            }

            fn poll_shutdown(
                self: ::std::pin::Pin<&mut Self>,
                cx: &mut ::std::task::Context<'_>,
            ) -> ::std::task::Poll<::std::io::Result<()>> {
                ::std::pin::Pin::new(&mut self.get_mut().stream).poll_shutdown(cx)
            }

            fn is_write_vectored(&self) -> bool {
                self.stream.is_write_vectored()
            }
        }
    };
}

pub mod client;
pub mod server;
pub mod verify;
mod verify_chain;

pub mod key_log;

mod type_conversion;

#[cfg(test)]
mod tests;

// Honor an application-installed provider. If two threads initialize rustls
// concurrently, both must use the winner of install_default().
fn ensure_default_crypto_provider() {
    #[cfg(any(feature = "aws-lc", feature = "ring"))]
    if CryptoProvider::get_default().is_none() {
        #[cfg(feature = "aws-lc")]
        let provider = rustls::crypto::aws_lc_rs::default_provider();
        #[cfg(not(feature = "aws-lc"))]
        #[expect(
            deprecated,
            reason = "the ring backend has no post-quantum key exchange"
        )]
        let provider = rustls::crypto::ring::default_provider();
        let _installed = provider.install_default();
    }
}

fn default_crypto_provider() -> Result<Arc<CryptoProvider>, BoxError> {
    ensure_default_crypto_provider();
    CryptoProvider::get_default().cloned().ok_or_else(|| {
        BoxError::from_static_str(
            "install a rustls CryptoProvider or enable the aws-lc or ring feature",
        )
    })
}

pub mod dep {
    //! Dependencies for rama rustls modules.
    //!
    //! Exported for your convenience.

    pub mod rustls {
        //! Re-export of the [`rustls`] and  [`tokio-rustls`] crates.
        //!
        //! To facilitate the use of `rustls` types in API's such as [`TlsAcceptorLayer`].
        //!
        //! [`rustls`]: https://docs.rs/rustls
        //! [`tokio-rustls`]: https://docs.rs/tokio-rustls
        //! [`TlsAcceptorLayer`]: crate::server::TlsAcceptorLayer

        #[doc(inline)]
        pub use rustls::*;

        pub mod client {
            //! Re-export of client module of the [`rustls`] and [`tokio-rustls`] crates.
            //!
            //! [`rustls`]: https://docs.rs/rustls
            //! [`tokio-rustls`]: https://docs.rs/tokio-rustls

            #[doc(inline)]
            pub use rustls::client::*;
            #[doc(inline)]
            pub use tokio_rustls::client::TlsStream;
        }

        pub mod server {
            //! Re-export of server module of the [`rustls`] and [`tokio-rustls`] crates.
            //!
            //! [`rustls`]: https://docs.rs/rustls
            //! [`tokio-rustls`]: https://docs.rs/tokio-rustls

            #[doc(inline)]
            pub use rustls::server::*;
            #[doc(inline)]
            pub use tokio_rustls::server::TlsStream;
        }
    }

    pub mod tokio_rustls {
        //! Full Re-export of the [`tokio-rustls`] crate.
        //!
        //! [`tokio-rustls`]: https://docs.rs/tokio-rustls
        #[doc(inline)]
        pub use tokio_rustls::*;
    }

    pub mod webpki_roots {
        //! Re-export of the [`webpki-roots`] provides.
        //!
        //! This module provides a function to load the Mozilla root CA store.
        //!
        //! This module is inspired by <certifi.io> and uses the data provided by
        //! [the Common CA Database (CCADB)](https://www.ccadb.org/). The underlying data is used via
        //! [the CCADB Data Usage Terms](https://www.ccadb.org/rootstores/usage#ccadb-data-usage-terms).
        //!
        //! The data in this crate is a derived work of the CCADB data. See copy of LICENSE at
        //! <https://github.com/plabayo/rama/blob/main/docs/thirdparty/licenses/rustls-webpki-roots>.
        //!
        //! [`webpki-roots`]: https://docs.rs/webpki-roots
        #[doc(inline)]
        pub use webpki_roots::*;
    }
}
