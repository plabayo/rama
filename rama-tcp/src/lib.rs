//! TCP support for Rama.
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

pub mod client;
#[cfg(feature = "dial9")]
pub mod dial9;
pub mod pool;
pub mod posted_recv;
pub mod proxy;
pub mod server;

pub mod stream;
pub use stream::{TcpStream, TokioTcpStream};
pub mod fingerprint;
pub mod userspace;

#[cfg(feature = "roto")]
pub mod roto;
