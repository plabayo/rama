//! rama HaProxy support
//!
//! Implements the HAProxy PROXY protocol versions 1 (text) and 2 (binary).
//!
//! The canonical specification document is vendored under
//! `rama-haproxy/specifications/proxy-protocol.txt`
//! (upstream: <https://www.haproxy.org/download/1.8/doc/proxy-protocol.txt>).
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
pub mod protocol;
pub mod server;

#[cfg(feature = "udp")]
pub mod datagram;
