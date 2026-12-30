//! Rama HTTP server module,
//! which provides the [`HttpServer`] type to serve HTTP requests.

/// Result type of [`HttpServer::serve`].
pub type HttpServeResult = Result<(), rama_core::error::BoxError>;

pub mod service;
pub use service::HttpServer;

mod core_conn;
pub(crate) use core_conn::map_boxed_http_core_result;
mod versions;

pub use versions::{HttpVersions, TcpHttpVersion};

#[cfg(feature = "quic")]
mod h3;
