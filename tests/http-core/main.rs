#![recursion_limit = "256"]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::print_stdout,
    clippy::dbg_macro,
    clippy::allow_attributes,
    clippy::let_underscore_future,
    clippy::assertions_on_result_states,
    clippy::map_err_ignore,
    clippy::unreachable,
    clippy::unused_result_ok,
    reason = "vendored from upstream hyper test suite"
)]

#[cfg(feature = "http-full")]
mod h2;

#[macro_use]
#[cfg(feature = "http-full")]
mod support;

#[cfg(feature = "http-full")]
mod client;
#[cfg(feature = "http-full")]
mod h1_body_after_response;
#[cfg(feature = "http-full")]
mod h1_flush_before_yield;
#[cfg(feature = "http-full")]
mod h1_ready_in_flight;
#[cfg(feature = "http-full")]
mod h1_server;
#[cfg(feature = "http-full")]
mod h1_shutdown_while_buffered;
#[cfg(feature = "http-full")]
mod integration;
#[cfg(feature = "http-full")]
mod server;

#[cfg(feature = "http-full")]
mod ready_on_poll_stream;
#[cfg(feature = "http-full")]
mod response_framing;
#[cfg(feature = "http-full")]
mod unbuffered_stream;

#[cfg(all(
    feature = "http-full",
    any(
        feature = "boring",
        all(feature = "rustls", any(feature = "ring", feature = "aws-lc"))
    )
))]
mod http_service;

#[cfg(feature = "http-full")]
mod timeouts_h1;
#[cfg(feature = "http-full")]
mod timeouts_h2;
