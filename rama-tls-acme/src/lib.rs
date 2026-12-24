//! Provides types and logic for interacting with an ACME-compliant server, or to implement
//! an ACME server directly.
//!
//! The **A**utomatic **C**ertificate **M**anagement **E**nvironment (ACME) protocol
//! is a communications protocol for automating interactions between certificate
//! authorities and their users' web servers.
//!
//! # Managed certificates
//!
//! Create an [Issuer] with the directory URL and a private storage path or
//! custom [store::Store]. Use [Issuer::encrypted] to protect all persisted
//! records with an independent binary key. By default the local directory
//! contains unencrypted account keys, certificate generations and retry state.
//! Back up the entire directory and keep the encryption key separately.
//!
//! Run [Issuer::run] under the application's shared scope with an HTTPS client
//! that verifies the CA and does not follow redirects. Clone the [Identity]
//! across listeners. For HTTP-01 expose its HTTP service on port 80. For
//! TLS-ALPN-01 route the exclusive ACME ALPN offer on port 443. DNS-01 uses a
//! [dns::TxtChallenge] service. A wildcard requires DNS-01.
//!
//! New handshakes require an unexpired credential. Restore it before declaring
//! a replacement process ready. A corrupt or unauthenticated record stops
//! recovery. Restore a known good backup before attempting fresh issuance.
//! The worker retains a valid published generation across renewal failures.
//! RFC 9773 renewal advice and retry deadlines survive restarts.
//!
//! HTTP-01 and TLS-ALPN-01 proofs live in the issuing process. Before a
//! handoff, call [Identity::pause_maintenance] once per worker and keep the
//! guards until the successor commits or the attempt rolls back. The old
//! process must keep serving requests while waiting for active orders.

#![doc(
    html_favicon_url = "https://raw.githubusercontent.com/plabayo/rama/main/docs/img/rama_logo.svg"
)]
#![doc(
    html_logo_url = "https://raw.githubusercontent.com/plabayo/rama/main/docs/img/rama_logo.svg"
)]
#![cfg_attr(docsrs, feature(doc_cfg))]
#![cfg_attr(test, allow(clippy::float_cmp))]

pub mod dns;

pub mod proto;

#[cfg(feature = "roto")]
pub mod roto;

mod client;

#[doc(inline)]
pub use client::{Account, AcmeClient, AcmeProvider, ClientError, Order};

pub mod renewal;

pub mod store;

mod identity;

pub use identity::{Credential, Identity};

mod issuer;

pub use issuer::Issuer;
