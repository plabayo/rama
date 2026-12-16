//! Stable canonical identities and versioned archives.
//!
//! Canonical bytes preserve domain and version independently of Rust layout.
//! Archives retain the evidence needed to recompute analysis; serialized derived
//! results are not trusted when loading them. Only the compiled form, which Rama's
//! own export produces for embedding, carries analysis.

pub mod canonical;

pub mod archive;

#[cfg(feature = "embed-profiles")]
#[cfg_attr(docsrs, doc(cfg(feature = "embed-profiles")))]
pub mod compressed;

#[cfg(feature = "embed-profiles")]
#[cfg_attr(docsrs, doc(cfg(feature = "embed-profiles")))]
pub mod compiled;

pub mod input;

/// Typed decoding for inspection and comparison of retained captures.
pub mod decoded;
