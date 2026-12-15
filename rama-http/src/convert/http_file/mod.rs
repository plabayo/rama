//! Parse, resolve and write portable HTTP request collections.
//!
//! [HttpFile::parse] borrows UTF-8 input without reading files or executing
//! directives. [HttpFile::resolve] returns a request with a [Payload] whose
//! external references the caller may reject or supply from a trusted source.
//! Use [Encoder] for canonical output or [HttpFile::source] for exact reproduction.
//!
//! Supported syntax includes comments, named requests, continued targets,
//! file variables, repeated headers, inline text and external body references.
//! File defaults are global and last assignment wins. Unknown annotations
//! are retained. Scripts and non-HTTP protocols are never executed.
//! See the [book](https://ramaproxy.org/book/http/files.html) for the profile.

mod encode;
mod har;
mod parse;
mod resolve;

use crate::Version;
use ahash::HashMap;
pub use encode::{Encoder, inline_safe};
pub use har::request_from_har;
use rama_utils::collections::smallvec::SmallVec;
use rama_utils::{macros::generate_set_and_with, octets::mib};
pub use resolve::{Payload, dynamic_variable};
use std::{borrow::Cow, fmt};

/// Expansion budgets apply per resolved request.
#[derive(Debug, Clone, Copy)]
#[non_exhaustive]
pub struct Limits {
    pub bytes: usize,
    pub requests: usize,
    /// Maximum header count and, separately, comment count per request.
    pub headers: usize,
    pub variables: usize,
    pub expanded_bytes: usize,
    pub substitutions: usize,
}

impl Limits {
    generate_set_and_with! {
        /// Maximum input size.
        pub fn bytes(mut self, bytes: usize) -> Self {
            self.bytes = bytes;
            self
        }
    }

    generate_set_and_with! {
        /// Maximum number of definitions.
        pub fn requests(mut self, requests: usize) -> Self {
            self.requests = requests;
            self
        }
    }

    generate_set_and_with! {
        /// Header and comment limits.
        pub fn headers(mut self, headers: usize) -> Self {
            self.headers = headers;
            self
        }
    }

    generate_set_and_with! {
        /// Maximum number of file defaults.
        pub fn variables(mut self, variables: usize) -> Self {
            self.variables = variables;
            self
        }
    }

    generate_set_and_with! {
        /// Maximum bytes produced by templates per request.
        pub fn expanded_bytes(mut self, expanded_bytes: usize) -> Self {
            self.expanded_bytes = expanded_bytes;
            self
        }
    }

    generate_set_and_with! {
        /// Maximum variable references expanded per request.
        pub fn substitutions(mut self, substitutions: usize) -> Self {
            self.substitutions = substitutions;
            self
        }
    }
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            bytes: mib(32),
            requests: 10_000,
            headers: 256,
            variables: 4096,
            expanded_bytes: mib(32),
            substitutions: 4096,
        }
    }
}

/// Lines and byte columns are one-based. Resolution errors identify the
/// request line without printing secrets.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Error {
    pub line: usize,
    pub column: usize,
    /// Short variable identifier when available. Values are never included.
    pub variable: Option<Box<str>>,
    pub message: &'static str,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:{}: {}", self.line, self.column, self.message)?;

        if let Some(key) = &self.variable {
            write!(f, " {key}")?;
        }

        Ok(())
    }
}

impl std::error::Error for Error {}

/// A parsed collection. File variables are defaults for all requests.
#[derive(Debug)]
pub struct HttpFile<'a> {
    source: Option<&'a str>,
    limits: Limits,
    variables: Option<HashMap<&'a str, &'a str>>,
    requests: Vec<Definition<'a>>,
}

impl<'a> HttpFile<'a> {
    /// The complete input, including a possible UTF-8 BOM.
    /// Returns None for collections borrowed from structured HAR data.
    pub fn source(&self) -> Option<&'a str> {
        self.source
    }

    /// File defaults before expansion.
    pub fn variables(&self) -> impl ExactSizeIterator<Item = (&'a str, &'a str)> + '_ {
        self.variables
            .as_ref()
            .map(HashMap::iter)
            .unwrap_or_default()
            .map(|(&key, &value)| (key, value))
    }

    /// Look up a single unexpanded default.
    pub fn variable(&self, name: &str) -> Option<&'a str> {
        self.variables.as_ref()?.get(name).copied()
    }

    /// All definitions in source order.
    pub fn requests(&self) -> &[Definition<'a>] {
        &self.requests
    }

    /// Look up an explicit name or separator title, rejecting ambiguous matches.
    pub fn named(&self, name: &str) -> Result<&Definition<'a>, Error> {
        let mut matches = self
            .requests
            .iter()
            .filter(|r| r.name() == Some(name) || r.title == Some(name));
        let first = matches.next().ok_or(Error {
            line: 1,
            column: 1,
            variable: None,
            message: "unknown request name",
        })?;

        if let Some(other) = matches.next() {
            return Err(other.error("ambiguous request name"));
        }

        Ok(first)
    }
}

// Keep a name and a second annotation inline. Preamble comments move
// into the definition without copying their text.
type Comments<'a> = SmallVec<[&'a str; 2]>;

/// A request before interpolation. Repeated headers and comments retain their order.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct Definition<'a> {
    literal: bool,
    pub line: usize,
    pub title: Option<&'a str>,
    comments: Comments<'a>,
    /// Empty when recovering a region without a valid request line.
    pub method: &'a str,
    pub target: Cow<'a, str>,
    pub version: Option<Version>,
    headers: SmallVec<[(&'a str, &'a str); 2]>,
    /// An unsupported extension prevents replay of this request only.
    pub unsupported: Option<&'static str>,
    /// Syntax error retained by [HttpFile::parse_recovering].
    pub diagnostic: Option<Box<Error>>,
    /// Original response handler, file redirect or example response.
    /// To explicitly discard it, clone this definition and set this to None
    /// before resolving. Check for ambiguous payload lines first.
    pub response: Option<&'a str>,
    pub body: &'a str,
}

impl<'a> Definition<'a> {
    /// Comment text and annotations in source order, without the comment prefix.
    pub fn comments(&self) -> &[&'a str] {
        &self.comments
    }

    /// Header fields in source order, including duplicates.
    pub fn headers(&self) -> &[(&'a str, &'a str)] {
        &self.headers
    }

    fn error(&self, message: &'static str) -> Error {
        Error {
            line: self.line,
            column: 1,
            variable: None,
            message,
        }
    }

    /// Includes unknown annotations so consumers can apply their own policies.
    pub fn directives(&self) -> impl Iterator<Item = (&'a str, &'a str)> + '_ {
        self.comments
            .iter()
            .filter_map(|s| s.strip_prefix('@'))
            .map(|s| {
                let (key, value) = s.split_once(char::is_whitespace).unwrap_or((s, ""));
                (key, value.trim())
            })
    }

    /// Explicit name with the separator title as fallback.
    pub fn name(&self) -> Option<&'a str> {
        self.directives()
            .find(|(k, _)| *k == "name")
            .map(|(_, v)| v)
            .or(self.title)
    }

    /// Check an annotation without its leading at sign.
    pub fn has_directive(&self, key: &str) -> bool {
        self.directives().any(|(k, _)| k == key)
    }
}

#[cfg(test)]
mod tests;
