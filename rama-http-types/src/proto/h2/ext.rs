//! Extensions specific to the HTTP/2 protocol.

use crate::proto::h2::frame::Reason;

use rama_core::extensions::Extension;

/// Reset the HTTP/2 stream with this [`Reason`] instead of sending the
/// response carrying it.
///
/// Only the HTTP/2 server acts on it; other versions send the response
/// as is, so attach it to a response that is a sane fallback.
///
/// [`Reason::REFUSED_STREAM`] tells the client the request was not
/// processed, which makes it safe to retry (RFC 9113 section 8.7).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Extension)]
#[extension(tags(http))]
pub struct ResetStream(pub Reason);

/// Priority on the first HEADERS of an outbound HTTP/2 request (RFC 7540 §5.3).
/// Construct with [`HeadersPriority::new`] and insert into the request extensions.
/// Omit the extension to send no signal. By default, either endpoint can opt
/// out via SETTINGS_NO_RFC7540_PRIORITIES.
/// This has no effect on DATA scheduling or the HTTP Priority field.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Extension)]
#[extension(tags(http))]
#[non_exhaustive]
pub struct HeadersPriority {
    /// Wire value, one less than the HTTP/2 weight (1..=256).
    pub weight: u8,
    pub exclusive: bool,
    pub dependency: HeadersDependency,
    /// Preserve a recorded signal even if the client's own settings opt out.
    pub send_when_locally_disabled: bool,
    /// Reproduce a client observed signaling after the server opted out.
    /// Leave false for RFC 9218 §2.1.1 behavior.
    pub send_when_peer_disabled: bool,
}

impl HeadersPriority {
    /// Use the same zero-based wire weight as [`super::frame::StreamDependency`].
    #[must_use]
    pub const fn new(weight: u8, exclusive: bool, dependency: HeadersDependency) -> Self {
        Self {
            weight,
            exclusive,
            dependency,
            send_when_locally_disabled: false,
            send_when_peer_disabled: false,
        }
    }
}

/// How to choose a parent when writing request HEADERS. Never carries a
/// stream ID across connections, including on retries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HeadersDependency {
    /// Depend on stream zero.
    Root,
    /// Among other live requests using this policy, depend on the newest
    /// at the same weight, then the nearest higher weight, then the root.
    ByWeight,
}

/// Connection-independent evidence from the initial request HEADERS.
/// Installed by servers observing early frames. A relay must choose its own
/// outbound [`HeadersPriority`] on the upstream connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Extension, serde::Serialize, serde::Deserialize)]
#[extension(tags(http))]
pub enum ReceivedHeadersPriority {
    /// The frame had no PRIORITY flag.
    Omitted,
    /// The client omitted the prefix after acknowledging a server opt-out.
    OmittedAfterOptOut,
    Signaled {
        /// Wire value, one less than the HTTP/2 weight.
        weight: u8,
        exclusive: bool,
        dependency: ObservedDependency,
        /// The client had already acknowledged a server opt-out.
        after_opt_out: bool,
    },
}

/// How the observed parent relates to live, prioritized requests.
/// Stream IDs themselves are meaningful only on the captured connection.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum ObservedDependency {
    /// No eligible stream or the peer's live set cannot be reconstructed.
    #[default]
    Unresolved,
    /// Parent zero despite a live candidate.
    Root,
    /// A nonzero parent matching [`HeadersDependency::ByWeight`].
    ByWeight,
    /// A different nonzero parent, such as a browser-specific dependency group.
    Other,
}

impl ObservedDependency {
    /// Combine observations of the same client. Conflicting strategies
    /// cannot safely share one dependency index.
    #[must_use]
    pub fn merge(self, other: Self) -> Self {
        match (self, other) {
            (Self::Unresolved, rule) | (rule, Self::Unresolved) => rule,
            (a, b) if a == b => a,
            _ => Self::Other,
        }
    }
}
