//! Podcasting 2.0 namespace extension (<https://podcastindex.org/namespace/1.0>).

use std::time::Duration;

use crate::protocols::rss::Rss2Item;
use jiff::{
    Timestamp,
    fmt::temporal::{DateTimeParser, Pieces},
};
use rama_net::uri::Uri;
use rama_utils::{macros::enums::enum_builder, str::smol_str::SmolStr};

/// A `podcast:transcript` element.
#[derive(Debug, Clone, PartialEq)]
pub struct PodcastTranscript {
    pub url: String,
    pub type_: String,
    pub language: Option<String>,
    pub rel: Option<String>,
}

/// A `podcast:alternateEnclosure` element.
#[derive(Debug, Clone, PartialEq)]
pub struct PodcastAlternateEnclosure {
    pub type_: String,
    pub length: Option<u64>,
    pub bitrate: Option<f64>,
    pub height: Option<u64>,
    pub lang: Option<String>,
    /// Podcasting 2.0 limits this to 32 characters; the lenient parser and
    /// writer preserve caller input rather than enforcing it.
    pub title: Option<String>,
    /// Podcasting 2.0 limits this to 32 characters; the lenient parser and
    /// writer preserve caller input rather than enforcing it.
    pub rel: Option<String>,
    pub codecs: Option<String>,
    /// Whether this alternate is the default rendition. The writer emits the
    /// attribute only when true; callers are responsible for keeping at most
    /// one default alternate per item.
    pub default: bool,
    pub sources: Vec<PodcastSource>,
    pub integrity: Option<PodcastIntegrity>,
}

/// A `podcast:source` child of `podcast:alternateEnclosure`.
#[derive(Debug, Clone, PartialEq)]
pub struct PodcastSource {
    pub uri: Uri,
    pub content_type: Option<String>,
}

/// A `podcast:integrity` child of `podcast:alternateEnclosure`.
#[derive(Debug, Clone, PartialEq)]
pub struct PodcastIntegrity {
    pub type_: String,
    pub value: String,
}

/// A `podcast:chapters` reference.
#[derive(Debug, Clone, PartialEq)]
pub struct PodcastChapters {
    pub url: String,
    pub type_: String,
}

/// A `podcast:soundbite` element. Podcasting 2.0 spec uses decimal seconds
/// for both start and duration (sub-second precision is meaningful).
#[derive(Debug, Clone, PartialEq)]
pub struct PodcastSoundbite {
    pub start_time: Duration,
    pub duration: Duration,
    pub title: Option<String>,
}

/// A `podcast:person` element (used at both item and feed level).
#[derive(Debug, Clone, PartialEq)]
pub struct PodcastPerson {
    pub name: String,
    pub role: Option<String>,
    pub group: Option<String>,
    pub img: Option<String>,
    pub href: Option<String>,
}

/// A `podcast:location` element.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct PodcastLocation {
    pub name: String,
    pub geo: Option<String>,
    pub osm: Option<String>,
    pub rel: Option<PodcastLocationRel>,
    pub country: Option<SmolStr>,
}

/// A `podcast:season` element.
#[derive(Debug, Clone, PartialEq)]
pub struct PodcastSeason {
    pub number: u64,
    pub name: Option<String>,
}

/// A `podcast:episode` element.
#[derive(Debug, Clone, PartialEq)]
pub struct PodcastEpisode {
    pub number: f64,
    pub display: Option<String>,
}

/// A `podcast:funding` element.
#[derive(Debug, Clone, PartialEq)]
pub struct PodcastFunding {
    pub url: String,
    pub title: Option<String>,
}

/// A `podcast:trailer` element (feed-level).
#[derive(Debug, Clone, PartialEq)]
pub struct PodcastTrailer {
    pub title: String,
    pub url: String,
    pub pub_date: Option<Timestamp>,
    pub length: Option<u64>,
    pub type_: Option<String>,
    pub season: Option<u64>,
}

/// A `podcast:remoteItem` element (feed-level).
#[derive(Debug, Clone, PartialEq)]
pub struct PodcastRemoteItem {
    pub feed_guid: String,
    pub item_guid: Option<String>,
    pub feed_url: Option<String>,
    pub title: Option<String>,
    pub medium: Option<String>,
}

/// Podcasting 2.0 extension fields for a single episode item.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Podcast {
    pub transcripts: Vec<PodcastTranscript>,
    pub alternate_enclosures: Vec<PodcastAlternateEnclosure>,
    pub chapters: Option<PodcastChapters>,
    pub soundbites: Vec<PodcastSoundbite>,
    pub persons: Vec<PodcastPerson>,
    /// First location. Use `locations()` to include subsequent entries.
    pub location: Option<PodcastLocation>,
    pub additional_locations: Vec<PodcastLocation>,
    pub license_url: Option<Box<str>>,
    pub txts: Vec<PodcastTxt>,
    pub images: Vec<PodcastImage>,
    pub chat: Option<Box<PodcastChat>>,
    pub social_interacts: Vec<PodcastSocialInteract>,
    pub values: Vec<PodcastValue>,
    pub fundings: Vec<PodcastFunding>,
    pub license: Option<String>,
    pub content_links: Vec<PodcastContentLink>,
    pub season: Option<PodcastSeason>,
    pub episode: Option<PodcastEpisode>,
    /// `<podcast:remoteItem>` inside `<item>` — points the host episode at
    /// another feed's item (used for cross-feed value-split or inter-publisher
    /// references in Podcasting 2.0).
    pub remote_items: Vec<PodcastRemoteItem>,
}

/// Podcasting 2.0 extension fields at the feed (channel) level.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct PodcastFeed {
    pub guid: Option<String>,
    pub update_frequency: Option<PodcastUpdateFrequency>,
    /// The `usesPodping` attribute. Absence and explicit false are distinct.
    pub podping: Option<bool>,
    pub blocks: Vec<PodcastBlock>,
    /// Children of the publisher and podroll wrappers, distinct from direct references.
    pub publisher: Option<PodcastPublisher>,
    pub podroll: Option<PodcastPodroll>,
    pub live_items: Vec<PodcastLiveItem>,
    /// `<podcast:locked>` truthy content (yes/no → true/false).
    pub locked: Option<bool>,
    /// `<podcast:locked owner="...">` attribute — the email of the host
    /// authorised to approve a feed-import request. Optional per spec;
    /// preserved on round-trip when present.
    pub locked_owner: Option<String>,
    pub fundings: Vec<PodcastFunding>,
    pub persons: Vec<PodcastPerson>,
    /// First location. Use `locations()` to include subsequent entries.
    pub location: Option<PodcastLocation>,
    pub additional_locations: Vec<PodcastLocation>,
    pub license_url: Option<Box<str>>,
    pub txts: Vec<PodcastTxt>,
    pub images: Vec<PodcastImage>,
    pub chat: Option<Box<PodcastChat>>,
    pub social_interacts: Vec<PodcastSocialInteract>,
    pub values: Vec<PodcastValue>,
    pub trailers: Vec<PodcastTrailer>,
    pub license: Option<String>,
    pub medium: Option<String>,
    pub remote_items: Vec<PodcastRemoteItem>,
}

// Preserve case and whitespace on the wire, including for future tokens.
// Known values need no allocation. Unknown values retain their original text.
enum_builder! {
    /// Status of a live broadcast.
    #[non_exhaustive]
    @String
    #[case_sensitive]
    pub enum PodcastLiveStatus {
        Pending => "pending",
        Live => "live",
        Ended => "ended",
    }
}

enum_builder! {
    /// The role of a location in the recording.
    #[non_exhaustive]
    @String
    #[case_sensitive]
    pub enum PodcastLocationRel {
        Subject => "subject",
        Creator => "creator",
    }
}

enum_builder! {
    /// The service or convention interpreting a TXT record.
    #[non_exhaustive]
    @String
    #[case_sensitive]
    pub enum PodcastTxtPurpose {
        Verify => "verify",
        ApplePodcastsVerify => "applepodcastsverify",
        AiContent => "ai-content",
    }
}

enum_builder! {
    /// Chat protocol used to connect to the room.
    #[non_exhaustive]
    @String
    #[case_sensitive]
    pub enum PodcastChatProtocol {
        Irc => "irc",
        Xmpp => "xmpp",
        Nostr => "nostr",
        Matrix => "matrix",
    }
}

enum_builder! {
    /// Protocol for a discussion thread or a request to disable public comments.
    #[non_exhaustive]
    @String
    #[case_sensitive]
    pub enum PodcastSocialProtocol {
        ActivityPub => "activitypub",
        Twitter => "twitter",
        Disabled => "disabled",
    }
}

enum_builder! {
    /// Payment network or protocol layer.
    #[non_exhaustive]
    @String
    #[case_sensitive]
    pub enum PodcastValueType {
        Lightning => "lightning",
    }
}

enum_builder! {
    /// Payment transport.
    #[non_exhaustive]
    @String
    #[case_sensitive]
    pub enum PodcastValueMethod {
        Keysend => "keysend",
        LightningAddress => "lnaddress",
    }
}

enum_builder! {
    /// Address format of a payment recipient.
    #[non_exhaustive]
    @String
    #[case_sensitive]
    pub enum PodcastRecipientType {
        Node => "node",
        LightningAddress => "lnaddress",
    }
}

enum_builder! {
    /// Common complete RFC 5545 rules. More complex rules retain their exact spelling.
    #[non_exhaustive]
    @String
    #[case_sensitive]
    pub enum PodcastRecurrenceRule {
        Daily => "FREQ=DAILY",
        Weekly => "FREQ=WEEKLY",
        EveryTwoWeeks => "FREQ=WEEKLY;INTERVAL=2",
        Monthly => "FREQ=MONTHLY",
        EveryTwoMonths => "FREQ=MONTHLY;INTERVAL=2",
        Yearly => "FREQ=YEARLY",
    }
}

/// A publisher's intended release schedule. Calendar strings retain their
/// original precision, timezone and recurrence semantics.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PodcastUpdateFrequency {
    pub text: SmolStr,
    pub complete: Option<bool>,
    pub dtstart: Option<SmolStr>,
    pub rrule: Option<PodcastRecurrenceRule>,
}

impl PodcastUpdateFrequency {
    /// Interpret DTSTART without inventing a time or time zone for date-only
    /// releases. The original spelling remains available for round trips.
    #[must_use]
    pub fn start(&self) -> Option<Pieces<'_>> {
        DateTimeParser::new()
            .parse_pieces(self.dtstart.as_deref()?)
            .ok()
    }
}

/// A free-form record. A purpose may be specific to a single service.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PodcastTxt {
    pub text: Box<str>,
    pub purpose: Option<PodcastTxtPurpose>,
}

/// An ingestion rule. An omitted service ID applies to all services.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PodcastBlock {
    pub id: Option<SmolStr>,
    pub blocked: bool,
}

/// Alternative artwork, including accessible text and space-separated purposes.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PodcastImage {
    pub href: Box<str>,
    pub alt: Option<Box<str>>,
    pub aspect_ratio: Option<SmolStr>,
    pub width: Option<u64>,
    pub height: Option<u64>,
    pub type_: Option<SmolStr>,
    pub purpose: Option<SmolStr>,
}

/// A publisher must have exactly one remote item. The reader retains
/// extra references from malformed feeds so callers can inspect them.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct PodcastPublisher {
    pub remote_items: Vec<PodcastRemoteItem>,
}

/// Recommended feeds in display order.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct PodcastPodroll {
    pub remote_items: Vec<PodcastRemoteItem>,
}

/// A live stream carries RSS item fields, including its own extensions.
/// Start and end are the advertised ISO 8601 strings, independent of status.
#[derive(Debug, Clone, PartialEq)]
pub struct PodcastLiveItem {
    pub status: PodcastLiveStatus,
    pub start: SmolStr,
    pub end: Option<SmolStr>,
    pub item: Rss2Item,
}

impl PodcastLiveItem {
    /// Parse the broadcast start when the source provides a timestamp with an offset.
    #[must_use]
    pub fn start_time(&self) -> Option<Timestamp> {
        self.start.parse().ok()
    }

    /// Parse the optional end without assuming a duration for an ongoing broadcast.
    #[must_use]
    pub fn end_time(&self) -> Option<Timestamp> {
        self.end.as_deref()?.parse().ok()
    }
}

/// A link to an external player or stream.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PodcastContentLink {
    pub href: Box<str>,
    pub title: Box<str>,
}

/// A chat service and optional chat room.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PodcastChat {
    pub server: Box<str>,
    pub protocol: PodcastChatProtocol,
    pub account_id: Option<SmolStr>,
    pub space: Option<SmolStr>,
}

/// A discussion thread. A disabled thread may omit its URI.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PodcastSocialInteract {
    pub protocol: PodcastSocialProtocol,
    pub uri: Option<Box<str>>,
    pub account_id: Option<SmolStr>,
    pub account_url: Option<Box<str>>,
    pub priority: Option<u64>,
}

/// A payment method and its allocation rules. Keep decimal suggestions
/// verbatim to avoid rounding monetary amounts.
#[derive(Debug, Clone, PartialEq)]
pub struct PodcastValue {
    pub type_: PodcastValueType,
    pub method: PodcastValueMethod,
    pub suggested: Option<SmolStr>,
    pub recipients: Vec<PodcastValueRecipient>,
    pub time_splits: Vec<PodcastValueTimeSplit>,
}

/// One recipient of a payment, either directly or within a timed split.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PodcastValueRecipient {
    pub type_: PodcastRecipientType,
    pub address: Box<str>,
    pub split: u64,
    pub name: Option<SmolStr>,
    pub custom_key: Option<SmolStr>,
    pub custom_value: Option<Box<str>>,
    pub fee: Option<bool>,
}

/// A playback interval with its own recipients or a remote reference.
/// When publishing, supply either one remote item or one or more recipients.
/// The reader preserves both lists even for non-conforming feeds.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct PodcastValueTimeSplit {
    pub start_time: Duration,
    pub duration: Duration,
    pub remote_start_time: Option<Duration>,
    /// Original numeric spelling, including negative and fractional values.
    pub remote_percentage: Option<SmolStr>,
    pub recipients: Vec<PodcastValueRecipient>,
    pub remote_items: Vec<PodcastRemoteItem>,
}

impl PodcastValueTimeSplit {
    /// Percentage for the remote recipient, bounded to 0–100. Absence
    /// means 100. Invalid or non-finite text yields None.
    #[must_use]
    pub fn effective_remote_percentage(&self) -> Option<f64> {
        let Some(raw) = &self.remote_percentage else {
            return Some(100.0);
        };
        let value = raw.trim().parse::<f64>().ok()?;
        value.is_finite().then(|| value.clamp(0.0, 100.0))
    }
}

macro_rules! location_accessors {
    ($ty:ty) => {
        impl $ty {
            /// Locations in document order.
            pub fn locations(&self) -> impl Iterator<Item = &PodcastLocation> {
                self.location.iter().chain(&self.additional_locations)
            }

            /// Parse the custom license URL, retaining the original on failure.
            #[must_use]
            pub fn license_uri(&self) -> Option<Uri> {
                self.license_url.as_deref()?.parse().ok()
            }
        }
    };
}

location_accessors!(Podcast);
location_accessors!(PodcastFeed);

macro_rules! uri_accessor {
    ($ty:ty, $field:ident) => {
        impl $ty {
            /// Parse the original link without discarding malformed source text.
            #[must_use]
            pub fn uri(&self) -> Option<Uri> {
                self.$field.parse().ok()
            }
        }
    };
}

uri_accessor!(PodcastImage, href);
uri_accessor!(PodcastContentLink, href);
uri_accessor!(PodcastChapters, url);
uri_accessor!(PodcastTranscript, url);
uri_accessor!(PodcastFunding, url);
uri_accessor!(PodcastTrailer, url);

impl PodcastPerson {
    #[must_use]
    pub fn image_uri(&self) -> Option<Uri> {
        self.img.as_deref()?.parse().ok()
    }

    #[must_use]
    pub fn link_uri(&self) -> Option<Uri> {
        self.href.as_deref()?.parse().ok()
    }
}
