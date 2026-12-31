//! Element and attribute names used by the RSS / Atom parsers and writers.
//!
//! Two flavours of constants live here:
//!
//! * **Per-namespace element names** (in [`itunes`] / [`podcast`] / [`media`]
//!   / [`dc`] / [`dcterms`] / [`content`]). Parser sees *local* names (the prefix is
//!   stripped after namespace resolution); writer emits the prefix-qualified
//!   form. The [`decl_ext!`] macro drives both from one source per element,
//!   producing `FOO` (local) + `FOO_TAG` (prefixed).
//! * **Attribute names** (in [`attr`]). XML attributes aren't
//!   namespace-qualified in the feeds we handle, so one bare `&str` per name
//!   serves both parser ([`super::parse_util::attr_value`] takes `&str` now)
//!   and writer (quick-xml `push_attribute` takes `&str` for the key).
//!
//! See [`super::ns`] for the namespace URIs themselves.

/// Per-namespace name table. The first argument is the prefix; each
/// subsequent line is `IDENT => "local-name"`.
macro_rules! decl_ext {
    ($prefix:literal, $($name:ident => $local:literal),+ $(,)?) => {
        rama_utils::macros::paste! {
            $(
                // From inside the per-namespace module (e.g. `itunes`):
                // super = itunes, super² = names, super³ = feed_ext, super⁴ = rss.
                // The consts need to be usable by the per-format readers and
                // writers under `super::rss2` / `super::atom`, but should not
                // leak past the rss module.
                pub(in crate::protocols::rss) const $name: &str = $local;
                pub(in crate::protocols::rss) const [<$name _TAG>]: &str =
                    concat!($prefix, ":", $local);
            )+
        }
    };
}

/// iTunes podcast namespace (`http://www.itunes.com/dtds/podcast-1.0.dtd`).
pub(in crate::protocols::rss) mod itunes {
    decl_ext! { "itunes",
        TITLE        => "title",
        AUTHOR       => "author",
        SUBTITLE     => "subtitle",
        SUMMARY      => "summary",
        IMAGE        => "image",
        CATEGORY     => "category",
        DURATION     => "duration",
        EXPLICIT     => "explicit",
        EPISODE      => "episode",
        SEASON       => "season",
        EPISODE_TYPE => "episodeType",
        KEYWORDS     => "keywords",
        BLOCK        => "block",
        COMPLETE     => "complete",
        TYPE         => "type",
        NEW_FEED_URL => "new-feed-url",
        OWNER        => "owner",
        NAME         => "name",
        EMAIL        => "email",
    }
}

/// Podcasting 2.0 namespace (`https://podcastindex.org/namespace/1.0`).
pub(in crate::protocols::rss) mod podcast {
    decl_ext! { "podcast",
        UPDATE_FREQUENCY      => "updateFrequency",
        TXT                   => "txt",
        PODPING               => "podping",
        BLOCK                 => "block",
        IMAGE                 => "image",
        PUBLISHER             => "publisher",
        PODROLL               => "podroll",
        LIVE_ITEM             => "liveItem",
        CONTENT_LINK          => "contentLink",
        CHAT                  => "chat",
        SOCIAL_INTERACT       => "socialInteract",
        VALUE                 => "value",
        VALUE_RECIPIENT       => "valueRecipient",
        VALUE_TIME_SPLIT      => "valueTimeSplit",
        GUID                  => "guid",
        LOCKED                => "locked",
        FUNDING               => "funding",
        MEDIUM                => "medium",
        LICENSE               => "license",
        PERSON                => "person",
        LOCATION              => "location",
        TRAILER               => "trailer",
        REMOTE_ITEM           => "remoteItem",
        TRANSCRIPT            => "transcript",
        ALTERNATE_ENCLOSURE   => "alternateEnclosure",
        SOURCE                => "source",
        INTEGRITY             => "integrity",
        CHAPTERS              => "chapters",
        SOUNDBITE             => "soundbite",
        SEASON                => "season",
        EPISODE               => "episode",
    }
}

/// Media RSS namespace (`http://search.yahoo.com/mrss/`).
pub(in crate::protocols::rss) mod media {
    decl_ext! { "media",
        CONTENT     => "content",
        TITLE       => "title",
        DESCRIPTION => "description",
        THUMBNAIL   => "thumbnail",
        KEYWORDS    => "keywords",
        RATING      => "rating",
    }
}

/// Dublin Core namespace (`http://purl.org/dc/elements/1.1/`). Fields are
/// flat — same set on item-level and feed-level.
pub(in crate::protocols::rss) mod dc {
    decl_ext! { "dc",
        TITLE       => "title",
        CREATOR     => "creator",
        SUBJECT     => "subject",
        DESCRIPTION => "description",
        PUBLISHER   => "publisher",
        CONTRIBUTOR => "contributor",
        DATE        => "date",
        TYPE        => "type",
        FORMAT      => "format",
        IDENTIFIER  => "identifier",
        SOURCE      => "source",
        LANGUAGE    => "language",
        RELATION    => "relation",
        COVERAGE    => "coverage",
        RIGHTS      => "rights",
    }
}

/// DCMI Metadata Terms namespace (`http://purl.org/dc/terms/`). This is the
/// complete resource-relationship family; every property is repeatable.
pub(in crate::protocols::rss) mod dcterms {
    decl_ext! { "dcterms",
        RELATION         => "relation",
        CONFORMS_TO      => "conformsTo",
        HAS_FORMAT       => "hasFormat",
        IS_FORMAT_OF     => "isFormatOf",
        HAS_PART         => "hasPart",
        IS_PART_OF       => "isPartOf",
        HAS_VERSION      => "hasVersion",
        IS_VERSION_OF    => "isVersionOf",
        REFERENCES       => "references",
        IS_REFERENCED_BY => "isReferencedBy",
        REPLACES         => "replaces",
        IS_REPLACED_BY   => "isReplacedBy",
        REQUIRES         => "requires",
        IS_REQUIRED_BY   => "isRequiredBy",
        SOURCE           => "source",
    }
}

/// `content:encoded` namespace (`http://purl.org/rss/1.0/modules/content/`).
/// The only element we read from this namespace is `encoded`.
pub(in crate::protocols::rss) mod content {
    decl_ext! { "content",
        ENCODED => "encoded",
    }
}

/// Podlove Simple Chapters namespace
/// (`http://podlove.org/simple-chapters`).
pub(in crate::protocols::rss) mod psc {
    decl_ext! { "psc",
        CHAPTERS => "chapters",
        CHAPTER  => "chapter",
    }
}

/// XML attribute names used across the RSS / Atom parsers + writers. None of
/// these are namespace-qualified in real-world feeds (the host element's
/// namespace governs), so one bare `&str` constant per name serves both
/// sides.
pub(in crate::protocols::rss) mod attr {
    macro_rules! decl_attr {
        ($($name:ident => $lit:literal),+ $(,)?) => {
            $(
                pub(in crate::protocols::rss) const $name: &str = $lit;
            )+
        };
    }
    decl_attr! {
        // Core RSS / Atom attributes
        URL          => "url",
        HREF         => "href",
        TYPE         => "type",
        REL          => "rel",
        HREFLANG     => "hreflang",
        TITLE        => "title",
        LENGTH       => "length",
        URI          => "uri",
        VERSION      => "version",
        SRC          => "src",
        DOMAIN       => "domain",
        IS_PERMALINK => "isPermaLink",
        TERM         => "term",
        SCHEME       => "scheme",
        LABEL        => "label",
        LANGUAGE     => "language",
        LANG         => "lang",
        PUB_DATE     => "pubDate",
        NAME         => "name",

        // Extension attributes
        MEDIUM       => "medium",
        DURATION     => "duration",
        WIDTH        => "width",
        HEIGHT       => "height",
        FILE_SIZE    => "fileSize",
        BITRATE      => "bitrate",
        CODECS       => "codecs",
        DEFAULT      => "default",
        CONTENT_TYPE => "contentType",
        VALUE        => "value",
        ROLE         => "role",
        GROUP        => "group",
        IMG          => "img",
        GEO          => "geo",
        OSM          => "osm",
        SEASON       => "season",
        DISPLAY      => "display",
        START_TIME   => "startTime",
        TEXT         => "text",
        FEED_GUID    => "feedGuid",
        ITEM_GUID    => "itemGuid",
        FEED_URL     => "feedUrl",
        OWNER        => "owner",

        ID                    => "id",
        COMPLETE              => "complete",
        DTSTART               => "dtstart",
        RRULE                 => "rrule",
        PURPOSE               => "purpose",
        USES_PODPING          => "usesPodping",
        ALT                   => "alt",
        ASPECT_RATIO          => "aspect-ratio",
        COUNTRY               => "country",
        STATUS                => "status",
        END                   => "end",
        SERVER                => "server",
        PROTOCOL              => "protocol",
        ACCOUNT_ID            => "accountId",
        SPACE                 => "space",
        ACCOUNT_URL           => "accountUrl",
        PRIORITY              => "priority",
        METHOD                => "method",
        SUGGESTED             => "suggested",
        ADDRESS               => "address",
        SPLIT                 => "split",
        CUSTOM_KEY            => "customKey",
        CUSTOM_VALUE          => "customValue",
        FEE                   => "fee",
        REMOTE_START_TIME     => "remoteStartTime",
        REMOTE_PERCENTAGE     => "remotePercentage",

        // Podlove Simple Chapters
        START        => "start",
        IMAGE        => "image",
    }
}
