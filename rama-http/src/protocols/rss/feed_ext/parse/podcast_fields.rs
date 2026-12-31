//! Podcast Namespace events shared by the RSS and Atom readers.
//! Only known containers admit children. Skip unknown subtrees as units,
//! including any fields that could otherwise overwrite the surrounding feed.

use super::{
    ItemExtAcc, Ns, is_truthy, podcast_alternate_enclosure_from_attrs, podcast_funding_from_attrs,
    podcast_integrity_from_attrs, podcast_location_from_attrs, podcast_person_from_attrs,
    podcast_remote_item_from_attrs, podcast_soundbite_from_attrs, podcast_source_from_attrs,
    podcast_trailer_from_attrs, podcast_transcript_from_attrs,
};
use crate::protocols::rss::{
    feed_ext::{
        names::{attr, podcast as tag},
        podcast::{
            Podcast, PodcastAlternateEnclosure, PodcastBlock, PodcastChapters, PodcastChat,
            PodcastContentLink, PodcastEpisode, PodcastFeed, PodcastFunding, PodcastImage,
            PodcastLiveItem, PodcastLocation, PodcastPerson, PodcastPodroll, PodcastPublisher,
            PodcastRemoteItem, PodcastSeason, PodcastSocialInteract, PodcastSoundbite,
            PodcastTrailer, PodcastTranscript, PodcastTxt, PodcastTxtPurpose,
            PodcastUpdateFrequency, PodcastValue, PodcastValueRecipient, PodcastValueTimeSplit,
        },
    },
    parse_util::{
        Attrs, OpenElements, Parent, attr_as, attr_text, attr_uri, attr_value,
        enclosure_from_attrs, parse_rss2_date, parse_uri,
    },
    rss2::{Rss2Category, Rss2Guid, Rss2Source, names::elem},
};
use rama_net::uri::Uri;
use rama_utils::str::smol_str::SmolStr;
use std::time::Duration;

use Target::{Feed, Item};

pub(super) enum Target<'a> {
    Feed(&'a mut Option<Box<PodcastFeed>>),
    Item(&'a mut Option<Box<Podcast>>),
}

#[derive(Default)]
pub(super) struct PodcastAcc {
    pending: Option<Pending>,
    split: Option<PodcastValueTimeSplit>,
    skip: usize,
}

enum Pending {
    Guid,
    Locked(Option<String>),
    Medium,
    License(Option<Box<str>>),
    Funding(PodcastFunding),
    Person(PodcastPerson),
    Location(PodcastLocation),
    Trailer(PodcastTrailer),
    Soundbite(PodcastSoundbite),
    Season(Option<String>),
    Episode(Option<String>),
    Alternate(PodcastAlternateEnclosure),
    Chapters(PodcastChapters),
    Transcript(PodcastTranscript),
    Remote(PodcastRemoteItem),
    Schedule(PodcastUpdateFrequency),
    Txt(Option<PodcastTxtPurpose>),
    Podping(bool),
    Block(Option<SmolStr>),
    Image(PodcastImage),
    Publisher(PodcastPublisher),
    Podroll(PodcastPodroll),
    Live(Box<Live>),
    ContentLink(Box<str>),
    Chat(PodcastChat),
    Social(PodcastSocialInteract),
    Value(PodcastValue),
}

fn parse_bool(s: &str) -> Option<bool> {
    if is_truthy(s) || s == "1" {
        Some(true)
    } else if s.eq_ignore_ascii_case("false") || s.eq_ignore_ascii_case("no") || s == "0" {
        Some(false)
    } else {
        None
    }
}

impl Pending {
    fn new(local: &str, e: &Attrs<'_>, feed: bool) -> Option<Self> {
        let get = |name| attr_value(e, name);
        let u64_attr = |name| attr_text(e, name)?.parse().ok();
        Some(match local {
            tag::GUID if feed => Self::Guid,
            tag::LOCKED if feed => Self::Locked(get(attr::OWNER)),
            tag::MEDIUM if feed => Self::Medium,
            tag::LICENSE => Self::License(attr_as(e, attr::URL)),
            tag::FUNDING => Self::Funding(podcast_funding_from_attrs(e)),
            tag::PERSON => Self::Person(podcast_person_from_attrs(e)),
            tag::LOCATION => Self::Location(podcast_location_from_attrs(e)),
            tag::TRAILER if feed => Self::Trailer(podcast_trailer_from_attrs(e)),
            tag::SOUNDBITE if !feed => Self::Soundbite(podcast_soundbite_from_attrs(e)),
            tag::SEASON if !feed => Self::Season(get(attr::NAME)),
            tag::EPISODE if !feed => Self::Episode(get(attr::DISPLAY)),
            tag::ALTERNATE_ENCLOSURE if !feed => {
                Self::Alternate(podcast_alternate_enclosure_from_attrs(e))
            }
            tag::CHAPTERS if !feed => Self::Chapters(PodcastChapters {
                url: get(attr::URL).unwrap_or_default(),
                type_: get(attr::TYPE).unwrap_or_default(),
            }),
            tag::TRANSCRIPT if !feed => Self::Transcript(podcast_transcript_from_attrs(e)),
            tag::REMOTE_ITEM => Self::Remote(podcast_remote_item_from_attrs(e)),
            tag::UPDATE_FREQUENCY if feed => Self::Schedule(PodcastUpdateFrequency {
                text: SmolStr::default(),
                complete: attr_text(e, attr::COMPLETE).as_deref().and_then(parse_bool),
                dtstart: attr_as(e, attr::DTSTART),
                rrule: attr_as(e, attr::RRULE),
            }),
            tag::TXT => Self::Txt(attr_as(e, attr::PURPOSE)),
            tag::PODPING if feed => Self::Podping(parse_bool(&attr_text(e, attr::USES_PODPING)?)?),
            tag::BLOCK if feed => Self::Block(attr_as(e, attr::ID)),
            tag::IMAGE => Self::Image(PodcastImage {
                href: attr_as(e, attr::HREF)?,
                alt: attr_as(e, attr::ALT),
                aspect_ratio: attr_as(e, attr::ASPECT_RATIO),
                width: u64_attr(attr::WIDTH),
                height: u64_attr(attr::HEIGHT),
                type_: attr_as(e, attr::TYPE),
                purpose: attr_as(e, attr::PURPOSE),
            }),
            tag::PUBLISHER if feed => Self::Publisher(PodcastPublisher::default()),
            tag::PODROLL if feed => Self::Podroll(PodcastPodroll::default()),
            tag::LIVE_ITEM if feed => Self::Live(Box::new(Live::new(e)?)),
            tag::CONTENT_LINK if !feed => Self::ContentLink(attr_as(e, attr::HREF)?),
            tag::CHAT => Self::Chat(PodcastChat {
                server: attr_as(e, attr::SERVER)?,
                protocol: attr_as(e, attr::PROTOCOL)?,
                account_id: attr_as(e, attr::ACCOUNT_ID),
                space: attr_as(e, attr::SPACE),
            }),
            tag::SOCIAL_INTERACT => Self::Social(PodcastSocialInteract {
                protocol: attr_as(e, attr::PROTOCOL)?,
                uri: attr_as(e, attr::URI),
                account_id: attr_as(e, attr::ACCOUNT_ID),
                account_url: attr_as(e, attr::ACCOUNT_URL),
                priority: u64_attr(attr::PRIORITY),
            }),
            tag::VALUE => Self::Value(PodcastValue {
                type_: attr_as(e, attr::TYPE)?,
                method: attr_as(e, attr::METHOD)?,
                suggested: attr_as(e, attr::SUGGESTED),
                recipients: Vec::new(),
                time_splits: Vec::new(),
            }),
            _ => return None,
        })
    }

    fn finish(self, mut target: Target<'_>, text: String) {
        // Both public extension types keep their own fields. Only allocate
        // the extension once we have a recognized element to store.
        macro_rules! field {
            ($name:ident) => {
                match &mut target {
                    Feed(v) => &mut v.get_or_insert_default().$name,
                    Item(v) => &mut v.get_or_insert_default().$name,
                }
            };
        }
        match self {
            Self::License(url) => {
                *field!(license) = Some(text);
                *field!(license_url) = url;
            }
            Self::Person(mut v) => {
                v.name = text;
                field!(persons).push(v);
            }
            Self::Location(mut v) => {
                v.name = text;
                let first = field!(location);
                if first.is_none() {
                    *first = Some(v);
                } else {
                    field!(additional_locations).push(v);
                }
            }
            Self::Funding(mut v) => {
                v.title = (!text.is_empty()).then_some(text);
                field!(fundings).push(v);
            }
            Self::Remote(v) => field!(remote_items).push(v),
            Self::Txt(purpose) => field!(txts).push(PodcastTxt {
                text: text.into_boxed_str(),
                purpose,
            }),
            Self::Image(v) => field!(images).push(v),
            Self::Chat(v) => *field!(chat) = Some(Box::new(v)),
            Self::Social(v) => field!(social_interacts).push(v),
            Self::Value(v) => field!(values).push(v),
            specific => match (specific, target) {
                (Self::Guid, Feed(f)) => f.get_or_insert_default().guid = Some(text),
                (Self::Locked(owner), Feed(f)) => {
                    if let Some(locked) = parse_bool(&text) {
                        let feed = f.get_or_insert_default();
                        feed.locked = Some(locked);
                        feed.locked_owner = owner;
                    }
                }
                (Self::Medium, Feed(f)) => f.get_or_insert_default().medium = Some(text),
                (Self::Trailer(mut v), Feed(f)) => {
                    v.title = text;
                    f.get_or_insert_default().trailers.push(v);
                }
                (Self::Schedule(mut v), Feed(f)) => {
                    v.text = text.into();
                    f.get_or_insert_default().update_frequency = Some(v);
                }
                (Self::Podping(v), Feed(f)) => f.get_or_insert_default().podping = Some(v),
                (Self::Block(id), Feed(f)) => {
                    if let Some(blocked) = parse_bool(&text) {
                        f.get_or_insert_default()
                            .blocks
                            .push(PodcastBlock { id, blocked });
                    }
                }
                (Self::Publisher(v), Feed(f)) => f.get_or_insert_default().publisher = Some(v),
                (Self::Podroll(v), Feed(f)) => f.get_or_insert_default().podroll = Some(v),
                (Self::Live(v), Feed(f)) => f.get_or_insert_default().live_items.push(v.finish()),
                (Self::Soundbite(mut v), Item(item)) => {
                    v.title = (!text.is_empty()).then_some(text);
                    item.get_or_insert_default().soundbites.push(v);
                }
                (Self::Season(name), Item(item)) => {
                    item.get_or_insert_default().season = Some(PodcastSeason {
                        number: text.parse().unwrap_or_default(),
                        name,
                    })
                }
                (Self::Episode(display), Item(item)) => {
                    item.get_or_insert_default().episode = Some(PodcastEpisode {
                        number: text
                            .parse::<f64>()
                            .ok()
                            .filter(|v| v.is_finite())
                            .unwrap_or_default(),
                        display,
                    })
                }
                (Self::Alternate(v), Item(item)) => {
                    item.get_or_insert_default().alternate_enclosures.push(v)
                }
                (Self::Chapters(v), Item(item)) => item.get_or_insert_default().chapters = Some(v),
                (Self::Transcript(v), Item(item)) => {
                    item.get_or_insert_default().transcripts.push(v)
                }
                (Self::ContentLink(href), Item(item)) => item
                    .get_or_insert_default()
                    .content_links
                    .push(PodcastContentLink {
                        href,
                        title: text.into_boxed_str(),
                    }),
                // Ignore fields outside their defined scope.
                _ => {}
            },
        }
    }
}

fn recipient(e: &Attrs<'_>) -> Option<PodcastValueRecipient> {
    Some(PodcastValueRecipient {
        type_: attr_as(e, attr::TYPE)?,
        address: attr_as(e, attr::ADDRESS)?,
        split: attr_text(e, attr::SPLIT)?.parse().ok()?,
        name: attr_as(e, attr::NAME),
        custom_key: attr_as(e, attr::CUSTOM_KEY),
        custom_value: attr_as(e, attr::CUSTOM_VALUE),
        fee: attr_text(e, attr::FEE).as_deref().and_then(parse_bool),
    })
}

fn time_split(e: &Attrs<'_>) -> Option<PodcastValueTimeSplit> {
    let seconds = |name| Duration::try_from_secs_f64(attr_text(e, name)?.parse().ok()?).ok();
    Some(PodcastValueTimeSplit {
        start_time: seconds(attr::START_TIME)?,
        duration: seconds(attr::DURATION)?,
        remote_start_time: seconds(attr::REMOTE_START_TIME),
        remote_percentage: attr_as(e, attr::REMOTE_PERCENTAGE),
        ..Default::default()
    })
}

impl PodcastAcc {
    pub(super) fn active(&self) -> bool {
        self.pending.is_some() || self.skip != 0
    }

    pub(super) fn open(
        &mut self,
        ns: Ns,
        local: &str,
        e: &Attrs<'_>,
        empty: bool,
        container: Parent,
        target: Target<'_>,
    ) {
        if self.skip != 0 {
            self.skip += usize::from(!empty);
            return;
        }
        let Some(parent) = self.pending.as_mut() else {
            let direct = match target {
                Feed(_) => matches!(container, Parent::Channel | Parent::AtomFeed),
                Item(_) => matches!(container, Parent::Item | Parent::Entry | Parent::Live),
            };
            if direct && let Some(node) = Pending::new(local, e, matches!(target, Target::Feed(_)))
            {
                if empty {
                    node.finish(target, String::new());
                } else {
                    self.pending = Some(node);
                }
            } else if !empty {
                self.skip = 1;
            }
            return;
        };
        // An element nested in a scalar permission must never turn its
        // trailing text into a valid standalone yes/no decision.
        if matches!(
            parent,
            Pending::Block(_) | Pending::Locked(_) | Pending::Txt(_)
        ) {
            self.pending = None;
            self.skip = 1 + usize::from(!empty);
            return;
        }
        if let Pending::Live(live) = parent {
            live.open(ns, local, e, empty);
            return;
        }
        // All remaining children except time splits are attribute-only.
        // Ignore the body of a paired child just like a self-closing one.
        self.skip = usize::from(!empty);
        if ns != Ns::Podcast {
            return;
        }
        if let Some(split) = &mut self.split {
            match local {
                tag::VALUE_RECIPIENT => split.recipients.extend(recipient(e)),
                tag::REMOTE_ITEM => split.remote_items.push(podcast_remote_item_from_attrs(e)),
                _ => {}
            }
            return;
        }
        match (parent, local) {
            (Pending::Alternate(alt), tag::SOURCE) => {
                alt.sources.extend(podcast_source_from_attrs(e))
            }
            (Pending::Alternate(alt), tag::INTEGRITY) => {
                alt.integrity = Some(podcast_integrity_from_attrs(e))
            }
            (Pending::Publisher(v), tag::REMOTE_ITEM) => {
                v.remote_items.push(podcast_remote_item_from_attrs(e))
            }
            (Pending::Podroll(v), tag::REMOTE_ITEM) => {
                v.remote_items.push(podcast_remote_item_from_attrs(e))
            }
            (Pending::Value(v), tag::VALUE_RECIPIENT) => v.recipients.extend(recipient(e)),
            (Pending::Value(v), tag::VALUE_TIME_SPLIT) => {
                if let Some(split) = time_split(e) {
                    if empty {
                        v.time_splits.push(split);
                    } else {
                        self.split = Some(split);
                        self.skip = 0;
                    }
                }
            }
            _ => {}
        }
    }

    pub(super) fn end(&mut self, ns: Ns, local: &str, text: String, target: Target<'_>) {
        if self.skip != 0 {
            self.skip -= 1;
            return;
        }
        if let Some(Pending::Live(live)) = &mut self.pending
            && live.elements.parent() != Parent::Live
        {
            live.end(ns, local, text);
            return;
        }
        if let Some(Pending::Value(v)) = &mut self.pending
            && let Some(split) = self.split.take()
        {
            v.time_splits.push(split);
            return;
        }
        if let Some(node) = self.pending.take() {
            node.finish(target, text);
        }
    }
}

/// Keep live metadata isolated from the surrounding stream. An item
/// accumulator never accepts another live item, bounding nesting depth.
struct Live {
    data: PodcastLiveItem,
    extensions: ItemExtAcc,
    elements: OpenElements,
    domain: Option<String>,
    source: Option<Uri>,
}

impl Live {
    fn new(e: &Attrs<'_>) -> Option<Self> {
        Some(Self {
            data: PodcastLiveItem {
                status: attr_as(e, attr::STATUS)?,
                start: attr_as(e, attr::START)?,
                end: attr_as(e, attr::END),
                item: Default::default(),
            },
            extensions: Default::default(),
            elements: OpenElements::live_item(),
            domain: None,
            source: None,
        })
    }

    fn open(&mut self, ns: Ns, local: &str, e: &Attrs<'_>, empty: bool) {
        let parent = if empty {
            self.elements.parent()
        } else {
            self.elements.open(ns, local)
        };
        if self.elements.parent() == Parent::Ignored {
            return;
        }
        if empty {
            if self.extensions.on_empty(ns, local, e, parent) {
                return;
            }
        } else if self.extensions.on_start(ns, local, e, parent) {
            return;
        }
        if parent != Parent::Live || ns != Ns::None {
            return;
        }
        let item = &mut self.data.item;
        match local {
            elem::GUID => {
                item.guid = Some(Rss2Guid {
                    value: String::new(),
                    permalink: attr_value(e, attr::IS_PERMALINK).as_deref() != Some("false"),
                })
            }
            elem::CATEGORY => self.domain = attr_value(e, attr::DOMAIN),
            elem::SOURCE => self.source = attr_uri(e, attr::URL),
            elem::ENCLOSURE => item.enclosures.extend(enclosure_from_attrs(e)),
            _ => {}
        }
    }

    fn end(&mut self, ns: Ns, local: &str, text: String) {
        if self.elements.close() == Parent::Ignored {
            return;
        }
        let Some(text) = self.extensions.on_end(ns, local, text) else {
            return;
        };
        if self.elements.parent() != Parent::Live || ns != Ns::None {
            return;
        }
        let item = &mut self.data.item;
        match local {
            elem::TITLE => item.title = Some(text),
            elem::LINK => item.link = parse_uri(&text),
            elem::DESCRIPTION => item.description = Some(text),
            elem::AUTHOR => item.author = Some(text),
            elem::COMMENTS => item.comments = Some(text),
            elem::PUB_DATE => item.pub_date = parse_rss2_date(&text),
            elem::GUID => {
                if let Some(guid) = &mut item.guid {
                    guid.value = text;
                }
            }
            elem::CATEGORY => item.categories.push(Rss2Category {
                name: text,
                domain: self.domain.take(),
            }),
            elem::SOURCE => {
                if let Some(url) = self.source.take() {
                    item.source = Some(Rss2Source { title: text, url });
                }
            }
            _ => {}
        }
    }

    fn finish(mut self) -> PodcastLiveItem {
        self.data.item.extensions = self.extensions.finish();
        self.data
    }
}
